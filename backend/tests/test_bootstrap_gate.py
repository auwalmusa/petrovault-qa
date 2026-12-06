"""Helm start-up gate (SPEC 6.2 amendment A-T20): api/worker pods wait for the exact
Alembic head of their own image and for the MinIO bootstrap before starting."""

from __future__ import annotations

from pathlib import Path

import pytest
from sqlalchemy import Engine

from backend.app.db import bootstrap_gate, migrate
from backend.app.db.session import create_db_engine
from backend.app.storage.keys import ANCHORS_BUCKET
from backend.app.storage.object_store import InMemoryObjectStore, StorageUnavailable


def _engine(tmp_path: Path, *, migrated: bool) -> Engine:
    engine = create_db_engine(f"sqlite:///{(tmp_path / 'gate.db').as_posix()}")
    if migrated:
        migrate.upgrade(engine)
    return engine


class _Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


def test_gate_passes_only_when_schema_at_head_and_minio_bootstrapped(tmp_path: Path) -> None:
    engine = _engine(tmp_path, migrated=True)
    assert bootstrap_gate.pending_checks(engine, InMemoryObjectStore((ANCHORS_BUCKET,))) == []
    assert bootstrap_gate.pending_checks(engine, InMemoryObjectStore()) == ["minio"]
    unmigrated = create_db_engine("sqlite://")
    assert bootstrap_gate.pending_checks(unmigrated, InMemoryObjectStore()) == \
        ["database", "minio"]


def test_gate_rejects_a_schema_behind_or_ahead_of_the_image(tmp_path: Path) -> None:
    engine = _engine(tmp_path, migrated=True)
    with engine.begin() as connection:  # simulate a revision this image does not know
        connection.exec_driver_sql("UPDATE alembic_version SET version_num = 'ffffffffffff'")
    assert bootstrap_gate.pending_checks(engine, InMemoryObjectStore((ANCHORS_BUCKET,))) == \
        ["database"]


def test_gate_treats_storage_errors_as_not_bootstrapped(tmp_path: Path) -> None:
    store = InMemoryObjectStore((ANCHORS_BUCKET,))

    def fail(operation: str, bucket: str, key: str) -> None:
        raise StorageUnavailable("down")

    store.fault = fail
    assert bootstrap_gate.pending_checks(_engine(tmp_path, migrated=True), store) == ["minio"]


def test_gate_waits_then_succeeds(tmp_path: Path) -> None:
    engine = _engine(tmp_path, migrated=True)
    store = InMemoryObjectStore()
    clock, lines = _Clock(), []

    def sleep(seconds: float) -> None:  # the bootstrap Job finishes while we wait
        clock.sleep(seconds)
        store.create_bucket(ANCHORS_BUCKET)

    assert bootstrap_gate.wait_for_bootstrap(engine, store, timeout=60, interval=5,
                                             clock=clock, sleep=sleep, log=lines.append)
    assert lines == ["bootstrap gate: waiting for minio",
                     "bootstrap gate: schema at head, MinIO bootstrapped"]


def test_gate_times_out_and_main_exits_nonzero(tmp_path: Path,
                                               capsys: pytest.CaptureFixture[str]) -> None:
    clock, lines = _Clock(), []
    engine = create_db_engine("sqlite://")
    assert not bootstrap_gate.wait_for_bootstrap(
        engine, InMemoryObjectStore(), timeout=10, interval=5, clock=clock,
        sleep=clock.sleep, log=lines.append)
    assert lines[-1] == "bootstrap gate: TIMED OUT waiting for database, minio"
    assert clock.now == 10

    assert bootstrap_gate.main(["--timeout", "0"],
                               parts=lambda: (create_db_engine("sqlite://"),
                                              InMemoryObjectStore())) == 1
    assert "TIMED OUT" in capsys.readouterr().err
    ready = _engine(tmp_path, migrated=True)
    assert bootstrap_gate.main(["--timeout", "0"],
                               parts=lambda: (ready, InMemoryObjectStore((ANCHORS_BUCKET,)))) == 0


def test_worker_and_api_may_read_the_schema_head() -> None:
    statements = migrate.grant_statements()
    for role in ("petrovault_api", "petrovault_worker"):
        assert f"GRANT SELECT ON petrovault.alembic_version TO {role}" in statements
