"""Celery worker contract tests (Sprint 3, T-13; docs/SPEC.md Section 3.5).

Covers the JSON-only Celery configuration, lease / fencing-token semantics, bounded
retries with exhaustion, the stalled-job recovery scan, cancel-vs-complete (first
terminal commit wins, the loser publishes nothing) and sanitized run failures.
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select, update

from backend.app.db.models import (
    AuditLedgerRow,
    Experiment,
    ExperimentArtifact,
    IngestJob,
)
from backend.app.db.session import tenant_transaction
from backend.app.ml.errors import InsufficientDataError
from backend.app.runtime import RecordingDispatcher
from backend.app.services import experiments, ingest, jobs
from backend.app.services.errors import RetryableError
from backend.app.storage.keys import (
    CURVES_BUCKET,
    MODELS_BUCKET,
    RAW_BUCKET,
    SHAP_BUCKET,
)
from backend.app.storage.object_store import StorageUnavailable
from backend.app.workers import tasks
from backend.app.workers.celery_app import (
    EXPERIMENT_TASK,
    INGEST_TASK,
    RECOVERY_TASK,
    celery_config,
    create_celery,
)
from backend.tests.pv_harness import (
    PACK,
    SYNTHETIC_WELLS,
    TENANT,
    Stack,
    create_well,
    experiment_body,
    make_stack,
    upload,
)


def _dispatcher(stack: Stack) -> RecordingDispatcher:
    dispatcher = stack.runtime.dispatcher
    assert isinstance(dispatcher, RecordingDispatcher)
    return dispatcher


def _ingest_job(stack: Stack, well_id: str = "SYN_WELL_01") -> uuid.UUID:
    create_well(stack, well_id)
    response = upload(stack, well_id, (PACK / f"{well_id}.las").read_bytes())
    assert response.status_code == 202, response.text
    return uuid.UUID(response.json()["job_id"])


def _status(stack: Stack, model: Any, job_id: uuid.UUID) -> Any:
    with tenant_transaction(stack.runtime.session_factory, TENANT) as session:
        return session.get(model, job_id)


def _actions(stack: Stack) -> list[str]:
    with tenant_transaction(stack.runtime.session_factory, TENANT) as session:
        return list(session.execute(select(AuditLedgerRow.action)
                                    .order_by(AuditLedgerRow.sequence)).scalars())


@pytest.fixture
def manual(tmp_path: Path) -> Stack:
    """Non-eager stack: tasks are only recorded; tests drive the worker steps."""
    return make_stack(tmp_path, eager=False)


# ============================================================ configuration


def test_celery_is_json_only_and_at_least_once(manual: Stack) -> None:
    config = celery_config(manual.runtime.settings)
    assert config["task_serializer"] == config["result_serializer"] == "json"
    assert config["accept_content"] == config["result_accept_content"] == ["json"]
    assert config["task_acks_late"] is True and config["task_reject_on_worker_lost"] is True
    assert config["worker_prefetch_multiplier"] == 1
    app = create_celery(manual.runtime.settings)
    assert {INGEST_TASK, EXPERIMENT_TASK, RECOVERY_TASK} <= set(app.tasks)
    assert "pickle" not in app.conf.accept_content
    assert app.conf.beat_schedule["recover-stalled-jobs"]["task"] == RECOVERY_TASK
    assert [tasks.backoff_seconds(n) for n in (0, 1, 2, 5, 9)] == [30, 60, 120, 600, 600]


def test_messages_carry_only_the_opaque_job_id(manual: Stack) -> None:
    job_id = _ingest_job(manual)
    assert _dispatcher(manual).ingest == [job_id]
    sent: list[dict[str, Any]] = []

    class _Task:
        def apply_async(self, **kwargs: Any) -> None:
            sent.append(kwargs)

    class _App:
        def __init__(self) -> None:
            self.tasks = {INGEST_TASK: _Task(), EXPERIMENT_TASK: _Task()}

    dispatcher = tasks.CeleryDispatcher(_App())
    dispatcher.enqueue_ingest(job_id)
    dispatcher.enqueue_experiment(job_id)
    assert sent == [{"args": [str(job_id)]}, {"args": [str(job_id)]}]


# ============================================================ leases and fencing


def test_lease_fencing_and_conditional_terminal_transition(manual: Stack) -> None:
    job_id = _ingest_job(manual)
    runtime = manual.runtime
    now = runtime.clock()
    with tenant_transaction(runtime.session_factory, TENANT) as session:
        first = jobs.acquire_lease(session, IngestJob, tenant_id=TENANT, job_id=job_id,
                                   worker_id="a", now=now, lease_seconds=300, max_attempts=3)
        assert first is not None and first.token == 1 and first.attempt == 1
        assert jobs.acquire_lease(session, IngestJob, tenant_id=TENANT, job_id=job_id,
                                  worker_id="b", now=now, lease_seconds=300,
                                  max_attempts=3) is None  # lease still live
    later = now + timedelta(seconds=301)
    with tenant_transaction(runtime.session_factory, TENANT) as session:
        second = jobs.acquire_lease(session, IngestJob, tenant_id=TENANT, job_id=job_id,
                                    worker_id="b", now=later, lease_seconds=300,
                                    max_attempts=3)
        assert second is not None and second.token == 2
        assert not jobs.renew_lease(session, IngestJob, first, now=later, lease_seconds=300)
        assert jobs.renew_lease(session, IngestJob, second, now=later, lease_seconds=300)
        assert not jobs.finish(session, IngestJob, tenant_id=TENANT, job_id=job_id,
                               status="failed", now=later, token=first.token)  # stale
        assert jobs.finish(session, IngestJob, tenant_id=TENANT, job_id=job_id,
                           status="failed", now=later, token=second.token)
        assert not jobs.finish(session, IngestJob, tenant_id=TENANT, job_id=job_id,
                               status="succeeded", now=later, token=second.token)
    with (pytest.raises(ValueError, match="fencing token"),
          tenant_transaction(runtime.session_factory, TENANT) as session):
        jobs.finish(session, IngestJob, tenant_id=TENANT, job_id=job_id,
                    status="failed", now=later, token=None)
    # A finished job is never re-leased.
    assert ingest.run_ingest_job(runtime, job_id) == "skipped"
    assert ingest.run_ingest_job(runtime, uuid.uuid4()) == "skipped"


def test_attempts_are_bounded(manual: Stack) -> None:
    job_id = _ingest_job(manual)
    runtime = manual.runtime
    now = runtime.clock()
    for attempt in range(3):
        with tenant_transaction(runtime.session_factory, TENANT) as session:
            lease = jobs.acquire_lease(
                session, IngestJob, tenant_id=TENANT, job_id=job_id, worker_id="w",
                now=now + timedelta(seconds=400 * attempt), lease_seconds=300, max_attempts=3)
            assert lease is not None and lease.attempt == attempt + 1
    with tenant_transaction(runtime.session_factory, TENANT) as session:
        assert jobs.acquire_lease(session, IngestJob, tenant_id=TENANT, job_id=job_id,
                                  worker_id="w", now=now + timedelta(hours=1),
                                  lease_seconds=300, max_attempts=3) is None


def test_recovery_scan_reenqueues_stalled_jobs(manual: Stack) -> None:
    job_id = _ingest_job(manual)
    runtime = manual.runtime
    dispatcher = _dispatcher(manual)
    assert tasks.recover_stalled(runtime) == {"ingest": 0, "experiments": 0, "failed": 0}
    later = _status(manual, IngestJob, job_id).created_at + timedelta(minutes=10)
    runtime.clock = lambda: later
    assert tasks.recover_stalled(runtime) == {"ingest": 1, "experiments": 0, "failed": 0}
    assert dispatcher.ingest[-1] == job_id
    # Medium #2: the dispatch marker stops beat from re-sending it on every tick ...
    assert tasks.recover_stalled(runtime) == {"ingest": 0, "experiments": 0, "failed": 0}
    # ... until the grace window lapses.
    runtime.clock = lambda: later + timedelta(minutes=6)
    assert tasks.recover_stalled(runtime)["ingest"] == 1


# ============================================================ transient failures / retries


def _raw_outage(stack: Stack, *, allow_first: bool = False) -> None:
    """Fail raw-bucket reads (optionally letting the staging re-read verify first)."""
    reads = {"count": 0}

    def fault(operation: str, bucket: str, key: str) -> None:
        if operation == "get" and bucket == RAW_BUCKET:
            reads["count"] += 1
            if not (allow_first and reads["count"] == 1):
                raise StorageUnavailable("down")

    stack.store.fault = fault


def test_transient_failure_releases_lease_then_fails_when_exhausted(manual: Stack) -> None:
    job_id = _ingest_job(manual)
    _raw_outage(manual)
    for expected_attempt in (1, 2):
        with pytest.raises(RetryableError):
            ingest.run_ingest_job(manual.runtime, job_id)
        row = _status(manual, IngestJob, job_id)
        assert row.status == "pending" and row.attempt == expected_attempt
    assert ingest.run_ingest_job(manual.runtime, job_id) == "failed"
    row = _status(manual, IngestJob, job_id)
    assert row.status == "failed" and row.error_json["code"] == "SERVICE_UNAVAILABLE"
    assert _actions(manual)[-1] == "curves.ingest_failed"


def test_eager_transient_failure_is_recovered_by_the_scan(tmp_path: Path) -> None:
    """Eager Celery surfaces ``Retry`` to the enqueuer instead of looping: the 202 still
    stands, the job is left ``pending`` (lease released) and the recovery scan finishes
    it once the dependency is back."""
    stack = make_stack(tmp_path, eager=True)
    _raw_outage(stack)  # acceptance never reads raw (write-only); the worker does
    job_id = _ingest_job(stack)
    row = _status(stack, IngestJob, job_id)
    assert row.status == "pending" and row.attempt == 1
    assert stack.store.keys(CURVES_BUCKET) == []
    stack.store.fault = None
    later = row.created_at + timedelta(minutes=10)
    stack.runtime.clock = lambda: later
    assert tasks.recover_stalled(stack.runtime) == {"ingest": 1, "experiments": 0,
                                                    "failed": 0}
    row = _status(stack, IngestJob, job_id)
    assert row.status == "succeeded" and row.attempt == 2 and row.lease_token == 2
    assert len(stack.store.keys(CURVES_BUCKET)) == 1


def test_task_wrapper_exhaustion_paths(manual: Stack) -> None:
    job_id = _ingest_job(manual)

    class _Request:
        retries = tasks.MAX_RETRIES

    class _Task:
        request = _Request()

        def retry(self, **kwargs: Any) -> Exception:  # pragma: no cover - not reached
            raise AssertionError("must not retry past MAX_RETRIES")

    def always_transient(runtime: Any, raw: str) -> str:
        raise RetryableError("down", lease_token=0)

    from backend.app.runtime import set_runtime

    set_runtime(manual.runtime)
    assert tasks._run_with_retry(_Task(), always_transient, tasks.fail_ingest_exhausted,
                                 str(job_id)) == "failed"
    assert _status(manual, IngestJob, job_id).status == "failed"
    tasks.fail_ingest_exhausted(manual.runtime, str(job_id), 0)  # terminal: no-op
    tasks.fail_ingest_exhausted(manual.runtime, str(uuid.uuid4()), 0)
    tasks.fail_ingest_exhausted(manual.runtime, str(job_id), None)  # no lease: no-op
    assert _actions(manual).count("curves.ingest_failed") == 1


# ============================================================ experiments


def _accepted_experiment(stack: Stack, key: str = "exp") -> uuid.UUID:
    for well_id in SYNTHETIC_WELLS:
        job_id = _ingest_job(stack, well_id)
        assert ingest.run_ingest_job(stack.runtime, job_id) == "succeeded"
    response = stack.client.post("/api/v1/experiments", headers=stack.headers(key=key),
                                 json=experiment_body(SYNTHETIC_WELLS, holdout="SYN_WELL_04"))
    assert response.status_code == 202, response.text
    return uuid.UUID(response.json()["id"])


def test_cancel_before_run_wins_and_worker_publishes_nothing(manual: Stack) -> None:
    exp_id = _accepted_experiment(manual)
    assert _dispatcher(manual).experiments == [exp_id]
    cancelled = manual.client.post(f"/api/v1/experiments/{exp_id}/cancel",
                                   headers=manual.headers())
    assert cancelled.status_code == 200 and cancelled.json()["status"] == "cancelled"
    assert experiments.run_experiment_job(manual.runtime, exp_id) == "skipped"
    assert manual.store.keys(MODELS_BUCKET) == manual.store.keys(SHAP_BUCKET) == []
    assert "experiment.complete" not in _actions(manual)
    assert _actions(manual)[-1] == "experiment.cancel"


def test_superseded_attempt_is_fenced_and_its_objects_discarded(
    manual: Stack, monkeypatch: pytest.MonkeyPatch
) -> None:
    exp_id = _accepted_experiment(manual)
    original = experiments._export

    def steal_lease(runtime: Any, attempt: Any, run: Any) -> Any:
        with tenant_transaction(runtime.session_factory, TENANT) as session:
            session.execute(update(Experiment).where(Experiment.id == exp_id)
                            .values(lease_token=Experiment.lease_token + 1))
        return original(runtime, attempt, run)

    monkeypatch.setattr(experiments, "_export", steal_lease)
    assert experiments.run_experiment_job(manual.runtime, exp_id) == "skipped"
    row = _status(manual, Experiment, exp_id)
    assert row.status == "running" and row.metrics_json is None
    assert manual.store.keys(MODELS_BUCKET) == manual.store.keys(SHAP_BUCKET) == []
    with tenant_transaction(manual.runtime.session_factory, TENANT) as session:
        assert session.execute(select(ExperimentArtifact)).first() is None


def test_domain_failure_is_sanitized_and_audited(
    manual: Stack, monkeypatch: pytest.MonkeyPatch
) -> None:
    exp_id = _accepted_experiment(manual)

    def fail(*args: Any, **kwargs: Any) -> Any:
        raise InsufficientDataError(
            "Insufficient training data", [{"field": "rows", "issue": "too few"}])

    monkeypatch.setattr(experiments, "run_dual_protocol", fail)
    assert experiments.run_experiment_job(manual.runtime, exp_id) == "failed"
    response = manual.client.get(f"/api/v1/experiments/{exp_id}", headers=manual.headers())
    body = response.json()
    assert body["status"] == "failed" and body["error_code"] == "UNPROCESSABLE_ENTITY"
    assert body["error_message"] == "Insufficient training data"
    assert _actions(manual)[-2:] == ["experiment.start", "experiment.fail"]
    script = manual.client.get(f"/api/v1/experiments/{exp_id}/export/script",
                               headers=manual.headers())
    assert script.status_code == 409


def test_unexpected_failure_never_leaks_internals(
    manual: Stack, monkeypatch: pytest.MonkeyPatch
) -> None:
    exp_id = _accepted_experiment(manual)

    def crash(*args: Any, **kwargs: Any) -> Any:
        raise ZeroDivisionError("/srv/app/secret.py line 42")

    monkeypatch.setattr(experiments, "run_dual_protocol", crash)
    assert experiments.run_experiment_job(manual.runtime, exp_id) == "failed"
    row = _status(manual, Experiment, exp_id)
    assert row.error_code == "INTERNAL_ERROR" and row.error_message == "Internal server error"


def test_experiment_storage_outage_retries_then_fails(manual: Stack) -> None:
    exp_id = _accepted_experiment(manual)

    def fault(operation: str, bucket: str, key: str) -> None:
        if operation == "get" and bucket == CURVES_BUCKET:
            raise StorageUnavailable("down")

    manual.store.fault = fault
    for _ in range(2):
        with pytest.raises(RetryableError):
            experiments.run_experiment_job(manual.runtime, exp_id)
        assert _status(manual, Experiment, exp_id).status == "pending"
    assert experiments.run_experiment_job(manual.runtime, exp_id) == "failed"
    row = _status(manual, Experiment, exp_id)
    assert row.error_code == "SERVICE_UNAVAILABLE"
    experiments.fail_exhausted(manual.runtime, exp_id, 3)  # terminal already: no-op
    experiments.fail_exhausted(manual.runtime, uuid.uuid4(), 1)
    assert _actions(manual).count("experiment.fail") == 1


def test_fail_exhausted_marks_released_experiment_failed(manual: Stack) -> None:
    exp_id = _accepted_experiment(manual)
    experiments.fail_exhausted(manual.runtime, exp_id, None)  # no token: untouched
    assert _status(manual, Experiment, exp_id).status == "pending"
    experiments.fail_exhausted(manual.runtime, exp_id, 0)
    row = _status(manual, Experiment, exp_id)
    assert row.status == "failed" and row.error_code == "SERVICE_UNAVAILABLE"
    assert _actions(manual)[-1] == "experiment.fail"


def test_experiment_without_wheelhouse_completes_without_export(manual: Stack) -> None:
    exp_id = _accepted_experiment(manual)
    assert experiments.run_experiment_job(manual.runtime, exp_id) == "completed"
    assert experiments.run_experiment_job(manual.runtime, exp_id) == "skipped"  # idempotent
    body = manual.client.get(f"/api/v1/experiments/{exp_id}", headers=manual.headers()).json()
    assert body["status"] == "completed" and "export" not in body
    script = manual.client.get(f"/api/v1/experiments/{exp_id}/export/script",
                               headers=manual.headers())
    assert script.status_code == 409
    assert script.json()["error"]["details"][0]["field"] == "export"
    assert _actions(manual).count("experiment.complete") == 1


def test_certificate_preconditions_block_grade_d_and_broken_chains(manual: Stack) -> None:
    exp_id = _accepted_experiment(manual)
    url = f"/api/v1/experiments/{exp_id}/export/certificate?format=json"
    pending = manual.client.get(url, headers=manual.headers())
    assert pending.status_code == 409 and pending.json()["error"]["code"] == "CONFLICT"
    assert experiments.run_experiment_job(manual.runtime, exp_id) == "completed"
    with tenant_transaction(manual.runtime.session_factory, TENANT) as session:
        row = session.get(Experiment, exp_id)
        assert row is not None and row.metrics_json is not None
        original = dict(row.metrics_json)
        gate = dict(original["assurance"]["B"])
        blocked = {**gate, "data_grade": "D", "passed": False,
                   "blocking_codes": ["DATA_GRADE_BLOCKED"]}
        session.execute(update(Experiment).where(Experiment.id == exp_id).values(
            metrics_json={**original, "assurance": {**original["assurance"], "B": blocked}}))
    grade_d = manual.client.get(url, headers=manual.headers())
    assert grade_d.status_code == 422
    assert grade_d.json()["error"]["code"] == "DATA_GRADE_BLOCKED"
    with tenant_transaction(manual.runtime.session_factory, TENANT) as session:
        session.execute(update(Experiment).where(Experiment.id == exp_id)
                        .values(metrics_json=original))
        session.execute(update(AuditLedgerRow).where(AuditLedgerRow.sequence == 1)
                        .values(actor_id="forged"))
    broken = manual.client.get(url, headers=manual.headers())
    assert broken.status_code == 409
    assert broken.json()["error"]["details"] == [{"field": "audit_ledger",
                                                  "issue": "record_hash_mismatch"}]
    assert manual.store.keys("petrovault-certs") == []


# ============================================================ T-13 audit regressions


def test_standalone_worker_initializes_its_runtime(manual: Stack) -> None:
    """High #1: no FastAPI process - ``worker_process_init`` (or the lazy fallback in
    ``get_runtime``) builds the runtime so tasks boot cleanly."""
    from celery.signals import worker_process_init  # type: ignore[import-untyped]

    from backend.app.runtime import get_runtime, set_runtime, set_runtime_factory

    built: list[int] = []

    def factory() -> Any:
        built.append(1)
        return manual.runtime

    set_runtime(None)
    set_runtime_factory(factory)
    try:
        worker_process_init.send(sender=None)
        assert built == [1] and get_runtime() is manual.runtime
        set_runtime(None)  # pool without the signal: first task builds it lazily
        assert tasks._recover_stalled_jobs() == {"ingest": 0, "experiments": 0, "failed": 0}
        assert built == [1, 1]
    finally:
        set_runtime_factory(None)
        set_runtime(manual.runtime)


def test_retry_exhaustion_is_fenced_on_the_attempts_own_token(manual: Stack) -> None:
    """High #5: a stale task whose retries ran out cannot fail a newer attempt."""
    job_id = _ingest_job(manual)
    _raw_outage(manual)
    with pytest.raises(RetryableError) as first:
        ingest.run_ingest_job(manual.runtime, job_id)
    assert first.value.lease_token == 1
    manual.store.fault = None
    with tenant_transaction(manual.runtime.session_factory, TENANT) as session:
        newer = jobs.acquire_lease(session, IngestJob, tenant_id=TENANT, job_id=job_id,
                                   worker_id="new", now=manual.runtime.clock(),
                                   lease_seconds=300, max_attempts=3)
    assert newer is not None and newer.token == 2

    class _Request:
        retries = tasks.MAX_RETRIES

    class _Task:
        request = _Request()

    def stale(runtime: Any, raw: str) -> str:
        raise first.value

    from backend.app.runtime import set_runtime

    set_runtime(manual.runtime)
    assert tasks._run_with_retry(_Task(), stale, tasks.fail_ingest_exhausted,
                                 str(job_id)) == "failed"
    row = _status(manual, IngestJob, job_id)
    assert row.status == "running" and row.lease_token == 2  # newer attempt untouched
    assert "curves.ingest_failed" not in _actions(manual)


def test_stalled_job_at_max_attempts_fails_instead_of_looping(manual: Stack) -> None:
    """High #6: an expired ``running`` job that used every attempt is failed with the
    sanitized ``MAX_ATTEMPTS_EXCEEDED`` code - never re-enqueued forever."""
    job_id = _ingest_job(manual)
    runtime = manual.runtime
    now = runtime.clock()
    for attempt in range(3):
        with tenant_transaction(runtime.session_factory, TENANT) as session:
            assert jobs.acquire_lease(
                session, IngestJob, tenant_id=TENANT, job_id=job_id, worker_id="w",
                now=now + timedelta(seconds=400 * attempt), lease_seconds=300,
                max_attempts=3) is not None
    dispatcher = _dispatcher(manual)
    sent = len(dispatcher.ingest)
    runtime.clock = lambda: now + timedelta(hours=2)
    assert tasks.recover_stalled(runtime) == {"ingest": 0, "experiments": 0, "failed": 1}
    assert len(dispatcher.ingest) == sent
    row = _status(manual, IngestJob, job_id)
    assert row.status == "failed" and row.error_json["code"] == "MAX_ATTEMPTS_EXCEEDED"
    assert _actions(manual)[-1] == "curves.ingest_failed"
    assert tasks.recover_stalled(runtime) == {"ingest": 0, "experiments": 0, "failed": 0}


def test_stalled_experiment_at_max_attempts_fails(manual: Stack) -> None:
    exp_id = _accepted_experiment(manual)
    runtime = manual.runtime
    with tenant_transaction(runtime.session_factory, TENANT) as session:
        session.execute(update(Experiment).where(Experiment.id == exp_id).values(
            status="running", attempt=3, lease_token=3,
            lease_expires_at=runtime.clock() - timedelta(minutes=1)))
    assert tasks.recover_stalled(runtime)["failed"] == 1
    row = _status(manual, Experiment, exp_id)
    assert row.status == "failed" and row.error_code == "MAX_ATTEMPTS_EXCEEDED"


def test_lost_lease_between_phases_fences_the_attempt(
    manual: Stack, monkeypatch: pytest.MonkeyPatch
) -> None:
    """High #5: leases are renewed across phases; losing one stops the attempt."""
    exp_id = _accepted_experiment(manual)
    original = experiments._load_inputs

    def load_then_lose(runtime: Any, attempt: Any) -> Any:
        wells = original(runtime, attempt)
        with tenant_transaction(runtime.session_factory, TENANT) as session:
            session.execute(update(Experiment).where(Experiment.id == exp_id)
                            .values(lease_token=Experiment.lease_token + 1))
        return wells

    monkeypatch.setattr(experiments, "_load_inputs", load_then_lose)
    assert experiments.run_experiment_job(manual.runtime, exp_id) == "skipped"
    assert manual.store.keys(MODELS_BUCKET) == []


def _manifest_row(stack: Stack, exp_id: uuid.UUID) -> Any:
    from backend.app.db.models import ExperimentInputManifest

    with tenant_transaction(stack.runtime.session_factory, TENANT) as session:
        experiment = session.get(Experiment, exp_id)
        assert experiment is not None
        return session.get(ExperimentInputManifest, experiment.input_manifest_fk)


def test_tampered_manifest_is_rejected_by_the_worker(manual: Stack) -> None:
    """High #8: the worker recomputes ``manifest_sha256`` before reading anything."""
    from backend.app.db.models import ExperimentInputManifest

    exp_id = _accepted_experiment(manual)
    manifest = _manifest_row(manual, exp_id)
    split = {**manifest.split_definition_json, "random_seed": 7}
    with tenant_transaction(manual.runtime.session_factory, TENANT) as session:
        session.execute(update(ExperimentInputManifest)
                        .where(ExperimentInputManifest.id == manifest.id)
                        .values(split_definition_json=split))
    reads: list[str] = []
    manual.store.fault = lambda op, bucket, key: reads.append(bucket) if op == "get" else None
    assert experiments.run_experiment_job(manual.runtime, exp_id) == "failed"
    assert CURVES_BUCKET not in reads
    row = _status(manual, Experiment, exp_id)
    assert row.error_code == "CONFLICT"
    assert row.error_message == "Experiment input manifest failed integrity verification"


def test_foreign_tenant_object_key_is_rejected_even_with_a_valid_digest(
    manual: Stack,
) -> None:
    """High #8: a re-hashed manifest pointing at another tenant's object still fails."""
    from backend.app.db.models import ExperimentInputManifest

    exp_id = _accepted_experiment(manual)
    manifest = _manifest_row(manual, exp_id)
    inputs = [dict(item) for item in manifest.curve_inputs_json]
    inputs[0]["minio_key"] = "tenant-xyz/" + inputs[0]["minio_key"].split("/", 1)[1]
    content = {"curve_inputs_json": inputs,
               "feature_schema_json": manifest.feature_schema_json,
               "split_definition_json": manifest.split_definition_json}
    with tenant_transaction(manual.runtime.session_factory, TENANT) as session:
        session.execute(update(ExperimentInputManifest)
                        .where(ExperimentInputManifest.id == manifest.id)
                        .values(curve_inputs_json=inputs,
                                manifest_sha256=experiments.manifest_digest(content)))
    assert experiments.run_experiment_job(manual.runtime, exp_id) == "failed"
    assert _status(manual, Experiment, exp_id).error_code == "CONFLICT"
    assert manual.store.keys(MODELS_BUCKET) == []


def test_load_inputs_rechecks_the_tenant_prefix(manual: Stack) -> None:
    attempt = experiments._Attempt(
        tenant=TENANT, experiment_id=uuid.uuid4(),
        lease=jobs.Lease(uuid.uuid4(), TENANT, 1, 1), actor="a", protocol="B",
        model_type="RandomForest", seed=1, predictors=[], hyperparameters={},
        holdout_well_id=None, curve_inputs=[{"well_id": "W", "minio_key": "tenant-xyz/k",
                                             "minio_version_id": "v", "sha256": "0"}])
    from backend.app.services.errors import ServiceError

    with pytest.raises(ServiceError):
        experiments._load_inputs(manual.runtime, attempt)


def _completed(stack: Stack) -> uuid.UUID:
    exp_id = _accepted_experiment(stack)
    assert experiments.run_experiment_job(stack.runtime, exp_id) == "completed"
    return exp_id


def test_certificate_rejects_row_drift_from_the_audited_completion(manual: Stack) -> None:
    """High #10: metrics edited after completion no longer match ``experiment.complete``."""
    exp_id = _completed(manual)
    url = f"/api/v1/experiments/{exp_id}/export/certificate?format=json"
    with tenant_transaction(manual.runtime.session_factory, TENANT) as session:
        row = session.get(Experiment, exp_id)
        assert row is not None and row.metrics_json is not None
        original = dict(row.metrics_json)
        forged = {**original, "metrics": {**original["metrics"], "forged": True}}
        session.execute(update(Experiment).where(Experiment.id == exp_id)
                        .values(metrics_json=forged))
    drifted = manual.client.get(url, headers=manual.headers())
    assert drifted.status_code == 409
    assert drifted.json()["error"]["details"] == [
        {"field": "experiment", "issue": "metrics differs from the audited completion"}]
    assert manual.store.keys("petrovault-certs") == []
    with tenant_transaction(manual.runtime.session_factory, TENANT) as session:
        session.execute(update(Experiment).where(Experiment.id == exp_id)
                        .values(metrics_json=original))
    issued = manual.client.get(url, headers=manual.headers())
    assert issued.status_code == 200, issued.text
    cert = issued.json()["certificate"]
    keyring = manual.runtime.keyring
    assert cert["signing_key_id"] == keyring.export.key_id


def test_checkpoint_signed_with_the_export_key_is_not_trusted(manual: Stack) -> None:
    """High #10: separate keyrings - an export-key anchor fails ledger verification."""
    from backend.app.services import ledger

    _ingest_job(manual)
    runtime = manual.runtime
    with tenant_transaction(runtime.session_factory, TENANT) as session:
        ledger.ledger(runtime, session).checkpoint(
            TENANT, runtime.keyring.export, runtime.keyring.export_verifier,
            actor_id="attacker", event_id=uuid.uuid4())
    result = ledger.verify(runtime, TENANT)
    assert not result.valid and result.break_reason == "checkpoint_signature_invalid"


def test_missing_checkpoint_mirror_is_reconciled_after_later_appends(manual: Stack) -> None:
    """High #3/#9: a valid WORM anchor whose mirror row never committed is re-mirrored
    by verification even though the ledger grew after the anchor."""
    from backend.app.db.models import LedgerCheckpointRow
    from backend.app.services import ledger

    _ingest_job(manual)
    runtime = manual.runtime
    anchored = ledger.checkpoint(runtime, TENANT, "svc")
    with tenant_transaction(runtime.session_factory, TENANT) as session:
        session.query(LedgerCheckpointRow).delete()  # SQLite: simulate the lost mirror
    create_well(manual, "SYN_WELL_02")  # later appends
    result = ledger.verify(runtime, TENANT)
    assert result.valid, result.break_reason
    assert result.latest_checkpoint is not None
    assert result.latest_checkpoint.sequence == anchored.sequence
    with tenant_transaction(runtime.session_factory, TENANT) as session:
        mirror = session.get(LedgerCheckpointRow, (TENANT, anchored.sequence))
        assert mirror is not None and mirror.anchor_version_id == anchored.anchor_version_id
    assert _actions(manual)[-1] == "ledger.checkpoint"
    assert ledger.reconcile_mirror(runtime, TENANT) is False  # idempotent
    newer = ledger.checkpoint(runtime, TENANT, "svc")
    assert newer.sequence > anchored.sequence and ledger.verify(runtime, TENANT).valid
