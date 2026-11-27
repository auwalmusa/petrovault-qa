"""Storage, database and runtime-plumbing tests (Sprint 3, T-13; SPEC 1.1, 1.2, 6.1).

Hermetic: the S3 adapter is exercised through botocore's ``Stubber`` (no network), the
database is migrated SQLite, and signing keys are generated per test.
"""

from __future__ import annotations

import io
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import boto3  # type: ignore[import-untyped]
import pytest
from botocore.response import StreamingBody  # type: ignore[import-untyped]
from botocore.stub import Stubber  # type: ignore[import-untyped]
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)
from sqlalchemy import MetaData, inspect

from backend.app.assurance.errors import CheckpointError, LedgerError
from backend.app.assurance.ledger import (
    GENESIS_HASH,
    AuditLedger,
    LedgerCheckpoint,
)
from backend.app.config import Settings
from backend.app.db import migrate
from backend.app.db.base import Base, UTCDateTime
from backend.app.db.ledger_store import SqlLedgerStore, bootstrap_partition
from backend.app.db.session import (
    create_db_engine,
    create_session_factory,
    require_partition,
    tenant_transaction,
)
from backend.app.petrophysics import load_las
from backend.app.reports.certificate import certificate_lines, render_certificate_pdf
from backend.app.runtime import (
    Keyring,
    Runtime,
    get_runtime,
    set_runtime,
    set_runtime_factory,
)
from backend.app.services.errors import ServiceError, from_domain
from backend.app.storage import keys
from backend.app.storage.anchors import ObjectStoreAnchorStore
from backend.app.storage.broker import StorageBroker, sha256_hex
from backend.app.storage.object_store import (
    InMemoryObjectStore,
    IntegrityViolation,
    ObjectNotFound,
    StorageAccessDenied,
    StorageUnavailable,
)
from backend.app.storage.parquet import (
    ParquetDecodeError,
    decode_well,
    encode_well,
    frame_to_parquet,
    parquet_to_frame,
)
from backend.app.storage.s3 import S3ObjectStore
from backend.tests.pv_harness import PACK

TENANT = "tenant-abc"
NOW = datetime(2026, 11, 27, 12, 0, tzinfo=UTC)


# ============================================================ object store + broker


def test_in_memory_store_is_versioned_and_injectable() -> None:
    store = InMemoryObjectStore(("b",))
    v1 = store.put("b", "k/1", b"one", {"m": "x"})
    v2 = store.put("b", "k/1", b"two")
    assert v1 != v2 and store.get("b", "k/1", v1).body == b"one"
    assert store.get("b", "k/1", v1).metadata == {"m": "x"}
    store.put("b", "k/2", b"three")
    latest = store.latest("b", "k/")
    assert latest is not None and latest.key == "k/2"
    assert store.latest("b", "zzz") is None
    with pytest.raises(ObjectNotFound):
        store.get("b", "k/1", "missing")
    with pytest.raises(ObjectNotFound):
        store.put("nope", "k", b"")
    store.delete_version("b", "k/1", v1)
    assert [v.version_id for v in store.versions("b", "k/1")] == [v2]
    store.check(("b",))
    with pytest.raises(StorageUnavailable):
        store.check(("b", "missing"))
    store.create_bucket("missing")
    store.check(("b", "missing"))


def test_broker_verifies_digests_and_cleans_up_failed_units() -> None:
    store = InMemoryObjectStore(("b",))
    broker = StorageBroker(store)
    stored = broker.put("b", "k", b"payload", {"x": "y"})
    assert stored.sha256 == sha256_hex(b"payload") and stored.size_bytes == 7
    assert store.get("b", "k", stored.version_id).metadata["sha256"] == stored.sha256
    assert broker.read(stored) == b"payload"
    store.overwrite_body("b", "k", stored.version_id, b"tampered")
    with pytest.raises(IntegrityViolation):
        broker.read(stored)

    with pytest.raises(RuntimeError), broker.unit_of_work() as uow:
        uow.put("b", "a", b"1")
        uow.put("b", "c", b"2")
        raise RuntimeError("db commit failed")
    assert store.keys("b") == ["k"]

    store.allow_delete = False  # production least privilege: no s3:DeleteObject*
    with pytest.raises(RuntimeError), broker.unit_of_work() as uow:
        orphan = uow.put("b", "o", b"3")
        raise RuntimeError("db commit failed")
    assert broker.orphans == [orphan]


def test_broker_put_is_verified_from_the_write_without_get_object() -> None:
    """High #4/#7: write-only identities never need ``GetObject``; a digest mismatch on
    the upload itself is rejected and nothing is stored."""
    store = InMemoryObjectStore(("b",))

    def write_only(operation: str, bucket: str, key: str) -> None:
        if operation == "get":
            raise StorageAccessDenied("write-only bucket")

    store.fault = write_only
    stored = StorageBroker(store).put("b", "k", b"payload")
    assert stored.sha256 == sha256_hex(b"payload")
    store.fault = None
    assert store.get("b", "k", stored.version_id).body == b"payload"
    store.put_transform = lambda body: body + b"bitrot-in-transit"
    with pytest.raises(IntegrityViolation):
        StorageBroker(store).put("b", "k2", b"payload")
    assert "k2" not in store.keys("b")


def test_unit_of_work_never_deletes_after_commit_started(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """High #4: an ambiguous commit outcome keeps every version and logs its identity;
    an undeletable orphan of a confirmed rollback is logged with bucket/key/version."""
    store = InMemoryObjectStore(("b",))
    broker = StorageBroker(store)
    with pytest.raises(RuntimeError), broker.unit_of_work() as uow:
        kept = uow.put("b", "kept", b"1")
        uow.mark_commit_started()
        raise RuntimeError("connection dropped during COMMIT")
    assert store.keys("b") == ["kept"] and broker.orphans == [kept]
    assert f"version_id={kept.version_id}" in caplog.text and "key=kept" in caplog.text

    store.allow_delete = False
    with pytest.raises(RuntimeError), broker.unit_of_work() as uow:
        orphan = uow.put("b", "orphan", b"2")
        raise RuntimeError("rolled back before commit")
    assert broker.orphans[-1] == orphan
    assert "bucket=b key=orphan" in caplog.text and orphan.version_id in caplog.text


def test_tenant_transaction_reports_commit_start_only_after_flush(tmp_path: Path) -> None:
    engine = create_db_engine(f"sqlite:///{(tmp_path / 's.db').as_posix()}")
    migrate.upgrade(engine)
    factory = create_session_factory(engine)
    marks: list[str] = []
    with tenant_transaction(factory, TENANT, repeatable_read=True,
                            before_commit=lambda: marks.append("commit")) as session:
        bootstrap_partition(session, TENANT)
    assert marks == ["commit"]
    with pytest.raises(RuntimeError), tenant_transaction(
            factory, TENANT, before_commit=lambda: marks.append("never")):
        raise RuntimeError("pre-commit failure")
    assert marks == ["commit"]


def test_anchor_store_adapter_round_trips_signing_key() -> None:
    store = InMemoryObjectStore((keys.ANCHORS_BUCKET,))
    anchors = ObjectStoreAnchorStore(store)
    assert anchors.latest("t/checkpoints/") is None
    version = anchors.put("t/checkpoints/00000000000000000001.json", b"{}",
                          signing_key_id="kid")
    assert anchors.get("t/checkpoints/00000000000000000001.json", version) == b"{}"
    assert anchors.get("t/checkpoints/00000000000000000001.json", "nope") is None
    latest = anchors.latest("t/checkpoints/")
    assert latest is not None and latest.signing_key_id == "kid"


def test_object_keys_follow_the_spec_layout() -> None:
    job, exp = uuid.uuid4(), uuid.uuid4()
    sha = "a" * 64
    assert keys.raw_key(TENANT, "W-1", job, sha, "las") == f"{TENANT}/wells/W-1/raw/{job}/{sha}.las"
    assert keys.curves_key(TENANT, "W-1", 3) == f"{TENANT}/wells/W-1/v3/curves.parquet"
    assert keys.attempt_prefix(TENANT, exp, 2) == f"{TENANT}/experiments/{exp}/attempts/2/"
    assert keys.export_key(TENANT, exp, "bundle_manifest.sig").endswith("/bundle_manifest.sig")
    assert keys.certificate_key(TENANT, exp, "pdf").endswith("/certificate.pdf")
    bad_calls: list[Callable[[], str]] = [
        lambda: keys.raw_key(TENANT, "../x", job, sha, "las"),
        lambda: keys.raw_key(TENANT, "W", job, "nothex", "las"),
        lambda: keys.curves_key(TENANT, "W", 0),
        lambda: keys.export_key(TENANT, exp, "../etc/passwd"),
    ]
    for bad in bad_calls:
        with pytest.raises(ValueError):
            bad()


# ============================================================ S3 adapter (botocore Stubber)


def _s3() -> tuple[S3ObjectStore, Stubber]:
    client = boto3.client("s3", region_name="us-east-1", aws_access_key_id="test",
                          aws_secret_access_key="test", endpoint_url="https://minio.invalid")
    return S3ObjectStore(client), Stubber(client)


def test_s3_adapter_maps_calls_and_versions() -> None:
    store, stub = _s3()
    stub.add_response("put_object", {"VersionId": "v1", "ETag": '"e"'},
                      {"Bucket": "b", "Key": "k", "Body": b"data", "Metadata": {"a": "1"}})
    stub.add_response("get_object", {
        "Body": StreamingBody(io.BytesIO(b"data"), 4), "VersionId": "v1",
        "Metadata": {"sha256": "x"}}, {"Bucket": "b", "Key": "k", "VersionId": "v1"})
    stub.add_response("list_object_versions", {"Versions": [
        {"Key": "p/1", "VersionId": "old", "IsLatest": True},
        {"Key": "p/2", "VersionId": "new", "IsLatest": True},
        {"Key": "p/2", "VersionId": "older", "IsLatest": False}]},
        {"Bucket": "b", "Prefix": "p/"})
    stub.add_response("get_object", {"Body": StreamingBody(io.BytesIO(b"2"), 1),
                                     "VersionId": "new"},
                      {"Bucket": "b", "Key": "p/2", "VersionId": "new"})
    stub.add_response("list_object_versions", {}, {"Bucket": "b", "Prefix": "none/"})
    stub.add_response("delete_object", {}, {"Bucket": "b", "Key": "k", "VersionId": "v1"})
    stub.add_response("head_bucket", {}, {"Bucket": "b"})
    with stub:
        assert store.put("b", "k", b"data", {"a": "1"}) == "v1"
        got = store.get("b", "k", "v1")
        assert got.body == b"data" and got.metadata == {"sha256": "x"}
        latest = store.latest("b", "p/")
        assert latest is not None and (latest.key, latest.version_id) == ("p/2", "new")
        assert store.latest("b", "none/") is None
        store.delete_version("b", "k", "v1")
        store.check(("b",))


def test_s3_put_sends_sha256_checksum_and_verifies_the_response() -> None:
    """High #4: the server verifies ``x-amz-checksum-sha256``; the response is checked."""
    import base64

    digest = sha256_hex(b"data")
    encoded = base64.b64encode(bytes.fromhex(digest)).decode("ascii")
    expected = {"Bucket": "b", "Key": "k", "Body": b"data", "Metadata": {},
                "ChecksumSHA256": encoded}
    store, stub = _s3()
    stub.add_response("put_object", {"VersionId": "v1", "ETag": '"e"',
                                     "ChecksumSHA256": encoded}, expected)
    stub.add_response("put_object", {"VersionId": "v2", "ETag": '"e"',
                                     "ChecksumSHA256": "AAAA"}, expected)
    stub.add_client_error("put_object", "BadDigest", http_status_code=400,
                          expected_params=expected)
    with stub:
        assert store.put("b", "k", b"data", sha256=digest) == "v1"
        with pytest.raises(IntegrityViolation, match="checksum"):
            store.put("b", "k", b"data", sha256=digest)
        with pytest.raises(IntegrityViolation):
            store.put("b", "k", b"data", sha256=digest)


def test_s3_adapter_sanitizes_errors() -> None:
    store, stub = _s3()
    stub.add_response("put_object", {}, {"Bucket": "b", "Key": "k", "Body": b"",
                                         "Metadata": {}})  # unversioned bucket
    stub.add_response("put_object", {"VersionId": "v"}, {"Bucket": "b", "Key": "k",
                                                         "Body": b"", "Metadata": {}})
    stub.add_client_error("get_object", "NoSuchVersion", http_status_code=404)
    stub.add_client_error("delete_object", "AccessDenied", http_status_code=403)
    stub.add_client_error("put_object", "SlowDown", http_status_code=503)
    stub.add_client_error("list_object_versions", "InternalError", http_status_code=500)
    stub.add_client_error("head_bucket", "404", http_status_code=404)
    with stub:
        with pytest.raises(StorageUnavailable, match="versioning"):
            store.put("b", "k", b"")
        with pytest.raises(IntegrityViolation, match="ETag"):
            store.put("b", "k", b"")
        with pytest.raises(ObjectNotFound):
            store.get("b", "k", "v")
        with pytest.raises(StorageAccessDenied):
            store.delete_version("b", "k", "v")
        with pytest.raises(StorageUnavailable) as excinfo:
            store.put("b", "k", b"")
        assert "minio.invalid" not in str(excinfo.value)
        with pytest.raises(StorageUnavailable):
            store.latest("b", "p/")
        with pytest.raises(StorageUnavailable):
            store.check(("b",))


# ============================================================ parquet


def test_parquet_codec_round_trips_loaded_wells_deterministically() -> None:
    well = load_las(PACK / "SYN_WELL_01.las")
    data = encode_well(well, version=1, created_at=NOW)
    assert encode_well(well, version=1, created_at=NOW) == data
    restored = decode_well(data)
    assert restored.frame.equals(well.frame)
    assert (restored.validation, restored.washout, restored.identity) == (
        well.validation, well.washout, well.identity)
    assert restored.curve_version == well.curve_version
    with pytest.raises(ParquetDecodeError):
        decode_well(b"not parquet")
    plain = frame_to_parquet(well.frame[["DEPTH_M"]], {"k": "v"})
    with pytest.raises(ParquetDecodeError):
        decode_well(plain)
    assert list(parquet_to_frame(plain).columns) == ["DEPTH_M"]
    with pytest.raises(ParquetDecodeError):
        parquet_to_frame(b"junk")


def test_parquet_rejects_unknown_profile_version() -> None:
    import json

    import pyarrow.parquet as pq  # type: ignore[import-untyped]

    data = encode_well(load_las(PACK / "SYN_WELL_02.las"), version=1, created_at=NOW)
    table = pq.read_table(io.BytesIO(data))
    metadata = dict(table.schema.metadata)
    profile = json.loads(metadata[b"petrovault:well_profile"])
    profile["profile_version"] = 99
    metadata[b"petrovault:well_profile"] = json.dumps(profile).encode()
    sink = io.BytesIO()
    pq.write_table(table.replace_schema_metadata(metadata), sink)
    with pytest.raises(ParquetDecodeError, match="version"):
        decode_well(sink.getvalue())


# ============================================================ migrations + schema


def _describe(engine: Any) -> dict[str, Any]:
    inspector = inspect(engine)
    out: dict[str, Any] = {}
    for table in sorted(inspector.get_table_names()):
        if table == "alembic_version":
            continue
        out[table] = (
            [(c["name"], str(c["type"]), c["nullable"]) for c in inspector.get_columns(table)],
            inspector.get_pk_constraint(table)["constrained_columns"],
            sorted((u["name"], tuple(u["column_names"]))
                   for u in inspector.get_unique_constraints(table)),
            sorted((f["name"], tuple(f["constrained_columns"]), f["referred_table"])
                   for f in inspector.get_foreign_keys(table)),
            sorted(str(i["name"]) for i in inspector.get_indexes(table)),
            sorted(str(c["name"]) for c in inspector.get_check_constraints(table)),
        )
    return out


def test_migration_matches_models_and_downgrades(tmp_path: Path) -> None:
    migrated = create_db_engine(f"sqlite:///{(tmp_path / 'm.db').as_posix()}")
    assert migrate.current_revision(migrated) is None and not migrate.is_at_head(migrated)
    migrate.upgrade(migrated)
    assert migrate.is_at_head(migrated)
    reference = create_db_engine("sqlite://")
    Base.metadata.create_all(reference)
    assert _describe(migrated) == _describe(reference)
    assert len(_describe(migrated)) == 11
    migrate.downgrade(migrated, "base")
    assert migrate.current_revision(migrated) is None
    reflected = MetaData()
    reflected.reflect(migrated)
    assert set(reflected.tables) == {"alembic_version"}


def test_grants_lock_down_definer_functions_and_freeze_manifests() -> None:
    """High #2 / #8: definer functions are owned by the BYPASSRLS resolver role and
    executable by the worker only; input manifests and curve links are never UPDATEd."""
    statements = migrate.grant_statements()
    for table in migrate.IMMUTABLE_TABLES:
        for role in ("petrovault_api", "petrovault_worker"):
            privileges = migrate.table_privileges(role, table)
            assert "UPDATE" not in privileges and "DELETE" not in privileges
            assert (f"REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON "
                    f"petrovault.{table} FROM {role}") in statements
    assert migrate.table_privileges("petrovault_api", "experiment_input_manifests") == \
        "SELECT, INSERT"
    assert migrate.table_privileges("petrovault_worker", "experiment_input_curves") == "SELECT"
    assert migrate.table_privileges("petrovault_worker", "idempotency_keys") == "SELECT"
    for signature in migrate.DEFINER_FUNCTIONS:
        qualified = f"petrovault.{signature}"
        assert f"ALTER FUNCTION {qualified} OWNER TO petrovault_resolver" in statements
        assert f"REVOKE ALL ON FUNCTION {qualified} FROM PUBLIC" in statements
        assert f"GRANT EXECUTE ON FUNCTION {qualified} TO petrovault_worker" in statements
        assert not any(f"EXECUTE ON FUNCTION {qualified} TO petrovault_api" in st
                       for st in statements)
    assert "ALTER ROLE petrovault_resolver NOLOGIN BYPASSRLS" in statements


def test_migration_env_creates_schema_before_version_table() -> None:
    """Critical #1: ``CREATE SCHEMA`` runs before Alembic touches the version table."""
    source = (migrate.MIGRATIONS_DIR / "env.py").read_text(encoding="utf-8")
    assert source.index("CREATE SCHEMA IF NOT EXISTS") < source.index("context.configure(")
    revision = (migrate.MIGRATIONS_DIR / "versions" / "0001_initial_schema.py"
                ).read_text(encoding="utf-8")
    assert "REVOKE ALL ON FUNCTION" in revision and "find_stalled_jobs" in revision


def test_migrate_cli_bootstraps_partitions(tmp_path: Path,
                                          monkeypatch: pytest.MonkeyPatch) -> None:
    url = f"sqlite:///{(tmp_path / 'cli.db').as_posix()}"
    monkeypatch.setenv("DATABASE_URL", url)
    assert migrate.main(["--to", "head", "--bootstrap-tenant", TENANT]) == 0
    engine = create_db_engine(url)
    assert migrate.bootstrap_partitions(engine, [TENANT, "tenant-new"]) == ["tenant-new"]
    with pytest.raises(ValueError):
        migrate.bootstrap_partitions(engine, ["Bad Tenant"])


def test_session_helpers_and_utc_type() -> None:
    assert require_partition(TENANT) == TENANT
    with pytest.raises(ValueError):
        require_partition("-bad")
    column_type = UTCDateTime()
    sqlite_dialect = create_db_engine("sqlite://").dialect
    with pytest.raises(ValueError):
        column_type.process_bind_param(datetime(2026, 1, 1), sqlite_dialect)
    assert column_type.process_bind_param(None, sqlite_dialect) is None
    assert column_type.process_result_value(None, sqlite_dialect) is None
    naive = datetime(2026, 1, 1, 12, 0, 0, 123456)
    assert column_type.process_result_value(naive, sqlite_dialect) == naive.replace(tzinfo=UTC)


# ============================================================ SQL ledger store


def test_sql_ledger_store_append_idempotency_and_checkpoints(tmp_path: Path) -> None:
    engine = create_db_engine(f"sqlite:///{(tmp_path / 'l.db').as_posix()}")
    migrate.upgrade(engine)
    factory = create_session_factory(engine)
    anchors = InMemoryObjectStore(keys.ALL_BUCKETS)
    with pytest.raises(LedgerError), tenant_transaction(factory, TENANT) as session:
        SqlLedgerStore(session).head(TENANT)
    with tenant_transaction(factory, TENANT) as session:
        assert bootstrap_partition(session, TENANT) is True
        assert bootstrap_partition(session, TENANT) is False
    event = uuid.uuid4()
    with tenant_transaction(factory, TENANT) as session:
        audit = AuditLedger(SqlLedgerStore(session), ObjectStoreAnchorStore(anchors))
        first = audit.append(tenant_id=TENANT, event_id=event, actor_id="a",
                             action="well.create", resource_type="well",
                             resource_id=uuid.uuid4(), payload={"x": 1.5, "big": 1e20})
        again = audit.append(tenant_id=TENANT, event_id=event, actor_id="a",
                             action="well.create", resource_type="well",
                             resource_id=uuid.uuid4(), payload={"x": 2})
        assert again == first and first.prev_hash == GENESIS_HASH
    signer = Keyring.generate()
    with tenant_transaction(factory, TENANT) as session:
        store = SqlLedgerStore(session)
        store.lock_checkpoints(TENANT)
        audit = AuditLedger(store, ObjectStoreAnchorStore(anchors))
        row = audit.checkpoint(TENANT, signer.checkpoint, signer.checkpoint_verifier,
                               actor_id="a",
                               event_id=uuid.uuid4())
        assert store.get_checkpoint(TENANT, row.sequence) == row
        with pytest.raises(CheckpointError):
            store.save_checkpoint(LedgerCheckpoint(
                tenant_id=TENANT, sequence=row.sequence, record_hash=row.record_hash,
                anchor_minio_key="k", anchor_version_id="v", signing_key_id="s",
                created_at=NOW))
    with tenant_transaction(factory, TENANT) as session:
        result = AuditLedger(SqlLedgerStore(session), ObjectStoreAnchorStore(anchors)
                             ).verify(TENANT, signer.checkpoint_verifier)
        assert result.valid and result.verification_scope == "full"
        records = SqlLedgerStore(session).read(TENANT, 2)
        assert [r.sequence for r in records] == [2]
        snapshot = SqlLedgerStore(session).snapshot(TENANT, 2, 2)
        assert snapshot.predecessor is not None and snapshot.predecessor.sequence == 1


# ============================================================ config / runtime / errors


def test_settings_from_env_reads_secret_files(tmp_path: Path) -> None:
    secret = tmp_path / "secret"
    secret.write_text("postgresql://u@h/db\n", encoding="utf-8")
    settings = Settings.from_env({
        "DATABASE_URL_FILE": str(secret), "REDIS_URL": "redis://r:6379/0",
        "PV_AUTH_MODE": "development", "PV_DEV_ROLES": "viewer, analyst",
        "PV_DEV_PERMISSIONS": "", "PV_WHEELHOUSE_PATH": str(tmp_path),
        "CELERY_TASK_ALWAYS_EAGER": "true", "PV_MAX_ATTEMPTS": "5",
        "MINIO_SECRET_KEY_FILE": str(secret),
    })
    assert settings.database_url == "postgresql://u@h/db"
    assert settings.celery_result_backend == "redis://r:6379/0"
    assert settings.dev_roles == ("viewer", "analyst") and settings.dev_permissions == ()
    assert settings.celery_always_eager and settings.max_attempts == 5
    assert settings.wheelhouse_path == tmp_path
    assert settings.process_role == "api"
    assert settings.credentials_for("api").secret_key == "postgresql://u@h/db"
    roles = Settings.from_env({
        "MINIO_ACCESS_KEY": "shared", "MINIO_SECRET_KEY": "shared-secret",
        "MINIO_WORKER_ACCESS_KEY": "worker", "MINIO_WORKER_SECRET_KEY": "worker-secret",
        "MINIO_VERIFIER_ACCESS_KEY": "verifier", "MINIO_VERIFIER_SECRET_KEY": "v-secret",
        "PV_PROCESS_ROLE": "worker",
    })
    assert roles.process_role == "worker"
    assert roles.credentials_for("api").access_key == "shared"
    assert roles.credentials_for("worker").access_key == "worker"
    assert roles.credentials_for("verifier").secret_key == "v-secret"
    assert Settings().credentials_for("verifier").access_key is None
    with pytest.raises(ValueError):
        Settings.from_env({"PV_PROCESS_ROLE": "janitor"})
    defaults = Settings.from_env({})
    assert defaults.auth_mode == "disabled" and defaults.redis_url == "memory://"
    assert defaults.celery_result_backend == "cache+memory://"
    with pytest.raises(ValueError):
        Settings.from_env({"PV_AUTH_MODE": "anonymous"})


def test_keyring_loads_ed25519_pem_and_rejects_other_keys(tmp_path: Path) -> None:
    def pem(key: Any, name: str) -> Path:
        path = tmp_path / name
        path.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
        return path

    ed_a, ed_b = pem(Ed25519PrivateKey.generate(), "a.pem"), pem(Ed25519PrivateKey.generate(),
                                                                "b.pem")
    keyring = Keyring.from_pem_files((ed_a, "ckpt-1"), (ed_b, "export-1"))
    signature = keyring.export.sign(b"m")
    assert keyring.export_verifier.verify("export-1", b"m", signature)
    # High #10: the trust stores are disjoint.
    assert not keyring.checkpoint_verifier.verify("export-1", b"m", signature)
    checkpoint_sig = keyring.checkpoint.sign(b"m")
    assert keyring.checkpoint_verifier.verify("ckpt-1", b"m", checkpoint_sig)
    assert not keyring.export_verifier.verify("ckpt-1", b"m", checkpoint_sig)
    with pytest.raises(ValueError, match="both"):
        Keyring(checkpoint=keyring.checkpoint, export=keyring.export,
                export_trust={"ckpt-1": keyring.checkpoint.public_key()})
    rsa = pem(generate_private_key(public_exponent=65537, key_size=2048), "rsa.pem")
    with pytest.raises(TypeError):
        Keyring.from_pem_files((rsa, "x"), (ed_b, "y"))


def test_runtime_registry_and_error_catalog() -> None:
    runtime = Runtime.build(Settings())
    set_runtime(None)
    set_runtime_factory(lambda: runtime)
    try:
        assert get_runtime() is runtime  # lazily built when unset (standalone worker)
        assert get_runtime() is runtime  # built once
    finally:
        set_runtime_factory(None)
    other = Runtime.build(Settings())
    set_runtime(other)
    assert get_runtime() is other
    unknown = ServiceError("NOT_A_CODE", "leaky message", [{"field": "f", "issue": "i"}])
    assert (unknown.code, unknown.message, unknown.details, unknown.status) == (
        "INTERNAL_ERROR", "Internal server error", [], 500)
    from backend.app.codegen.errors import BundleIntegrityError
    from backend.app.ml.errors import MLError

    assert from_domain(BundleIntegrityError("bundle tampered")).code == "INTERNAL_ERROR"
    assert from_domain(MLError("x", code="WEIRD")).code == "UNPROCESSABLE_ENTITY"


def test_certificate_pdf_is_deterministic() -> None:
    scope = {"n_samples": 10, "rmse": 0.5, "mae": 0.4, "coverage_90": 0.9,
             "coverage_hit_count": 9, "mpiw_90": 1.2,
             "r2": {"value": None, "reason": "constant_target", "n_samples": 10}}
    cert = {
        "experiment_id": "e", "issued_at": "2026-11-27T12:00:00.000000Z", "protocol": "A",
        "model_type": "RandomForest", "evaluation_label": "within_well_interpolation",
        "data_grade": "B", "audit_chain_valid": True, "audit_chain_length": 3,
        "metrics": {"pooled_oof": scope, "per_well": [{**scope, "well_id": "W1"}],
                    "holdout": None, "coverage_note": "note"},
        "anchored_checkpoint": {"sequence": 3}, "signature": "c2ln" * 40,
    }
    assert render_certificate_pdf(cert) == render_certificate_pdf(cert)
    text = repr(certificate_lines(cert))
    assert "within-well interpolation only" in text and "undefined (constant_target)" in text
    assert "Reserved holdout: not evaluated" in text
    long = {**cert, "metrics": {"pooled_oof": scope,
                                "per_well": [{**scope, "well_id": f"W{i}"} for i in range(60)]}}
    assert render_certificate_pdf(long).count(b"/Type /Page\n") >= 2 or \
        render_certificate_pdf(long).count(b"/Page") >= 2
