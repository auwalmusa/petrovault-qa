"""Hermetic T-13 test harness: SQLite + in-memory S3 + generated keys + eager Celery.

No Docker, network or live services: the database is a migrated SQLite file (separate
connections, real locking - nested write transactions would deadlock and surface as
test failures), object storage is :class:`InMemoryObjectStore` (versioned, with fault
injection), signing keys are freshly generated Ed25519 keys, and Celery runs tasks
eagerly in-process with the production JSON-only configuration.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from fastapi.testclient import TestClient

from backend.app.api.deps import Authenticator
from backend.app.codegen import runtime_closure
from backend.app.config import Settings
from backend.app.db import migrate
from backend.app.db.session import create_db_engine
from backend.app.main import create_app
from backend.app.runtime import Keyring, RecordingDispatcher, Runtime, TaskDispatcher
from backend.app.storage.keys import ALL_BUCKETS
from backend.app.storage.object_store import InMemoryObjectStore
from backend.app.workers.celery_app import create_celery
from backend.app.workers.tasks import CeleryDispatcher

PACK: Final = Path(__file__).resolve().parents[2] / "field_packs" / "synthetic_frontier"
TENANT: Final = "tenant-abc"
OTHER_TENANT: Final = "tenant-xyz"
PREDICTORS: Final = ["GR", "RHOB", "NPHI", "DT", "LOG10_RES", "CALI"]
SYNTHETIC_WELLS: Final = ["SYN_WELL_01", "SYN_WELL_02", "SYN_WELL_03", "SYN_WELL_04"]


def make_wheelhouse(directory: Path) -> Path:
    """Stand-in offline wheelhouse (a deployment artifact, SPEC 6.0)."""
    directory.mkdir(parents=True, exist_ok=True)
    for name, version in runtime_closure().items():
        wheel = f"{name.replace('-', '_')}-{version}-py3-none-any.whl"
        (directory / wheel).write_bytes(f"stand-in {name} {version}".encode())
    return directory


@dataclass
class Stack:
    runtime: Runtime
    client: TestClient
    store: InMemoryObjectStore
    celery: Any = None
    ids: dict[str, Any] = field(default_factory=dict)

    def headers(self, tenant: str = TENANT, key: str | None = None) -> dict[str, str]:
        headers = {"X-Data-Partition-ID": tenant}
        if key is not None:
            headers["Idempotency-Key"] = key
        return headers


def make_stack(
    tmp: Path, *, eager: bool = True, wheelhouse: bool = False,
    authenticator: Authenticator | None = None, max_upload_bytes: int = 100 * 1024 * 1024,
    max_attempts: int = 3, tenants: tuple[str, ...] = (TENANT, OTHER_TENANT),
) -> Stack:
    settings = Settings(
        database_url=f"sqlite:///{(tmp / 'pvqa.db').as_posix()}",
        redis_url="memory://", celery_result_backend="cache+memory://",
        celery_always_eager=eager, auth_mode="development",
        dev_actor_id="analyst-1", dev_roles=("admin",),
        dev_permissions=("export:script",),
        wheelhouse_path=make_wheelhouse(tmp / "wheelhouse") if wheelhouse else None,
        max_upload_bytes=max_upload_bytes, max_attempts=max_attempts,
        worker_id="worker-test",
    )
    engine = create_db_engine(settings.database_url)
    migrate.upgrade(engine)
    migrate.bootstrap_partitions(engine, list(tenants))
    store = InMemoryObjectStore(ALL_BUCKETS)
    celery = create_celery(settings) if eager else None
    dispatcher: TaskDispatcher = (CeleryDispatcher(celery) if celery is not None
                                  else RecordingDispatcher())
    runtime = Runtime.build(settings, store=store, keyring=Keyring.generate(),
                            dispatcher=dispatcher, engine=engine)
    client = TestClient(create_app(runtime, authenticator, allow_development_auth=True),
                        raise_server_exceptions=False)
    return Stack(runtime=runtime, client=client, store=store, celery=celery)


def create_well(stack: Stack, well_id: str, tenant: str = TENANT) -> dict[str, Any]:
    response = stack.client.post("/api/v1/wells", headers=stack.headers(tenant),
                                 json={"well_id": well_id, "well_name": f"Well {well_id}"})
    assert response.status_code == 201, response.text
    body: dict[str, Any] = response.json()
    return body


def upload(stack: Stack, well_id: str, content: bytes, *, key: str | None = None,
           tenant: str = TENANT, filename: str = "upload.las",
           form: dict[str, str] | None = None) -> Any:
    return stack.client.post(
        f"/api/v1/wells/{well_id}/curves/ingest",
        headers=stack.headers(tenant, key or uuid.uuid4().hex),
        files={"file": (filename, content, "application/octet-stream")},
        data={"file_format": "LAS", **(form or {})},
    )


def ingest_pack_well(stack: Stack, well_id: str, *, source: str | None = None) -> str:
    create_well(stack, well_id)
    content = (PACK / f"{source or well_id}.las").read_bytes()
    response = upload(stack, well_id, content)
    assert response.status_code == 202, response.text
    job_id: str = response.json()["job_id"]
    return job_id


def experiment_body(wells: list[str], *, holdout: str | None = None, protocol: str = "B",
                    model_type: str = "RandomForest",
                    predictors: list[str] | None = None) -> dict[str, Any]:
    return {
        "experiment_name": f"Protocol {protocol} - {model_type}",
        "protocol": protocol, "model_type": model_type, "random_seed": 42,
        "well_ids": wells, "holdout_well_id": holdout,
        "predictor_columns": predictors or list(PREDICTORS),
        "hyperparameters": {"n_estimators": 20}, "conformal_alpha": 0.10,
    }


def strip_volatile(body: dict[str, Any]) -> dict[str, Any]:
    error = dict(body["error"])
    error.pop("request_id", None)
    error.pop("timestamp", None)
    return {"error": error}
