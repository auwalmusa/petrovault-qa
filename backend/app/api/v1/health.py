"""``GET /healthz`` (liveness) and ``GET /readyz`` (readiness) - public, no tenant data.

Mounted at the root (container/Compose probes, SPEC 6) and under ``/api/v1``.
Readiness uses only least-privilege grants:

* **database** - ``SELECT 1`` plus a read of ``petrovault.alembic_version`` (granted
  ``SELECT`` to ``petrovault_api`` by ``migrate --grants``) to confirm the schema head;
* **minio** - ``HeadBucket`` on ``petrovault-ledger-anchors`` with the ledger-verifier
  identity, the only runtime identity holding ``s3:ListBucket`` (SPEC 1.2.4). The
  bootstrap job creates every bucket and policy before that one is usable, and the
  ``pv-api`` identity deliberately has no bucket-level permission to probe with;
* **jwks** - the trusted JWT key file is loaded and valid (re-checked on every call).
"""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from backend.app.api.deps import RuntimeDep, is_ready
from backend.app.api.v1.schemas import HealthResponse, ReadyResponse
from backend.app.db import migrate
from backend.app.db.session import ping
from backend.app.services.errors import ServiceError
from backend.app.storage.keys import ANCHORS_BUCKET

router = APIRouter(tags=["health"])


@router.get("/healthz", response_model=HealthResponse)
def healthz() -> HealthResponse:
    return HealthResponse(status="ok", timestamp=datetime.now(UTC))


@router.get("/readyz", response_model=ReadyResponse,
            responses={503: {"description": "Not ready (sanitized envelope)"}})
def readyz(request: Request, runtime: RuntimeDep) -> ReadyResponse | JSONResponse:
    failed: list[str] = []
    try:
        ping(runtime.session_factory)
        if not migrate.is_at_head(runtime.engine):
            failed.append("database")
    except Exception:  # noqa: BLE001 - any failure means "not ready"
        failed.append("database")
    try:
        if runtime.redis_check is not None:
            runtime.redis_check()
        elif not runtime.settings.redis_url.startswith("memory://"):
            failed.append("redis")
    except Exception:  # noqa: BLE001 - any failure means "not ready"
        failed.append("redis")
    try:
        runtime.anchor_broker.store.check((ANCHORS_BUCKET,))
    except Exception:  # noqa: BLE001 - any failure means "not ready"
        failed.append("minio")
    try:  # SPEC 3.4.1: ready only once the trusted JWKS is loaded
        if not is_ready(request.app.state.authenticator):
            failed.append("jwks")
    except Exception:  # noqa: BLE001 - any failure means "not ready"
        failed.append("jwks")
    if failed:
        raise ServiceError("SERVICE_UNAVAILABLE", "Service not ready",
                           [{"field": name, "issue": "unavailable"} for name in failed])
    return ReadyResponse(status="ready",
                         checks={"database": "ok", "redis": "ok", "minio": "ok"},
                         timestamp=datetime.now(UTC))
