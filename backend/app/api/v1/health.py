"""``GET /healthz`` (liveness) and ``GET /readyz`` (readiness) - public, no tenant data."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from backend.app.api.deps import RuntimeDep
from backend.app.api.v1.schemas import HealthResponse, ReadyResponse
from backend.app.db import migrate
from backend.app.db.session import ping
from backend.app.services.errors import ServiceError
from backend.app.storage.keys import ALL_BUCKETS

router = APIRouter(tags=["health"])


@router.get("/healthz", response_model=HealthResponse)
def healthz() -> HealthResponse:
    return HealthResponse(status="ok", timestamp=datetime.now(UTC))


@router.get("/readyz", response_model=ReadyResponse,
            responses={503: {"description": "Not ready (sanitized envelope)"}})
def readyz(runtime: RuntimeDep) -> ReadyResponse | JSONResponse:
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
        runtime.broker.store.check(ALL_BUCKETS)
    except Exception:  # noqa: BLE001 - any failure means "not ready"
        failed.append("minio")
    if failed:
        raise ServiceError("SERVICE_UNAVAILABLE", "Service not ready",
                           [{"field": name, "issue": "unavailable"} for name in failed])
    return ReadyResponse(status="ready",
                         checks={"database": "ok", "redis": "ok", "minio": "ok"},
                         timestamp=datetime.now(UTC))
