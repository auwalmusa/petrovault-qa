"""FastAPI application factory (``uvicorn backend.app.main:create_app --factory``).

``create_app()`` without arguments builds the production runtime from the environment
(PostgreSQL, MinIO, Redis/Celery, offline PEM signing keys). Tests pass a hermetic
:class:`~backend.app.runtime.Runtime` and, optionally, a custom authenticator.
"""

from __future__ import annotations

from typing import cast

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from backend.app.api.deps import Authenticator, authenticator_for
from backend.app.api.errors import envelope, install_error_handlers
from backend.app.api.upload_limit import UploadSizeLimitMiddleware
from backend.app.api.v1.router import api_router
from backend.app.config import Settings
from backend.app.runtime import Runtime, production_runtime, set_runtime
from backend.app.services.errors import DOMAIN_ERRORS, DomainError, from_domain

__all__ = ["create_app", "production_runtime"]


def create_app(runtime: Runtime | None = None,
               authenticator: Authenticator | None = None) -> FastAPI:
    if runtime is None:  # pragma: no cover - production entry point
        runtime = production_runtime(Settings.from_env())
    set_runtime(runtime)
    app = FastAPI(title="PetroVault-QA API", version="1.0.0", docs_url=None,
                  redoc_url=None, openapi_url="/api/v1/openapi.json")
    app.state.runtime = runtime
    app.state.authenticator = authenticator or authenticator_for(runtime.settings)
    install_error_handlers(app)

    async def _domain(request: Request, exc: Exception) -> JSONResponse:
        error = from_domain(cast(DomainError, exc))
        return envelope(request, error.status, error.code, error.message, error.details)

    for error_type in DOMAIN_ERRORS:
        app.add_exception_handler(error_type, _domain)

    app.include_router(api_router)
    # Added last = outermost user middleware: oversized uploads are rejected with 413
    # before routing, dependency resolution or multipart parsing/spooling.
    app.add_middleware(UploadSizeLimitMiddleware,
                       max_upload_bytes=runtime.settings.max_upload_bytes)
    return app
