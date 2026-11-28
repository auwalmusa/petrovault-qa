"""FastAPI application factory and ASGI entrypoint.

``uvicorn backend.app.main:app`` (SPEC 6) serves :data:`app`, a lazy ASGI wrapper that
builds the production application on its first event (normally the lifespan startup),
so importing this module never touches the environment or external services.
``uvicorn backend.app.main:create_app --factory`` is equivalent.

``create_app()`` without arguments builds the production runtime from the environment
(PostgreSQL, MinIO, Redis/Celery, offline PEM signing keys), installs structured JSON
logging and authenticates with the offline-issuer JWT verifier
(:class:`~backend.app.core.security.JWTAuthenticator`). Tests pass a hermetic
:class:`~backend.app.runtime.Runtime` and, optionally, a custom authenticator.

``PV_AUTH_MODE=development`` alone never enables the development principal: whenever
``create_app`` would derive the authenticator from settings in that mode it raises
:class:`DevelopmentAuthRefused` unless the caller - a local/test harness, in code -
passes ``allow_development_auth=True``.

Health probes are served at the root (``/healthz``, ``/readyz``; container and Compose
probes) and under ``/api/v1``.

Middleware, outermost first: request telemetry (OpenTelemetry span + JSON access log)
-> auth gate (partition 400 / token 401 / tenant + RBAC 403, before any body parsing)
-> request size limit (413 before JSON buffering / multipart parsing) -> sanitized
error envelope.

Outside ``PETROVAULT_PROFILE=local-dev`` the production factory refuses to start with
plaintext PostgreSQL / Redis / MinIO URLs (SPEC 6.1.4,
:func:`~backend.app.config.enforce_transport_security`).
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from typing import cast

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from backend.app.api.deps import Authenticator, AuthGateMiddleware, authenticator_for
from backend.app.api.errors import envelope, install_error_handlers
from backend.app.api.openapi import install_openapi
from backend.app.api.upload_limit import RequestSizeLimitMiddleware
from backend.app.api.v1 import health
from backend.app.api.v1.router import api_router
from backend.app.config import Settings, enforce_transport_security
from backend.app.core.logging import RequestTelemetryMiddleware, configure_logging
from backend.app.runtime import Runtime, production_runtime, set_runtime
from backend.app.services.errors import DOMAIN_ERRORS, DomainError, from_domain

__all__ = ["DevelopmentAuthRefused", "LazyASGIApp", "app", "create_app",
           "production_runtime"]

API_TITLE = "PetroVault-QA API"
API_VERSION = "1.0.0"


class DevelopmentAuthRefused(RuntimeError):
    """``PV_AUTH_MODE=development`` reached a factory that was not opted in."""


def _refuse_development_auth(settings: Settings, allowed: bool) -> None:
    if settings.auth_mode == "development" and not allowed:
        raise DevelopmentAuthRefused(
            "PV_AUTH_MODE=development is refused: the development principal is for "
            "local/test harnesses only (create_app(allow_development_auth=True))")


def create_app(runtime: Runtime | None = None,
               authenticator: Authenticator | None = None, *,
               register_runtime: bool = True,
               allow_development_auth: bool = False) -> FastAPI:
    """``register_runtime=False`` builds an app without touching the process-global
    runtime (used by the OpenAPI export tool). ``allow_development_auth`` is for test
    harnesses only; nothing in the environment can set it."""
    if runtime is None:
        settings = Settings.from_env()
        _refuse_development_auth(settings, allow_development_auth)  # before any I/O
        configure_logging(settings.log_level)
        enforce_transport_security(settings)  # SPEC 6.1.4: TLS or fail closed, pre-I/O
        runtime = production_runtime(settings)  # pragma: no cover - live services
    if authenticator is None:
        _refuse_development_auth(runtime.settings, allow_development_auth)
        authenticator = authenticator_for(runtime.settings)
    if register_runtime:
        set_runtime(runtime)
    # The live schema endpoint is disabled: the contract is the committed
    # docs/openapi.json, and unlisted routes are default-deny (SPEC 3.2.3).
    app = FastAPI(title=API_TITLE, version=API_VERSION, docs_url=None, redoc_url=None,
                  openapi_url=None)
    app.state.runtime = runtime
    app.state.authenticator = authenticator
    install_error_handlers(app)

    async def _domain(request: Request, exc: Exception) -> JSONResponse:
        error = from_domain(cast(DomainError, exc))
        return envelope(request, error.status, error.code, error.message, error.details)

    for error_type in DOMAIN_ERRORS:
        app.add_exception_handler(error_type, _domain)

    app.include_router(health.router)  # root /healthz + /readyz (container probes)
    app.include_router(api_router)
    install_openapi(app)
    # Last added = outermost. Oversized bodies - multipart uploads above
    # max_upload_bytes, every other request above max_body_bytes - are rejected with
    # 413 before routing, dependency resolution, JSON buffering or multipart
    # parsing/spooling; the auth gate runs before that, and telemetry wraps everything
    # (so 400/401/403/404/413 are logged and traced).
    app.add_middleware(RequestSizeLimitMiddleware,
                       max_upload_bytes=runtime.settings.max_upload_bytes,
                       max_body_bytes=runtime.settings.max_body_bytes)
    app.add_middleware(AuthGateMiddleware, fastapi_app=app)
    app.add_middleware(RequestTelemetryMiddleware)
    return app


class LazyASGIApp:
    """ASGI app that builds the real application on its first event (thread-safe)."""

    def __init__(self, factory: Callable[[], ASGIApp]) -> None:
        self._factory = factory
        self._app: ASGIApp | None = None
        self._lock = threading.Lock()

    def get(self) -> ASGIApp:
        with self._lock:
            if self._app is None:
                self._app = self._factory()
            return self._app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        await self.get()(scope, receive, send)


app = LazyASGIApp(create_app)
