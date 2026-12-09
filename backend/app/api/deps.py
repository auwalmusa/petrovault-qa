"""Request dependencies and the pre-routing auth gate: partition header, authentication,
tenant binding and RBAC.

Evaluation order (SPEC 3.1): ``X-Data-Partition-ID`` format (400) -> authentication
(401) -> tenant binding (403 ``TENANT_MISMATCH``) -> route permission (403
``FORBIDDEN``) - all before any request body is parsed or tenant data is queried.

Two layers enforce it:

* :class:`AuthGateMiddleware` (pure ASGI) runs the whole sequence for every
  ``/api/v1`` request except the public probes, *before* FastAPI parses JSON or
  multipart bodies, and stores the verified principal in ``request.state``.
* The :func:`principal` dependency (attached to every data router and every data
  route) re-checks RBAC against the matched route template, and performs the full
  sequence itself if the gate is absent - defense in depth.

The production authenticator is :class:`~backend.app.core.security.JWTAuthenticator`;
``PV_AUTH_MODE=development`` (local/test harnesses only) must be opted into explicitly.
"""

from __future__ import annotations

import logging
import re
from typing import Annotated, Final, Protocol

from fastapi import Depends, FastAPI, Request
from starlette.types import ASGIApp, Receive, Scope, Send

from backend.app.api.authorization import (
    authorize,
    forbidden,
    is_registered_path,
    match_template,
)
from backend.app.api.errors import (
    API_PREFIX,
    PUBLIC_PATHS,
    canonical_path,
    envelope,
    is_canonical_request_path,
    route_path,
)
from backend.app.config import Settings
from backend.app.core import logging as telemetry
from backend.app.core.security import JWTAuthenticator, unauthorized
from backend.app.db.session import PARTITION_PATTERN
from backend.app.runtime import Runtime
from backend.app.services.context import Principal
from backend.app.services.errors import ServiceError

__all__ = [
    "AuthGateMiddleware",
    "Authenticator",
    "DevelopmentAuthenticator",
    "DisabledAuthenticator",
    "JWTAuthenticator",
    "authenticator_for",
    "principal",
    "unauthorized",
]

logger = logging.getLogger(__name__)

PARTITION_HEADER: Final = "x-data-partition-id"
IDEMPOTENCY_HEADER: Final = "idempotency-key"
_IDEMPOTENCY_PATTERN: Final = re.compile(r"^[A-Za-z0-9_.:-]{1,255}$")
_STATE_KEY: Final = "principal"


class Authenticator(Protocol):
    def authenticate(self, request: Request, partition: str) -> Principal:
        """Return the verified principal or raise ``ServiceError('UNAUTHORIZED')``."""
        ...


def is_ready(authenticator: object) -> bool:
    """Readiness of an authenticator (``is_ready()`` when it defines one)."""
    check = getattr(authenticator, "is_ready", None)
    return bool(check()) if callable(check) else True


class DisabledAuthenticator:
    """Fail closed: no principal can ever be established."""

    def authenticate(self, request: Request, partition: str) -> Principal:
        raise unauthorized()

    def is_ready(self) -> bool:
        return False


class DevelopmentAuthenticator:
    """Local/test only: every request acts as the configured development principal
    inside the requested partition. Never enabled unless ``PV_AUTH_MODE=development``."""

    def __init__(self, settings: Settings) -> None:
        self._actor = settings.dev_actor_id
        self._roles = frozenset(settings.dev_roles)
        self._permissions = frozenset(settings.dev_permissions)

    def authenticate(self, request: Request, partition: str) -> Principal:
        return Principal(tenant_id=partition, actor_id=self._actor, roles=self._roles,
                         permissions=self._permissions)

    def is_ready(self) -> bool:
        return True


def authenticator_for(settings: Settings) -> Authenticator:
    if settings.auth_mode == "jwt":
        return JWTAuthenticator.from_settings(settings)
    if settings.auth_mode == "development":
        logger.warning("PV_AUTH_MODE=development: JWT verification is OFF "
                       "(local/test use only)")
        return DevelopmentAuthenticator(settings)
    return DisabledAuthenticator()


def get_runtime(request: Request) -> Runtime:
    runtime: Runtime = request.app.state.runtime
    return runtime


def _partition_error() -> ServiceError:
    return ServiceError("INVALID_PARTITION_HEADER", "Invalid X-Data-Partition-ID header",
                        [{"field": "X-Data-Partition-ID",
                          "issue": "must be a single value matching "
                                   "^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$"}])


def partition(request: Request) -> str:
    values = request.headers.getlist(PARTITION_HEADER)
    if len(values) != 1 or "," in values[0] or not PARTITION_PATTERN.fullmatch(values[0]):
        raise _partition_error()
    return values[0]


def authenticate(request: Request, authenticator: Authenticator) -> Principal:
    """Partition header (400) -> token (401) -> tenant binding (403); no RBAC."""
    tenant = partition(request)
    try:
        caller = authenticator.authenticate(request, tenant)
    except ServiceError:
        raise
    except Exception:  # fail closed on any authenticator fault
        logger.exception("authenticator failure")
        raise unauthorized() from None
    if not isinstance(caller, Principal):
        raise unauthorized()
    telemetry.bind(actor_sub=telemetry.pseudonymize(caller.actor_id))
    if caller.tenant_id != tenant:  # exact byte comparison, no case folding
        raise ServiceError("TENANT_MISMATCH", "Partition does not match the token tenant")
    telemetry.bind(tenant_id=caller.tenant_id)
    setattr(request.state, _STATE_KEY, caller)
    return caller


def principal(request: Request) -> Principal:
    caller = getattr(request.state, _STATE_KEY, None)
    if not isinstance(caller, Principal):
        caller = authenticate(request, request.app.state.authenticator)
    route = request.scope.get("route")
    template = getattr(route, "path", None)
    if not isinstance(template, str):  # pragma: no cover - always routed
        raise ServiceError("FORBIDDEN", "Insufficient permission for this operation")
    authorize(caller, request.method, template)
    return caller


def _under_api(path: str) -> bool:
    return path == API_PREFIX or path.startswith(f"{API_PREFIX}/")


class AuthGateMiddleware:
    """Authenticate and authorize ``/api/v1`` data requests before routing/body parsing.

    Public probes and paths outside ``/api/v1`` pass through. The path is taken
    relative to the ASGI ``root_path`` (a mount prefix cannot bypass the gate) and
    without trailing slashes (a denied role gets 403, never the router's 307
    redirect). RBAC is checked against the SPEC 3.2.3 template that path resolves to
    (:func:`~backend.app.api.authorization.match_template`); a registered path
    requested with a method absent from the matrix (``HEAD``, ``OPTIONS`` ...) is
    403. For a path that matches no registered template the request is still
    authenticated first (an anonymous caller learns nothing about which routes
    exist), then falls through to the sanitized 404/405.

    Matching uses :func:`~backend.app.api.errors.canonical_path` (repeated and
    trailing slashes collapsed) with Starlette's own regex semantics, so the gate
    sees a superset of what the router dispatches. A non-canonical form (``//``,
    dot segments, control characters such as ``%0A``, backslashes, encoded ``/``)
    is RBAC-checked against the template it canonicalizes to and then refused with
    a sanitized 404 - it never reaches the router or a body parser.
    """

    def __init__(self, app: ASGIApp, *, fastapi_app: FastAPI) -> None:
        self.app = app
        self.fastapi_app = fastapi_app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":  # lifespan has no path; uvicorn would disable it
            await self.app(scope, receive, send)
            return
        path = canonical_path(scope)
        canonical = is_canonical_request_path(scope)
        # Skip the gate only when the canonical *and* the raw view agree: a public probe
        # requested in canonical form, or a path outside /api/v1 under both views.
        outside = not (_under_api(path) or _under_api(route_path(scope)))
        if scope["type"] != "http" or (canonical and path in PUBLIC_PATHS) or outside:
            await self.app(scope, receive, send)
            return
        request = Request(scope)
        try:
            caller = authenticate(request, self.fastapi_app.state.authenticator)
            template = match_template(request.method, path)
            if template is not None:
                authorize(caller, request.method, template)
            elif is_registered_path(path):
                raise forbidden()  # unlisted method on a data route (SPEC 3.2.3)
            if not canonical:
                raise ServiceError("NOT_FOUND", "Resource not found")
        except ServiceError as exc:
            headers = {"WWW-Authenticate": "Bearer"} if exc.status == 401 else None
            response = envelope(request, exc.status, exc.code, exc.message, exc.details,
                                headers)
            await response(scope, receive, send)
            return
        await self.app(scope, receive, send)


def idempotency_key(request: Request) -> str:
    values = request.headers.getlist(IDEMPOTENCY_HEADER)
    if len(values) != 1 or not _IDEMPOTENCY_PATTERN.fullmatch(values[0]):
        raise ServiceError("MISSING_IDEMPOTENCY_KEY", "Idempotency-Key header is required",
                           [{"field": "Idempotency-Key",
                             "issue": "1-255 chars matching ^[A-Za-z0-9_.:-]+$"}])
    return values[0]


RuntimeDep = Annotated[Runtime, Depends(get_runtime)]
PrincipalDep = Annotated[Principal, Depends(principal)]
IdempotencyDep = Annotated[str, Depends(idempotency_key)]
