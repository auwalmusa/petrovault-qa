"""Request dependencies: runtime, partition header, authentication hook, RBAC.

Evaluation order (SPEC 3.1): ``X-Data-Partition-ID`` format (400) -> authentication
(401) -> tenant binding (403 ``TENANT_MISMATCH``) -> route permission (403) - all
before any tenant data is queried.

T-14 plugs in by supplying a JWT :class:`Authenticator` (``app.state.authenticator``);
routes depend only on :func:`principal`, which yields the verified
:class:`~backend.app.services.context.Principal`.
"""

from __future__ import annotations

import re
from typing import Annotated, Final, Protocol

from fastapi import Depends, Request

from backend.app.api.authorization import authorize
from backend.app.config import Settings
from backend.app.db.session import PARTITION_PATTERN
from backend.app.runtime import Runtime
from backend.app.services.context import Principal
from backend.app.services.errors import ServiceError

PARTITION_HEADER: Final = "x-data-partition-id"
IDEMPOTENCY_HEADER: Final = "idempotency-key"
_IDEMPOTENCY_PATTERN: Final = re.compile(r"^[A-Za-z0-9_.:-]{1,255}$")


class Authenticator(Protocol):
    def authenticate(self, request: Request, partition: str) -> Principal:
        """Return the verified principal or raise ``ServiceError('UNAUTHORIZED')``."""
        ...


def unauthorized() -> ServiceError:
    return ServiceError("UNAUTHORIZED", "Authentication required")


class DisabledAuthenticator:
    """Fail closed: no principal can be established until T-14's JWT validator."""

    def authenticate(self, request: Request, partition: str) -> Principal:
        raise unauthorized()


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


def authenticator_for(settings: Settings) -> Authenticator:
    if settings.auth_mode == "development":
        return DevelopmentAuthenticator(settings)
    return DisabledAuthenticator()


def get_runtime(request: Request) -> Runtime:
    runtime: Runtime = request.app.state.runtime
    return runtime


def partition(request: Request) -> str:
    values = request.headers.getlist(PARTITION_HEADER)
    if len(values) != 1 or "," in values[0] or not PARTITION_PATTERN.fullmatch(values[0]):
        raise ServiceError("INVALID_PARTITION_HEADER", "Invalid X-Data-Partition-ID header",
                           [{"field": "X-Data-Partition-ID",
                             "issue": "must be a single value matching "
                                      "^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$"}])
    return values[0]


def principal(request: Request, tenant: Annotated[str, Depends(partition)]) -> Principal:
    authenticator: Authenticator = request.app.state.authenticator
    caller = authenticator.authenticate(request, tenant)
    if caller.tenant_id != tenant:  # exact byte comparison, no case folding
        raise ServiceError("TENANT_MISMATCH", "Partition does not match the token tenant")
    route = request.scope.get("route")
    template = getattr(route, "path", None)
    if not isinstance(template, str):  # pragma: no cover - always routed
        raise ServiceError("FORBIDDEN", "Insufficient permission for this operation")
    authorize(caller, request.method, template)
    return caller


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
