"""SPEC 3.2.3 RBAC matrix keyed by ``(HTTP method, route template)`` - default deny.

Templates are relative to ``/api/v1``. Routes not listed here are denied (403) for
every authenticated caller, including routes added later until they are registered.
All roles are scoped to the verified
partition only. Additional per-route conditions (cancel ownership, ``export:script``
and ``export:real_data`` permissions) are enforced here or in the service layer.
"""

from __future__ import annotations

from typing import Final

from backend.app.services.context import Principal
from backend.app.services.errors import ServiceError

API_PREFIX: Final = "/api/v1"
ALL_ROLES: Final = frozenset({"viewer", "analyst", "admin"})
WRITERS: Final = frozenset({"analyst", "admin"})
ADMIN: Final = frozenset({"admin"})

ROUTE_ROLES: Final[dict[tuple[str, str], frozenset[str]]] = {
    ("GET", "/wells/{well_id}"): ALL_ROLES,
    ("POST", "/wells"): WRITERS,
    ("POST", "/wells/{well_id}/curves/ingest"): WRITERS,
    ("GET", "/ingest/jobs/{job_id}"): ALL_ROLES,
    ("POST", "/experiments"): WRITERS,
    ("GET", "/experiments/{experiment_id}"): ALL_ROLES,
    ("POST", "/experiments/{experiment_id}/cancel"): WRITERS,
    ("GET", "/experiments/{experiment_id}/predictions"): ALL_ROLES,
    ("GET", "/experiments/{experiment_id}/shap"): ALL_ROLES,
    ("GET", "/experiments/{experiment_id}/export/script"): WRITERS,
    ("GET", "/experiments/{experiment_id}/export/certificate"): ALL_ROLES,
    ("GET", "/audit/ledger"): ADMIN,
    ("POST", "/audit/ledger/verify"): ADMIN,
}
ROUTE_PERMISSIONS: Final[dict[tuple[str, str], frozenset[str]]] = {
    ("GET", "/experiments/{experiment_id}/export/script"): frozenset({"export:script"}),
}


def forbidden() -> ServiceError:
    return ServiceError("FORBIDDEN", "Insufficient permission for this operation")


def authorize(principal: Principal, method: str, route: str) -> None:
    """``route`` is the matched template, with or without the ``/api/v1`` prefix."""
    route = route.removeprefix(API_PREFIX) or "/"
    roles = ROUTE_ROLES.get((method.upper(), route))
    if roles is None or not principal.roles.intersection(roles):
        raise forbidden()
    if not ROUTE_PERMISSIONS.get((method.upper(), route), frozenset()) <= principal.permissions:
        raise forbidden()
