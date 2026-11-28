"""SPEC 3.2.3 RBAC matrix keyed by ``(HTTP method, route template)`` - default deny.

Templates are relative to ``/api/v1``. The table mirrors SPEC 3.2.3 row for row
(including rows whose routes are not served yet, which therefore answer 404/405). Routes not listed here are denied (403) for
every authenticated caller, including routes added later until they are registered.
All roles are scoped to the verified
partition only. Additional per-route conditions (cancel ownership, ``export:script``
and ``export:real_data`` permissions) are enforced here or in the service layer.
"""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Final

from starlette.routing import compile_path

from backend.app.services.context import Principal
from backend.app.services.errors import ServiceError

API_PREFIX: Final = "/api/v1"
ALL_ROLES: Final = frozenset({"viewer", "analyst", "admin"})
WRITERS: Final = frozenset({"analyst", "admin"})
ADMIN: Final = frozenset({"admin"})

ROUTE_ROLES: Final[dict[tuple[str, str], frozenset[str]]] = {
    ("GET", "/wells"): ALL_ROLES,
    ("GET", "/wells/{well_id}"): ALL_ROLES,
    ("POST", "/wells"): WRITERS,
    ("PUT", "/wells/{well_id}"): WRITERS,
    ("DELETE", "/wells/{well_id}"): ADMIN,
    ("GET", "/wells/{well_id}/curves"): ALL_ROLES,
    ("GET", "/experiments"): ALL_ROLES,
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
# Multipart upload routes (SPEC 3.4.3): the only routes allowed a body above the
# JSON cap. Every other request is held to ``Settings.max_body_bytes``.
UPLOAD_ROUTES: Final[frozenset[tuple[str, str]]] = frozenset({
    ("POST", "/wells/{well_id}/curves/ingest"),
})


@lru_cache(maxsize=1)
def _compiled() -> tuple[tuple[str, str, re.Pattern[str]], ...]:
    # Literal templates first, then by fewest parameters: the most specific wins.
    entries = sorted(ROUTE_ROLES, key=lambda k: (k[1].count("{"), -len(k[1])))
    return tuple((method, template, compile_path(f"{API_PREFIX}{template}")[0])
                 for method, template in entries)


def _matches(pattern: re.Pattern[str], path: str) -> bool:
    # ``re.match`` - *not* ``fullmatch`` - exactly as ``starlette.routing.Route.matches``
    # does: ``$`` also matches before a trailing newline, so ``.../ingest%0A`` is routed
    # to the ingest handler and must be seen by every pre-routing guard as well.
    return pattern.match(path) is not None


def match_template(method: str, path: str) -> str | None:
    """The registered template a canonical request path resolves to (``None``: unlisted).

    ``path`` is :func:`~backend.app.api.errors.canonical_path` of the scope. Used by
    the pre-routing auth gate, body/upload limits and telemetry. The route dependency
    re-authorizes against the template FastAPI actually matched, so a looser match
    here can never grant access.
    """
    method = method.upper()
    for registered, template, pattern in _compiled():
        if registered == method and _matches(pattern, path):
            return template
    return None


def is_registered_path(path: str) -> bool:
    """``path`` resolves to a SPEC 3.2.3 template under *some* method.

    The auth gate uses it to deny (403) methods absent from the matrix - ``HEAD``,
    ``OPTIONS``, ``PATCH`` ... - on data routes, instead of leaking a 405.
    """
    return any(_matches(pattern, path) for _, _, pattern in _compiled())


def is_upload_route(method: str, path: str) -> bool:
    """``(method, canonical path)`` is a multipart upload route (:data:`UPLOAD_ROUTES`)."""
    template = match_template(method, path)
    return template is not None and (method.upper(), template) in UPLOAD_ROUTES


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
