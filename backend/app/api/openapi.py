"""OpenAPI contract generation (frozen as ``docs/openapi.json``; SPEC 6.4 drift gate).

FastAPI's generated schema is post-processed so it documents what the API enforces
rather than what the framework assumes:

* ``bearerAuth`` (HTTP bearer, JWT) security on every data operation; the health
  probes declare ``security: []``.
* The ``X-Data-Partition-ID`` (required), ``X-Request-ID`` (optional) and - on the
  idempotent POSTs - ``Idempotency-Key`` (required) headers, which the auth gate and
  dependencies read directly from the request.
* ``x-required-roles`` / ``x-required-permissions`` from the SPEC 3.2.3 matrix.
* The sanitized SPEC 3.3 ``ErrorEnvelope`` for every error status, replacing FastAPI's
  ``HTTPValidationError`` shape (which the API never emits).

:func:`render_openapi` serializes deterministically (sorted keys, 2-space indent, LF,
trailing newline) so the committed file can be compared byte-for-byte.
"""

from __future__ import annotations

import copy
import json
from typing import Any, Final

from fastapi import FastAPI
from fastapi.openapi.utils import get_openapi

from backend.app.api.authorization import API_PREFIX, ROUTE_PERMISSIONS, ROUTE_ROLES
from backend.app.api.errors import PUBLIC_PATHS
from backend.app.db.session import PARTITION_PATTERN

_HTTP_METHODS: Final = ("get", "put", "post", "delete", "patch", "head", "options")
IDEMPOTENT_ROUTES: Final = frozenset({
    ("POST", "/wells/{well_id}/curves/ingest"), ("POST", "/experiments"),
})
_ENVELOPE_REF: Final = {"$ref": "#/components/schemas/ErrorEnvelope"}
_ERROR_DESCRIPTIONS: Final[dict[str, str]] = {
    "400": "Validation failure or invalid X-Data-Partition-ID / Idempotency-Key header",
    "401": "Missing or invalid bearer token",
    "403": "Tenant mismatch or insufficient role/permission",
    "404": "Resource not found or not in the caller's partition",
    "409": "Conflict (Idempotency-Key reused with a different request, or a state "
           "transition that is no longer allowed)",
    "422": "Request schema or semantic validation failed",
    "500": "Internal error (details logged, never exposed)",
    "503": "Dependency unavailable",
}
_DATA_ERRORS: Final = ("400", "401", "403", "404", "409", "422", "500", "503")

ERROR_SCHEMAS: Final[dict[str, Any]] = {
    "ErrorDetail": {
        "type": "object", "title": "ErrorDetail", "additionalProperties": False,
        "required": ["field", "issue"],
        "properties": {"field": {"type": "string"}, "issue": {"type": "string"}},
    },
    "ErrorObject": {
        "type": "object", "title": "ErrorObject", "additionalProperties": False,
        "required": ["code", "message", "request_id", "timestamp", "details"],
        "properties": {
            "code": {"type": "string"},
            "message": {"type": "string"},
            "request_id": {"type": "string", "format": "uuid"},
            "timestamp": {"type": "string", "format": "date-time"},
            "details": {"type": "array",
                        "items": {"$ref": "#/components/schemas/ErrorDetail"}},
        },
    },
    "ErrorEnvelope": {
        "type": "object", "title": "ErrorEnvelope", "additionalProperties": False,
        "required": ["error"],
        "properties": {"error": {"$ref": "#/components/schemas/ErrorObject"}},
    },
}
SECURITY_SCHEMES: Final[dict[str, Any]] = {
    "bearerAuth": {
        "type": "http", "scheme": "bearer", "bearerFormat": "JWT",
        "description": "Offline-issuer OAuth2 access token (RS256, typ at+jwt, "
                       "aud petrovault-api); SPEC 3.2.1",
    },
}


def _header(name: str, required: bool, schema: dict[str, Any], description: str
            ) -> dict[str, Any]:
    return {"name": name, "in": "header", "required": required, "schema": schema,
            "description": description}


PARTITION_PARAMETER: Final = _header(
    "X-Data-Partition-ID", True,
    {"type": "string", "pattern": PARTITION_PATTERN.pattern},
    "Tenant isolation key; must equal the JWT tenant_id claim")
REQUEST_ID_PARAMETER: Final = _header(
    "X-Request-ID", False, {"type": "string", "format": "uuid"},
    "Client correlation ID (echoed only if it parses as a UUID)")
IDEMPOTENCY_PARAMETER: Final = _header(
    "Idempotency-Key", True,
    {"type": "string", "minLength": 1, "maxLength": 255, "pattern": "^[A-Za-z0-9_.:-]+$"},
    "Scoped to partition + principal + operation (SPEC 1.1.3c)")


def _error_response(status: str) -> dict[str, Any]:
    return {"description": _ERROR_DESCRIPTIONS[status],
            "content": {"application/json": {"schema": dict(_ENVELOPE_REF)}}}


def _drop_unreferenced(schema: dict[str, Any], names: tuple[str, ...]) -> None:
    components = schema.get("components", {}).get("schemas", {})
    for name in names:
        components.pop(name, None)
    text = json.dumps(schema)
    for name in names:
        if f"#/components/schemas/{name}\"" in text:
            raise RuntimeError(f"OpenAPI schema {name} is still referenced")


def _decorate(path: str, method: str, operation: dict[str, Any]) -> None:
    responses: dict[str, Any] = operation.setdefault("responses", {})
    responses.pop("422", None)  # FastAPI's HTTPValidationError; never emitted
    if path in PUBLIC_PATHS:
        operation["security"] = []
        statuses: tuple[str, ...] = ("500", "503") if path.endswith("/readyz") else ("500",)
    else:
        route = path.removeprefix(API_PREFIX)
        key = (method.upper(), route)
        operation["security"] = [{"bearerAuth": []}]
        operation["x-required-roles"] = sorted(ROUTE_ROLES.get(key, frozenset()))
        permissions = ROUTE_PERMISSIONS.get(key)
        if permissions:
            operation["x-required-permissions"] = sorted(permissions)
        headers = [PARTITION_PARAMETER, REQUEST_ID_PARAMETER]
        if key in IDEMPOTENT_ROUTES:
            headers.append(IDEMPOTENCY_PARAMETER)
        existing = operation.get("parameters", [])
        operation["parameters"] = [copy.deepcopy(h) for h in headers] + existing
        statuses = _DATA_ERRORS
        if method == "post" and route.endswith("/ingest"):
            statuses = (*statuses, "413")
    for status in statuses:
        if status == "413":
            responses[status] = {"description": "File exceeds size limit",
                                 "content": {"application/json": {
                                     "schema": dict(_ENVELOPE_REF)}}}
        elif status in responses:
            responses[status].setdefault("content", {"application/json": {
                "schema": dict(_ENVELOPE_REF)}})
        else:
            responses[status] = _error_response(status)


def build_openapi(app: FastAPI) -> dict[str, Any]:
    schema = get_openapi(title=app.title, version=app.version, openapi_version="3.1.0",
                         description=app.description, routes=app.routes)
    for path, item in schema.get("paths", {}).items():
        for method in _HTTP_METHODS:
            if method in item:
                _decorate(path, method, item[method])
    components = schema.setdefault("components", {})
    components.setdefault("schemas", {}).update(copy.deepcopy(ERROR_SCHEMAS))
    components["securitySchemes"] = copy.deepcopy(SECURITY_SCHEMES)
    _drop_unreferenced(schema, ("HTTPValidationError", "ValidationError"))
    return schema


def install_openapi(app: FastAPI) -> None:
    """Make ``app.openapi()`` return (and cache) the decorated contract."""

    def openapi() -> dict[str, Any]:
        if app.openapi_schema is None:
            app.openapi_schema = build_openapi(app)
        return app.openapi_schema

    app.openapi = openapi  # type: ignore[method-assign]


def render_openapi(schema: dict[str, Any]) -> str:
    return json.dumps(schema, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
