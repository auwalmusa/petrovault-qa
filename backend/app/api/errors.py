"""Sanitized SPEC 3.3 error envelope, exception handlers and response-header middleware.

Every 4xx/5xx - service errors, framework 404/405, request validation (422) and
unhandled exceptions (500) - is rendered as::

    {"error": {"code", "message", "request_id", "timestamp", "details": [...]}}

``details[].issue`` comes from a fixed catalog: validation issues are mapped from the
pydantic error *type*, never from its message or the offending input, so no request
payload, exception class, SQL, object key or file path can reach a client.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from datetime import UTC, datetime
from functools import lru_cache
from typing import Any, Final

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException

from backend.app.services.errors import ServiceError

logger = logging.getLogger(__name__)

API_PREFIX: Final = "/api/v1"
# Probes are served at the root (Docker/Compose/Kubernetes, SPEC 6) and under /api/v1.
ROOT_PROBE_PATHS: Final = frozenset({"/healthz", "/readyz"})
PUBLIC_PATHS: Final = frozenset({f"{API_PREFIX}/healthz", f"{API_PREFIX}/readyz",
                                 *ROOT_PROBE_PATHS})
NO_STORE: Final = "private, no-store"
REQUEST_ID_HEADER: Final = "X-Request-ID"

_ISSUES: Final[dict[str, str]] = {
    "missing": "field required",
    "extra_forbidden": "unexpected field",
    "finite_number": "must be a finite number",
    "float_parsing": "must be a number",
    "float_type": "must be a number",
    "int_parsing": "must be an integer",
    "int_type": "must be an integer",
    "int_from_float": "must be an integer",
    "bool_type": "must be a boolean",
    "bool_parsing": "must be a boolean",
    "string_type": "must be a string",
    "string_too_short": "too short",
    "string_too_long": "too long",
    "string_pattern_mismatch": "invalid format",
    "literal_error": "must be one of the allowed values",
    "enum": "must be one of the allowed values",
    "list_type": "must be a list",
    "dict_type": "must be an object",
    "too_short": "too few items",
    "too_long": "too many items",
    "greater_than": "out of range",
    "greater_than_equal": "out of range",
    "less_than": "out of range",
    "less_than_equal": "out of range",
    "uuid_parsing": "must be a UUID",
    "uuid_type": "must be a UUID",
    "json_invalid": "malformed JSON body",
    "model_attributes_type": "must be an object",
    "date_from_datetime_parsing": "must be a date",
    "datetime_from_date_parsing": "must be a datetime",
    "datetime_parsing": "must be a datetime",
}
_STATUS_CODES: Final[dict[int, tuple[str, str]]] = {
    400: ("VALIDATION_ERROR", "Request validation failed"),
    401: ("UNAUTHORIZED", "Authentication required"),
    403: ("FORBIDDEN", "Insufficient permission for this operation"),
    404: ("NOT_FOUND", "Resource not found"),
    405: ("METHOD_NOT_ALLOWED", "Method not supported on route"),
    413: ("PAYLOAD_TOO_LARGE", "Request payload too large"),
    422: ("UNPROCESSABLE_ENTITY", "Request schema validation failed"),
    429: ("RATE_LIMITED", "Rate limit exceeded"),
    503: ("SERVICE_UNAVAILABLE", "Service unavailable"),
}


def request_id(request: Request) -> str:
    existing = getattr(request.state, "request_id", None)
    if isinstance(existing, str):
        return existing
    raw = request.headers.get(REQUEST_ID_HEADER, "")
    try:
        value = str(uuid.UUID(raw))
    except ValueError:
        value = str(uuid.uuid4())
    request.state.request_id = value
    return value


def route_path(scope: Mapping[str, Any]) -> str:
    """The application-relative request path: ``scope["path"]`` minus ``root_path``.

    Mirrors Starlette's routing so that an ASGI mount / ``--root-path`` prefix can never
    make a path look "outside" ``/api/v1`` to the pre-routing guards while the router
    still dispatches it to a data route.
    """
    path = str(scope.get("path", ""))
    root = str(scope.get("root_path", "") or "")
    if root and path.startswith(root) and (len(path) == len(root)
                                           or path[len(root)] == "/"):
        path = path[len(root):]
    return path or "/"


def normalized_path(scope: Mapping[str, Any]) -> str:
    """:func:`route_path` without trailing slashes (``/api/v1/wells/`` -> ``/api/v1/wells``),
    so RBAC sees the template the router would redirect to."""
    path = route_path(scope)
    return path.rstrip("/") or "/"


def _timestamp() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _headers(request: Request, extra: dict[str, str] | None = None) -> dict[str, str]:
    headers = {REQUEST_ID_HEADER: request_id(request), **(extra or {})}
    if normalized_path(request.scope) not in PUBLIC_PATHS:
        headers["Cache-Control"] = NO_STORE
    return headers


def envelope(request: Request, status: int, code: str, message: str,
             details: Sequence[dict[str, str]] = (),
             headers: dict[str, str] | None = None) -> JSONResponse:
    return JSONResponse(
        status_code=status,
        content={"error": {"code": code, "message": message,
                           "request_id": request_id(request), "timestamp": _timestamp(),
                           "details": [dict(d) for d in details]}},
        headers=_headers(request, headers),
    )


_LOCATION_ROOTS: Final = frozenset({"body", "query", "path", "header", "form", "cookie"})
UNKNOWN_FIELD: Final = "<unknown>"
# Path / query / form parameter names declared by the v1 routes.
_ROUTE_PARAMETERS: Final = frozenset({
    "well_id", "job_id", "experiment_id", "file", "file_format", "depth_unit",
    "null_value", "bit_size_in", "set", "scope", "format", "include_real_rows",
    "resource_type", "resource_id", "action", "limit", "offset", "from_sequence",
    "to_sequence",
})


@lru_cache(maxsize=1)
def known_fields() -> frozenset[str]:
    """Every field name the API itself defines (request schemas + tunable params).

    Built from the v1 request/response models (names and aliases) and the ML
    hyperparameter catalog, so a location component outside this set can only have
    come from the caller's JSON keys.
    """
    from backend.app.api.v1 import schemas
    from backend.app.ml.models import ALLOWED_HYPERPARAMETERS

    names: set[str] = set(_ROUTE_PARAMETERS).union(*ALLOWED_HYPERPARAMETERS.values())
    for value in vars(schemas).values():
        if isinstance(value, type) and issubclass(value, BaseModel):
            for name, info in value.model_fields.items():
                names.add(name)
                if info.alias:
                    names.add(info.alias)
    return frozenset(names)


def _location(error: Any) -> str:
    """Dotted field path with caller-controlled keys replaced by ``<unknown>``.

    For ``extra_forbidden`` the last component *is* the caller's key; dict-valued
    fields (``hyperparameters``, ``metadata``) put arbitrary keys in the path. Only
    list indices and names from :func:`known_fields` are ever echoed.
    """
    raw = list(error.get("loc", ()))
    if raw and str(raw[0]) in _LOCATION_ROOTS:
        raw = raw[1:]
    known = known_fields()
    parts: list[str] = []
    for index, part in enumerate(raw):
        last = index == len(raw) - 1
        if isinstance(part, int):
            parts.append(str(part))
        elif (isinstance(part, str) and part in known
              and not (last and error.get("type") == "extra_forbidden")):
            parts.append(part)
        else:
            parts.append(UNKNOWN_FIELD)
    return ".".join(parts) or "body"


def validation_details(errors: Sequence[Any]) -> list[dict[str, str]]:
    details: list[dict[str, str]] = []
    for error in errors:
        detail = {"field": _location(error),
                  "issue": _ISSUES.get(str(error.get("type", "")), "invalid value")}
        if detail not in details:
            details.append(detail)
    return details[:50]


def validation_error_response(request: Request, exc: ValidationError) -> JSONResponse:
    return envelope(request, 422, "UNPROCESSABLE_ENTITY", "Request schema validation failed",
                    validation_details(exc.errors(include_input=False)))


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(ServiceError)
    async def _service(request: Request, exc: ServiceError) -> JSONResponse:
        headers = {"WWW-Authenticate": "Bearer"} if exc.status == 401 else None
        return envelope(request, exc.status, exc.code, exc.message, exc.details, headers)

    @app.exception_handler(RequestValidationError)
    async def _validation(request: Request, exc: RequestValidationError) -> JSONResponse:
        return envelope(request, 422, "UNPROCESSABLE_ENTITY",
                        "Request schema validation failed", validation_details(exc.errors()))

    @app.exception_handler(ValidationError)
    async def _model_validation(request: Request, exc: ValidationError) -> JSONResponse:
        return validation_error_response(request, exc)

    @app.exception_handler(StarletteHTTPException)
    async def _http(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        code, message = _STATUS_CODES.get(exc.status_code, ("INTERNAL_ERROR",
                                                            "Internal server error"))
        status = exc.status_code if exc.status_code in _STATUS_CODES else 500
        return envelope(request, status, code, message)

    @app.middleware("http")
    async def _sanitize(request: Request,
                        call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        request_id(request)
        try:
            response = await call_next(request)
        except Exception:  # last line of defense: never a traceback on the wire
            logger.exception("unhandled API error")
            return envelope(request, 500, "INTERNAL_ERROR", "Internal server error")
        for key, value in _headers(request).items():
            response.headers.setdefault(key, value)
        return response
