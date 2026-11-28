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
import re
import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from datetime import UTC, datetime
from functools import lru_cache
from typing import Any, Final

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ValidationError

# ``get_route_path`` is the exact function ``starlette.routing`` matches routes with (it
# is not re-exported publicly); a relocation fails loudly at import, never diverges.
from starlette._utils import get_route_path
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

    Delegates to Starlette's own :func:`~starlette.routing.get_route_path` - the exact
    function the router matches against - so an ASGI mount / ``--root-path`` prefix
    can never make a path look "outside" ``/api/v1`` to the pre-routing guards while
    the router still dispatches it to a data route.
    """
    return get_route_path(dict(scope)) or "/"


_REPEATED_SLASHES: Final = re.compile(r"/{2,}")
# Control characters (``%0A``, ``%00`` ...) and backslashes never occur in a canonical
# path; ``$`` in Starlette's route regexes even matches before a trailing newline.
_UNSAFE_CHARACTERS: Final = re.compile(r"[\x00-\x1f\x7f\\]")
# Percent-encoded separators: the router sees the *decoded* path, a proxy the raw one.
_ENCODED_SEPARATORS: Final = re.compile(rb"%(2f|5c)", re.IGNORECASE)


def canonical_path(scope: Mapping[str, Any]) -> str:
    """The single path form every pre-routing guard (RBAC gate, body/upload limits,
    telemetry) matches against.

    :func:`route_path` with runs of slashes collapsed, ``.`` / ``..`` segments resolved
    (as an RFC 3986 normalizing proxy would) and trailing slashes removed
    (``/api/v1//wells/./`` -> ``/api/v1/wells``). It is a *superset* view of the
    router: any path Starlette would dispatch (or redirect) to a route canonicalizes
    to that route's template, so a guard can never miss a request the router serves.
    """
    segments: list[str] = []
    for segment in _REPEATED_SLASHES.sub("/", route_path(scope)).split("/"):
        if segment == "..":
            if segments:
                segments.pop()
        elif segment not in ("", "."):
            segments.append(segment)
    return "/" + "/".join(segments)


def normalized_path(scope: Mapping[str, Any]) -> str:
    """Backwards-compatible alias of :func:`canonical_path`."""
    return canonical_path(scope)


def is_canonical_request_path(scope: Mapping[str, Any]) -> bool:
    """``False`` for paths whose router view could diverge from a proxy's / the guards'.

    Rejected forms: repeated slashes (other than a single trailing slash, which the
    router answers with a body-less redirect), ``.`` / ``..`` segments, control
    characters, backslashes, and a percent-encoded slash or backslash (``%2F``,
    ``%5C``) in ``raw_path``.
    """
    path = route_path(scope)
    body = path[:-1] if path.endswith("/") and path != "/" else path
    if "//" in body or _UNSAFE_CHARACTERS.search(path):
        return False
    if any(segment in (".", "..") for segment in body.split("/")):
        return False
    raw = scope.get("raw_path")
    return not (isinstance(raw, bytes | bytearray) and _ENCODED_SEPARATORS.search(raw))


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


def log_unhandled(request: Request, exc: BaseException) -> None:
    """One sanitized JSON record for an unhandled error.

    Only the exception *class*, request id, route template and error code are logged
    - never ``exc_info``: a formatted traceback carries absolute filesystem paths,
    source lines and exception messages (SQL, object keys, payload fragments).
    """
    # Deferred: backend.app.core.logging imports this module (import cycle).
    from backend.app.core.logging import route_template

    logger.error("unhandled API error", extra={"pv": {
        "error_code": "INTERNAL_ERROR", "exception_type": type(exc).__name__,
        "request_id": request_id(request),
        "route": route_template(request.scope, request.method),
    }})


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
        # Last line of defense: never a traceback on the wire. Deliberately logged
        # without exc_info (sanitized record via log_unhandled), hence the noqa.
        except Exception as exc:  # noqa: BLE001
            log_unhandled(request, exc)
            return envelope(request, 500, "INTERNAL_ERROR", "Internal server error")
        for key, value in _headers(request).items():
            response.headers.setdefault(key, value)
        return response
