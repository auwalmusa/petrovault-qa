"""Structured JSON logging with OpenTelemetry trace correlation and secret redaction.

* :class:`JsonFormatter` renders one JSON object per record: ``timestamp``, ``level``,
  ``logger``, ``message``, the active OpenTelemetry ``trace_id`` / ``span_id`` (W3C hex)
  and the request context (``request_id``, ``tenant_id``, ``actor_sub``, ``method``,
  ``route``, ``status``, ``latency_ms``) plus any ``extra={"pv": {...}}`` fields.
  ``route`` is the matched route *template* (``/api/v1/wells/{well_id}``) or
  ``<unmatched>`` - concrete paths (well IDs, probing attempts) are never logged - and
  ``actor_sub`` is a pseudonym (``sub:<sha256 prefix>``), never the raw ``sub`` / email.
* Redaction is applied to everything that leaves the formatter: fields whose *key*
  names a credential (``authorization``, ``token``, ``secret``, ``password``,
  ``cookie``, ``api_key`` ...) or a raw data payload (``body``, ``payload``,
  ``curves``, ``rows`` ...) become ``"[REDACTED]"``; in free text, bearer tokens,
  compact JWTs, PEM blocks, URL user-info credentials and absolute filesystem paths
  are masked.
* Exceptions are logged as ``{"type": <class name>, "frames": [<relative/path.py:line:
  function>, ...]}`` - never a formatted multi-line traceback (absolute paths, source
  lines, exception messages).
* :class:`RequestTelemetryMiddleware` (pure ASGI, outermost) opens an OpenTelemetry
  ``SERVER`` span per request (continuing an inbound W3C ``traceparent``), binds the
  request context for every log record emitted while handling it and writes one
  ``http.request`` access record. Request/response bodies and headers are never logged;
  span names and ``http.route`` use the same template / ``<unmatched>`` value.
* :func:`configure_logging` clamps the AWS SDK / HTTP client loggers (``botocore``,
  ``boto3``, ``s3transfer``, ``urllib3``) to ``WARNING`` even under ``PV_LOG_LEVEL=DEBUG``:
  their DEBUG output contains SigV4 headers and S3 request bodies.

No exporter is configured (air-gapped): spans exist for correlation; a deployment can
attach its own span processor to the SDK tracer provider.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import sys
import time
import traceback
from collections.abc import Mapping, MutableMapping
from contextvars import ContextVar
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Any, Final

from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.trace import SpanKind, Status, StatusCode
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator
from starlette.requests import Request
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from backend.app.api.authorization import match_template
from backend.app.api.errors import API_PREFIX, normalized_path, request_id
from backend.app.db.session import PARTITION_PATTERN

REDACTED: Final = "[REDACTED]"
REDACTED_PATH: Final = "[PATH]"
ACCESS_LOGGER: Final = "petrovault.access"
MAX_MESSAGE_CHARS: Final = 4096
MAX_DEPTH: Final = 6
UNMATCHED_ROUTE: Final = "<unmatched>"
PSEUDONYM_HEX_CHARS: Final = 16
# Their DEBUG records carry SigV4 Authorization headers and request bodies.
CLAMPED_LOGGERS: Final = ("botocore", "boto3", "s3transfer", "urllib3")

_SENSITIVE_KEY: Final = re.compile(
    r"(?i)(authorization|auth[_-]?header|token|secret|passw(or)?d|passwd|cookie|"
    r"api[_-]?key|credential|private[_-]?key|signature|bearer|jwt|session[_-]?id)")
_PAYLOAD_KEY: Final = re.compile(
    r"(?i)^(body|raw[_-]?body|payload|content|data|curves?|rows?|records|samples|"
    r"values|file|upload|las|csv|parquet|dataframe|df)$")
_TEXT_PATTERNS: Final[tuple[tuple[re.Pattern[str], str], ...]] = (
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+"), f"Bearer {REDACTED}"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*"), REDACTED),
    (re.compile(r"-----BEGIN [A-Z ]+-----.*?-----END [A-Z ]+-----", re.DOTALL), REDACTED),
    (re.compile(r"(?i)\b(authorization|x-api-key|cookie)\s*[:=]\s*[^\s,;]+"),
     rf"\1: {REDACTED}"),
    (re.compile(r"(?i)\b((?:access|refresh|id)?_?token|secret|password|passwd)"
                r"(\s*[=:]\s*)[^\s,;&]+"), rf"\1\2{REDACTED}"),
    (re.compile(r"([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@"), rf"\1{REDACTED}@"),
    # Absolute filesystem paths (deployment layout, usernames): Windows drive / UNC
    # paths and POSIX paths under well-known roots. URL paths (``/api/v1/...``) and
    # ``scheme://host/...`` are untouched.
    (re.compile(r"(?<![A-Za-z0-9])[A-Za-z]:[\\/][^\s\"'<>|,;]*"), REDACTED_PATH),
    (re.compile(r"(?<![^\s\"'(=\[])\\\\[^\s\"'<>|,;]+"), REDACTED_PATH),
    (re.compile(r"(?<![\w/.:~-])/(?:home|root|usr|opt|var|tmp|srv|app|etc|run|Users|"
                r"proc|mnt|private|workspace|code|builds|lib|nix|snap)/[^\s\"'<>,;)]*"),
     REDACTED_PATH),
)
MAX_FRAMES: Final = 20
_PROJECT_ROOT: Final = Path(__file__).resolve().parents[3].as_posix().rstrip("/") + "/"
_LIBRARY_MARKERS: Final = ("/site-packages/", "/dist-packages/")
_RESERVED: Final = frozenset(vars(logging.makeLogRecord({}))) | {"message", "asctime"}

_request_context: ContextVar[MutableMapping[str, Any] | None] = ContextVar(
    "pv_request_context", default=None)


# ============================================================ redaction


def redact_text(text: str) -> str:
    for pattern, replacement in _TEXT_PATTERNS:
        text = pattern.sub(replacement, text)
    if len(text) > MAX_MESSAGE_CHARS:
        text = text[:MAX_MESSAGE_CHARS] + "...[truncated]"
    return text


def redact(value: Any, key: str | None = None, depth: int = 0) -> Any:
    """Recursively redact a JSON-able value; ``key`` is the field name it sits under."""
    if key is not None and (_SENSITIVE_KEY.search(key) or _PAYLOAD_KEY.fullmatch(key)):
        return REDACTED
    if depth > MAX_DEPTH:
        return "[...]"
    if isinstance(value, Mapping):
        return {str(k): redact(v, str(k), depth + 1) for k, v in value.items()}
    if isinstance(value, list | tuple | set | frozenset):
        items = list(value)
        return [redact(v, None, depth + 1) for v in items[:50]] + (
            ["[...]"] if len(items) > 50 else [])
    if value is None or isinstance(value, bool | int | float):
        return value
    return redact_text(str(value))


def pseudonymize(subject: str) -> str:
    """Stable, non-reversible log pseudonym for a token ``sub`` (often an email)."""
    digest = hashlib.sha256(subject.encode("utf-8")).hexdigest()
    return f"sub:{digest[:PSEUDONYM_HEX_CHARS]}"


# ============================================================ OpenTelemetry


_fallback_provider: TracerProvider | None = None


def tracer() -> trace.Tracer:
    """Tracer from the global SDK provider, or a private SDK provider.

    The OpenTelemetry API's default provider produces non-recording spans with an
    invalid (all-zero) context; a private :class:`TracerProvider` guarantees real
    trace/span IDs for log correlation without mutating global state.
    """
    global _fallback_provider
    provider = trace.get_tracer_provider()
    if not isinstance(provider, TracerProvider):
        if _fallback_provider is None:
            _fallback_provider = TracerProvider()
        provider = _fallback_provider
    return provider.get_tracer("backend.app")


def trace_ids() -> dict[str, str]:
    context = trace.get_current_span().get_span_context()
    if not context.is_valid:
        return {}
    return {"trace_id": format(context.trace_id, "032x"),
            "span_id": format(context.span_id, "016x")}


def bind(**fields: Any) -> None:
    """Add fields (e.g. verified ``tenant_id`` / ``actor_sub``) to the request context.

    The context is a mutable mapping created per request, so values bound inside
    thread-pooled dependencies are visible to the access log record.
    """
    context = _request_context.get()
    if context is not None:
        context.update(fields)


# ============================================================ formatter


def relative_source(filename: str) -> str:
    """A frame's file as a repo- or package-relative POSIX path, never absolute.

    ``<project>/backend/app/x.py`` -> ``backend/app/x.py``;
    ``.../site-packages/starlette/routing.py`` -> ``starlette/routing.py``; anything
    else is reduced to its base name (``<frozen runpy>`` stays as is).
    """
    posix = filename.replace("\\", "/")
    if posix.startswith("<"):
        return posix
    for marker in _LIBRARY_MARKERS:
        if marker in posix:
            return posix.rsplit(marker, 1)[1]
    if posix.lower().startswith(_PROJECT_ROOT.lower()):
        return posix[len(_PROJECT_ROOT):]
    return posix.rsplit("/", 1)[-1]


def exception_frames(tb: TracebackType | None) -> list[str]:
    """Innermost :data:`MAX_FRAMES` frames as ``relative/path.py:line:function`` -
    no absolute paths, source lines or exception messages."""
    frames = traceback.extract_tb(tb)[-MAX_FRAMES:]
    return [redact_text(f"{relative_source(f.filename)}:{f.lineno}:{f.name}")
            for f in frames]



class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        out: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, UTC)
                                 .isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_text(record.getMessage()),
        }
        out.update(trace_ids())
        context = _request_context.get()
        if context:
            out.update(redact(dict(context)))
        extra = getattr(record, "pv", None)
        if isinstance(extra, Mapping):
            out.update(redact(dict(extra)))
        for name, value in vars(record).items():
            if name not in _RESERVED and name != "pv" and not name.startswith("_"):
                out[name] = redact(value, name)
        if record.exc_info and record.exc_info[0] is not None:
            # Never the formatted traceback: it embeds absolute filesystem paths,
            # source lines and the exception message (SQL, object keys, payloads).
            out["exception"] = {"type": record.exc_info[0].__name__,
                                "frames": exception_frames(record.exc_info[2])}
        return json.dumps(out, default=str, ensure_ascii=False, sort_keys=True)


_HANDLER_MARK: Final = "_pv_json_handler"


def configure_logging(level: str = "INFO") -> None:
    """Install the JSON handler on the root logger (idempotent)."""
    root = logging.getLogger()
    root.setLevel(level)
    floor = max(logging.WARNING, root.level)
    for name in CLAMPED_LOGGERS:
        logging.getLogger(name).setLevel(floor)
    if any(getattr(h, _HANDLER_MARK, False) for h in root.handlers):
        return
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    setattr(handler, _HANDLER_MARK, True)
    root.addHandler(handler)
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        uvicorn_logger = logging.getLogger(name)
        uvicorn_logger.handlers = []
        uvicorn_logger.propagate = name != "uvicorn.access"  # replaced by http.request


# ============================================================ middleware


def _carrier(scope: Scope) -> dict[str, str]:
    return {name.decode("latin-1").lower(): value.decode("latin-1")
            for name, value in scope.get("headers", [])
            if name.lower() in (b"traceparent", b"tracestate")}


def route_template(scope: Scope, method: str) -> str:
    """Matched route template; for requests rejected before routing (400/401/403/413),
    the SPEC 3.2.3 template the path resolves to; otherwise ``<unmatched>``."""
    path = normalized_path(scope)
    route = getattr(scope.get("route"), "path", None)
    if isinstance(route, str):
        if path.startswith(API_PREFIX) and not route.startswith(API_PREFIX):
            route = API_PREFIX + route  # included-router relative path
        return route
    if path.startswith(f"{API_PREFIX}/"):
        template = match_template(method, path)
        if template is not None:
            return API_PREFIX + template
    return UNMATCHED_ROUTE


class RequestTelemetryMiddleware:
    """Per-request OpenTelemetry span, log context and ``http.request`` access record."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app
        self._propagator = TraceContextTextMapPropagator()
        self._logger = logging.getLogger(ACCESS_LOGGER)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request = Request(scope)
        method = request.method
        context: dict[str, Any] = {"request_id": request_id(request), "method": method}
        header = request.headers.get("x-data-partition-id", "")
        if PARTITION_PATTERN.fullmatch(header):
            context["partition"] = header  # as requested; ``tenant_id`` once verified
        token = _request_context.set(context)
        status = {"code": 500}
        started = time.perf_counter()

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                status["code"] = int(message["status"])
            await send(message)

        parent = self._propagator.extract(_carrier(scope))
        try:
            with tracer().start_as_current_span(
                method, context=parent, kind=SpanKind.SERVER,
                record_exception=False, set_status_on_exception=False,
            ) as span:
                try:
                    await self.app(scope, receive, send_wrapper)
                finally:
                    route = route_template(scope, method)
                    context["route"] = route
                    span.update_name(f"{method} {route}")
                    span.set_attribute("http.request.method", method)
                    span.set_attribute("http.route", route)
                    span.set_attribute("http.response.status_code", status["code"])
                    if status["code"] >= 500:
                        span.set_status(Status(StatusCode.ERROR))
                    context["status"] = status["code"]
                    context["latency_ms"] = round((time.perf_counter() - started) * 1000, 3)
                    self._logger.info("http.request")
        finally:
            _request_context.reset(token)
