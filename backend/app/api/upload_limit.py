"""Pre-parse request body size guard (SPEC 3.3 ``413``, SPEC 3.4.3 100 MB upload limit).

FastAPI buffers a JSON body in memory, and resolves ``UploadFile``/``Form`` parameters
by parsing the whole multipart body (spooling file parts to disk), *before* the route
handler runs, so a size check inside the handler is too late. This pure ASGI
middleware runs first and caps **every** HTTP request body:

* multipart upload routes (:data:`~backend.app.api.authorization.UPLOAD_ROUTES`) get
  ``max_upload_bytes`` plus a fixed allowance for multipart framing and form fields
  (the handler still enforces the exact per-file limit while streaming the part);
* every other request - JSON ``POST``/``PUT``/``PATCH``/``DELETE`` and anything else -
  gets ``max_body_bytes`` (``PV_MAX_BODY_BYTES``, default 1 MiB).

Both limits are enforced the same way:

* a declared ``Content-Length`` above the limit is rejected with ``413`` before a single
  body byte is read;
* a body without (or understating) ``Content-Length`` - e.g. chunked transfer - is
  counted as it streams; the moment it exceeds the limit the application sees a client
  disconnect (so the JSON reader / multipart parser stops), whatever it would have
  answered is discarded and the sanitized ``413`` envelope is sent instead.

Route selection uses the *same* canonical path and Starlette-identical matcher as the
RBAC gate (:func:`~backend.app.api.errors.canonical_path`,
:func:`~backend.app.api.authorization.is_upload_route`), relative to the ASGI
``root_path``. A path variant that could reach the upload handler therefore gets the
upload limit, and any variant that does not is held to the (smaller) body limit - no
form of the path escapes both.
"""

from __future__ import annotations

from typing import Any, Final

from starlette.requests import Request
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from backend.app.api.authorization import is_upload_route
from backend.app.api.errors import canonical_path, envelope

MULTIPART_OVERHEAD: Final = 64 * 1024
DEFAULT_MAX_BODY_BYTES: Final = 1024 * 1024  # 1 MiB for JSON / non-upload bodies


def too_large_details(limit: int, field: str = "file") -> list[dict[str, str]]:
    return [{"field": field, "issue": f"maximum size is {limit} bytes"}]


def _declared_length(scope: Scope) -> int | None:
    """Largest well-formed ``Content-Length`` (several headers: the largest wins)."""
    lengths = [int(text) for name, value in scope.get("headers", [])
               if name.lower() == b"content-length"
               and (text := value.decode("latin-1").strip()).isdigit()]
    return max(lengths) if lengths else None


class RequestSizeLimitMiddleware:
    def __init__(self, app: ASGIApp, *, max_upload_bytes: int,
                 max_body_bytes: int = DEFAULT_MAX_BODY_BYTES) -> None:
        if max_body_bytes <= 0 or max_upload_bytes <= 0:
            raise ValueError("request size limits must be positive")
        self.app = app
        self.max_upload_bytes = max_upload_bytes
        self.max_json_bytes = max_body_bytes
        self.max_multipart_bytes = max_upload_bytes + MULTIPART_OVERHEAD

    def _policy(self, scope: Scope) -> tuple[int, str, str, int]:
        """``(byte limit, details field, message, limit reported to the client)``."""
        if is_upload_route(str(scope.get("method", "")), canonical_path(scope)):
            return (self.max_multipart_bytes, "file", "File exceeds size limit",
                    self.max_upload_bytes)
        return (self.max_json_bytes, "body", "Request body exceeds size limit",
                self.max_json_bytes)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        limit, field, message, reported = self._policy(scope)

        async def reject() -> None:
            response = envelope(Request(scope), 413, "PAYLOAD_TOO_LARGE", message,
                                too_large_details(reported, field), {"Connection": "close"})
            await response(scope, receive, send)

        declared = _declared_length(scope)
        if declared is not None and declared > limit:
            await reject()
            return

        state: dict[str, Any] = {"received": 0, "exceeded": False, "started": False}

        async def guarded_receive() -> Message:
            if state["exceeded"]:
                return {"type": "http.disconnect"}
            message = await receive()
            if message["type"] == "http.request":
                state["received"] += len(message.get("body", b""))
                if state["received"] > limit:
                    state["exceeded"] = True
                    return {"type": "http.disconnect"}
            return message

        async def guarded_send(message: Message) -> None:
            if state["exceeded"]:
                return  # the application's answer to a truncated body is discarded
            state["started"] = True
            await send(message)

        try:
            await self.app(scope, guarded_receive, guarded_send)
        except Exception:
            if not state["exceeded"]:
                raise
        if state["exceeded"] and not state["started"]:
            await reject()


# Backwards-compatible name (T-13/T-14 wiring).
UploadSizeLimitMiddleware = RequestSizeLimitMiddleware
