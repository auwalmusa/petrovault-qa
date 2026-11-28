"""Pre-parse upload size guard for the curve-ingest route (SPEC 3.4.3, 100 MB limit).

FastAPI resolves ``UploadFile``/``Form`` parameters by parsing the whole multipart
body - spooling file parts to disk - *before* the route handler runs, so a size check
inside the handler is too late. This pure ASGI middleware runs first:

* a declared ``Content-Length`` above the limit is rejected with ``413`` before a single
  body byte is read;
* a body without (or understating) ``Content-Length`` - e.g. chunked transfer - is
  counted as it streams; the moment it exceeds the limit the application sees a client
  disconnect (so the multipart parser stops), whatever it would have answered is
  discarded and the sanitized ``413`` envelope is sent instead.

The limit is ``max_upload_bytes`` plus a fixed allowance for multipart framing and form
fields; the handler still enforces the exact per-file limit while streaming the part.
The route is matched on the path relative to the ASGI ``root_path`` (with or without a
trailing slash), so a mount / ``--root-path`` prefix cannot bypass the guard.
"""

from __future__ import annotations

import re
from typing import Any, Final

from starlette.requests import Request
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from backend.app.api.errors import envelope, route_path

MULTIPART_OVERHEAD: Final = 64 * 1024
UPLOAD_ROUTE: Final = re.compile(r"^/api/v1/wells/[^/]+/curves/ingest/?$")


def too_large_details(limit: int) -> list[dict[str, str]]:
    return [{"field": "file", "issue": f"maximum size is {limit} bytes"}]


class UploadSizeLimitMiddleware:
    def __init__(self, app: ASGIApp, *, max_upload_bytes: int) -> None:
        self.app = app
        self.max_upload_bytes = max_upload_bytes
        self.max_body_bytes = max_upload_bytes + MULTIPART_OVERHEAD

    def _guarded(self, scope: Scope) -> bool:
        return (scope["type"] == "http" and scope.get("method") == "POST"
                # root_path-relative, so a mount prefix cannot skip the limit
                and bool(UPLOAD_ROUTE.fullmatch(route_path(scope))))

    async def _reject(self, scope: Scope, receive: Receive, send: Send) -> None:
        response = envelope(Request(scope), 413, "PAYLOAD_TOO_LARGE",
                            "File exceeds size limit", too_large_details(self.max_upload_bytes),
                            {"Connection": "close"})
        await response(scope, receive, send)

    def _declared_length(self, scope: Scope) -> int | None:
        for name, value in scope.get("headers", []):
            if name.lower() == b"content-length":
                text = value.decode("latin-1").strip()
                return int(text) if text.isdigit() else None
        return None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if not self._guarded(scope):
            await self.app(scope, receive, send)
            return
        declared = self._declared_length(scope)
        if declared is not None and declared > self.max_body_bytes:
            await self._reject(scope, receive, send)
            return

        state: dict[str, Any] = {"received": 0, "exceeded": False, "started": False}

        async def guarded_receive() -> Message:
            if state["exceeded"]:
                return {"type": "http.disconnect"}
            message = await receive()
            if message["type"] == "http.request":
                state["received"] += len(message.get("body", b""))
                if state["received"] > self.max_body_bytes:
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
            await self._reject(scope, receive, send)
