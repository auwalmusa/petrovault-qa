"""Export the live FastAPI OpenAPI contract deterministically.

Usage::

    python -m backend.app.tools.dump_openapi                 # writes docs/openapi.json
    python -m backend.app.tools.dump_openapi --out FILE      # SPEC 6.4 CI drift gate
    python -m backend.app.tools.dump_openapi --check         # exit 1 on drift

The app is built hermetically (in-memory SQLite + in-memory object store, fail-closed
authenticator, no network) and without registering a process-global runtime; the
schema depends only on the route/model definitions.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any, Final

from backend.app.api.deps import DisabledAuthenticator
from backend.app.api.openapi import render_openapi
from backend.app.config import Settings
from backend.app.main import create_app
from backend.app.runtime import Runtime

DEFAULT_OUT: Final = Path(__file__).resolve().parents[3] / "docs" / "openapi.json"


def live_schema() -> dict[str, Any]:
    runtime = Runtime.build(Settings(auth_mode="disabled"))
    try:
        app = create_app(runtime, DisabledAuthenticator(), register_runtime=False)
        return app.openapi()
    finally:
        runtime.engine.dispose()


def render_live() -> str:
    return render_openapi(live_schema())


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))  # bytes: LF on every platform


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--check", action="store_true",
                        help="compare against --out instead of writing it")
    args = parser.parse_args(argv)
    text = render_live()
    if args.check:
        current = args.out.read_bytes() if args.out.exists() else b""
        if current != text.encode("utf-8"):
            print(f"OpenAPI drift: {args.out} differs from the live schema", file=sys.stderr)
            return 1
        return 0
    write(args.out, text)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
