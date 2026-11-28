"""Compare two OpenAPI documents by canonical JSON equality (SPEC 6.4.2).

Usage::

    python -m backend.app.tools.compare_openapi docs/openapi.json generated.json

Exit 0 when equal, 1 on drift (the differing top-level paths/components are listed),
2 when a file is unreadable, is not strict JSON (duplicate object keys, ``NaN`` /
``Infinity``, invalid UTF-8) or cannot be canonicalized (RFC 8785). Errors are reported
as one line on stderr, never as a traceback.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from backend.app.assurance.canonical_json import canonicalize
from backend.app.assurance.errors import CanonicalizationError


class DocumentError(ValueError):
    """The OpenAPI document cannot be compared (exit 2)."""


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise DocumentError(f"duplicate JSON object key {key!r}")
        out[key] = value
    return out


def _no_constants(name: str) -> Any:
    raise DocumentError(f"non-standard JSON constant {name}")


def load(path: Path) -> Any:
    """Strict JSON: duplicate keys would let two different contracts compare equal."""
    try:
        text = path.read_bytes().decode("utf-8")
        return json.loads(text, object_pairs_hook=_unique_keys,
                          parse_constant=_no_constants)
    except DocumentError:
        raise
    except (OSError, UnicodeDecodeError) as exc:
        raise DocumentError(f"cannot read {path.name}: {type(exc).__name__}") from None
    except (ValueError, RecursionError) as exc:
        raise DocumentError(f"{path.name} is not valid JSON: {type(exc).__name__}")             from None


def canonical(document: Any) -> bytes:
    try:
        return canonicalize(document)
    except (CanonicalizationError, TypeError, ValueError, RecursionError) as exc:
        raise DocumentError(f"cannot canonicalize document: {exc}") from None


def differences(expected: Any, actual: Any) -> list[str]:
    """Top-level paths / component schemas that differ (for a readable report)."""
    out: list[str] = []
    if not isinstance(expected, dict) or not isinstance(actual, dict):
        return ["<document>"]
    for section in sorted(set(expected) | set(actual)):
        left, right = expected.get(section), actual.get(section)
        if left == right:
            continue
        if section in ("paths", "components") and isinstance(left, dict)                 and isinstance(right, dict):
            for key in sorted(set(left) | set(right)):
                if left.get(key) != right.get(key):
                    out.append(f"{section}.{key}")
        else:
            out.append(section)
    return out


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2:
        print("usage: compare_openapi EXPECTED ACTUAL", file=sys.stderr)
        return 2
    try:
        expected, actual = load(Path(args[0])), load(Path(args[1]))
        equal = canonical(expected) == canonical(actual)
    except DocumentError as exc:
        print(f"cannot compare OpenAPI documents: {exc}", file=sys.stderr)
        return 2
    if equal:
        return 0
    print("OpenAPI contract drift:", ", ".join(differences(expected, actual)) or "<order>",
          file=sys.stderr)
    return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
