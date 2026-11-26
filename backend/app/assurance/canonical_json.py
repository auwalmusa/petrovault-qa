"""RFC 8785 JSON Canonicalization Scheme (JCS), standard library only.

Produces the exact UTF-8 bytes that docs/SPEC.md Section 1.1.4 hashes for
``payload_hash`` and Section 3.4.5 signs for checkpoint anchors:

* object members sorted by the UTF-16 code units of their names (RFC 8785 3.2.3);
* no insignificant whitespace;
* strings escaped minimally (``\\"``, ``\\\\``, ``\\b \\f \\n \\r \\t``, other C0 controls as
  lowercase ``\\u00xx``), everything else emitted as literal UTF-8; lone surrogates are
  rejected;
* numbers serialized as IEEE-754 doubles using the ECMAScript ``Number.prototype.toString``
  algorithm (RFC 8785 3.2.2.3); NaN/Infinity and integers outside the IEEE-754 safe
  range (|n| > 2**53 - 1) are rejected so they can never be hashed.
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from typing import Final

from backend.app.assurance.errors import CanonicalizationError

MAX_SAFE_INTEGER: Final = 2**53 - 1
_MAX_DEPTH: Final = 256

_ESCAPES: Final[dict[str, str]] = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
}


def format_number(value: float) -> str:
    """Serialize a finite double exactly as ECMAScript ``Number.prototype.toString``."""
    if not math.isfinite(value):
        raise CanonicalizationError("Non-finite numbers cannot be canonicalized")
    if value == 0:
        return "0"  # covers -0.0
    sign = "-" if value < 0 else ""
    # Python's repr() yields the shortest digit string that round-trips (same as ES).
    mantissa, _, exp_text = repr(abs(value)).partition("e")
    exponent = int(exp_text) if exp_text else 0
    int_part, _, frac_part = mantissa.partition(".")
    all_digits = int_part + frac_part
    leading_zeros = len(all_digits) - len(all_digits.lstrip("0"))
    digits = all_digits.strip("0")
    k = len(digits)
    # value = 0.<digits> * 10**n  (ES "n")
    n = len(int_part) + exponent - leading_zeros
    if k <= n <= 21:
        text = digits + "0" * (n - k)
    elif 0 < n <= 21:
        text = f"{digits[:n]}.{digits[n:]}"
    elif -6 < n <= 0:
        text = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        exp_out = f"e{'+' if e >= 0 else '-'}{abs(e)}"
        text = (digits if k == 1 else f"{digits[0]}.{digits[1:]}") + exp_out
    return sign + text


def _format_string(value: str) -> str:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CanonicalizationError("Strings must not contain lone surrogates") from exc
    out: list[str] = ['"']
    for ch in value:
        escaped = _ESCAPES.get(ch)
        if escaped is not None:
            out.append(escaped)
        elif ord(ch) < 0x20:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _utf16_key(name: str) -> bytes:
    return name.encode("utf-16-be", errors="surrogatepass")


def _serialize(value: object, out: list[str], depth: int) -> None:
    if depth > _MAX_DEPTH:
        raise CanonicalizationError("JSON nesting too deep")
    if value is None:
        out.append("null")
    elif value is True:
        out.append("true")
    elif value is False:
        out.append("false")
    elif isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise CanonicalizationError("Integer outside the IEEE-754 safe range")
        out.append(format_number(float(value)))
    elif isinstance(value, float):
        out.append(format_number(value))
    elif isinstance(value, str):
        out.append(_format_string(value))
    elif isinstance(value, Mapping):
        keys = list(value.keys())
        if not all(isinstance(k, str) for k in keys):
            raise CanonicalizationError("Object member names must be strings")
        out.append("{")
        for i, key in enumerate(sorted(keys, key=_utf16_key)):
            if i:
                out.append(",")
            out.append(_format_string(key))
            out.append(":")
            _serialize(value[key], out, depth + 1)
        out.append("}")
    elif isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        out.append("[")
        for i, item in enumerate(value):
            if i:
                out.append(",")
            _serialize(item, out, depth + 1)
        out.append("]")
    else:
        raise CanonicalizationError(
            f"Type '{type(value).__name__}' is not JSON-serializable"
        )


def canonicalize(value: object) -> bytes:
    """Return the RFC 8785 canonical UTF-8 encoding of ``value``.

    Accepts ``None``, ``bool``, ``int``, ``float``, ``str``, mappings with ``str`` keys
    and non-string sequences (lists/tuples).

    Raises:
        CanonicalizationError: non-finite or unsafe numbers, lone surrogates, non-string
            keys or unsupported types.
    """
    out: list[str] = []
    _serialize(value, out, 0)
    return "".join(out).encode("utf-8")


# Drop-in spelling of the ``rfc8785.dumps`` call in SPEC 1.1.4.
dumps = canonicalize
