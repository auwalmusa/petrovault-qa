"""Strict LAS 2.0 / 3.0 section pre-processor run before lasio (docs/SPEC.md 2.1, 2.3).

lasio 0.34 picks section types from title prefixes (``~A...`` is data, ``~C...`` is
curves, ``~Log_Data`` is matched case-sensitively) and silently reshapes ragged data
into the declared column count. Both behaviours can misalign values onto the wrong
mnemonic (e.g. a second LAS 3.0 run's ``S2`` column landing under ``GR``). This module
therefore:

1. Classifies every ``~`` section case-insensitively (run suffixes like ``[2]`` and the
   LAS 3.0 ``| association`` are ignored) and rejects files with more than one section
   of any recognised kind - in particular multiple curve/log definition sections or
   multiple log data sections.
2. Drops unrecognised sections (``~ABOUT``, ``~Core_Parameter``, ...) and re-emits the
   recognised ones under canonical titles so lasio cannot misroute them.
3. Validates the single data section strictly: comma/tab rows are split with ``csv``;
   every non-empty row must have exactly one field per declared curve and every field
   must be numeric (empty comma/tab fields become ``NaN``, SPEC 2.3). Rows are re-emitted
   whitespace-delimited, so lasio never sees ``DLM``.
"""

from __future__ import annotations

import csv
import re
from dataclasses import dataclass, field
from typing import Final

from backend.app.petrophysics.errors import LasParseError

VERSION: Final = "VERSION"
WELL: Final = "WELL"
PARAMETER: Final = "PARAMETER"
DEFINITION: Final = "DEFINITION"
DATA: Final = "DATA"
OTHER: Final = "OTHER"
UNKNOWN: Final = "UNKNOWN"

_CANONICAL_TITLES: Final[dict[str, str]] = {
    VERSION: "~Version",
    WELL: "~Well",
    PARAMETER: "~Parameter",
    DEFINITION: "~Curve",
    OTHER: "~Other",
    DATA: "~ASCII",
}
_EMIT_ORDER: Final = (VERSION, WELL, PARAMETER, DEFINITION, OTHER, DATA)

_SECTION_RE: Final = re.compile(r"^\s*~")
_RUN_SUFFIX_RE: Final = re.compile(r"\[[^\]]*\]")
_DLM_RE: Final = re.compile(r"^\s*DLM\s*\.[^:]*?(\S+)\s*:", re.IGNORECASE)
_WRAP_RE: Final = re.compile(r"^\s*WRAP\s*\.[^:]*?(\S+)\s*:", re.IGNORECASE)
_DELIMITERS: Final[dict[str, str | None]] = {"SPACE": None, "COMMA": ",", "TAB": "\t"}


def section_kind(header: str) -> str:
    """Classify a ``~`` header line (case-insensitive, LAS 2.0 and 3.0 spellings)."""
    name = header.strip()[1:].split("|", 1)[0].strip().upper()
    words = name.split()
    keyword = _RUN_SUFFIX_RE.sub("", words[0]) if words else ""
    if keyword.endswith("_DEFINITION") or keyword in ("C", "DEFINITION") or keyword.startswith(
        "CURVE"
    ):
        return DEFINITION
    if keyword.endswith("_DATA") or keyword in ("A", "DATA") or keyword.startswith("ASCII"):
        return DATA
    if keyword.endswith("_PARAMETER"):
        return PARAMETER if keyword == "LOG_PARAMETER" else UNKNOWN
    if keyword == "V" or keyword.startswith("VERSION"):
        return VERSION
    if keyword == "W" or keyword.startswith("WELL"):
        return WELL
    if keyword == "P" or keyword.startswith("PARAM"):
        return PARAMETER
    if keyword == "O" or keyword.startswith("OTHER"):
        return OTHER
    return UNKNOWN


@dataclass
class _Section:
    kind: str
    body: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class PreparedLas:
    """Canonicalized LAS text ready for lasio plus non-fatal pre-processing warnings."""

    text: str
    warnings: tuple[str, ...]


def _split_sections(lines: list[str]) -> tuple[list[str], list[_Section]]:
    preamble: list[str] = []
    sections: list[_Section] = []
    for line in lines:
        if _SECTION_RE.match(line):
            sections.append(_Section(section_kind(line)))
        elif sections:
            sections[-1].body.append(line)
        else:
            preamble.append(line)
    return preamble, sections


def _is_content(line: str) -> bool:
    stripped = line.strip()
    return bool(stripped) and not stripped.startswith("#")


def _header_flag(body: list[str], pattern: re.Pattern[str]) -> str | None:
    for line in body:
        m = pattern.match(line)
        if m:
            return m.group(1).upper()
    return None


def _is_numeric(token: str) -> bool:
    try:
        float(token)
    except ValueError:
        return False
    return True


def _non_numeric(mnemonic: str, row: int) -> LasParseError:
    return LasParseError(
        "Non-numeric curve values",
        [{"field": mnemonic, "issue": f"data row {row} contains a non-numeric value"}],
    )


def _split_row(line: str, delimiter: str | None) -> list[str]:
    if delimiter is None:
        return line.split()
    fields = next(csv.reader([line], delimiter=delimiter, skipinitialspace=True))
    return [f.strip() or "NaN" for f in fields]  # SPEC 2.3: empty string -> NaN


def _rewrite_data(
    body: list[str], mnemonics: list[str], delimiter: str | None, wrapped: bool
) -> list[str]:
    n = len(mnemonics)
    out: list[str] = []
    row = 0
    total_tokens = 0
    for line in body:
        if not _is_content(line):
            continue
        tokens = _split_row(line.strip(), delimiter)
        row += 1
        if not wrapped and len(tokens) != n:
            raise LasParseError(
                "Ragged data row",
                [{"field": "data", "issue": f"data row {row} has {len(tokens)} fields; "
                  f"{n} curves are declared"}],
            )
        for i, token in enumerate(tokens):
            if not _is_numeric(token):
                column = (total_tokens + i) % n if wrapped else i
                raise _non_numeric(mnemonics[column], row)
        total_tokens += len(tokens)
        out.append(" ".join(tokens))
    if wrapped and total_tokens % n:
        raise LasParseError(
            "Ragged data row",
            [{"field": "data", "issue": f"{total_tokens} values do not fill {n} curves"}],
        )
    return out


def prepare_las_text(text: str) -> PreparedLas:
    """Validate section structure and data rows; return canonical text for lasio.

    Raises:
        LasParseError: no sections, duplicate sections (e.g. two LAS 3.0 log definition
            or log data sections), missing curve definitions/data, unsupported ``DLM``,
            ragged rows, or non-numeric data tokens.
    """
    preamble, sections = _split_sections(text.splitlines())
    if not sections:
        raise LasParseError("LAS file could not be parsed")

    by_kind: dict[str, _Section] = {}
    unknown = 0
    for section in sections:
        if section.kind == UNKNOWN:
            unknown += 1
            continue
        if section.kind in by_kind:
            label = {
                DEFINITION: "curve/log definition",
                DATA: "log data",
            }.get(section.kind, section.kind.lower())
            raise LasParseError(
                "Multiple LAS sections of the same kind are not supported",
                [{"field": "sections", "issue": f"multiple {label} sections"}],
            )
        by_kind[section.kind] = section
    if DEFINITION not in by_kind or DATA not in by_kind:
        raise LasParseError(
            "LAS file must contain one curve definition and one data section",
            [{"field": "sections", "issue": "curve definition or data section missing"}],
        )

    version_body = by_kind[VERSION].body if VERSION in by_kind else []
    dlm = _header_flag(version_body, _DLM_RE) or "SPACE"
    if dlm not in _DELIMITERS:
        raise LasParseError(
            "Unsupported LAS delimiter",
            [{"field": "DLM", "issue": "must be one of SPACE, COMMA, TAB"}],
        )
    wrapped = (_header_flag(version_body, _WRAP_RE) or "NO") == "YES"
    if VERSION in by_kind:
        by_kind[VERSION].body = [
            " DLM .  SPACE : DELIMITING CHARACTER" if _DLM_RE.match(line) else line
            for line in version_body
        ]

    mnemonics = [
        line.strip().split(".", 1)[0].strip() for line in by_kind[DEFINITION].body
        if _is_content(line)
    ]
    if not mnemonics:
        raise LasParseError(
            "LAS file must contain a depth index and at least one curve",
            [{"field": "sections", "issue": "no curve definitions"}],
        )
    by_kind[DATA].body = _rewrite_data(
        by_kind[DATA].body, mnemonics, _DELIMITERS[dlm], wrapped
    )

    out = list(preamble)
    for kind in _EMIT_ORDER:
        if kind in by_kind:
            out.append(_CANONICAL_TITLES[kind])
            out.extend(by_kind[kind].body)
    warnings = (f"{unknown} unrecognized LAS section(s) ignored",) if unknown else ()
    return PreparedLas("\n".join(out) + "\n", warnings)
