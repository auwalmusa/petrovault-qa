"""Leakage Firewall & predictor allowlist enforcement (docs/SPEC.md Sections 2.1a, 3.4.4, 4.1).

Two sources of columns are screened:

* **Requested predictors** (``predictor_columns``): every entry is checked on its raw
  spelling, its NFKC-normalized raw spelling (before any unit-suffix stripping, so
  full-width or compatibility characters cannot smuggle a token past the regex), its
  SPEC 2.1 normalized spelling and its resolved canonical name with the
  substring-search leakage regex (``LEAKAGE_DETECTED``); reserved identifiers
  (``WELL_ID``/``DEPTH_M`` and their aliases, ``DELTA_LOG_R``), non-allowlisted names and
  duplicates are ``FORBIDDEN_PREDICTOR``.
* **Uploaded curves**: every column the loader blocked (``validation.blocked_columns``)
  is re-classified and reported, **and every raw uploaded curve mnemonic**
  (``LoadedWell.source_curves``) is independently re-screened with the same NFKC-first
  ``is_leaky_mnemonic`` the loader uses - the gate never trusts the loader's verdict
  alone, so e.g. ``GR：ｔｏｃ`` is blocked identically at ingest and at preflight. Only
  names resolving to the ``MEASURED_TOC`` target are exempt.

Curve provenance is keyed ``{well_id}@{curve_version}/{canonical}`` (upload version =
SHA-256 of the uploaded bytes) and emitted in sorted key order, so two uploads of one well
with different raw mnemonics (``RES_DEEP`` vs ``ILD``) never overwrite each other and the
mapping is independent of input order.

``MEASURED_TOC`` is the fixed target: it is reported as ``target_column`` and can never
appear in ``predictor_columns_used`` (it is leaky by construction).
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import cast

from backend.app.assurance.contracts import (
    CurveProvenance,
    FirewallViolation,
    LeakageFirewallCheck,
    PredictorName,
)
from backend.app.assurance.errors import (
    ForbiddenPredictorRequestError,
    LeakageDetectedError,
)
from backend.app.petrophysics.contracts import (
    DELTA_LOG_R,
    DEPTH_COLUMN,
    PREDICTOR_ALLOWLIST,
    PREDICTOR_ORDER,
    TARGET_COLUMN,
    WELL_ID_COLUMN,
)
from backend.app.petrophysics.loader import LoadedWell
from backend.app.petrophysics.mnemonics import (
    is_leaky_mnemonic,
    is_reserved_delta_log_r,
    normalize_mnemonic,
    resolve_mnemonic,
)

_LEAKY_ISSUE = "matches leakage pattern (?i)(toc|passey|lom|rx_eval|stdev|pyrolysis|s1|s2)"


def _name_variants(name: str) -> tuple[str, str, str | None]:
    return name, normalize_mnemonic(name), resolve_mnemonic(name)


def _is_leaky_name(name: str) -> bool:
    """Leakage regex over every spelling of ``name`` (shared with the LAS loader)."""
    return is_leaky_mnemonic(name)


def classify_column(name: str) -> tuple[str | None, str | None, str]:
    """Classify one requested predictor name.

    Returns ``(canonical, violation_code, issue)``; ``violation_code`` is ``None`` when
    ``name`` resolves to an allowlisted predictor.
    """
    _, normalized, canonical = _name_variants(name)
    if _is_leaky_name(name):
        return canonical, "LEAKAGE_DETECTED", _LEAKY_ISSUE
    if canonical in (WELL_ID_COLUMN, DEPTH_COLUMN):
        return canonical, "FORBIDDEN_PREDICTOR", "reserved identifier column cannot be a predictor"
    if is_reserved_delta_log_r(normalized):
        return DELTA_LOG_R, "FORBIDDEN_PREDICTOR", (
            "DELTA_LOG_R is reserved for the fold-fitted transformer"
        )
    if canonical not in PREDICTOR_ALLOWLIST:
        return canonical, "FORBIDDEN_PREDICTOR", "not in the predictor allowlist"
    return canonical, None, "allowlisted"


def _uploaded_code(name: str) -> str:
    return "LEAKAGE_DETECTED" if _is_leaky_name(name) else "FORBIDDEN_PREDICTOR"


def _raw_curve_violation(name: str) -> str | None:
    """Independent screen of one raw uploaded mnemonic (target exempt)."""
    canonical = resolve_mnemonic(name)
    if canonical == TARGET_COLUMN:
        return None
    if _is_leaky_name(name):
        return "LEAKAGE_DETECTED"
    if canonical == WELL_ID_COLUMN or is_reserved_delta_log_r(normalize_mnemonic(name)):
        return "FORBIDDEN_PREDICTOR"
    return None


def provenance_key(well: LoadedWell, canonical: str) -> str:
    """Per-well, per-upload-version provenance key."""
    version = well.curve_version or "unversioned"
    return f"{well.well_id}@{version}/{canonical}"


def _default_predictors(wells: Sequence[LoadedWell]) -> list[str]:
    if not wells:
        return []
    shared = set(PREDICTOR_ORDER)
    for well in wells:
        shared &= set(well.predictor_columns)
    return [c for c in PREDICTOR_ORDER if c in shared]


def evaluate_leakage_firewall(
    wells: Sequence[LoadedWell],
    predictor_columns: Sequence[str] | None = None,
    *,
    development_wells: Sequence[LoadedWell] | None = None,
) -> LeakageFirewallCheck:
    """Build the SPEC 4.1 ``LeakageFirewallCheck`` for the frozen inputs.

    Args:
        wells: every well in the experiment (development wells and reserved holdout);
            all of them are screened for blocked uploaded curves.
        predictor_columns: requested predictors; ``None`` selects every allowlisted
            predictor shared by all *development* wells.
        development_wells: the wells that define the default feature set (defaults to
            ``wells``). The reserved holdout must never shape the development features:
            a predictor the holdout lacks stays in the feature set and is reported by
            the covariate-drift check instead.
    """
    violations: list[FirewallViolation] = []
    blocked: list[str] = []

    def block(column: str, code: str, source: str, issue: str, well_id: str | None) -> None:
        violations.append(FirewallViolation.model_validate({
            "column": column, "code": code, "source": source, "well_id": well_id,
            "issue": issue,
        }))
        if column not in blocked:
            blocked.append(column)

    # Uploaded curves rejected by the loader (leakage regex / reserved names), then an
    # independent re-screen of every raw uploaded mnemonic the loader may have accepted.
    for well in wells:
        reported = set(well.validation.blocked_columns)
        for column in well.validation.blocked_columns:
            code = _uploaded_code(column)
            issue = _LEAKY_ISSUE if code == "LEAKAGE_DETECTED" else "reserved column uploaded"
            block(column, code, "uploaded_curve", issue, well.well_id)
        for column in well.source_curves:
            if column in reported:
                continue
            raw_code = _raw_curve_violation(column)
            if raw_code is not None:
                reported.add(column)
                issue = (_LEAKY_ISSUE if raw_code == "LEAKAGE_DETECTED"
                         else "reserved column uploaded")
                block(column, raw_code, "uploaded_curve", issue, well.well_id)

    requested = list(predictor_columns) if predictor_columns is not None else None
    accepted: set[str] = set()
    if requested is not None and not requested:
        violations.append(FirewallViolation(
            column="predictor_columns", code="VALIDATION_ERROR", source="predictor_columns",
            issue="predictor_columns must be non-empty",
        ))
    feature_wells = wells if development_wells is None else development_wells
    defaults = _default_predictors(feature_wells)
    for name in requested if requested is not None else defaults:
        canonical, violation, reason = classify_column(name)
        if violation is not None:
            block(name, violation, "predictor_columns", reason, None)
        elif canonical in accepted:
            block(name, "FORBIDDEN_PREDICTOR", "predictor_columns", "duplicate predictor", None)
        else:
            accepted.add(cast(str, canonical))

    used = [c for c in PREDICTOR_ORDER if c in accepted]
    if not used and requested is None:
        violations.append(FirewallViolation(
            column="predictor_columns", code="VALIDATION_ERROR", source="predictor_columns",
            issue="no allowlisted predictor is available in every development well",
        ))

    entries: dict[str, CurveProvenance] = {}
    for well in wells:
        for canonical in (*used, TARGET_COLUMN):
            entry = well.validation.curve_provenance.get(canonical)
            if entry is not None:
                entries[provenance_key(well, canonical)] = CurveProvenance(
                    source_name=entry["source_name"],
                    canonical_name=entry.get("canonical_name", canonical),
                    source_unit=entry.get("source_unit"),
                    conversion=entry.get("conversion"),
                )
    provenance = {key: entries[key] for key in sorted(entries)}

    return LeakageFirewallCheck(
        passed=not blocked and not violations,
        blocked_columns=blocked,
        predictor_columns_used=cast(list[PredictorName], used),
        derived_features=[DELTA_LOG_R] if {"LOG10_RES", "DT"} <= accepted else [],
        curve_provenance=provenance,
        violations=violations,
    )


def enforce_predictor_matrix(columns: Iterable[str]) -> list[str]:
    """Last-line guard for the predictor matrix ``X`` immediately before fitting.

    Returns the columns unchanged when every one is a distinct allowlisted predictor.

    Raises:
        LeakageDetectedError: any column matches the leakage regex.
        ForbiddenPredictorRequestError: identifiers, ``DELTA_LOG_R``, unknown or duplicate
            columns.
    """
    names = [str(c) for c in columns]
    leaky: list[dict[str, str]] = []
    forbidden: list[dict[str, str]] = []
    seen: set[str] = set()
    for name in names:
        canonical, code, issue = classify_column(name)
        if code == "LEAKAGE_DETECTED":
            leaky.append({"field": name, "issue": issue})
        elif code is not None or name != canonical or canonical in seen:
            forbidden.append({"field": name, "issue": issue if code else
                              "predictor matrix columns must be distinct canonical names"})
        seen.add(name)
    if leaky:
        raise LeakageDetectedError("Predictor columns contain blocked patterns", leaky)
    if forbidden or not names:
        raise ForbiddenPredictorRequestError(
            "Reserved or non-allowlisted predictor requested",
            forbidden or [{"field": "X", "issue": "predictor matrix has no columns"}],
        )
    return names
