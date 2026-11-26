"""Red-Team Gate orchestration and the deterministic Data Grade evaluator.

Implements docs/SPEC.md Section 4.1 (``AssuranceGateResult``), Section 4.2 (grade
algorithm and the two Grade-D enforcement points) and Section 5.1 (Protocol A/B
blind-well integrity). Enforcement order, highest priority first:

1. ``LEAKAGE_DETECTED`` (400) - any leakage-regex hit, requested or uploaded;
2. ``FORBIDDEN_PREDICTOR`` (400) - reserved / unknown / duplicate predictor;
3. ``VALIDATION_ERROR`` (400) - empty predictor set;
4. ``INSUFFICIENT_WELLS`` (422) - Protocol B with < 3 development wells;
5. ``UNPROCESSABLE_ENTITY`` (422) - holdout aliases a development well;
6. ``DATA_GRADE_BLOCKED`` (422) - Data Grade D.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Final
from uuid import UUID

import numpy as np
from sklearn.model_selection import LeaveOneGroupOut  # type: ignore[import-untyped]

from backend.app.assurance.contracts import (
    AssuranceChecks,
    BlindWellFailureCode,
    BlindWellIntegrityCheck,
    ColumnBoundsStats,
    DataGrade,
    GateStage,
    PhysicalBoundsCheck,
    Protocol,
    RedTeamGateResult,
    WashoutAnalysisCheck,
)
from backend.app.assurance.drift import evaluate_covariate_drift
from backend.app.assurance.errors import (
    AssuranceGateError,
    DataGradeBlockedError,
    ForbiddenPredictorRequestError,
    HoldoutAliasError,
    InsufficientWellsError,
    LeakageDetectedError,
)
from backend.app.assurance.leakage import evaluate_leakage_firewall
from backend.app.petrophysics.contracts import PHYSICAL_BOUNDS, TARGET_COLUMN
from backend.app.petrophysics.loader import LoadedWell

MIN_DEVELOPMENT_WELLS: Final = 3

Fold = tuple[Sequence[str], Sequence[str]]  # (train group keys, test group keys)

_ERRORS: Final[dict[str, type[AssuranceGateError]]] = {
    "LEAKAGE_DETECTED": LeakageDetectedError,
    "FORBIDDEN_PREDICTOR": ForbiddenPredictorRequestError,
    "VALIDATION_ERROR": AssuranceGateError,
    "INSUFFICIENT_WELLS": InsufficientWellsError,
    "UNPROCESSABLE_ENTITY": HoldoutAliasError,
    "DATA_GRADE_BLOCKED": DataGradeBlockedError,
}
_MESSAGES: Final[dict[str, str]] = {
    "LEAKAGE_DETECTED": "Predictor columns contain blocked patterns",
    "FORBIDDEN_PREDICTOR": "Reserved or non-allowlisted predictor requested",
    "VALIDATION_ERROR": "Predictor selection is invalid",
    "INSUFFICIENT_WELLS": "Protocol B requires at least 3 distinct development wells",
    "UNPROCESSABLE_ENTITY": "Holdout well aliases a development well",
    "DATA_GRADE_BLOCKED": "Data grade D: training and certification blocked",
}


# --------------------------------------------------------------------- blind well


def logo_folds(group_keys: Sequence[str]) -> list[tuple[list[str], list[str]]]:
    """LeaveOneGroupOut folds over distinct physical-well keys (one group per fold)."""
    groups = np.asarray(list(group_keys), dtype=object)
    placeholder = np.zeros((groups.size, 1))
    return [
        (sorted({str(g) for g in groups[train]}), sorted({str(g) for g in groups[test]}))
        for train, test in LeaveOneGroupOut().split(placeholder, groups=groups)
    ]


def _fold_defects(
    folds: Sequence[Fold], development_keys: Sequence[str], holdout_key: str | None
) -> tuple[bool, bool]:
    """Return ``(overlap, non_logo)`` for the supplied CV folds.

    ``overlap``: a well sits on both sides of a fold, or the reserved holdout appears in
    any fold. ``non_logo``: the folds are not exactly LeaveOneGroupOut over
    ``development_keys`` - every development ``physical_well_key`` must be the *sole*
    test group of exactly one fold, with all remaining development wells (and nothing
    else) in that fold's training side. Empty or incomplete fold lists are non-LOGO.
    """
    expected = set(development_keys)
    overlap = False
    non_logo = not folds or len(folds) != len(expected)
    tested: list[str] = []
    for train, test in folds:
        train_list, test_list = [str(k) for k in train], [str(k) for k in test]
        train_set, test_set = set(train_list), set(test_list)
        if train_set & test_set or (
            holdout_key is not None and holdout_key in train_set | test_set
        ):
            overlap = True
        if len(test_list) != 1 or len(train_set) != len(train_list):
            non_logo = True
            continue
        held_out = test_list[0]
        tested.append(held_out)
        if held_out not in expected or train_set != expected - {held_out}:
            non_logo = True
    if sorted(tested) != sorted(expected):
        non_logo = True
    return overlap, non_logo


def evaluate_blind_well_integrity(
    protocol: Protocol,
    development_wells: Sequence[LoadedWell],
    holdout_well: LoadedWell | None,
    *,
    stage: GateStage,
    folds: Sequence[Fold] | None = None,
) -> BlindWellIntegrityCheck:
    """SPEC 5.1.2 ordering: canonicalize -> reserve holdout -> require >= 3 -> LOGO.

    ``folds`` are the (train, test) physical-well keys of the actual CV splits used by
    training. For Protocol B they are verified strictly against LeaveOneGroupOut over
    the effective development wells (``NON_LOGO_FOLDS`` / ``FOLD_WELL_OVERLAP``).
    Theoretical LOGO folds are synthesized **only** at ``stage="preflight"`` (before any
    training exists); at ``stage="evaluation"`` missing folds fail the check, so a
    certificate can never rest on folds that were not actually used. Aliased development
    wells (same ``physical_well_key``) collapse to one group.

    ``fold_well_overlap`` is ``False`` only when folds were verified overlap-free and the
    holdout does not alias a development well; otherwise it is ``None`` (omitted).
    """
    holdout_key = holdout_well.physical_well_key if holdout_well is not None else None
    dev_keys = list(dict.fromkeys(w.physical_well_key for w in development_wells))
    codes: list[BlindWellFailureCode] = []
    alias = holdout_key is not None and holdout_key in dev_keys
    if alias:
        codes.append("HOLDOUT_ALIASES_DEVELOPMENT_WELL")
    # The holdout is reserved before anything else: never a development group.
    effective = [k for k in dev_keys if k != holdout_key]
    test_wells = [holdout_key] if holdout_key is not None else []
    holdout_id = holdout_well.well_id if holdout_well is not None else None

    if protocol == "A":
        return BlindWellIntegrityCheck(
            status="not_applicable", passed=None, protocol="A",
            evaluation_label="within_well_interpolation", cv_strategy="KFold",
            n_development_wells=len(effective), holdout_well_id=holdout_id,
            train_wells=effective, test_wells=test_wells,
            fold_well_overlap=None if alias else False, failure_codes=codes,
        )

    if len(effective) < MIN_DEVELOPMENT_WELLS:
        codes.append("INSUFFICIENT_WELLS")
    if folds is None and stage == "preflight":
        folds = logo_folds(effective) if len(effective) >= 2 else []
    if folds is None:  # evaluation without the folds training actually used
        overlap, non_logo, verified = False, True, False
    else:
        overlap, non_logo = _fold_defects(folds, effective, holdout_key)
        verified = True
    if overlap:
        codes.append("FOLD_WELL_OVERLAP")
    if non_logo and "INSUFFICIENT_WELLS" not in codes:
        codes.append("NON_LOGO_FOLDS")
    passed = not codes
    return BlindWellIntegrityCheck(
        status="passed" if passed else "failed", passed=passed, protocol="B",
        evaluation_label="blind_well", cv_strategy="LeaveOneGroupOut",
        n_development_wells=len(effective), holdout_well_id=holdout_id,
        train_wells=effective, test_wells=test_wells,
        fold_well_overlap=False if verified and not (alias or overlap) else None,
        failure_codes=codes,
    )


# --------------------------------------------------------------------- bounds / washout


def evaluate_physical_bounds(
    wells: Sequence[LoadedWell], columns: Sequence[str]
) -> PhysicalBoundsCheck:
    """Pooled SPEC 2.2 bounds statistics for the predictors and the target.

    A column fails when any source value was outside its physical bounds (the loader
    NaN-masks and counts them) or when it has no finite value at all. ``null_count``
    counts every missing value in the validated frames, including masked OOB values and
    rows of wells that lack the column entirely.
    """
    stats: dict[str, ColumnBoundsStats] = {}
    for column in columns:
        lo, hi = PHYSICAL_BOUNDS[column]
        total = sum(len(w.frame) for w in wells)
        parts = [
            w.frame[column].to_numpy(dtype=np.float64)
            for w in wells if column in w.frame.columns
        ]
        values = np.concatenate(parts) if parts else np.empty(0, dtype=np.float64)
        finite = values[np.isfinite(values)]
        oob = sum(int(w.validation.out_of_bounds_counts.get(column, 0)) for w in wells)
        stats[column] = ColumnBoundsStats(
            min_bound=lo, max_bound=hi,
            actual_min=float(finite.min()) if finite.size else None,
            actual_max=float(finite.max()) if finite.size else None,
            out_of_bounds_count=oob, null_count=total - int(finite.size), total_count=total,
            passed=oob == 0 and finite.size > 0,
        )
    return PhysicalBoundsCheck(
        passed=all(s.passed for s in stats.values()), column_stats=stats
    )


def evaluate_washouts(wells: Sequence[LoadedWell]) -> WashoutAnalysisCheck:
    """Aggregate the per-well SPEC 2.5 washout analyses; fails on any severe interval."""
    intervals = [i for w in wells for i in w.washout.intervals]
    rows = sum(len(w.frame) for w in wells)
    affected = sum(w.washout.affected_depth_fraction * len(w.frame) for w in wells)
    bit_sizes = {w.washout.bit_size_in for w in wells}
    severe = sum(1 for i in intervals if i.severity == "severe")
    return WashoutAnalysisCheck(
        passed=severe == 0,
        bit_size_in=bit_sizes.pop() if len(bit_sizes) == 1 else None,
        total_intervals=len(intervals),
        severe_intervals=severe,
        intervals=intervals,
        affected_depth_fraction=min(1.0, affected / rows) if rows else 0.0,
    )


# --------------------------------------------------------------------- grade


def compute_data_grade(checks: AssuranceChecks) -> DataGrade:
    """SPEC 4.2 deterministic grading algorithm (verbatim)."""
    if not checks.leakage_firewall.passed:
        return "D"
    if checks.blind_well_integrity.status == "failed":  # not_applicable is not a failure
        return "D"
    if not checks.physical_bounds.passed:
        return "D"

    severe_washouts = checks.washout_analysis.severe_intervals
    flags = checks.covariate_drift.drift_flags
    high_drift = sum(1 for d in flags if d.drift_severity == "high")
    medium_drift = sum(1 for d in flags if d.drift_severity == "medium")
    if severe_washouts > 0 or high_drift > 0:
        return "D"

    intervals = checks.washout_analysis.intervals
    moderate_washouts = sum(1 for w in intervals if w.severity == "moderate")
    if moderate_washouts > 0 or medium_drift > 0:
        return "C"

    minor_washouts = sum(1 for w in intervals if w.severity == "minor")
    low_drift = sum(1 for d in flags if d.drift_severity == "low")
    if minor_washouts > 0 or low_drift > 0:
        return "B"
    return "A"


def _blocking_codes(checks: AssuranceChecks, grade: DataGrade) -> list[str]:
    codes: list[str] = []
    firewall_codes = {v.code for v in checks.leakage_firewall.violations}
    for code in ("LEAKAGE_DETECTED", "FORBIDDEN_PREDICTOR", "VALIDATION_ERROR"):
        if code in firewall_codes:
            codes.append(code)
    blind = checks.blind_well_integrity.failure_codes
    if "INSUFFICIENT_WELLS" in blind:
        codes.append("INSUFFICIENT_WELLS")
    if "HOLDOUT_ALIASES_DEVELOPMENT_WELL" in blind:
        codes.append("UNPROCESSABLE_ENTITY")
    if grade == "D":
        codes.append("DATA_GRADE_BLOCKED")
    return codes


# --------------------------------------------------------------------- orchestration


def run_red_team_gate(
    *,
    experiment_id: UUID,
    protocol: Protocol,
    development_wells: Sequence[LoadedWell],
    holdout_well: LoadedWell | None = None,
    predictor_columns: Sequence[str] | None = None,
    stage: GateStage,
    folds: Sequence[Fold] | None = None,
    evaluated_at: datetime | None = None,
) -> RedTeamGateResult:
    """Evaluate every SPEC 4.1 check on the frozen inputs and assign the Data Grade.

    ``stage`` is explicit: only ``"preflight"`` may synthesize theoretical LOGO folds;
    an ``"evaluation"`` run for Protocol B must supply the folds training actually used.

    Never raises for data problems: the result carries ``data_grade``, ``passed`` and
    ``blocking_codes``; call :func:`enforce_gate` at each enforcement point.
    """
    all_wells = [*development_wells, *([holdout_well] if holdout_well is not None else [])]
    firewall = evaluate_leakage_firewall(
        all_wells, predictor_columns, development_wells=development_wells
    )
    predictors = list(firewall.predictor_columns_used)
    checks = AssuranceChecks(
        leakage_firewall=firewall,
        blind_well_integrity=evaluate_blind_well_integrity(
            protocol, development_wells, holdout_well, stage=stage, folds=folds
        ),
        physical_bounds=evaluate_physical_bounds(all_wells, [*predictors, TARGET_COLUMN]),
        washout_analysis=evaluate_washouts(all_wells),
        covariate_drift=evaluate_covariate_drift(development_wells, holdout_well, predictors),
    )
    grade = compute_data_grade(checks)
    blocking = _blocking_codes(checks, grade)
    return RedTeamGateResult(
        experiment_id=experiment_id,
        evaluated_at=evaluated_at or datetime.now(UTC),
        stage=stage,
        data_grade=grade,
        passed=grade != "D" and not blocking,
        checks=checks,
        blocking_codes=blocking,
    )


def _details(code: str, checks: AssuranceChecks) -> list[dict[str, str]]:
    if code in ("LEAKAGE_DETECTED", "FORBIDDEN_PREDICTOR", "VALIDATION_ERROR"):
        return [
            {"field": "predictor_columns" if v.source == "predictor_columns" else "curves",
             "issue": f"Column '{v.column}' {v.issue}"}
            for v in checks.leakage_firewall.violations if v.code == code
        ]
    if code == "INSUFFICIENT_WELLS":
        n = checks.blind_well_integrity.n_development_wells
        return [{"field": "well_ids",
                 "issue": f"{n} distinct development wells; at least "
                          f"{MIN_DEVELOPMENT_WELLS} required"}]
    if code == "UNPROCESSABLE_ENTITY":
        return [{"field": "holdout_well_id",
                 "issue": "holdout aliases a development well (same physical_well_key)"}]
    details: list[dict[str, str]] = []
    for name in ("leakage_firewall", "physical_bounds"):
        if not getattr(checks, name).passed:
            details.append({"field": name, "issue": "check failed"})
    if checks.blind_well_integrity.status == "failed":
        details.append({"field": "blind_well_integrity", "issue": "check failed"})
    severe = checks.washout_analysis.severe_intervals
    if severe:
        details.append({"field": "washout_analysis",
                        "issue": f"{severe} severe washout interval(s)"})
    for flag in checks.covariate_drift.drift_flags:
        if flag.drift_severity == "high":
            details.append({"field": "covariate_drift",
                            "issue": f"high drift in {flag.feature}"})
    return details


def enforce_gate(result: RedTeamGateResult) -> RedTeamGateResult:
    """Hard-block enforcement shared by preflight and certification (SPEC 4.2).

    Returns ``result`` unchanged only when it passed, is not Grade D and carries no
    blocking code. Grade D or ``passed = False`` always blocks, even if
    ``blocking_codes`` is empty (e.g. a result built without validation), in which case
    ``DATA_GRADE_BLOCKED`` is raised.

    Raises:
        AssuranceGateError subclass for the highest-priority blocking code.
    """
    if result.passed and result.data_grade != "D" and not result.blocking_codes:
        return result
    code = next((c for c in result.blocking_codes if c in _ERRORS), "DATA_GRADE_BLOCKED")
    raise _ERRORS[code](_MESSAGES[code], _details(code, result.checks), result=result)


def preflight_gate(
    *,
    experiment_id: UUID,
    protocol: Protocol,
    development_wells: Sequence[LoadedWell],
    holdout_well: LoadedWell | None = None,
    predictor_columns: Sequence[str] | None = None,
    evaluated_at: datetime | None = None,
) -> RedTeamGateResult:
    """Enforcement point 1 (``POST /experiments`` before queuing)."""
    return enforce_gate(run_red_team_gate(
        experiment_id=experiment_id, protocol=protocol,
        development_wells=development_wells, holdout_well=holdout_well,
        predictor_columns=predictor_columns, stage="preflight", evaluated_at=evaluated_at,
    ))


def certification_gate(result: RedTeamGateResult) -> RedTeamGateResult:
    """Enforcement point 2 (``export/certificate``): needs an evaluation-stage result.

    The evaluation-stage blind-well check was computed against the folds training
    actually used (never synthesized), and Grade D / ``passed = False`` always blocks.
    """
    if result.stage != "evaluation":
        raise AssuranceGateError(
            "Certification requires an evaluation-stage assurance result",
            [{"field": "stage", "issue": "must be 'evaluation'"}],
            result=result,
        )
    return enforce_gate(result)
