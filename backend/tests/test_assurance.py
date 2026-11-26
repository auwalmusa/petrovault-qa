"""Unit tests for the assurance engine (Sprint 1, T-08).

Covers docs/SPEC.md Section 4 (Red-Team Gate, Data Grade, covariate drift) end-to-end on
the committed T-06 synthetic pack, Section 2.1a (leakage firewall / allowlist), RFC 8785
canonical JSON, and Sections 1.1.4-1.1.6 / 3.4.5 (hash-chained audit ledger, Ed25519
checkpoints, tamper detection and unanchored-tail reporting).
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import itertools
import json
import math
import struct
import threading
import time
import unicodedata
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, cast

import numpy as np
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError
from scipy.stats import ks_2samp  # type: ignore[import-untyped]

from backend.app.assurance import (
    GENESIS_HASH,
    LEDGER_ID,
    AssuranceGateError,
    AuditLedger,
    AuditRecord,
    BlindWellIntegrityCheck,
    CanonicalizationError,
    CheckpointAnchor,
    CheckpointError,
    CurveProvenance,
    DataGradeBlockedError,
    DriftFlag,
    Ed25519CheckpointSigner,
    Ed25519CheckpointVerifier,
    FoldIsolationError,
    ForbiddenPredictorRequestError,
    HoldoutAliasError,
    InMemoryAnchorStore,
    InMemoryLedgerStore,
    InsufficientWellsError,
    LeakageDetectedError,
    LeakageFirewallCheck,
    LedgerCheckpoint,
    LedgerError,
    LedgerHead,
    LedgerRangeError,
    LedgerSnapshot,
    RedTeamGateResult,
    SignedCheckpoint,
    canonicalize,
    certification_gate,
    classify_column,
    classify_drift,
    compute_data_grade,
    compute_payload_hash,
    compute_record_hash,
    detect_drift,
    enforce_gate,
    enforce_predictor_matrix,
    evaluate_covariate_drift,
    evaluate_leakage_firewall,
    format_number,
    format_timestamp,
    logo_folds,
    preflight_gate,
    resolve_identities,
    run_red_team_gate,
    verify_chain,
)
from backend.app.assurance.canonical_json import dumps
from backend.app.assurance.leakage import provenance_key
from backend.app.assurance.ledger import (
    anchor_key,
    checkpoint_signing_input,
    ledger_resource_id,
    load_canonical_payload,
)
from backend.app.petrophysics import LoadedWell, load_las
from backend.app.petrophysics.mnemonics import is_leaky_mnemonic, normalize_mnemonic

PACK = Path(__file__).resolve().parents[2] / "field_packs" / "synthetic_frontier"
PREDICTORS = ["GR", "RHOB", "NPHI", "DT", "LOG10_RES", "CALI"]
EXPERIMENT_ID = uuid.UUID("6f1c2a52-3b7e-4c1e-9a55-0d2f8e7b1a11")
EVALUATED_AT = datetime(2026, 11, 26, 12, 0, tzinfo=UTC)
DEV_KEYS = ["SYNWELL01", "SYNWELL02", "SYNWELL03"]
DEV_LOGO_FOLDS = [([k for k in DEV_KEYS if k != held], [held]) for held in DEV_KEYS]


# ============================================================ fixtures


@pytest.fixture(scope="module")
def pack() -> dict[str, LoadedWell]:
    names = ["SYN_WELL_01", "SYN_WELL_02", "SYN_WELL_03", "SYN_WELL_04",
             "SYN_WELL_GRADE_D_WASHOUT", "SYN_WELL_TRAP_LEAKAGE"]
    return {n: load_las(PACK / f"{n}.las") for n in names}


@pytest.fixture(scope="module")
def dev(pack: dict[str, LoadedWell]) -> list[LoadedWell]:
    return [pack["SYN_WELL_01"], pack["SYN_WELL_02"], pack["SYN_WELL_03"]]


@pytest.fixture(scope="module")
def holdout(pack: dict[str, LoadedWell]) -> LoadedWell:
    return pack["SYN_WELL_04"]


@pytest.fixture(scope="module")
def clean_result(dev: list[LoadedWell], holdout: LoadedWell) -> RedTeamGateResult:
    return run_red_team_gate(
        experiment_id=EXPERIMENT_ID, protocol="B", development_wells=dev,
        holdout_well=holdout, stage="preflight", evaluated_at=EVALUATED_AT,
    )


def _gate(
    dev: list[LoadedWell], holdout: LoadedWell | None, **kwargs: Any
) -> RedTeamGateResult:
    params: dict[str, Any] = {
        "protocol": "B", "stage": "preflight", "evaluated_at": EVALUATED_AT, **kwargs
    }
    return run_red_team_gate(
        experiment_id=EXPERIMENT_ID, development_wells=dev, holdout_well=holdout, **params
    )


def _prov(fw: LeakageFirewallCheck, well_id: str, canonical: str) -> CurveProvenance:
    """The single provenance entry of one well/canonical (keys are version-qualified)."""
    hits = [v for k, v in fw.curve_provenance.items()
            if k.startswith(f"{well_id}@") and k.endswith(f"/{canonical}")]
    assert len(hits) == 1
    return hits[0]


# ============================================================ Red-Team Gate end-to-end


def test_protocol_b_clean_pack_is_grade_c(clean_result: RedTeamGateResult) -> None:
    r = clean_result
    assert r.data_grade == "C"
    assert r.passed is True
    assert r.blocking_codes == []
    assert r.stage == "preflight"
    assert enforce_gate(r) is r


def test_clean_pack_drift_gr_low_others_none(clean_result: RedTeamGateResult) -> None:
    drift = clean_result.checks.covariate_drift
    severities = {f.feature: f.drift_severity for f in drift.drift_flags}
    assert severities == {
        "GR": "low", "RHOB": "none", "NPHI": "none", "DT": "none",
        "LOG10_RES": "none", "CALI": "none",
    }
    assert drift.passed is True
    assert drift.test_distribution == "SYNWELL04"
    assert drift.reference_distribution == "SYNWELL01,SYNWELL02,SYNWELL03"
    gr = next(f for f in drift.drift_flags if f.feature == "GR")
    assert gr.drifted is True and gr.p_value < 0.05
    assert gr.effect_size is not None and 0.2 <= gr.effect_size < 0.5


def test_clean_pack_blind_well_integrity(clean_result: RedTeamGateResult) -> None:
    b = clean_result.checks.blind_well_integrity
    assert (b.status, b.passed, b.protocol) == ("passed", True, "B")
    assert (b.cv_strategy, b.evaluation_label) == ("LeaveOneGroupOut", "blind_well")
    assert b.group_column == "physical_well_key"
    assert b.n_development_wells == 3
    assert b.holdout_well_id == "SYN_WELL_04"
    assert b.train_wells == ["SYNWELL01", "SYNWELL02", "SYNWELL03"]
    assert b.test_wells == ["SYNWELL04"]
    assert b.fold_well_overlap is False
    assert b.failure_codes == []


def test_clean_pack_other_checks(clean_result: RedTeamGateResult) -> None:
    c = clean_result.checks
    fw = c.leakage_firewall
    assert fw.passed and fw.blocked_columns == [] and fw.violations == []
    assert fw.predictor_columns_used == PREDICTORS
    assert fw.derived_features == ["DELTA_LOG_R"]
    assert fw.target_column == "MEASURED_TOC"
    assert fw.excluded_identifiers == ["WELL_ID", "DEPTH_M"]
    assert "WELL_ID" not in fw.predictor_columns_used
    assert "DEPTH_M" not in fw.predictor_columns_used
    assert _prov(fw, "SYN_WELL_01", "LOG10_RES").source_name == "RES_DEEP"
    assert _prov(fw, "SYN_WELL_04", "MEASURED_TOC").canonical_name == "MEASURED_TOC"

    assert c.physical_bounds.passed
    assert set(c.physical_bounds.column_stats) == {*PREDICTORS, "MEASURED_TOC"}
    gr = c.physical_bounds.column_stats["GR"]
    assert gr.total_count == 480 and gr.out_of_bounds_count == 0 and gr.passed
    assert gr.actual_min is not None and gr.min_bound <= gr.actual_min
    assert c.physical_bounds.column_stats["DT"].null_count == 3

    w = c.washout_analysis
    assert w.passed and w.severe_intervals == 0 and w.total_intervals == 2
    assert sorted(i.severity for i in w.intervals) == ["minor", "moderate"]
    assert w.bit_size_in == 8.5
    assert 0.0 < w.affected_depth_fraction < 1.0


def test_drift_matches_independent_scipy_computation(
    dev: list[LoadedWell], holdout: LoadedWell, clean_result: RedTeamGateResult
) -> None:
    ref = np.concatenate([w.frame["GR"].dropna().to_numpy() for w in dev])
    test = holdout.frame["GR"].dropna().to_numpy()
    expected = ks_2samp(ref, test)
    d = abs(ref.mean() - test.mean()) / math.sqrt((ref.var() + test.var()) / 2)
    gr = next(f for f in clean_result.checks.covariate_drift.drift_flags if f.feature == "GR")
    assert gr.test_statistic == pytest.approx(float(expected.statistic))
    assert gr.p_value == pytest.approx(float(expected.pvalue))
    assert gr.effect_size == pytest.approx(d)
    assert (gr.n_reference, gr.n_test) == (ref.size, test.size)


def test_gate_result_serializes_to_spec_shape(clean_result: RedTeamGateResult) -> None:
    doc = clean_result.model_dump(mode="json")
    assert {"experiment_id", "evaluated_at", "data_grade", "passed", "checks"} <= set(doc)
    assert set(doc["checks"]) == {
        "leakage_firewall", "blind_well_integrity", "physical_bounds",
        "washout_analysis", "covariate_drift",
    }
    assert doc["checks"]["leakage_firewall"]["leakage_pattern"] == (
        "(?i)(toc|passey|lom|rx_eval|stdev|pyrolysis|s1|s2)"
    )
    canonicalize(doc)  # finite numbers only -> hashable into the ledger
    assert RedTeamGateResult.model_validate_json(clean_result.model_dump_json()) == clean_result


def test_grade_d_washout_well_is_hard_blocked(
    dev: list[LoadedWell], holdout: LoadedWell, pack: dict[str, LoadedWell]
) -> None:
    wells = [*dev, pack["SYN_WELL_GRADE_D_WASHOUT"]]
    result = _gate(wells, holdout)
    assert result.data_grade == "D"
    assert result.passed is False
    assert result.blocking_codes == ["DATA_GRADE_BLOCKED"]
    assert result.checks.washout_analysis.severe_intervals == 1
    assert result.checks.washout_analysis.passed is False
    assert result.checks.leakage_firewall.passed is True

    with pytest.raises(DataGradeBlockedError) as exc:
        preflight_gate(experiment_id=EXPERIMENT_ID, protocol="B",
                       development_wells=wells, holdout_well=holdout)
    assert exc.value.code == "DATA_GRADE_BLOCKED"
    assert exc.value.http_status == 422
    assert {"field": "washout_analysis", "issue": "1 severe washout interval(s)"} in (
        exc.value.details
    )
    assert exc.value.result is not None and exc.value.result.data_grade == "D"

    evaluated = _gate(wells, holdout, stage="evaluation")
    with pytest.raises(DataGradeBlockedError):
        certification_gate(evaluated)


def test_leakage_trap_is_hard_rejected(
    dev: list[LoadedWell], holdout: LoadedWell, pack: dict[str, LoadedWell]
) -> None:
    wells = [*dev, pack["SYN_WELL_TRAP_LEAKAGE"]]
    result = _gate(wells, holdout)
    fw = result.checks.leakage_firewall
    assert fw.passed is False
    assert fw.blocked_columns == ["TOC_PASSEY_PROXY", "CALC_PYROLYSIS_IDX"]
    assert {v.code for v in fw.violations} == {"LEAKAGE_DETECTED"}
    assert {v.well_id for v in fw.violations} == {"SYN_WELL_TRAP"}
    assert all(v.source == "uploaded_curve" for v in fw.violations)
    assert result.data_grade == "D"
    assert result.blocking_codes == ["LEAKAGE_DETECTED", "DATA_GRADE_BLOCKED"]
    # Neither leaky curve may reach X.
    assert not {"TOC_PASSEY_PROXY", "CALC_PYROLYSIS_IDX"} & set(fw.predictor_columns_used)

    with pytest.raises(LeakageDetectedError) as exc:
        preflight_gate(experiment_id=EXPERIMENT_ID, protocol="B",
                       development_wells=wells, holdout_well=holdout)
    assert exc.value.code == "LEAKAGE_DETECTED" and exc.value.http_status == 400
    issues = " ".join(d["issue"] for d in exc.value.details)
    assert "TOC_PASSEY_PROXY" in issues and "CALC_PYROLYSIS_IDX" in issues

    with pytest.raises(LeakageDetectedError):
        certification_gate(_gate(wells, holdout, stage="evaluation"))


def test_leakage_trap_as_holdout_is_rejected(
    dev: list[LoadedWell], pack: dict[str, LoadedWell]
) -> None:
    result = _gate(dev, pack["SYN_WELL_TRAP_LEAKAGE"])
    assert result.blocking_codes[0] == "LEAKAGE_DETECTED"


def test_requested_leaky_predictor_rejected(
    dev: list[LoadedWell], holdout: LoadedWell
) -> None:
    result = _gate(dev, holdout, predictor_columns=["GR", "TOC_ESTIMATE"])
    assert result.checks.leakage_firewall.blocked_columns == ["TOC_ESTIMATE"]
    assert result.checks.leakage_firewall.predictor_columns_used == ["GR"]
    assert result.checks.leakage_firewall.derived_features == []
    with pytest.raises(LeakageDetectedError) as exc:
        enforce_gate(result)
    assert exc.value.details == [{
        "field": "predictor_columns",
        "issue": "Column 'TOC_ESTIMATE' matches leakage pattern "
                 "(?i)(toc|passey|lom|rx_eval|stdev|pyrolysis|s1|s2)",
    }]


@pytest.mark.parametrize("columns", [
    ["GR", "WELL_ID"], ["GR", "UWI"], ["GR", "DEPTH_M"], ["GR", "DEPT"],
    ["GR", "DELTA_LOG_R"], ["GR", "Delta-Log-R"], ["GR", "PHIE"], ["GR", "GAMMA"],
])
def test_forbidden_predictors_rejected(
    dev: list[LoadedWell], holdout: LoadedWell, columns: list[str]
) -> None:
    result = _gate(dev, holdout, predictor_columns=columns)
    assert result.data_grade == "D"
    with pytest.raises(ForbiddenPredictorRequestError) as exc:
        enforce_gate(result)
    assert exc.value.code == "FORBIDDEN_PREDICTOR"


def test_requested_predictor_subset_and_alias(
    dev: list[LoadedWell], holdout: LoadedWell
) -> None:
    result = _gate(dev, holdout, predictor_columns=["RES_DEEP", "dt", "GAMMA"])
    fw = result.checks.leakage_firewall
    assert fw.passed
    assert fw.predictor_columns_used == ["GR", "DT", "LOG10_RES"]  # allowlist order
    assert fw.derived_features == ["DELTA_LOG_R"]
    assert [f.feature for f in result.checks.covariate_drift.drift_flags] == [
        "GR", "DT", "LOG10_RES"
    ]


def test_empty_predictor_request_is_validation_error(
    dev: list[LoadedWell], holdout: LoadedWell
) -> None:
    result = _gate(dev, holdout, predictor_columns=[])
    assert result.blocking_codes[0] == "VALIDATION_ERROR"
    with pytest.raises(AssuranceGateError) as exc:
        enforce_gate(result)
    assert exc.value.code == "VALIDATION_ERROR"


def test_protocol_b_insufficient_wells(
    dev: list[LoadedWell], holdout: LoadedWell
) -> None:
    result = _gate(dev[:2], holdout)
    b = result.checks.blind_well_integrity
    assert (b.status, b.passed, b.n_development_wells) == ("failed", False, 2)
    assert b.failure_codes == ["INSUFFICIENT_WELLS"]
    assert result.data_grade == "D"
    with pytest.raises(InsufficientWellsError) as exc:
        enforce_gate(result)
    assert exc.value.code == "INSUFFICIENT_WELLS" and exc.value.http_status == 422


def test_development_aliases_collapse_to_one_group(
    dev: list[LoadedWell], holdout: LoadedWell
) -> None:
    alias = load_las(PACK / "SYN_WELL_01.las", well_id="syn-well-01-legacy")
    assert alias.well_id != dev[0].well_id
    assert alias.physical_well_key == dev[0].physical_well_key
    result = _gate([dev[0], alias, dev[1]], holdout)
    assert result.checks.blind_well_integrity.n_development_wells == 2
    assert result.blocking_codes[0] == "INSUFFICIENT_WELLS"


def test_holdout_aliasing_development_well_is_rejected(
    dev: list[LoadedWell], holdout: LoadedWell
) -> None:
    alias = load_las(PACK / "SYN_WELL_01.las", well_id="SYN-WELL-01-REDRILL")
    result = _gate([*dev, holdout], alias)
    b = result.checks.blind_well_integrity
    assert b.status == "failed" and b.fold_well_overlap is None
    assert "fold_well_overlap" not in b.model_dump(mode="json")
    assert b.failure_codes == ["HOLDOUT_ALIASES_DEVELOPMENT_WELL"]
    assert b.n_development_wells == 3  # holdout reserved first
    assert "SYNWELL01" not in b.train_wells
    # Drift reference must never contain the holdout's physical well.
    assert "SYNWELL01" not in result.checks.covariate_drift.reference_distribution.split(",")
    assert result.data_grade == "D"
    assert result.blocking_codes == ["UNPROCESSABLE_ENTITY", "DATA_GRADE_BLOCKED"]
    with pytest.raises(HoldoutAliasError) as exc:
        enforce_gate(result)
    assert exc.value.code == "UNPROCESSABLE_ENTITY" and exc.value.http_status == 422


def test_logo_folds_have_zero_overlap() -> None:
    folds = logo_folds(["SYNWELL01", "SYNWELL02", "SYNWELL03"])
    assert len(folds) == 3
    for train, test in folds:
        assert len(test) == 1 and not set(train) & set(test)
    assert sorted(t[0] for _, t in folds) == ["SYNWELL01", "SYNWELL02", "SYNWELL03"]


@pytest.mark.parametrize("folds", [
    [(["SYNWELL01", "SYNWELL02"], ["SYNWELL02"])],  # well on both sides
    [(["SYNWELL01", "SYNWELL04"], ["SYNWELL02"])],  # holdout leaked into training
])
def test_supplied_fold_overlap_fails_blind_well(
    dev: list[LoadedWell], holdout: LoadedWell, folds: list[tuple[list[str], list[str]]]
) -> None:
    result = _gate(dev, holdout, stage="evaluation", folds=folds)
    b = result.checks.blind_well_integrity
    assert b.status == "failed" and b.fold_well_overlap is None
    assert b.failure_codes == ["FOLD_WELL_OVERLAP", "NON_LOGO_FOLDS"]
    assert result.data_grade == "D"
    with pytest.raises(DataGradeBlockedError) as exc:
        certification_gate(result)
    assert {"field": "blind_well_integrity", "issue": "check failed"} in exc.value.details


def test_protocol_a_is_not_applicable_not_failure(
    dev: list[LoadedWell], holdout: LoadedWell
) -> None:
    result = _gate(dev[:1], holdout, protocol="A")
    b = result.checks.blind_well_integrity
    assert (b.status, b.passed, b.protocol) == ("not_applicable", None, "A")
    assert (b.cv_strategy, b.evaluation_label) == ("KFold", "within_well_interpolation")
    assert result.data_grade == "B"  # minor washout (well 01) + low GR drift
    assert result.passed


def test_certification_requires_evaluation_stage(
    clean_result: RedTeamGateResult, dev: list[LoadedWell], holdout: LoadedWell
) -> None:
    with pytest.raises(AssuranceGateError):
        certification_gate(clean_result)
    evaluated = _gate(dev, holdout, stage="evaluation", folds=DEV_LOGO_FOLDS)
    assert certification_gate(evaluated) is evaluated


def test_no_holdout_skips_drift(dev: list[LoadedWell]) -> None:
    result = _gate(dev, None)
    drift = result.checks.covariate_drift
    assert drift.drift_flags == [] and drift.passed and drift.test_distribution is None
    assert result.checks.blind_well_integrity.test_wells == []
    assert result.data_grade == "C"  # moderate washout in SYN_WELL_02


# ============================================================ physical bounds


def test_out_of_bounds_values_fail_bounds_check(
    dev: list[LoadedWell], holdout: LoadedWell
) -> None:
    bad = dataclasses.replace(dev[0], validation=dev[0].validation.model_copy(
        update={"out_of_bounds_counts": {**dev[0].validation.out_of_bounds_counts, "GR": 3}}
    ))
    result = _gate([bad, *dev[1:]], holdout)
    stats = result.checks.physical_bounds.column_stats
    assert stats["GR"].out_of_bounds_count == 3 and not stats["GR"].passed
    assert stats["RHOB"].passed
    assert result.data_grade == "D"
    with pytest.raises(DataGradeBlockedError) as exc:
        enforce_gate(result)
    assert {"field": "physical_bounds", "issue": "check failed"} in exc.value.details


def test_all_null_column_fails_bounds_check(
    dev: list[LoadedWell], holdout: LoadedWell
) -> None:
    def blank(w: LoadedWell) -> LoadedWell:
        frame = w.frame.copy()
        frame["NPHI"] = np.nan
        return dataclasses.replace(w, frame=frame)

    result = _gate([blank(w) for w in dev], blank(holdout))
    nphi = result.checks.physical_bounds.column_stats["NPHI"]
    assert nphi.null_count == nphi.total_count == 480
    assert nphi.actual_min is None and not nphi.passed
    flag = next(f for f in result.checks.covariate_drift.drift_flags if f.feature == "NPHI")
    assert flag.drift_severity == "none" and flag.effect_size is None
    assert result.data_grade == "D"


# ============================================================ leakage firewall units


@pytest.mark.parametrize(("name", "code"), [
    ("GR", None), ("gamma", None), ("RES_DEEP", None), ("CALI.IN", None),
    ("TOC", "LEAKAGE_DETECTED"), ("MEASURED_TOC", "LEAKAGE_DETECTED"),
    ("LECO_TOC", "LEAKAGE_DETECTED"), ("CALC_PYROLYSIS_IDX", "LEAKAGE_DETECTED"),
    ("Rx-Eval", "LEAKAGE_DETECTED"),  # caught only on the normalized spelling RX_EVAL
    ("STDEV_GR", "LEAKAGE_DETECTED"), ("GR_S2", "LEAKAGE_DETECTED"),
    ("LOM", "LEAKAGE_DETECTED"), ("passey", "LEAKAGE_DETECTED"),
    ("WELL_ID", "FORBIDDEN_PREDICTOR"), ("API", "FORBIDDEN_PREDICTOR"),
    ("DEPTH_M", "FORBIDDEN_PREDICTOR"), ("MD", "FORBIDDEN_PREDICTOR"),
    ("DELTA_LOG_R", "FORBIDDEN_PREDICTOR"), ("DeltaLogR", "FORBIDDEN_PREDICTOR"),
    ("PHIE", "FORBIDDEN_PREDICTOR"), ("", "FORBIDDEN_PREDICTOR"),
])
def test_classify_column(name: str, code: str | None) -> None:
    assert classify_column(name)[1] == code


def test_firewall_duplicate_predictor_via_alias(dev: list[LoadedWell]) -> None:
    check = evaluate_leakage_firewall(dev, ["GR", "GAMMA"])
    assert not check.passed
    assert check.blocked_columns == ["GAMMA"]
    assert check.violations[0].issue == "duplicate predictor"


def test_firewall_default_uses_predictors_shared_by_all_wells(
    dev: list[LoadedWell],
) -> None:
    no_cali = dataclasses.replace(dev[0], frame=dev[0].frame.drop(columns=["CALI"]))
    check = evaluate_leakage_firewall([no_cali, *dev[1:]])
    assert check.passed
    assert check.predictor_columns_used == ["GR", "RHOB", "NPHI", "DT", "LOG10_RES"]


def test_firewall_with_no_wells_has_no_predictors() -> None:
    check = evaluate_leakage_firewall([])
    assert not check.passed and check.violations[0].code == "VALIDATION_ERROR"


def test_firewall_reports_uploaded_reserved_column(
    dev: list[LoadedWell], holdout: LoadedWell
) -> None:
    w = dataclasses.replace(dev[0], validation=dev[0].validation.model_copy(
        update={"blocked_columns": ["DELTA_LOG_R"]}
    ))
    result = _gate([w, *dev[1:]], holdout)
    v = result.checks.leakage_firewall.violations[0]
    assert (v.code, v.source, v.column) == ("FORBIDDEN_PREDICTOR", "uploaded_curve", "DELTA_LOG_R")
    with pytest.raises(ForbiddenPredictorRequestError) as exc:
        enforce_gate(result)
    assert exc.value.details[0]["field"] == "curves"


def test_enforce_predictor_matrix() -> None:
    assert enforce_predictor_matrix(PREDICTORS) == PREDICTORS
    with pytest.raises(LeakageDetectedError):
        enforce_predictor_matrix(["GR", "TOC_PASSEY_PROXY"])
    for bad in (["GR", "WELL_ID"], ["GR", "DEPTH_M"], ["GR", "DELTA_LOG_R"],
                ["GR", "GR"], ["GAMMA"], []):
        with pytest.raises(ForbiddenPredictorRequestError):
            enforce_predictor_matrix(bad)


# ============================================================ drift units


@pytest.mark.parametrize(("p", "d", "expected"), [
    (0.04, 0.2, "low"), (0.04, 0.1999, "none"), (0.05, 5.0, "none"),
    (0.01, 0.4999, "low"), (0.01, 0.5, "medium"), (0.01, 0.7999, "medium"),
    (0.01, 0.8, "high"), (0.01, -0.9, "high"),
])
def test_classify_drift_thresholds(p: float, d: float, expected: str) -> None:
    assert classify_drift(p, d) == expected


@pytest.mark.parametrize(("shift", "expected"), [
    (0.0, "none"), (0.35, "low"), (0.65, "medium"), (1.2, "high"),
])
def test_detect_drift_bands(shift: float, expected: str) -> None:
    rng = np.random.default_rng(7)
    base = rng.standard_normal(4000)
    flag = detect_drift(base, base + shift, feature="X")
    assert flag.drift_severity == expected
    assert flag.drifted is (expected != "none")


def test_detect_drift_ignores_nan_and_handles_degenerate_inputs() -> None:
    flag = detect_drift([1.0, np.nan, 2.0, 3.0], [1.0, 2.0, np.inf, 3.0], feature="X")
    assert (flag.n_reference, flag.n_test, flag.drift_severity) == (3, 3, "none")
    few = detect_drift([1.0], [1.0, 2.0], feature="X")
    assert few.p_value == pytest.approx(1.0) and few.drift_severity == "none"
    empty = detect_drift([], [1.0, 2.0], feature="X")
    assert (empty.p_value, empty.effect_size, empty.drift_severity) == (1.0, None, "none")
    same = detect_drift([5.0] * 50, [5.0] * 50, feature="X")
    assert same.effect_size == 0.0 and same.drift_severity == "none"
    apart = detect_drift([5.0] * 50, [9.0] * 50, feature="X")
    assert apart.effect_size is None and apart.drift_severity == "high"


def test_drift_without_reference_wells(holdout: LoadedWell) -> None:
    check = evaluate_covariate_drift([], holdout, ["GR"])
    assert check.drift_flags[0].n_reference == 0
    assert check.drift_flags[0].drift_severity == "none"


# ============================================================ grade algorithm


def _with(result: RedTeamGateResult, **checks: Any) -> RedTeamGateResult:
    return result.model_copy(update={"checks": result.checks.model_copy(update=checks)})


def _flags(result: RedTeamGateResult, severity: str) -> list[DriftFlag]:
    return [
        f.model_copy(update={"drift_severity": severity, "drifted": severity != "none"})
        for f in result.checks.covariate_drift.drift_flags
    ]


def test_compute_data_grade_all_levels(clean_result: RedTeamGateResult) -> None:
    r = clean_result
    wash = r.checks.washout_analysis
    drift = r.checks.covariate_drift
    clean_wash = wash.model_copy(update={"intervals": [], "total_intervals": 0})
    minor_wash = wash.model_copy(
        update={"intervals": [i for i in wash.intervals if i.severity == "minor"]}
    )
    none = drift.model_copy(update={"drift_flags": _flags(r, "none")})
    low = drift.model_copy(update={"drift_flags": _flags(r, "low")})
    medium = drift.model_copy(update={"drift_flags": _flags(r, "medium")})
    high = drift.model_copy(update={"drift_flags": _flags(r, "high")})

    assert compute_data_grade(_with(r, washout_analysis=clean_wash, covariate_drift=none).checks) == "A"
    assert compute_data_grade(_with(r, washout_analysis=minor_wash, covariate_drift=none).checks) == "B"
    assert compute_data_grade(_with(r, washout_analysis=clean_wash, covariate_drift=low).checks) == "B"
    assert compute_data_grade(_with(r, washout_analysis=clean_wash, covariate_drift=medium).checks) == "C"
    assert compute_data_grade(_with(r, washout_analysis=clean_wash, covariate_drift=high).checks) == "D"
    assert compute_data_grade(r.checks) == "C"
    failed_bounds = r.checks.physical_bounds.model_copy(update={"passed": False})
    assert compute_data_grade(_with(r, physical_bounds=failed_bounds).checks) == "D"


def test_high_drift_details_in_grade_block(clean_result: RedTeamGateResult) -> None:
    r = clean_result
    high = r.checks.covariate_drift.model_copy(update={"drift_flags": _flags(r, "high")})
    blocked = _with(r, covariate_drift=high).model_copy(
        update={"data_grade": "D", "passed": False, "blocking_codes": ["DATA_GRADE_BLOCKED"]}
    )
    with pytest.raises(DataGradeBlockedError) as exc:
        enforce_gate(blocked)
    assert {"field": "covariate_drift", "issue": "high drift in GR"} in exc.value.details


# ============================================================ contract validators


def test_contract_validators_reject_inconsistent_payloads(
    clean_result: RedTeamGateResult,
) -> None:
    fw = clean_result.checks.leakage_firewall.model_dump()
    with pytest.raises(ValidationError):
        LeakageFirewallCheck.model_validate({**fw, "excluded_identifiers": ["WELL_ID"]})
    with pytest.raises(ValidationError):
        LeakageFirewallCheck.model_validate({**fw, "passed": True, "blocked_columns": ["TOC"]})
    with pytest.raises(ValidationError):
        LeakageFirewallCheck.model_validate({**fw, "predictor_columns_used": ["GR", "GR"]})
    with pytest.raises(ValidationError):
        LeakageFirewallCheck.model_validate({**fw, "predictor_columns_used": ["TOC"]})

    b = clean_result.checks.blind_well_integrity.model_dump()
    for bad in (
        {**b, "protocol": "A"},
        {**b, "status": "not_applicable", "passed": None},
        {**b, "cv_strategy": "KFold"},
        {**b, "fold_well_overlap": True},
        {**b, "passed": False},
    ):
        with pytest.raises(ValidationError):
            BlindWellIntegrityCheck.model_validate(bad)

    flag = clean_result.checks.covariate_drift.drift_flags[0].model_dump()
    with pytest.raises(ValidationError):
        DriftFlag.model_validate({**flag, "drifted": False})
    with pytest.raises(ValidationError):
        DriftFlag.model_validate({**flag, "p_value": float("nan")})

    doc = clean_result.model_dump()
    with pytest.raises(ValidationError):
        RedTeamGateResult.model_validate({**doc, "evaluated_at": datetime(2026, 1, 1)})
    with pytest.raises(ValidationError):
        RedTeamGateResult.model_validate({**doc, "data_grade": "D"})  # passed stays True


# ============================================================ RFC 8785 canonical JSON

# RFC 8785 Appendix B: IEEE-754 bit pattern -> canonical text.
NUMBER_VECTORS = {
    "0000000000000000": "0", "8000000000000000": "0",
    "0000000000000001": "5e-324", "8000000000000001": "-5e-324",
    "7fefffffffffffff": "1.7976931348623157e+308",
    "ffefffffffffffff": "-1.7976931348623157e+308",
    "4340000000000000": "9007199254740992", "c340000000000000": "-9007199254740992",
    "4430000000000000": "295147905179352830000",
    "44b52d02c7e14af5": "9.999999999999997e+22", "44b52d02c7e14af6": "1e+23",
    "44b52d02c7e14af7": "1.0000000000000001e+23",
    "444b1ae4d6e2ef4e": "999999999999999700000", "444b1ae4d6e2ef4f": "999999999999999900000",
    "444b1ae4d6e2ef50": "1e+21",
    "3eb0c6f7a0b5ed8c": "9.999999999999997e-7", "3eb0c6f7a0b5ed8d": "0.000001",
    "41b3de4355555553": "333333333.3333332", "41b3de4355555554": "333333333.33333325",
    "41b3de4355555555": "333333333.3333333", "41b3de4355555556": "333333333.3333334",
    "41b3de4355555557": "333333333.33333343",
    "becbf647612f3696": "-0.0000033333333333333333",
    "43143ff3c1cb0959": "1424953923781206.2",
}


@pytest.mark.parametrize(("bits", "expected"), sorted(NUMBER_VECTORS.items()))
def test_rfc8785_number_vectors(bits: str, expected: str) -> None:
    value = struct.unpack(">d", bytes.fromhex(bits))[0]
    assert format_number(value) == expected


def test_rfc8785_reference_example() -> None:
    source = r"""{
        "numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
        "string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/",
        "literals": [null, true, false]
    }"""
    expected = (
        '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],'
        '"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}'
    )
    assert canonicalize(json.loads(source)).decode("utf-8") == expected


def test_rfc8785_utf16_key_ordering() -> None:
    keys = ["€", "\r", "דּ", "1", "\U0001f600", "\u0080", "ö"]
    out = canonicalize({k: i for i, k in enumerate(keys)})
    order = json.loads(out, object_pairs_hook=lambda pairs: [k for k, _ in pairs])
    # U+1F600 encodes as surrogates D83D DE00, which sort before U+FB33 in UTF-16.
    assert order == ["\r", "1", "\u0080", "ö", "€", "\U0001f600", "דּ"]


def test_canonicalize_misc_values() -> None:
    assert canonicalize({"b": [1, 2.0, True, None], "a": ("x",)}) == (
        b'{"a":["x"],"b":[1,2,true,null]}'
    )
    assert canonicalize("\x00\x1f\té") == b'"\\u0000\\u001f\\t\xc3\xa9"'
    assert canonicalize(-0.0) == b"0"
    assert canonicalize(2**53 - 1) == b"9007199254740991"
    assert dumps is canonicalize


@pytest.mark.parametrize("bad", [
    float("nan"), float("inf"), -float("inf"), 2**53, {1: "x"}, {"a": {1, 2}},
    b"bytes", "\ud800", {"x": [float("nan")]},
])
def test_canonicalize_rejects(bad: object) -> None:
    with pytest.raises(CanonicalizationError):
        canonicalize(bad)


def test_canonicalize_rejects_excessive_depth() -> None:
    deep: list[Any] = []
    for _ in range(300):
        deep = [deep]
    with pytest.raises(CanonicalizationError):
        canonicalize(deep)


# ============================================================ ledger fixtures

TENANT_A = "tenant-a"
TENANT_B = "tenant-b"
KEY_ID = "pv-ckpt-ed25519-test"


def _clock() -> Callable[[], datetime]:
    counter = itertools.count()
    start = datetime(2026, 11, 26, 9, 30, tzinfo=UTC)
    return lambda: start + timedelta(microseconds=1_234_567 * next(counter))


@dataclasses.dataclass
class LedgerEnv:
    store: InMemoryLedgerStore
    anchors: InMemoryAnchorStore
    ledger: AuditLedger
    signer: Ed25519CheckpointSigner
    verifier: Ed25519CheckpointVerifier

    def append(self, tenant: str, n: int, **payload: Any) -> list[AuditRecord]:
        return [
            self.ledger.append(
                tenant_id=tenant, event_id=uuid.uuid4(), actor_id="user-42",
                action="curves.ingest", resource_type="well_curves",
                resource_id=uuid.uuid4(), payload={"rows": 120 + i, "tag": tenant, **payload},
            )
            for i in range(n)
        ]

    def checkpoint(self, tenant: str) -> LedgerCheckpoint:
        return self.ledger.checkpoint(
            tenant, self.signer, self.verifier, actor_id="svc-anchor", event_id=uuid.uuid4()
        )

    def anchor(self, tenant: str) -> CheckpointAnchor:
        anchor = self.ledger.latest_anchor(tenant)
        assert anchor is not None
        return anchor


@pytest.fixture
def env() -> Iterator[LedgerEnv]:
    store = InMemoryLedgerStore()
    store.bootstrap_partition(TENANT_A)
    store.bootstrap_partition(TENANT_B)
    store.bootstrap_partition(TENANT_A)  # idempotent
    anchors = InMemoryAnchorStore()
    signer = Ed25519CheckpointSigner(Ed25519PrivateKey.generate(), KEY_ID)
    verifier = Ed25519CheckpointVerifier({KEY_ID: signer.public_key()})
    yield LedgerEnv(store, anchors, AuditLedger(store, anchors, clock=_clock()), signer, verifier)


def _forge(records: list[AuditRecord], tenant: str, start: int) -> list[AuditRecord]:
    """What an attacker with write access can do: renumber and re-hash from ``start``."""
    out = list(records[:start])
    prev = out[-1].record_hash if out else GENESIS_HASH
    for seq, r in enumerate(records[start:], start=start + 1):
        rec = r.model_copy(update={
            "sequence": seq, "prev_hash": prev,
            "payload_hash": compute_payload_hash(r.payload_json),
        })
        rec = rec.model_copy(update={"record_hash": rec.expected_record_hash(tenant)})
        out.append(rec)
        prev = rec.record_hash
    return out


def _tamper_payload(r: AuditRecord) -> AuditRecord:
    return r.model_copy(update={"payload_json": {**r.payload_json, "rows": 999}})


# ============================================================ ledger: hashing & append


def test_record_hash_known_answer() -> None:
    args = (
        "tenant-abc", 42, "6f1c2a52-3b7e-4c1e-9a55-0d2f8e7b1a11", "user-uuid",
        "experiment.complete", "experiment", "0d2f8e7b-1a11-4c1e-9a55-6f1c2a523b7e",
        "a" * 64, "b" * 64, "2024-01-15T10:35:00.123456Z",
    )
    canonical = "|".join(f"{len(f.encode())}:{f}" for f in ("pvqa-ledger-v1", *map(str, args)))
    assert canonical.startswith("14:pvqa-ledger-v1|10:tenant-abc|2:42|36:")
    assert compute_record_hash(*args) == hashlib.sha256(canonical.encode()).hexdigest()
    # Length prefixes make field boundaries unambiguous.
    assert compute_record_hash("t|1", 1, *args[2:]) != compute_record_hash("t", 1, *args[2:])


def test_format_timestamp() -> None:
    est = timezone(timedelta(hours=-5))
    assert format_timestamp(datetime(2024, 1, 15, 5, 35, 0, 120, tzinfo=est)) == (
        "2024-01-15T10:35:00.000120Z"
    )
    with pytest.raises(ValueError):
        format_timestamp(datetime(2024, 1, 15))


def test_append_builds_gapless_genesis_linked_chain(env: LedgerEnv) -> None:
    records = env.append(TENANT_A, 4)
    assert [r.sequence for r in records] == [1, 2, 3, 4]
    assert records[0].prev_hash == GENESIS_HASH == "0" * 64
    for prev, cur in itertools.pairwise(records):
        assert cur.prev_hash == prev.record_hash
    for r in records:
        assert r.payload_hash == hashlib.sha256(canonicalize(r.payload_json)).hexdigest()
        assert r.record_hash == r.expected_record_hash()
    head = env.store.head(TENANT_A)
    assert (head.last_sequence, head.last_record_hash) == (4, records[-1].record_hash)
    # Partitions are independent chains.
    b = env.append(TENANT_B, 1)[0]
    assert (b.sequence, b.prev_hash) == (1, GENESIS_HASH)


def test_append_is_idempotent_per_event_id(env: LedgerEnv) -> None:
    event = uuid.uuid4()
    kwargs: dict[str, Any] = {
        "tenant_id": TENANT_A, "event_id": event, "actor_id": "user-42",
        "action": "experiment.create", "resource_type": "experiment",
        "resource_id": uuid.uuid4(), "payload": {"protocol": "B"},
    }
    first = env.ledger.append(**kwargs)
    again = env.ledger.append(**kwargs)
    assert again == first
    assert env.store.head(TENANT_A).last_sequence == 1


def test_append_stores_exactly_what_was_hashed(env: LedgerEnv) -> None:
    rec = env.ledger.append(
        tenant_id=TENANT_A, event_id=uuid.uuid4(), actor_id="u", action="well.create",
        resource_type="well", resource_id=uuid.uuid4(), payload={"depth": 1.0, "z": [0.5]},
    )
    assert rec.payload_json == {"depth": 1, "z": [0.5]}
    assert compute_payload_hash(rec.payload_json) == rec.payload_hash


def test_append_rejects_non_finite_payload(env: LedgerEnv) -> None:
    with pytest.raises(CanonicalizationError):
        env.append(TENANT_A, 1, bad=float("nan"))
    assert env.store.head(TENANT_A).last_sequence == 0


def test_append_requires_bootstrapped_partition(env: LedgerEnv) -> None:
    with pytest.raises(LedgerError):
        env.append("tenant-unknown", 1)


def test_store_rejects_records_not_extending_head(env: LedgerEnv) -> None:
    rec = env.append(TENANT_A, 1)[0]
    replay_event = uuid.uuid4()
    replay = rec.model_copy(update={"event_id": replay_event})  # stale sequence 1
    with pytest.raises(LedgerError):
        env.store.append(TENANT_A, replay_event, lambda _head: replay)
    with pytest.raises(LedgerError):  # a tenant-A record cannot enter tenant B
        env.store.append(TENANT_B, rec.event_id, lambda _head: rec)
    assert env.store.head(TENANT_B).last_sequence == 0


def test_concurrent_appends_stay_gapless(env: LedgerEnv) -> None:
    def worker() -> None:
        env.append(TENANT_A, 25)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    records = env.store.read(TENANT_A)
    assert [r.sequence for r in records] == list(range(1, 201))
    assert env.ledger.verify(TENANT_A, env.verifier).valid


def test_audit_record_model_validation(env: LedgerEnv) -> None:
    doc = env.append(TENANT_A, 1)[0].model_dump()
    with pytest.raises(ValidationError):
        AuditRecord.model_validate({**doc, "record_hash": "XYZ"})
    with pytest.raises(ValidationError):
        AuditRecord.model_validate({**doc, "created_at": datetime(2026, 1, 1)})
    with pytest.raises(ValidationError):
        AuditRecord.model_validate({**doc, "action": "well.drop"})


# ============================================================ ledger: tamper vectors


def test_untampered_chain_verifies(env: LedgerEnv) -> None:
    env.append(TENANT_A, 5)
    result = env.ledger.verify(TENANT_A, env.verifier)
    assert result.valid and result.break_reason is None
    assert (result.verified_entries, result.first_sequence, result.last_sequence) == (5, 1, 5)
    assert result.latest_checkpoint is None
    assert result.unanchored_tail is not None
    assert result.unanchored_tail.model_dump() == {"from_sequence": 1, "to_sequence": 5, "count": 5}
    assert verify_chain(TENANT_A, []).valid


def test_tamper_modified_payload(env: LedgerEnv) -> None:
    records = env.append(TENANT_A, 5)
    records[2] = _tamper_payload(records[2])
    result = verify_chain(TENANT_A, records)
    assert not result.valid
    assert (result.break_at_sequence, result.break_reason) == (3, "payload_hash_mismatch")
    assert result.verified_entries == 2
    assert result.actual_hash == records[2].payload_hash
    assert result.expected_hash == compute_payload_hash(records[2].payload_json)


def test_tamper_modified_payload_with_recomputed_payload_hash(env: LedgerEnv) -> None:
    records = env.append(TENANT_A, 5)
    forged = _tamper_payload(records[2])
    records[2] = forged.model_copy(
        update={"payload_hash": compute_payload_hash(forged.payload_json)}
    )
    result = verify_chain(TENANT_A, records)
    assert (result.break_at_sequence, result.break_reason) == (3, "record_hash_mismatch")


def test_tamper_modified_prev_hash(env: LedgerEnv) -> None:
    records = env.append(TENANT_A, 5)
    records[2] = records[2].model_copy(update={"prev_hash": "f" * 64})
    result = verify_chain(TENANT_A, records)
    assert (result.break_at_sequence, result.break_reason) == (3, "prev_hash_mismatch")
    assert (result.expected_hash, result.actual_hash) == (records[1].record_hash, "f" * 64)
    # Re-hashing the record does not help: the link to record 2 is still broken.
    rehashed = records[2].model_copy(
        update={"record_hash": records[2].expected_record_hash(TENANT_A)}
    )
    records[2] = rehashed
    assert verify_chain(TENANT_A, records).break_reason == "prev_hash_mismatch"


def test_tamper_modified_record_hash(env: LedgerEnv) -> None:
    records = env.append(TENANT_A, 5)
    original = records[2].record_hash
    records[2] = records[2].model_copy(update={"record_hash": "e" * 64})
    result = verify_chain(TENANT_A, records)
    assert (result.break_at_sequence, result.break_reason) == (3, "record_hash_mismatch")
    assert (result.expected_hash, result.actual_hash) == (original, "e" * 64)
    # The head has no successor link, so recomputation alone must catch it.
    records = env.store.read(TENANT_A)
    records[-1] = records[-1].model_copy(update={"record_hash": "d" * 64})
    assert verify_chain(TENANT_A, records).break_at_sequence == 5


def test_tamper_deleted_middle_record(env: LedgerEnv) -> None:
    records = env.append(TENANT_A, 5)
    del records[2]
    result = verify_chain(TENANT_A, records)
    assert (result.break_at_sequence, result.break_reason) == (3, "sequence_gap")
    assert result.verified_entries == 2


@pytest.mark.parametrize("renumber", [False, True])
def test_tamper_swapped_records(env: LedgerEnv, renumber: bool) -> None:
    records = env.append(TENANT_A, 5)
    records[1], records[2] = records[2], records[1]
    if renumber:
        records[1] = records[1].model_copy(update={"sequence": 2})
        records[2] = records[2].model_copy(update={"sequence": 3})
    result = verify_chain(TENANT_A, records)
    assert result.break_at_sequence == 2
    assert result.break_reason == ("prev_hash_mismatch" if renumber else "sequence_gap")


def test_tamper_duplicated_record(env: LedgerEnv) -> None:
    records = env.append(TENANT_A, 3)
    result = verify_chain(TENANT_A, [*records, records[-1]])
    assert (result.break_at_sequence, result.break_reason) == (4, "sequence_gap")


def test_tamper_cross_partition_injection(env: LedgerEnv) -> None:
    a = env.append(TENANT_A, 4)
    b = env.append(TENANT_B, 4)
    # (1) Splice B's validly hashed record into A's chain as-is.
    spliced = [*a[:1], b[1], *a[2:]]
    assert verify_chain(TENANT_A, spliced).break_reason == "prev_hash_mismatch"
    # (2) Relabel it as tenant A and re-link it; its hash is still bound to tenant B.
    relabeled = b[1].model_copy(update={"tenant_id": TENANT_A, "prev_hash": a[0].record_hash})
    result = verify_chain(TENANT_A, [a[0], relabeled, *a[2:]])
    assert (result.break_at_sequence, result.break_reason) == (2, "record_hash_mismatch")
    # (3) Replay B's entire, internally valid chain as A's: the verifier hashes with the
    #     partition under verification, so it fails at genesis.
    result = verify_chain(TENANT_A, b)
    assert (result.break_at_sequence, result.break_reason) == (1, "record_hash_mismatch")
    assert verify_chain(TENANT_B, b).valid


def test_forged_rewrite_without_anchor_is_undetectable_by_links(env: LedgerEnv) -> None:
    """Motivates checkpoints: a full re-hash after deletion passes pure link checks."""
    records = env.append(TENANT_A, 5)
    del records[2]
    assert verify_chain(TENANT_A, _forge(records, TENANT_A, 2)).valid


# ============================================================ ledger: checkpoints


def test_checkpoint_signs_writes_worm_and_audits(env: LedgerEnv) -> None:
    records = env.append(TENANT_A, 5)
    row = env.checkpoint(TENANT_A)
    assert (row.sequence, row.record_hash) == (5, records[-1].record_hash)
    assert row.anchor_minio_key == anchor_key(TENANT_A, 5)
    assert row.anchor_minio_key == "tenant-a/checkpoints/00000000000000000005.json"
    assert row.signing_key_id == KEY_ID

    body = env.anchors.get(row.anchor_minio_key, row.anchor_version_id)
    assert body is not None
    doc = SignedCheckpoint.model_validate_json(body)
    assert canonicalize(json.loads(body)) == body  # stored canonically
    message = canonicalize({"ledger_id": LEDGER_ID, "tenant_id": TENANT_A, "sequence": 5,
                            "record_hash": records[-1].record_hash})
    env.signer.public_key().verify(base64.b64decode(doc.signature), message)

    audit = env.store.read(TENANT_A)[-1]
    assert (audit.sequence, audit.action, audit.resource_type) == (6, "ledger.checkpoint", "ledger")
    assert audit.resource_id == ledger_resource_id(TENANT_A)
    assert audit.payload_json["anchor_version_id"] == row.anchor_version_id

    result = env.ledger.verify(TENANT_A, env.verifier)
    assert result.valid
    assert result.latest_checkpoint is not None
    assert result.latest_checkpoint.signature_valid and result.latest_checkpoint.matches_ledger
    assert result.latest_checkpoint.anchor_version_id == row.anchor_version_id
    assert result.unanchored_tail is not None
    assert result.unanchored_tail.model_dump() == {"from_sequence": 6, "to_sequence": 6, "count": 1}


def test_unanchored_tail_reporting(env: LedgerEnv) -> None:
    env.append(TENANT_A, 5)
    env.checkpoint(TENANT_A)
    env.append(TENANT_A, 2)
    result = env.ledger.verify(TENANT_A, env.verifier)
    assert result.valid
    assert result.unanchored_tail is not None
    assert result.unanchored_tail.model_dump() == {"from_sequence": 6, "to_sequence": 8, "count": 3}
    # Anchor covering the head -> no tail.
    covered = verify_chain(TENANT_A, env.store.read(TENANT_A, 1, 5),
                           anchor=env.anchor(TENANT_A), verifier=env.verifier)
    assert covered.valid and covered.unanchored_tail is None
    # Second anchor is monotonic and moves the tail forward.
    second = env.checkpoint(TENANT_A)
    assert second.sequence == 8
    tail = env.ledger.verify(TENANT_A, env.verifier).unanchored_tail
    assert tail is not None and (tail.from_sequence, tail.count) == (9, 1)


def test_forged_unanchored_tail_is_reported_explicitly(env: LedgerEnv) -> None:
    """Records past the anchor can be consistently rewritten; they must be flagged."""
    env.append(TENANT_A, 5)
    env.checkpoint(TENANT_A)
    env.append(TENANT_A, 3)
    records = env.store.read(TENANT_A)
    records[7] = _tamper_payload(records[7])
    forged = _forge(records, TENANT_A, 7)
    result = verify_chain(TENANT_A, forged, anchor=env.anchor(TENANT_A), verifier=env.verifier)
    assert result.valid  # undetectable by hashing alone ...
    assert result.unanchored_tail is not None  # ... so it is reported as unanchored
    assert (result.unanchored_tail.from_sequence, result.unanchored_tail.to_sequence) == (6, 9)


def test_anchor_detects_consistent_full_rewrite(env: LedgerEnv) -> None:
    env.append(TENANT_A, 5)
    env.checkpoint(TENANT_A)
    records = env.store.read(TENANT_A)
    del records[2]
    forged = _forge(records, TENANT_A, 2)
    result = verify_chain(TENANT_A, forged, anchor=env.anchor(TENANT_A), verifier=env.verifier)
    assert not result.valid
    assert (result.break_at_sequence, result.break_reason) == (5, "checkpoint_mismatch")
    assert result.expected_hash == env.anchor(TENANT_A).document.record_hash
    assert result.actual_hash == forged[4].record_hash
    assert result.latest_checkpoint is not None
    assert result.latest_checkpoint.matches_ledger is False
    assert result.unanchored_tail is not None and result.unanchored_tail.from_sequence == 1


def test_anchor_detects_truncation(env: LedgerEnv) -> None:
    env.append(TENANT_A, 5)
    env.checkpoint(TENANT_A)
    truncated = env.store.read(TENANT_A, 1, 4)
    result = verify_chain(TENANT_A, truncated, anchor=env.anchor(TENANT_A),
                          verifier=env.verifier)
    assert (result.break_at_sequence, result.break_reason) == (5, "checkpoint_mismatch")
    assert result.actual_hash is None


def test_chain_break_before_anchor_takes_precedence(env: LedgerEnv) -> None:
    env.append(TENANT_A, 5)
    env.checkpoint(TENANT_A)
    records = env.store.read(TENANT_A)
    records[1] = _tamper_payload(records[1])
    result = verify_chain(TENANT_A, records, anchor=env.anchor(TENANT_A), verifier=env.verifier)
    assert (result.break_at_sequence, result.break_reason) == (2, "payload_hash_mismatch")
    assert result.latest_checkpoint is not None
    assert result.latest_checkpoint.matches_ledger is False


def test_anchor_signature_tampering(env: LedgerEnv) -> None:
    env.append(TENANT_A, 5)
    env.checkpoint(TENANT_A)
    anchor = env.anchor(TENANT_A)
    records = env.store.read(TENANT_A)
    sig = bytearray(base64.b64decode(anchor.document.signature))
    sig[0] ^= 0x01
    cases: list[tuple[CheckpointAnchor, Ed25519CheckpointVerifier | None]] = [
        (dataclasses.replace(anchor, document=anchor.document.model_copy(
            update={"signature": base64.b64encode(bytes(sig)).decode()})), env.verifier),
        (dataclasses.replace(anchor, document=anchor.document.model_copy(
            update={"signature": "%%%not-base64%%%"})), env.verifier),
        (dataclasses.replace(anchor, signing_key_id="unknown-key"), env.verifier),
        (anchor, Ed25519CheckpointVerifier(
            {KEY_ID: Ed25519PrivateKey.generate().public_key()})),
        (anchor, None),
        # Re-pointing a validly signed anchor at another hash invalidates the signature.
        (dataclasses.replace(anchor, document=anchor.document.model_copy(
            update={"record_hash": records[3].record_hash, "sequence": 4})), env.verifier),
    ]
    for bad_anchor, verifier in cases:
        result = verify_chain(TENANT_A, records, anchor=bad_anchor, verifier=verifier)
        assert not result.valid
        assert result.break_reason == "checkpoint_signature_invalid"
        assert result.latest_checkpoint is not None
        assert result.latest_checkpoint.signature_valid is False
        assert result.unanchored_tail is not None and result.unanchored_tail.from_sequence == 1


def test_anchor_from_other_partition_is_rejected(env: LedgerEnv) -> None:
    env.append(TENANT_A, 3)
    env.append(TENANT_B, 3)
    env.checkpoint(TENANT_B)
    result = verify_chain(TENANT_A, env.store.read(TENANT_A), anchor=env.anchor(TENANT_B),
                          verifier=env.verifier)
    assert result.break_reason == "checkpoint_mismatch"


def test_missing_worm_object_is_unverifiable(env: LedgerEnv) -> None:
    records = env.append(TENANT_A, 2)
    env.store.save_checkpoint(LedgerCheckpoint(
        tenant_id=TENANT_A, sequence=2, record_hash=records[-1].record_hash,
        anchor_minio_key=anchor_key(TENANT_A, 2), anchor_version_id="missing",
        signing_key_id=KEY_ID, created_at=EVALUATED_AT,
    ))
    result = env.ledger.verify(TENANT_A, env.verifier)
    assert result.break_reason == "checkpoint_signature_invalid"
    with pytest.raises(CheckpointError):  # never anchor on top of an unverifiable chain
        env.checkpoint(TENANT_A)


def test_checkpoint_preconditions(env: LedgerEnv) -> None:
    with pytest.raises(CheckpointError):
        env.checkpoint(TENANT_A)  # empty partition
    env.append(TENANT_A, 3)
    row = env.checkpoint(TENANT_A)
    with pytest.raises(CheckpointError):  # anchors are monotonic
        env.store.save_checkpoint(row)

    class TamperedStore(InMemoryLedgerStore):
        def snapshot(self, tenant_id: str, from_sequence: int = 1,
                     to_sequence: int | None = None) -> LedgerSnapshot:
            snap = super().snapshot(tenant_id, from_sequence, to_sequence)
            rows = snap.records
            tampered = [_tamper_payload(rows[0]), *rows[1:]] if rows else rows
            return dataclasses.replace(snap, records=tampered)

    store = TamperedStore()
    store.bootstrap_partition(TENANT_A)
    broken = LedgerEnv(store, env.anchors, AuditLedger(store, env.anchors, clock=_clock()),
                       env.signer, env.verifier)
    broken.append(TENANT_A, 2)
    with pytest.raises(CheckpointError):
        broken.checkpoint(TENANT_A)
    assert store.latest_checkpoint(TENANT_A) is None


def test_partial_range_verification(env: LedgerEnv) -> None:
    env.append(TENANT_A, 5)
    env.checkpoint(TENANT_A)
    env.append(TENANT_A, 3)
    mid = env.ledger.verify(TENANT_A, env.verifier, from_sequence=2, to_sequence=4)
    assert mid.valid and (mid.first_sequence, mid.last_sequence, mid.verified_entries) == (2, 4, 3)
    assert mid.latest_checkpoint is not None and mid.latest_checkpoint.matches_ledger is None
    # Unanchored prefix + anchor outside the range: never certified.
    assert mid.verification_scope == "partial" and not mid.certified
    after = env.ledger.verify(TENANT_A, env.verifier, from_sequence=7)
    assert after.valid and after.latest_checkpoint is not None
    assert after.latest_checkpoint.matches_ledger is None
    assert after.verification_scope == "partial" and not after.certified
    assert after.unanchored_tail is not None and after.unanchored_tail.from_sequence == 7
    covering = env.ledger.verify(TENANT_A, env.verifier, from_sequence=3)
    assert covering.valid and covering.latest_checkpoint is not None
    assert covering.latest_checkpoint.matches_ledger is True
    assert covering.verification_scope == "range" and covering.certified
    for bad in ({"from_sequence": 0}, {"from_sequence": 5, "to_sequence": 4}):
        with pytest.raises(ValueError):
            env.ledger.verify(TENANT_A, env.verifier, **bad)


def test_verification_result_is_json_serializable(env: LedgerEnv) -> None:
    env.append(TENANT_A, 2)
    env.checkpoint(TENANT_A)
    doc = env.ledger.verify(TENANT_A, env.verifier).model_dump(mode="json")
    assert doc["verification_timestamp"].endswith("Z")
    assert doc["latest_checkpoint"]["sequence"] == 2


# ============================================================ review-fix regressions
# One block per Codex review finding (T-08 hardening). Helpers first.


def _worm_put_head(env: LedgerEnv, tenant: str) -> tuple[str, str]:
    """Simulate a checkpoint that wrote WORM and crashed before the mirror/audit."""
    head = env.store.head(tenant)
    message = checkpoint_signing_input(LEDGER_ID, tenant, head.last_sequence,
                                       head.last_record_hash)
    doc = SignedCheckpoint(
        tenant_id=tenant, sequence=head.last_sequence, record_hash=head.last_record_hash,
        signature=base64.b64encode(env.signer.sign(message)).decode(),
    )
    key = anchor_key(tenant, head.last_sequence)
    return key, env.anchors.put(key, canonicalize(doc.model_dump()), signing_key_id=KEY_ID)


def _anchor_versions(env: LedgerEnv, tenant: str) -> int:
    return sum(len(v) for k, v in env.anchors._objects.items() if k.startswith(f"{tenant}/"))


class _SnapshotEditingStore(InMemoryLedgerStore):
    """Store whose consistent snapshot is post-processed (simulated DB tampering)."""

    def __init__(self, edit: Callable[[LedgerSnapshot], LedgerSnapshot]) -> None:
        super().__init__()
        self.edit = edit
        self.snapshots = 0

    def snapshot(self, tenant_id: str, from_sequence: int = 1,
                 to_sequence: int | None = None) -> LedgerSnapshot:
        self.snapshots += 1
        return self.edit(super().snapshot(tenant_id, from_sequence, to_sequence))


def _edited_env(env: LedgerEnv, edit: Callable[[LedgerSnapshot], LedgerSnapshot]) -> LedgerEnv:
    store = _SnapshotEditingStore(lambda s: s)
    store.bootstrap_partition(TENANT_A)
    anchors = InMemoryAnchorStore()
    out = LedgerEnv(store, anchors, AuditLedger(store, anchors, clock=_clock()),
                    env.signer, env.verifier)
    out.append(TENANT_A, 5)
    out.checkpoint(TENANT_A)  # anchor @5, audit record @6
    out.append(TENANT_A, 3)   # head @9
    store.edit = edit
    return out


# ---------------------------------------------------- High #1: WORM-authoritative anchors


def test_worm_store_latest_lists_greatest_key_newest_version() -> None:
    worm = InMemoryAnchorStore()
    assert worm.latest("t/checkpoints/") is None
    worm.put(anchor_key("t", 2), b"two", signing_key_id="k")
    first = worm.put(anchor_key("t", 10), b"ten-v1", signing_key_id="k")
    second = worm.put(anchor_key("t", 10), b"ten-v2", signing_key_id="k2")
    worm.put(anchor_key("u", 99), b"other-tenant", signing_key_id="k")
    latest = worm.latest("t/checkpoints/")
    assert latest is not None and first != second
    assert (latest.key, latest.version_id, latest.body, latest.signing_key_id) == (
        anchor_key("t", 10), second, b"ten-v2", "k2"
    )
    assert worm.get(anchor_key("t", 10), first) == b"ten-v1"


def test_verify_flags_worm_anchor_with_missing_mirror(env: LedgerEnv) -> None:
    env.append(TENANT_A, 4)
    _, version = _worm_put_head(env, TENANT_A)
    assert env.store.latest_checkpoint(TENANT_A) is None
    anchor = env.ledger.latest_anchor(TENANT_A)
    assert anchor is not None and anchor.anchor_version_id == version  # WORM, not mirror
    result = env.ledger.verify(TENANT_A, env.verifier)
    assert not result.valid
    assert (result.break_at_sequence, result.break_reason) == (4, "checkpoint_mismatch")
    assert result.actual_hash is None
    assert result.latest_checkpoint is not None
    assert result.latest_checkpoint.signature_valid and result.latest_checkpoint.matches_ledger


def test_verify_flags_stale_mirror_behind_worm(env: LedgerEnv) -> None:
    env.append(TENANT_A, 3)
    old = env.checkpoint(TENANT_A)            # mirror + WORM @3, audit @4
    env.append(TENANT_A, 2)                   # head @6
    _worm_put_head(env, TENANT_A)             # WORM @6, mirror still @3
    result = env.ledger.verify(TENANT_A, env.verifier)
    assert (result.break_at_sequence, result.break_reason) == (6, "checkpoint_mismatch")
    assert result.actual_hash == old.record_hash
    assert result.latest_checkpoint is not None and result.latest_checkpoint.sequence == 6
    # The stale mirror never lets the older prefix stand in for the latest anchor.
    assert result.unanchored_tail is None


@pytest.mark.parametrize("field", ["anchor_version_id", "record_hash", "signing_key_id"])
def test_verify_flags_mirror_row_disagreeing_with_worm(env: LedgerEnv, field: str) -> None:
    records = env.append(TENANT_A, 3)
    env.checkpoint(TENANT_A)
    rows = env.store._checkpoints[TENANT_A]
    forged = {"anchor_version_id": "forged", "record_hash": records[0].record_hash,
              "signing_key_id": "other-key"}[field]
    rows[-1] = rows[-1].model_copy(update={field: forged})
    result = env.ledger.verify(TENANT_A, env.verifier)
    assert (result.valid, result.break_reason) == (False, "checkpoint_mismatch")


def test_unparseable_worm_object_is_unverifiable(env: LedgerEnv) -> None:
    env.append(TENANT_A, 2)
    env.anchors.put(anchor_key(TENANT_A, 2), b"not json", signing_key_id=KEY_ID)
    result = env.ledger.verify(TENANT_A, env.verifier)
    assert result.break_reason == "checkpoint_signature_invalid"
    assert result.latest_checkpoint is not None and result.latest_checkpoint.sequence == 2


def test_worm_anchor_beyond_db_head_detects_truncation(env: LedgerEnv) -> None:
    env.append(TENANT_A, 4)
    _worm_put_head(env, TENANT_A)
    # A rolled-back DB (records, head and mirror gone) cannot hide the WORM anchor.
    store = InMemoryLedgerStore()
    store.bootstrap_partition(TENANT_A)
    result = AuditLedger(store, env.anchors, clock=_clock()).verify(TENANT_A, env.verifier)
    assert (result.valid, result.break_reason, result.break_at_sequence) == (
        False, "checkpoint_mismatch", 4
    )


# ---------------------------------------------------- High #2: strict range verification


def test_verify_reads_one_consistent_snapshot(env: LedgerEnv) -> None:
    edited = _edited_env(env, lambda s: s)
    store = cast(_SnapshotEditingStore, edited.store)
    before = store.snapshots
    edited.ledger.verify(TENANT_A, edited.verifier, from_sequence=3, to_sequence=7)
    assert store.snapshots == before + 1


@pytest.mark.parametrize("bounds", [
    {"from_sequence": 10}, {"from_sequence": 2, "to_sequence": 10},
    {"from_sequence": 0}, {"from_sequence": 5, "to_sequence": 4},
])
def test_verify_rejects_empty_or_out_of_head_ranges(
    env: LedgerEnv, bounds: dict[str, int]
) -> None:
    env.append(TENANT_A, 9)
    with pytest.raises(LedgerRangeError) as exc:
        env.ledger.verify(TENANT_A, env.verifier, **bounds)
    assert exc.value.code == "VALIDATION_ERROR" and exc.value.http_status == 400


def test_verify_empty_partition(env: LedgerEnv) -> None:
    full = env.ledger.verify(TENANT_A, env.verifier)
    assert full.valid and full.verification_scope == "full" and full.verified_entries == 0
    with pytest.raises(LedgerRangeError):
        env.ledger.verify(TENANT_A, env.verifier, from_sequence=1, to_sequence=1)


def test_verify_detects_missing_trailing_records_in_range(env: LedgerEnv) -> None:
    edited = _edited_env(env, lambda s: dataclasses.replace(s, records=s.records[:-1]))
    result = edited.ledger.verify(TENANT_A, edited.verifier, from_sequence=2, to_sequence=4)
    assert (result.valid, result.break_reason, result.break_at_sequence) == (
        False, "sequence_gap", 4
    )
    full = edited.ledger.verify(TENANT_A, edited.verifier)  # tail record 9 deleted
    assert (full.break_reason, full.break_at_sequence) == ("sequence_gap", 9)


def test_verify_detects_head_row_disagreement(env: LedgerEnv) -> None:
    def stale_head(s: LedgerSnapshot) -> LedgerSnapshot:
        return dataclasses.replace(s, head=LedgerHead(TENANT_A, s.head.last_sequence, "c" * 64))

    result = _edited_env(env, stale_head).ledger.verify(TENANT_A, env.verifier)
    assert (result.break_reason, result.break_at_sequence) == ("record_hash_mismatch", 9)
    assert result.expected_hash == "c" * 64


def test_verify_detects_records_beyond_head(env: LedgerEnv) -> None:
    def behind(s: LedgerSnapshot) -> LedgerSnapshot:
        prev = s.records[-2]
        return dataclasses.replace(s, head=LedgerHead(TENANT_A, prev.sequence, prev.record_hash))

    result = _edited_env(env, behind).ledger.verify(TENANT_A, env.verifier)
    assert (result.break_reason, result.break_at_sequence) == ("sequence_gap", 9)


def test_verify_requires_predecessor(env: LedgerEnv) -> None:
    edited = _edited_env(env, lambda s: dataclasses.replace(s, predecessor=None))
    result = edited.ledger.verify(TENANT_A, edited.verifier, from_sequence=3)
    assert (result.valid, result.break_reason, result.break_at_sequence) == (
        False, "sequence_gap", 2
    )


def test_predecessor_backed_by_anchor_certifies_range(env: LedgerEnv) -> None:
    env.append(TENANT_A, 5)
    env.checkpoint(TENANT_A)  # anchor @5
    env.append(TENANT_A, 3)
    result = env.ledger.verify(TENANT_A, env.verifier, from_sequence=6)
    assert result.valid and result.verification_scope == "range" and result.certified
    assert result.latest_checkpoint is not None and result.latest_checkpoint.matches_ledger


def _relinked(records: list[AuditRecord], prev: str) -> list[AuditRecord]:
    out: list[AuditRecord] = []
    for r in records:
        r = r.model_copy(update={"prev_hash": prev})
        r = r.model_copy(update={"record_hash": r.expected_record_hash()})
        out.append(r)
        prev = r.record_hash
    return out


def test_forged_predecessor_never_certifies(env: LedgerEnv) -> None:
    forged_hash = "a" * 64

    def forge(s: LedgerSnapshot) -> LedgerSnapshot:
        if s.predecessor is None:
            return s
        pred = s.predecessor.model_copy(update={"record_hash": forged_hash})
        return dataclasses.replace(s, predecessor=pred,
                                   records=_relinked(s.records, forged_hash))

    edited = _edited_env(env, forge)
    # Anchor @5 is the predecessor of from_sequence=6: the forgery is caught.
    at_anchor = edited.ledger.verify(TENANT_A, edited.verifier, from_sequence=6, to_sequence=8)
    assert (at_anchor.valid, at_anchor.break_reason) == (False, "checkpoint_mismatch")
    # Predecessor @6 is behind no anchor: links check out, but it is only "partial".
    past = edited.ledger.verify(TENANT_A, edited.verifier, from_sequence=7, to_sequence=8)
    assert past.valid and past.verification_scope == "partial" and not past.certified


def test_anchor_outside_range_is_partial_not_full(env: LedgerEnv) -> None:
    env.append(TENANT_A, 5)
    env.checkpoint(TENANT_A)
    head_only = env.ledger.verify(TENANT_A, env.verifier, from_sequence=1, to_sequence=3)
    assert head_only.valid and head_only.verification_scope == "partial"
    assert head_only.latest_checkpoint is not None
    assert head_only.latest_checkpoint.matches_ledger is None
    full = env.ledger.verify(TENANT_A, env.verifier)
    assert full.valid and full.verification_scope == "full" and full.certified


# ---------------------------------------------------- High #3: strict LOGO folds


@pytest.mark.parametrize("folds", [
    [],                                                              # empty
    DEV_LOGO_FOLDS[:2],                                              # incomplete
    [*DEV_LOGO_FOLDS[:2], DEV_LOGO_FOLDS[0]],                        # duplicate test well
    [(["SYNWELL03"], ["SYNWELL01", "SYNWELL02"]),
     (["SYNWELL01", "SYNWELL02"], ["SYNWELL03"]),
     (["SYNWELL01", "SYNWELL03"], ["SYNWELL02"])],                   # two wells as test
    [(["SYNWELL02"], ["SYNWELL01"]), *DEV_LOGO_FOLDS[1:]],           # train missing a well
    [(["SYNWELL02", "SYNWELL03", "SYNWELL99"], ["SYNWELL01"]),
     *DEV_LOGO_FOLDS[1:]],                                           # unknown train well
    [(["SYNWELL02", "SYNWELL02", "SYNWELL03"], ["SYNWELL01"]),
     *DEV_LOGO_FOLDS[1:]],                                           # duplicated train key
    [(["SYNWELL02", "SYNWELL03"], ["SYNWELL01"])] * 3,               # same group thrice
    [(["SYNWELL01", "SYNWELL02"], ["SYNWELL99"]), *DEV_LOGO_FOLDS],  # foreign test group
])
def test_non_logo_folds_fail_certification(
    dev: list[LoadedWell], holdout: LoadedWell, folds: list[tuple[list[str], list[str]]]
) -> None:
    result = _gate(dev, holdout, stage="evaluation", folds=folds)
    b = result.checks.blind_well_integrity
    assert b.status == "failed" and "NON_LOGO_FOLDS" in b.failure_codes
    assert "FOLD_WELL_OVERLAP" not in b.failure_codes
    assert result.data_grade == "D"
    with pytest.raises(DataGradeBlockedError):
        certification_gate(result)


def test_exact_logo_folds_in_any_order_pass(
    dev: list[LoadedWell], holdout: LoadedWell
) -> None:
    folds = [(list(reversed(train)), test) for train, test in reversed(DEV_LOGO_FOLDS)]
    result = _gate(dev, holdout, stage="evaluation", folds=folds)
    b = result.checks.blind_well_integrity
    assert (b.status, b.failure_codes, b.fold_well_overlap) == ("passed", [], False)
    assert certification_gate(result) is result


def test_evaluation_never_synthesizes_folds(dev: list[LoadedWell], holdout: LoadedWell) -> None:
    evaluated = _gate(dev, holdout, stage="evaluation")
    b = evaluated.checks.blind_well_integrity
    assert b.failure_codes == ["NON_LOGO_FOLDS"] and b.fold_well_overlap is None
    with pytest.raises(DataGradeBlockedError):
        certification_gate(evaluated)
    preflight = _gate(dev, holdout, stage="preflight")  # theoretical LOGO folds allowed
    assert preflight.checks.blind_well_integrity.status == "passed"
    with pytest.raises(TypeError):
        run_red_team_gate(  # type: ignore[call-arg]
            experiment_id=EXPERIMENT_ID, protocol="B", development_wells=dev,
            holdout_well=holdout,
        )


# ---------------------------------------------------- High #4: hard Grade-D block


@pytest.mark.parametrize(("grade", "passed", "codes"), [
    ("D", True, []), ("D", False, []), ("C", False, []), ("D", True, ["UNKNOWN_CODE"]),
])
def test_enforce_gate_blocks_grade_d_without_blocking_codes(
    clean_result: RedTeamGateResult, grade: str, passed: bool, codes: list[str]
) -> None:
    for stage in ("preflight", "evaluation"):
        forged = RedTeamGateResult.model_construct(**{
            **dict(clean_result), "stage": stage, "data_grade": grade, "passed": passed,
            "blocking_codes": codes,
        })
        gate = enforce_gate if stage == "preflight" else certification_gate
        with pytest.raises(DataGradeBlockedError) as exc:
            gate(forged)
        assert exc.value.code == "DATA_GRADE_BLOCKED"


# ---------------------------------------------------- Medium #1: large-float round trip


def test_large_finite_floats_round_trip_through_ledger(env: LedgerEnv) -> None:
    payload = {"big": 1e20, "bigger": 1e21, "max": 1.7976931348623157e308,
               "safe": 2**53 - 1, "nested": [1e20, {"x": -3e20}]}
    rec = env.ledger.append(
        tenant_id=TENANT_A, event_id=uuid.uuid4(), actor_id="u", action="well.create",
        resource_type="well", resource_id=uuid.uuid4(), payload=payload,
    )
    assert canonicalize(payload) == canonicalize(rec.payload_json)
    assert isinstance(rec.payload_json["big"], float) and rec.payload_json["safe"] == 2**53 - 1
    assert compute_payload_hash(rec.payload_json) == rec.payload_hash
    assert env.ledger.verify(TENANT_A, env.verifier).valid
    env.checkpoint(TENANT_A)  # re-canonicalizes every payload
    assert env.ledger.verify(TENANT_A, env.verifier).valid
    assert load_canonical_payload(b'{"x":100000000000000000000}') == {"x": 1e20}
    with pytest.raises(CanonicalizationError):  # non-canonical input never round-trips
        load_canonical_payload(b'{"x": 1}')
    with pytest.raises(CanonicalizationError):  # unsafe ints are still never hashed
        env.append(TENANT_A, 1, bad=2**53 + 1)


# ---------------------------------------------------- Medium #2: payload isolation


def test_in_memory_store_isolates_stored_records(env: LedgerEnv) -> None:
    payload: dict[str, Any] = {"rows": 1, "tags": ["a"], "meta": {"k": "v"}}
    event = uuid.uuid4()
    kwargs: dict[str, Any] = {
        "tenant_id": TENANT_A, "event_id": event, "actor_id": "u",
        "action": "well.create", "resource_type": "well", "resource_id": uuid.uuid4(),
    }
    rec = env.ledger.append(**kwargs, payload=payload)
    payload["tags"].append("caller-mutation")                     # caller's input
    rec.payload_json["meta"]["k"] = "returned-mutation"           # returned record
    env.store.read(TENANT_A)[0].payload_json["rows"] = 999        # read result
    env.store.snapshot(TENANT_A).records[0].payload_json["x"] = 1  # snapshot result
    retry = env.ledger.append(**kwargs, payload=payload)          # idempotent retry
    retry.payload_json["tags"].clear()
    found = env.store.find_event(TENANT_A, event)
    assert found is not None
    found.payload_json["rows"] = -1
    stored = env.store.read(TENANT_A)[0]
    assert stored.payload_json == {"rows": 1, "tags": ["a"], "meta": {"k": "v"}}
    assert env.ledger.verify(TENANT_A, env.verifier).valid

    # A record built by the caller is copied on the way in, too.
    built: list[AuditRecord] = []
    template = env.store.read(TENANT_A)[0]  # read outside the (non-reentrant) head lock

    def build(head: LedgerHead) -> AuditRecord:
        rec = template.model_copy(update={
            "event_id": built_event, "sequence": head.last_sequence + 1,
            "prev_hash": head.last_record_hash,
        })
        rec = rec.model_copy(update={"record_hash": rec.expected_record_hash()})
        built.append(rec)
        return rec

    built_event = uuid.uuid4()
    env.store.append(TENANT_A, built_event, build)
    built[0].payload_json["rows"] = 12345
    assert env.store.read(TENANT_A)[-1].payload_json["rows"] == 1


# ---------------------------------------------------- Medium #3: atomic checkpoints


@pytest.mark.parametrize("mismatch", ["unknown_key_id", "wrong_public_key"])
def test_checkpoint_self_checks_signature_before_worm(env: LedgerEnv, mismatch: str) -> None:
    env.append(TENANT_A, 3)
    key_id = "rotated-key" if mismatch == "unknown_key_id" else KEY_ID
    signer = Ed25519CheckpointSigner(Ed25519PrivateKey.generate(), key_id)
    with pytest.raises(CheckpointError) as exc:
        env.ledger.checkpoint(TENANT_A, signer, env.verifier, actor_id="svc",
                              event_id=uuid.uuid4())
    assert exc.value.details == [{"field": "signing_key_id",
                                  "issue": "signature self-check failed"}]
    assert env.anchors.latest(f"{TENANT_A}/checkpoints/") is None
    assert env.store.latest_checkpoint(TENANT_A) is None
    assert env.store.head(TENANT_A).last_sequence == 3


def test_checkpoint_retry_repairs_missing_mirror_and_audit(env: LedgerEnv) -> None:
    env.append(TENANT_A, 4)
    key, version = _worm_put_head(env, TENANT_A)  # crashed after the WORM write
    row = env.checkpoint(TENANT_A)
    assert (row.sequence, row.anchor_minio_key, row.anchor_version_id) == (4, key, version)
    assert _anchor_versions(env, TENANT_A) == 1  # no second WORM object
    assert env.store.latest_checkpoint(TENANT_A) == row
    audit = env.store.read(TENANT_A)[-1]
    assert (audit.sequence, audit.action) == (5, "ledger.checkpoint")
    assert audit.payload_json["anchor_version_id"] == version
    assert env.ledger.verify(TENANT_A, env.verifier).valid


def test_checkpoint_retry_repairs_missing_audit_record(env: LedgerEnv) -> None:
    records = env.append(TENANT_A, 4)
    key, version = _worm_put_head(env, TENANT_A)
    mirror = LedgerCheckpoint(
        tenant_id=TENANT_A, sequence=4, record_hash=records[-1].record_hash,
        anchor_minio_key=key, anchor_version_id=version, signing_key_id=KEY_ID,
        created_at=EVALUATED_AT,
    )
    env.store.save_checkpoint(mirror)  # crashed after the mirror, before the audit record
    assert env.checkpoint(TENANT_A) == mirror
    assert _anchor_versions(env, TENANT_A) == 1
    assert env.store.read(TENANT_A)[-1].action == "ledger.checkpoint"
    assert env.ledger.verify(TENANT_A, env.verifier).valid


def test_checkpoint_repair_refuses_conflicting_newer_mirror(env: LedgerEnv) -> None:
    records = env.append(TENANT_A, 4)
    _worm_put_head(env, TENANT_A)
    env.store.save_checkpoint(LedgerCheckpoint(
        tenant_id=TENANT_A, sequence=4, record_hash=records[-1].record_hash,
        anchor_minio_key=anchor_key(TENANT_A, 4), anchor_version_id="forged",
        signing_key_id=KEY_ID, created_at=EVALUATED_AT,
    ))
    with pytest.raises(CheckpointError):
        env.checkpoint(TENANT_A)
    assert env.store.head(TENANT_A).last_sequence == 4


def test_checkpoint_retry_with_same_event_is_idempotent(env: LedgerEnv) -> None:
    env.append(TENANT_A, 3)
    event = uuid.uuid4()
    first = env.ledger.checkpoint(TENANT_A, env.signer, env.verifier, actor_id="svc",
                                  event_id=event)
    head = env.store.head(TENANT_A)
    again = env.ledger.checkpoint(TENANT_A, env.signer, env.verifier, actor_id="svc",
                                  event_id=event)
    assert again == first
    assert env.store.head(TENANT_A) == head
    assert _anchor_versions(env, TENANT_A) == 1
    other = env.append(TENANT_A, 1)[0]
    with pytest.raises(LedgerError):  # event id of a non-checkpoint action
        env.ledger.checkpoint(TENANT_A, env.signer, env.verifier, actor_id="svc",
                              event_id=other.event_id)


def test_checkpoint_event_without_mirror_row_is_refused(env: LedgerEnv) -> None:
    rec = env.ledger.append(
        tenant_id=TENANT_A, event_id=uuid.uuid4(), actor_id="svc",
        action="ledger.checkpoint", resource_type="ledger",
        resource_id=ledger_resource_id(TENANT_A), payload={"sequence": 7},
    )
    with pytest.raises(CheckpointError):
        env.ledger.checkpoint(TENANT_A, env.signer, env.verifier, actor_id="svc",
                              event_id=rec.event_id)


def test_checkpoint_refuses_mirror_conflicting_with_worm(env: LedgerEnv) -> None:
    env.append(TENANT_A, 3)
    env.checkpoint(TENANT_A)
    rows = env.store._checkpoints[TENANT_A]
    rows[-1] = rows[-1].model_copy(update={"anchor_version_id": "forged"})
    env.append(TENANT_A, 1)
    with pytest.raises(CheckpointError):
        env.checkpoint(TENANT_A)
    assert _anchor_versions(env, TENANT_A) == 1


# ---------------------------------------------------- Medium #4: stored tenant_id


def test_mutated_tenant_label_fails_verification(env: LedgerEnv) -> None:
    records = env.append(TENANT_A, 4)
    relabeled = [*records]
    relabeled[2] = records[2].model_copy(update={"tenant_id": TENANT_B})  # hash untouched
    result = verify_chain(TENANT_A, relabeled)
    assert (result.valid, result.break_reason, result.break_at_sequence) == (
        False, "record_hash_mismatch", 3
    )
    # Re-hashing over the forged label still fails: the label must equal the partition.
    rehashed = relabeled[2].model_copy(
        update={"record_hash": relabeled[2].expected_record_hash()}
    )
    assert verify_chain(TENANT_A, [*records[:2], rehashed, *records[3:]]).break_at_sequence == 3

    def relabel(s: LedgerSnapshot) -> LedgerSnapshot:
        if s.predecessor is None:
            return s
        return dataclasses.replace(
            s, predecessor=s.predecessor.model_copy(update={"tenant_id": TENANT_B})
        )

    edited = _edited_env(env, relabel)
    pred = edited.ledger.verify(TENANT_A, edited.verifier, from_sequence=8)
    assert (pred.valid, pred.break_reason, pred.break_at_sequence) == (
        False, "record_hash_mismatch", 7
    )


# ---------------------------------------------------- Medium #5: NFKC before leakage regex


def _fullwidth(text: str) -> str:
    return "".join(chr(ord(c) + 0xFEE0) for c in text)


FULLWIDTH_LEAKS = [
    "GR." + _fullwidth("toc"),
    "GR:" + _fullwidth("s1"),
    _fullwidth("TOC"),
    "RHOB.p" + _fullwidth("a") + "ssey",
]


@pytest.mark.parametrize("name", FULLWIDTH_LEAKS)
def test_compatibility_characters_cannot_smuggle_leakage(
    dev: list[LoadedWell], holdout: LoadedWell, name: str
) -> None:
    assert classify_column(name)[1] == "LEAKAGE_DETECTED"
    with pytest.raises(LeakageDetectedError):
        enforce_predictor_matrix(["GR", name])
    result = _gate(dev, holdout, predictor_columns=["NPHI", name])
    assert result.blocking_codes[0] == "LEAKAGE_DETECTED"
    uploaded = dataclasses.replace(dev[0], validation=dev[0].validation.model_copy(
        update={"blocked_columns": [name]}
    ))
    v = evaluate_leakage_firewall([uploaded]).violations[0]
    assert (v.code, v.source) == ("LEAKAGE_DETECTED", "uploaded_curve")


def test_fullwidth_toc_suffix_was_the_bypass() -> None:
    name = FULLWIDTH_LEAKS[0]
    assert unicodedata.normalize("NFKC", name) == "GR.toc"
    assert normalize_mnemonic(name) == "GR"  # unit-suffix stripping drops the token


# ---------------------------------------------------- Medium #6: dev-only feature set


def test_default_features_ignore_holdout_coverage(
    dev: list[LoadedWell], holdout: LoadedWell
) -> None:
    no_cali = dataclasses.replace(holdout, frame=holdout.frame.drop(columns=["CALI"]))
    result = _gate(dev, no_cali)
    fw = result.checks.leakage_firewall
    assert fw.predictor_columns_used == PREDICTORS  # CALI kept for development
    drift = result.checks.covariate_drift
    assert drift.holdout_missing_features == ["CALI"]
    cali = next(f for f in drift.drift_flags if f.feature == "CALI")
    assert (cali.n_test, cali.drift_severity, cali.effect_size) == (0, "none", None)
    assert "effect_size" not in cali.model_dump(mode="json")
    assert _gate(dev, holdout).checks.covariate_drift.holdout_missing_features == []


# ---------------------------------------------------- Medium #7: constant / singleton drift


def test_singleton_with_significant_ks_is_not_forced_to_none() -> None:
    flag = detect_drift(np.linspace(0.0, 1.0, 200), [5.0], feature="X")
    assert flag.n_test == 1 and flag.p_value < 0.05
    assert flag.drift_severity == "high" and flag.effect_size is not None


def test_distinct_constant_columns_drift_high() -> None:
    flag = detect_drift([40.1] * 30, [55.0] * 30, feature="X")
    assert flag.p_value < 0.05 and flag.effect_size is None
    assert flag.drift_severity == "high"
    single = detect_drift([40.1], [55.0], feature="X")  # not significant with n=1
    assert single.effect_size is None and single.drift_severity == "none"


def test_constant_columns_ignore_float_noise() -> None:
    noisy = np.full(1000, 40.1)
    assert float(np.var(noisy)) > 0.0  # the artifact being guarded against
    for test in ([40.1] * 30, [40.10000000000001] * 30):
        flag = detect_drift(noisy, test, feature="X")
        assert (flag.effect_size, flag.drift_severity) == (0.0, "none")
    # A constant reference against a spread test sample uses exactly zero variance.
    spread_values = np.linspace(40.0, 41.0, 50)
    spread = detect_drift(noisy, spread_values, feature="X")
    mean_test = float(np.mean(spread_values))
    expected = abs(40.1 - mean_test) / math.sqrt(float(np.var(spread_values)) / 2)
    assert spread.effect_size == pytest.approx(expected)


# ---------------------------------------------------- Medium #8: SPEC 4.1 serialization


def _find_nulls(doc: Any, keys: set[str], path: str = "") -> list[str]:
    found: list[str] = []
    if isinstance(doc, dict):
        for k, v in doc.items():
            if k in keys and v is None:
                found.append(f"{path}/{k}")
            found += _find_nulls(v, keys, f"{path}/{k}")
    elif isinstance(doc, list):
        for i, v in enumerate(doc):
            found += _find_nulls(v, keys, f"{path}/{i}")
    return found


SPEC_NON_NULLABLE = {"effect_size", "test_distribution", "bit_size_in", "source_unit",
                     "conversion", "fold_well_overlap"}


def test_spec_41_optional_fields_are_omitted_not_null(
    dev: list[LoadedWell], holdout: LoadedWell
) -> None:
    alias = load_las(PACK / "SYN_WELL_01.las", well_id="SYN-WELL-01-REDRILL")
    blank = dataclasses.replace(holdout, frame=holdout.frame.assign(NPHI=np.nan))
    other_bit = dataclasses.replace(dev[2], washout=dev[2].washout.model_copy(
        update={"bit_size_in": 12.25}))
    results = [
        _gate([dev[0], dev[1], other_bit], blank),  # effect_size None, mixed bit sizes
        _gate(dev, None),                            # no test_distribution
        _gate([*dev, holdout], alias),               # fold_well_overlap None (alias)
        _gate(dev, holdout, stage="evaluation"),     # folds not verified
    ]
    for result in results:
        for doc in (result.model_dump(mode="json"), json.loads(result.model_dump_json())):
            assert _find_nulls(doc, SPEC_NON_NULLABLE) == []
        assert RedTeamGateResult.model_validate_json(result.model_dump_json()) == result
    assert "bit_size_in" not in results[0].model_dump()["checks"]["washout_analysis"]
    assert "test_distribution" not in results[1].model_dump()["checks"]["covariate_drift"]
    for result in results[2:]:
        assert "fold_well_overlap" not in (
            result.model_dump()["checks"]["blind_well_integrity"]
        )
    provenance = CurveProvenance(source_name="GR", canonical_name="GR")
    assert provenance.model_dump() == {"source_name": "GR", "canonical_name": "GR"}


def test_fold_well_overlap_is_const_false_when_emitted(
    clean_result: RedTeamGateResult, dev: list[LoadedWell], holdout: LoadedWell
) -> None:
    doc = clean_result.model_dump(mode="json")["checks"]["blind_well_integrity"]
    assert doc["fold_well_overlap"] is False
    protocol_a = _gate(dev, holdout, protocol="A").checks.blind_well_integrity
    assert protocol_a.model_dump()["fold_well_overlap"] is False
    b = clean_result.checks.blind_well_integrity.model_dump()
    with pytest.raises(ValidationError):  # const false: True is never representable
        BlindWellIntegrityCheck.model_validate({**b, "status": "failed", "passed": False,
                                                "fold_well_overlap": True})
    with pytest.raises(ValidationError):  # a passing check must carry verified folds
        BlindWellIntegrityCheck.model_validate({**b, "fold_well_overlap": None})


# ============================================================ T-09 Sprint 1 cross-module audit


FULLWIDTH_TOC_GR = "GR：ｔｏｃ"  # "GR：ｔｏｃ"


def _pack_text(name: str) -> str:
    return (PACK / f"{name}.las").read_text(encoding="utf-8")


def _load_text(text: str, **kwargs: Any) -> LoadedWell:
    return load_las(text.encode("utf-8"), **kwargs)


def _with_identity(name: str, *, uwi: str | None, well: str | None) -> LoadedWell:
    """A pack well whose ~Well section carries only the given UWI / WELL identifiers."""
    lines: list[str] = []
    for line in _pack_text(name).splitlines():
        stripped = line.strip()
        if stripped.startswith("UWI ."):
            if uwi is None:
                continue
            line = f" UWI .           {uwi} : UNIQUE WELL ID"
        elif stripped.startswith("WELL."):
            if well is None:
                continue
            line = f" WELL.           {well} : WELL"
        lines.append(line)
    return _load_text("\n".join(lines) + "\n")


# ---------------------------------------------------- Critical #1: UWI vs WELL aliasing


@pytest.mark.parametrize(("dev_ids", "holdout_ids"), [
    # Development file anchors on its UWI; the holdout omits UWI but shares the WELL name.
    ({"uwi": "42-001-00001", "well": "FRONTIER-1"}, {"uwi": None, "well": "Frontier 1"}),
    # Development file carries only WELL; the holdout anchors on a UWI + the same WELL.
    ({"uwi": None, "well": "FRONTIER-1"}, {"uwi": "42-001-00001", "well": "FRONTIER_1"}),
])
def test_uwi_only_vs_well_only_holdout_alias_is_rejected(
    dev: list[LoadedWell], holdout: LoadedWell,
    dev_ids: dict[str, str | None], holdout_ids: dict[str, str | None],
) -> None:
    aliased_dev = _with_identity("SYN_WELL_01", **dev_ids)
    redrill = _with_identity("SYN_WELL_01", **holdout_ids)
    # The trap: precedence-selected keys differ, so key equality alone misses the alias.
    assert aliased_dev.physical_well_key != redrill.physical_well_key
    assert aliased_dev.identity_tokens & redrill.identity_tokens == {"FRONTIER1"}

    developments = [aliased_dev, dev[1], dev[2], holdout]
    result = _gate(developments, redrill)
    b = result.checks.blind_well_integrity
    assert b.failure_codes == ["HOLDOUT_ALIASES_DEVELOPMENT_WELL"]
    assert b.status == "failed" and b.fold_well_overlap is None
    assert aliased_dev.physical_well_key not in b.train_wells
    assert b.n_development_wells == 3
    assert result.blocking_codes == ["UNPROCESSABLE_ENTITY", "DATA_GRADE_BLOCKED"]
    with pytest.raises(HoldoutAliasError) as exc:
        enforce_gate(result)
    assert exc.value.code == "UNPROCESSABLE_ENTITY" and exc.value.http_status == 422
    assert exc.value.details[0]["field"] == "holdout_well_id"

    # The aliased development well is excluded from the drift reference statistics.
    drift = result.checks.covariate_drift
    assert aliased_dev.physical_well_key not in drift.reference_distribution.split(",")
    unaliased = evaluate_covariate_drift([dev[1], dev[2], holdout], redrill, PREDICTORS)
    assert drift.drift_flags == unaliased.drift_flags
    expected_n = sum(len(w.frame) for w in (dev[1], dev[2], holdout))
    assert all(f.n_reference == expected_n for f in drift.drift_flags if f.feature == "GR")

    # Protocol A rejects the same alias.
    protocol_a = _gate(developments, redrill, protocol="A")
    assert protocol_a.blocking_codes[0] == "UNPROCESSABLE_ENTITY"
    with pytest.raises(HoldoutAliasError):
        enforce_gate(protocol_a)


def test_development_wells_sharing_well_name_collapse_to_one_group(
    dev: list[LoadedWell], holdout: LoadedWell
) -> None:
    uwi_file = _with_identity("SYN_WELL_01", uwi="42-001-00001", well="FRONTIER-1")
    name_file = _with_identity("SYN_WELL_01", uwi=None, well="FRONTIER 1")
    resolution = resolve_identities([uwi_file, name_file, dev[1]], holdout)
    assert resolution.development_groups == sorted(["4200100001", "SYNWELL02"])
    assert not resolution.holdout_aliased
    result = _gate([uwi_file, name_file, dev[1]], holdout)
    assert result.checks.blind_well_integrity.n_development_wells == 2
    assert result.blocking_codes[0] == "INSUFFICIENT_WELLS"
    # Training that grouped the alias under both keys separately splits one physical well.
    folds = [(["FRONTIER1", "SYNWELL02"], ["4200100001"]),
             (["4200100001", "SYNWELL02"], ["FRONTIER1"]),
             (["4200100001", "FRONTIER1"], ["SYNWELL02"])]
    b = _gate([uwi_file, name_file, dev[1], dev[2]], holdout, stage="evaluation",
              folds=folds).checks.blind_well_integrity
    assert "FOLD_WELL_OVERLAP" in b.failure_codes


def test_holdout_alias_in_fold_keys_is_overlap(
    dev: list[LoadedWell], holdout: LoadedWell
) -> None:
    aliased_dev = _with_identity("SYN_WELL_01", uwi="42-001-00001", well="FRONTIER-1")
    redrill = _with_identity("SYN_WELL_01", uwi=None, well="FRONTIER-1")
    resolution = resolve_identities([aliased_dev, *dev[1:], holdout], redrill)
    assert resolution.holdout_keys == {"4200100001", "FRONTIER1"}
    folds = [(["4200100001", "SYNWELL03", "SYNWELL04"], ["SYNWELL02"])]
    b = _gate([aliased_dev, *dev[1:], holdout], redrill, stage="evaluation",
              folds=folds).checks.blind_well_integrity
    assert "FOLD_WELL_OVERLAP" in b.failure_codes


# ---------------------------------------------------- High #1: certification folds


def test_protocol_a_certification_rejects_holdout_in_training_fold(
    dev: list[LoadedWell], holdout: LoadedWell
) -> None:
    folds = [(["SYNWELL01", "SYNWELL02", "SYNWELL04"], ["SYNWELL03"])]
    result = _gate(dev, holdout, protocol="A", stage="evaluation", folds=folds)
    b = result.checks.blind_well_integrity
    assert (b.status, b.passed, b.protocol) == ("not_applicable", None, "A")
    assert b.failure_codes == ["FOLD_WELL_OVERLAP"] and b.fold_well_overlap is None
    assert result.blocking_codes == ["UNPROCESSABLE_ENTITY"] and not result.passed
    with pytest.raises(FoldIsolationError) as exc:
        certification_gate(result)
    assert not isinstance(exc.value, HoldoutAliasError)
    assert (exc.value.code, exc.value.http_status) == ("UNPROCESSABLE_ENTITY", 422)
    assert exc.value.details == [
        {"field": "folds", "issue": "a supplied fold contains the reserved holdout well"}
    ]
    # Row-level folds over the development wells only still certify.
    clean = _gate(dev, holdout, protocol="A", stage="evaluation",
                  folds=[(DEV_KEYS, DEV_KEYS)])
    assert certification_gate(clean) is clean


def _blank(well: LoadedWell, *columns: str) -> LoadedWell:
    return dataclasses.replace(well, frame=well.frame.assign(**dict.fromkeys(columns, np.nan)))


@pytest.mark.parametrize("blanking", [
    {1: ("DT",), 2: ("DT",)},          # all-NaN sonic in the fold holding out SYNWELL01
    {1: ("DT",), 2: ("LOG10_RES",)},   # each log finite, but no paired LOG10_RES/DT row
    {1: ("NPHI",), 2: ("NPHI",)},      # all-NaN porosity input in the training fold
])
def test_certification_rejects_fold_that_cannot_fit_passey(
    dev: list[LoadedWell], holdout: LoadedWell, blanking: dict[int, tuple[str, ...]]
) -> None:
    wells = [_blank(w, *blanking[i]) if i in blanking else w for i, w in enumerate(dev)]
    result = _gate(wells, holdout, stage="evaluation", folds=DEV_LOGO_FOLDS)
    b = result.checks.blind_well_integrity
    # The group-name lists are perfect LOGO; only an actual fit exposes the defect.
    assert b.failure_codes == ["PASSEY_UNFITTABLE_FOLD"]
    assert b.unfittable_folds == ["SYNWELL01"]
    assert result.checks.physical_bounds.passed  # pooled columns still have values
    assert result.blocking_codes == ["UNPROCESSABLE_ENTITY", "DATA_GRADE_BLOCKED"]
    with pytest.raises(FoldIsolationError) as exc:
        certification_gate(result)
    assert exc.value.details == [{"field": "folds", "issue": "fold holding out 'SYNWELL01' "
                                                             "cannot fit the Passey transformer"}]
    # Without DELTA_LOG_R (no DT predictor) there is no Passey fit to validate.
    no_passey = _gate(wells, holdout, stage="evaluation", folds=DEV_LOGO_FOLDS,
                      predictor_columns=["GR", "RHOB", "LOG10_RES"])
    assert no_passey.checks.blind_well_integrity.unfittable_folds == []


def test_protocol_a_unfittable_fold_and_empty_training_side(
    dev: list[LoadedWell], holdout: LoadedWell
) -> None:
    result = _gate(dev, holdout, protocol="A", stage="evaluation",
                   folds=[([], ["SYNWELL01"])])
    b = result.checks.blind_well_integrity
    assert b.failure_codes == ["PASSEY_UNFITTABLE_FOLD"] and b.unfittable_folds == ["SYNWELL01"]
    with pytest.raises(FoldIsolationError):
        certification_gate(result)


# ---------------------------------------------------- High #2: unified NFKC screening


def test_fullwidth_las_curve_blocked_identically_at_ingest_and_preflight(
    dev: list[LoadedWell], holdout: LoadedWell
) -> None:
    text = _pack_text("SYN_WELL_02").replace(" GR.GAPI ", f" {FULLWIDTH_TOC_GR}.GAPI ", 1)
    smuggled = _load_text(text)
    stored = FULLWIDTH_TOC_GR.upper()
    assert smuggled.validation.blocked_columns == [stored]  # ingest
    assert is_leaky_mnemonic(stored)
    assert classify_column(stored)[1] == "LEAKAGE_DETECTED"
    result = _gate([dev[0], smuggled, dev[2]], holdout)  # preflight
    assert result.blocking_codes[0] == "LEAKAGE_DETECTED"
    # The gate re-screens every raw uploaded name, even if the loader's verdict is lost.
    laundered = dataclasses.replace(
        smuggled, error_codes=(),
        validation=smuggled.validation.model_copy(
            update={"blocked_columns": [], "is_valid": True, "errors": []}
        ),
    )
    fw = evaluate_leakage_firewall([dev[0], laundered, dev[2]])
    assert [(v.column, v.code, v.source, v.well_id) for v in fw.violations] == [
        (stored, "LEAKAGE_DETECTED", "uploaded_curve", laundered.well_id)
    ]
    assert fw.blocked_columns == [stored] and not fw.passed


def test_raw_curve_screen_exempts_target_and_flags_reserved(dev: list[LoadedWell]) -> None:
    well = dataclasses.replace(dev[0], source_curves=("DEPTH", "GR", "TOC", "UWI", "DLR"))
    fw = evaluate_leakage_firewall([well])
    assert [(v.column, v.code) for v in fw.violations] == [("UWI", "FORBIDDEN_PREDICTOR")]
    tagged = dataclasses.replace(dev[0], source_curves=("DELTA_LOG_R",))
    assert evaluate_leakage_firewall([tagged]).violations[0].code == "FORBIDDEN_PREDICTOR"


@pytest.mark.parametrize("name", [*FULLWIDTH_LEAKS, FULLWIDTH_TOC_GR, "GR", "RES_DEEP"])
def test_loader_and_gate_share_one_leakage_screen(name: str) -> None:
    assert is_leaky_mnemonic(name) == (classify_column(name)[1] == "LEAKAGE_DETECTED")


# ---------------------------------------------------- High #3: order-invariant drift


def test_drift_is_invariant_to_development_well_order(
    dev: list[LoadedWell], holdout: LoadedWell
) -> None:
    baseline = _gate(dev, holdout)
    for order in itertools.permutations(dev):
        result = _gate(list(order), holdout)
        assert result.checks.covariate_drift == baseline.checks.covariate_drift
        assert result.data_grade == baseline.data_grade
        assert result.checks.blind_well_integrity.train_wells == DEV_KEYS


def test_detect_drift_is_bit_identical_under_reordering() -> None:
    rng = np.random.default_rng(20261126)
    reference = np.concatenate([np.full(997, 1e8 + 0.1), rng.normal(1e8, 1e-3, 3)])
    near_constant = np.full(500, 40.1) + np.repeat([0.0, 1e-14], 250)
    test = rng.normal(1e8, 2e-3, 50)
    flags = {
        (detect_drift(rng.permutation(reference), test, feature="X").model_dump_json(),
         detect_drift(rng.permutation(near_constant), [40.2] * 10,
                      feature="Y").model_dump_json())
        for _ in range(25)
    }
    assert len(flags) == 1


# ---------------------------------------------------- High #4: serialized checkpoints


class _SlowSigner:
    """Widens the verify -> sign -> WORM put window so racing checkpoints overlap."""

    def __init__(self, inner: Ed25519CheckpointSigner) -> None:
        self._inner = inner
        self.key_id = inner.key_id

    def sign(self, message: bytes) -> bytes:
        time.sleep(0.05)
        return self._inner.sign(message)


def test_concurrent_checkpoints_are_serialized_per_partition(env: LedgerEnv) -> None:
    env.append(TENANT_A, 3)
    env.append(TENANT_B, 2)
    signer = _SlowSigner(env.signer)
    workers = 4
    barrier = threading.Barrier(workers + 1)
    rows: list[LedgerCheckpoint] = []
    errors: list[Exception] = []

    def run(tenant: str) -> None:
        barrier.wait()
        try:
            rows.append(env.ledger.checkpoint(tenant, signer, env.verifier,
                                              actor_id="svc-anchor", event_id=uuid.uuid4()))
        except Exception as exc:  # noqa: BLE001 - collected and asserted below
            errors.append(exc)

    threads = [threading.Thread(target=run, args=(TENANT_A,)) for _ in range(workers - 1)]
    threads.append(threading.Thread(target=run, args=(TENANT_B,)))
    for t in threads:
        t.start()
    barrier.wait()
    for t in threads:
        t.join(timeout=30)
    assert errors == []
    tenant_a = sorted(r.sequence for r in rows if r.tenant_id == TENANT_A)
    # Each queued caller anchors the head that includes the previous ledger.checkpoint.
    assert tenant_a == [3, 4, 5]
    # Exactly one WORM version per anchored sequence: no diverging writes.
    for key, versions in env.anchors._objects.items():
        assert len(versions) == 1, key
    assert _anchor_versions(env, TENANT_A) == 3 and _anchor_versions(env, TENANT_B) == 1
    for tenant in (TENANT_A, TENANT_B):
        result = env.ledger.verify(tenant, env.verifier)
        assert result.valid and result.break_reason is None


# ---------------------------------------------------- Medium #1: targets & label isolation


def test_targetless_wells_are_rejected_at_preflight(
    dev: list[LoadedWell], holdout: LoadedWell
) -> None:
    targetless_holdout = dataclasses.replace(
        holdout, frame=holdout.frame.drop(columns=["MEASURED_TOC"])
    )
    result = _gate(dev, targetless_holdout)
    assert result.checks.physical_bounds.wells_missing_target == [holdout.well_id]
    assert result.blocking_codes[0] == "VALIDATION_ERROR" and not result.passed
    with pytest.raises(AssuranceGateError) as exc:
        enforce_gate(result)
    assert exc.value.code == "VALIDATION_ERROR"
    assert exc.value.details == [{"field": "well_ids",
                                  "issue": f"well '{holdout.well_id}' has no MEASURED_TOC target"}]
    # A development well whose target is entirely null is rejected too.
    blank_dev = _blank(dev[1], "MEASURED_TOC")
    missing = _gate([dev[0], blank_dev, dev[2]], holdout).checks.physical_bounds
    assert missing.wells_missing_target == [dev[1].well_id]


def test_holdout_labels_do_not_alter_preflight_grading(
    dev: list[LoadedWell], holdout: LoadedWell, clean_result: RedTeamGateResult
) -> None:
    oob = {**holdout.validation.out_of_bounds_counts, "MEASURED_TOC": 7}
    poisoned = dataclasses.replace(
        _blank(holdout, "MEASURED_TOC"),
        validation=holdout.validation.model_copy(update={"out_of_bounds_counts": oob}),
    )
    preflight = _gate(dev, poisoned)
    assert preflight.checks == clean_result.checks
    assert (preflight.data_grade, preflight.passed) == (
        clean_result.data_grade, clean_result.passed
    )
    toc = preflight.checks.physical_bounds.column_stats["MEASURED_TOC"]
    assert toc.total_count == sum(len(w.frame) for w in dev)  # development labels only
    # At evaluation the holdout's labels are scored and must be usable.
    evaluated = _gate(dev, poisoned, stage="evaluation", folds=DEV_LOGO_FOLDS)
    assert evaluated.checks.physical_bounds.wells_missing_target == [holdout.well_id]
    assert not evaluated.checks.physical_bounds.column_stats["MEASURED_TOC"].passed
    assert evaluated.data_grade == "D"


# ---------------------------------------------------- Medium #2: null-depth OOB rows


def test_null_depth_out_of_bounds_row_cannot_force_grade_d(
    dev: list[LoadedWell], holdout: LoadedWell, clean_result: RedTeamGateResult
) -> None:
    lines = _pack_text("SYN_WELL_02").splitlines()
    row = lines.index("~ASCII") + 2  # an interior data row
    tokens = lines[row].split()
    tokens[0], tokens[1], tokens[5] = "-999.25", "9000.0", "-5.0"  # depth, GR, RES_DEEP
    lines[row] = "   ".join(tokens)
    well = _load_text("\n".join(lines) + "\n")
    assert well.validation.row_count == len(dev[1].frame) - 1
    assert well.validation.out_of_bounds_counts["GR"] == 0
    assert well.validation.out_of_bounds_counts["LOG10_RES"] == 0
    result = _gate([dev[0], well, dev[2]], holdout)
    assert result.checks.physical_bounds.passed
    assert result.data_grade == clean_result.data_grade != "D"


# ---------------------------------------------------- Medium #3: versioned provenance


def test_provenance_keeps_every_upload_version_order_invariant(dev: list[LoadedWell]) -> None:
    ild_text = _pack_text("SYN_WELL_01").replace(" RES_DEEP.OHMM ", " ILD.OHMM      ", 1)
    ild = _load_text(ild_text)
    assert ild.well_id == dev[0].well_id and ild.curve_version != dev[0].curve_version
    assert dev[0].curve_version == hashlib.sha256(
        (PACK / "SYN_WELL_01.las").read_bytes()
    ).hexdigest()
    first = evaluate_leakage_firewall([dev[0], ild, dev[1]])
    second = evaluate_leakage_firewall([ild, dev[1], dev[0]])
    assert list(first.curve_provenance.items()) == list(second.curve_provenance.items())
    assert list(first.curve_provenance) == sorted(first.curve_provenance)
    res = {k: v.source_name for k, v in first.curve_provenance.items()
           if k.startswith(f"{ild.well_id}@") and k.endswith("/LOG10_RES")}
    assert res == {
        provenance_key(dev[0], "LOG10_RES"): "RES_DEEP",
        provenance_key(ild, "LOG10_RES"): "ILD",
    }
    assert provenance_key(dev[0], "GR") == f"SYN_WELL_01@{dev[0].curve_version}/GR"
    unversioned = dataclasses.replace(dev[0], curve_version="")
    assert provenance_key(unversioned, "GR") == "SYN_WELL_01@unversioned/GR"
