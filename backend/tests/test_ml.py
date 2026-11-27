"""Tests for Dual-Protocol CV and MAPIE CV+ conformal inference (Sprint 2, T-10).

Runs end-to-end on the committed T-06 synthetic pack (SYN_WELL_01-03 development,
SYN_WELL_04 reserved holdout) and covers docs/SPEC.md Sections 5.1-5.4 plus the Sprint 1
assurance boundaries: leakage firewall before fitting, fold-isolated Passey/imputer fits,
zero well overlap in blind-well folds, certification of the executed folds, champion
selection, determinism and finite JSON serialization.
"""

from __future__ import annotations

import dataclasses
import json
import math
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import mapie  # type: ignore[import-untyped]
import numpy as np
import pandas as pd  # type: ignore[import-untyped]
import pytest
from lightgbm import LGBMRegressor
from pydantic import ValidationError
from sklearn.ensemble import (  # type: ignore[import-untyped]
    GradientBoostingRegressor,
    RandomForestRegressor,
)
from sklearn.model_selection import KFold  # type: ignore[import-untyped]
from sklearn.pipeline import Pipeline  # type: ignore[import-untyped]
from xgboost import XGBRegressor

from backend.app.assurance import (
    DataGradeBlockedError,
    FoldIsolationError,
    ForbiddenPredictorRequestError,
    InsufficientWellsError,
    LeakageDetectedError,
)
from backend.app.assurance.canonical_json import canonicalize
from backend.app.assurance.contracts import RedTeamGateResult
from backend.app.assurance.errors import AssuranceGateError
from backend.app.assurance.grading import preflight_gate
from backend.app.assurance.identity import resolve_identities
from backend.app.ml import (
    ALPHA,
    APPROVED_MAPIE_VERSION,
    COVERAGE_NOTE,
    MAPIE_VERSION,
    MAX_N_ESTIMATORS,
    MAX_SAFE_INTEGER,
    MODEL_TYPES,
    AllNanFeatureError,
    ConformalFitError,
    DependencyVersionError,
    DevelopmentSet,
    DualProtocolConfig,
    DualProtocolReport,
    DualProtocolRun,
    ExecutedFold,
    HoldoutSet,
    InsufficientDataError,
    MetricShapeError,
    MLConfigError,
    ModelCandidate,
    NonFiniteMetricError,
    PredictorFirewall,
    R2Metric,
    ScopeMetrics,
    bracket_prediction,
    build_development_set,
    build_estimator,
    build_holdout_set,
    build_pipeline,
    certify_folds,
    compute_conformal_metrics,
    compute_r2,
    fit_conformal_predictor,
    fitted_pipelines,
    get_model_seed,
    optimism_gap,
    plan_folds,
    predict_intervals,
    predict_intervals_audited,
    regression_errors,
    require_approved_mapie,
    require_holdout_isolated,
    resolve_hyperparameters,
    run_dual_protocol,
    run_protocol,
    select_champion,
    select_declared_predictors,
    verify_folds,
)
from backend.app.ml import conformal as ml_conformal
from backend.app.ml import pipeline as ml_pipeline
from backend.app.ml.contracts import ConformalSummary, ModelType, PredictionRow
from backend.app.petrophysics import LoadedWell, load_las

PACK = Path(__file__).resolve().parents[2] / "field_packs" / "synthetic_frontier"
PREDICTORS = ["GR", "RHOB", "NPHI", "DT", "LOG10_RES", "CALI"]
DEV_GROUPS = ["SYNWELL01", "SYNWELL02", "SYNWELL03"]
DEV_WELL_IDS = ["SYN_WELL_01", "SYN_WELL_02", "SYN_WELL_03"]
HOLDOUT_GROUP = "SYNWELL04"
EXPERIMENT_ID = uuid.UUID("0b9f6c1e-2d3a-4f5b-8c7d-9e0f1a2b3c4d")
EVALUATED_AT = datetime(2026, 11, 27, 12, 0, tzinfo=UTC)
FAST: dict[ModelType, dict[str, int | float | None]] = {
    m: {"n_estimators": 20} for m in MODEL_TYPES
}

FloatArray = np.ndarray[Any, np.dtype[np.float64]]


def _config(**kwargs: Any) -> DualProtocolConfig:
    params: dict[str, Any] = {
        "experiment_id": EXPERIMENT_ID, "random_seed": 42, "hyperparameters": FAST,
        "evaluated_at": EVALUATED_AT, "predictor_columns": PREDICTORS, **kwargs,
    }
    return DualProtocolConfig(**params)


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
def run(dev: list[LoadedWell], holdout: LoadedWell) -> DualProtocolRun:
    return run_dual_protocol(dev, holdout, config=_config())


@pytest.fixture(scope="module")
def report(run: DualProtocolRun) -> DualProtocolReport:
    return run.report


@pytest.fixture(scope="module")
def dev_set(run: DualProtocolRun) -> DevelopmentSet:
    assert run.development is not None
    return run.development


def _preflight(
    wells: list[LoadedWell], protocol: Any, holdout_well: LoadedWell | None = None,
    predictors: list[str] | None = None,
) -> RedTeamGateResult:
    return preflight_gate(
        experiment_id=EXPERIMENT_ID, protocol=protocol, development_wells=wells,
        holdout_well=holdout_well, predictor_columns=predictors or PREDICTORS,
        evaluated_at=EVALUATED_AT,
    )


@pytest.fixture(scope="module")
def preflight_b(dev: list[LoadedWell]) -> RedTeamGateResult:
    """Passed Protocol B preflight for runs **without** a holdout."""
    return _preflight(dev, "B")


@pytest.fixture()
def no_fit(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[str]]:
    """Spy that fails the test if any conformal fit is attempted."""
    calls: list[str] = []

    def _spy(*args: Any, **kwargs: Any) -> Any:
        calls.append("fit")
        raise AssertionError("no fit may happen before the gate blocks")

    monkeypatch.setattr(ml_pipeline, "fit_conformal_predictor", _spy)
    yield calls
    assert calls == []


# ============================================================ end-to-end


def test_end_to_end_report_structure(report: DualProtocolReport) -> None:
    assert report.experiment_id == EXPERIMENT_ID
    assert report.random_seed == 42
    assert report.predictor_columns == PREDICTORS
    assert report.derived_features == ["DELTA_LOG_R"]
    assert report.development_groups == DEV_GROUPS
    assert report.well_groups == {
        "SYNWELL01": ["SYN_WELL_01"], "SYNWELL02": ["SYN_WELL_02"],
        "SYNWELL03": ["SYN_WELL_03"],
    }
    assert (report.holdout_well_id, report.holdout_group) == ("SYN_WELL_04", HOLDOUT_GROUP)
    assert [c.model_type for c in report.candidates] == list(MODEL_TYPES)
    for c in report.candidates:
        a, b = c.protocol_a, c.protocol_b
        assert (a.protocol, a.evaluation_label, a.conformal.cv_strategy) == (
            "A", "within_well_interpolation", "KFold")
        assert (b.protocol, b.evaluation_label, b.conformal.cv_strategy) == (
            "B", "blind_well", "LeaveOneGroupOut")
        for r in (a, b):
            assert r.model_type == c.model_type
            assert r.conformal.alpha == ALPHA == 0.10
            assert r.conformal.nominal_coverage == 0.90
            assert r.conformal.method == "plus"
            assert r.conformal.mapie_version == mapie.__version__
            assert r.conformal.oof_interval_strategy == "nested_cv_plus"
            assert r.metrics.coverage_note == COVERAGE_NOTE
            assert r.hyperparameters["n_estimators"] == 20
            assert r.predictor_columns == PREDICTORS
            assert "WELL_ID" not in r.predictor_columns
            assert "DEPTH_M" not in r.predictor_columns


def test_assurance_certified_on_executed_folds(report: DualProtocolReport) -> None:
    for protocol in ("A", "B"):
        gate = report.assurance[protocol]
        assert gate.stage == "evaluation"
        assert gate.data_grade == "C"  # synthetic pack: low GR drift + moderate washout
        assert gate.passed is True and gate.blocking_codes == []
        assert gate.evaluated_at == EVALUATED_AT
        assert gate.checks.leakage_firewall.predictor_columns_used == PREDICTORS
    b = report.assurance["B"].checks.blind_well_integrity
    assert (b.status, b.passed, b.fold_well_overlap) == ("passed", True, False)
    assert b.train_wells == DEV_GROUPS and b.test_wells == [HOLDOUT_GROUP]
    a = report.assurance["A"].checks.blind_well_integrity
    assert a.status == "not_applicable" and a.passed is None


def test_predictions_monotone_finite_and_scoped(report: DualProtocolReport) -> None:
    for c in report.candidates:
        for r in (c.protocol_a, c.protocol_b):
            assert len(r.oof_predictions) == r.metrics.pooled_oof.n_samples
            assert {p.well_id for p in r.oof_predictions} == {
                "SYN_WELL_01", "SYN_WELL_02", "SYN_WELL_03"}
            assert {p.well_id for p in r.holdout_predictions} == {"SYN_WELL_04"}
            assert {p.group_key for p in r.holdout_predictions} == {HOLDOUT_GROUP}
            for p in (*r.oof_predictions, *r.holdout_predictions):
                values = (p.lower_90, p.prediction, p.upper_90, p.measured_toc, p.residual)
                assert all(math.isfinite(v) for v in values)
                assert p.lower_90 <= p.prediction <= p.upper_90
                assert p.residual == pytest.approx(p.measured_toc - p.prediction)


def _arrays(rows: list[PredictionRow]) -> tuple[FloatArray, FloatArray, FloatArray,
                                                FloatArray]:
    def col(name: str) -> FloatArray:
        return np.asarray([getattr(r, name) for r in rows], dtype=np.float64)
    return col("measured_toc"), col("lower_90"), col("prediction"), col("upper_90")


def _assert_scope(scope: ScopeMetrics, rows: list[PredictionRow]) -> None:
    y, lo, pred, hi = _arrays(rows)
    inside = (y >= lo) & (y <= hi)
    assert scope.n_samples == y.size
    assert scope.coverage_hit_count == int(inside.sum())
    assert scope.coverage_90 == pytest.approx(inside.mean())
    assert scope.mpiw_90 == pytest.approx(float(np.mean(hi - lo)))
    assert scope.rmse == pytest.approx(float(np.sqrt(np.mean((y - pred) ** 2))))
    assert scope.mae == pytest.approx(float(np.mean(np.abs(y - pred))))
    assert scope.r2.n_samples == y.size and scope.r2.value is not None


def test_coverage_and_mpiw_recomputed_from_predictions(report: DualProtocolReport) -> None:
    for c in report.candidates:
        for r in (c.protocol_a, c.protocol_b):
            m = r.metrics
            _assert_scope(m.pooled_oof, r.oof_predictions)
            assert m.pooled_oof.well_id is None and m.pooled_oof.n_wells == 3
            assert [s.well_id for s in m.per_well] == DEV_WELL_IDS
            assert [s.physical_well_key for s in m.per_well] == DEV_GROUPS
            assert m.pooled_oof.physical_well_key is None
            for scope in m.per_well:
                _assert_scope(scope, [p for p in r.oof_predictions
                                      if p.well_id == scope.well_id])
                _assert_scope(scope, [p for p in r.oof_predictions
                                      if p.group_key == scope.physical_well_key])
            assert sum(s.n_samples for s in m.per_well) == m.pooled_oof.n_samples
            assert sum(s.coverage_hit_count for s in m.per_well) == (
                m.pooled_oof.coverage_hit_count)
            assert m.holdout is not None
            assert (m.holdout.well_id, m.holdout.physical_well_key,
                    m.holdout.member_well_ids) == ("SYN_WELL_04", HOLDOUT_GROUP,
                                                   ["SYN_WELL_04"])
            _assert_scope(m.holdout, r.holdout_predictions)


def test_empirical_coverage_is_near_nominal(report: DualProtocolReport) -> None:
    for c in report.candidates:
        for r in (c.protocol_a, c.protocol_b):
            assert 0.80 <= r.metrics.pooled_oof.coverage_90 <= 1.0
            assert r.metrics.pooled_oof.mpiw_90 > 0.0


def test_per_fold_metrics(report: DualProtocolReport, dev_set: DevelopmentSet) -> None:
    for c in report.candidates:
        b_folds = c.protocol_b.per_fold_metrics
        assert [f.fold for f in b_folds] == [1, 2, 3]
        assert [f.test_well_id for f in b_folds] == DEV_WELL_IDS
        assert [f.test_groups for f in b_folds] == [[g] for g in DEV_GROUPS]
        assert [f.model_seed for f in b_folds] == [1042, 2042, 3042]
        a_folds = c.protocol_a.per_fold_metrics
        assert [f.fold for f in a_folds] == [1, 2, 3, 4, 5]
        assert all(f.test_well_id is None for f in a_folds)
        assert sum(f.n_test for f in a_folds) == dev_set.y.size
        for f in (*a_folds, *b_folds):
            assert f.n_train + f.n_test == dev_set.y.size
            assert f.coverage_hit_count <= f.n_test


# ============================================================ blind-well integrity


def test_protocol_b_folds_have_zero_well_overlap(
    run: DualProtocolRun, dev_set: DevelopmentSet
) -> None:
    for (model_type, protocol), prun in run.runs.items():
        if protocol != "B":
            continue
        assert len(prun.folds) == 3
        tested: list[str] = []
        for f in prun.folds:
            assert len(f.test_groups) == 1
            assert not set(f.train_groups) & set(f.test_groups)
            assert set(f.train_groups) | set(f.test_groups) == set(DEV_GROUPS)
            assert HOLDOUT_GROUP not in (*f.train_groups, *f.test_groups)
            # Row-level: no business well id or alias on both sides.
            train_ids = set(dev_set.well_ids[f.train_idx].tolist())
            test_ids = set(dev_set.well_ids[f.test_idx].tolist())
            assert not train_ids & test_ids
            assert not set(dev_set.groups[f.train_idx]) & set(dev_set.groups[f.test_idx])
            assert not set(f.train_idx.tolist()) & set(f.test_idx.tolist())
            tested.append(f.test_groups[0])
        assert sorted(tested) == DEV_GROUPS, model_type


def test_protocol_a_folds_partition_development_rows(
    run: DualProtocolRun, dev_set: DevelopmentSet
) -> None:
    folds = run.runs[("RandomForest", "A")].folds
    assert len(folds) == 5
    tests = np.concatenate([f.test_idx for f in folds])
    assert sorted(tests.tolist()) == list(range(dev_set.y.size))
    for f in folds:
        assert HOLDOUT_GROUP not in (*f.train_groups, *f.test_groups)


def test_holdout_is_excluded_from_development_set(dev_set: DevelopmentSet) -> None:
    assert "SYN_WELL_04" not in set(dev_set.well_ids.tolist())
    assert HOLDOUT_GROUP not in set(dev_set.groups.tolist())
    assert list(dev_set.X.columns) == PREDICTORS
    assert not {"WELL_ID", "DEPTH_M", "MEASURED_TOC", "DELTA_LOG_R"} & set(dev_set.X.columns)
    assert np.isfinite(dev_set.y).all()


def _passey_baselines(X: pd.DataFrame) -> tuple[float, float]:
    res = X["LOG10_RES"].to_numpy(dtype=np.float64)
    dt = X["DT"].to_numpy(dtype=np.float64)
    paired = np.isfinite(res) & np.isfinite(dt)
    return (float(np.percentile(res[paired], 10)), float(np.percentile(dt[paired], 10)))


def test_passey_and_imputer_fit_strictly_inside_training_folds(
    run: DualProtocolRun, dev_set: DevelopmentSet
) -> None:
    prun = run.runs[("RandomForest", "B")]
    for f, predictor in zip(prun.folds, prun.fold_predictors, strict=True):
        X_train = dev_set.X.iloc[f.train_idx]
        full, inner = fitted_pipelines(predictor)
        passey = full.named_steps["passey"]
        assert (passey.r_baseline_, passey.dt_baseline_) == pytest.approx(
            _passey_baselines(X_train))
        imputer_gr = full.named_steps["imputer"].statistics_[0]
        assert imputer_gr == pytest.approx(float(np.nanmedian(X_train["GR"])))
        # Inner CV+ fits (inner LOGO over the 2 training wells) each see one well only.
        assert len(inner) == 2
        for est in inner:
            assert est.named_steps["passey"].n_paired_ < passey.n_paired_
    full_dev, _ = fitted_pipelines(prun.final_predictor)
    final_passey = full_dev.named_steps["passey"]
    assert (final_passey.r_baseline_, final_passey.dt_baseline_) == pytest.approx(
        _passey_baselines(dev_set.X))  # development wells only - never the holdout


# ============================================================ champion & optimism


def test_champion_is_lowest_protocol_b_rmse(report: DualProtocolReport) -> None:
    champ = report.champion
    assert champ.protocol == "B"
    assert champ.criterion == "min_protocol_b_pooled_oof_rmse"
    assert champ.tie_breakers == ["protocol_b_pooled_oof_mae", "model_order"]
    rmses = {c.model_type: c.protocol_b.metrics.pooled_oof.rmse for c in report.candidates}
    assert champ.model_type == min(rmses, key=lambda m: rmses[m])
    assert [r.rank for r in champ.ranking] == [1, 2, 3, 4]
    ranked = [r.protocol_b_pooled_oof_rmse for r in champ.ranking]
    assert ranked == sorted(ranked)
    assert report.champion_candidate.model_type == champ.model_type


def _with_b_scores(c: ModelCandidate, rmse: float, mae: float) -> ModelCandidate:
    b = c.protocol_b
    pooled = b.metrics.pooled_oof.model_copy(update={"rmse": rmse, "mae": mae})
    metrics = b.metrics.model_copy(update={"pooled_oof": pooled})
    return c.model_copy(update={"protocol_b": b.model_copy(update={"metrics": metrics})})


def test_champion_tie_breakers(report: DualProtocolReport) -> None:
    cands = {c.model_type: c for c in report.candidates}
    tied = [
        _with_b_scores(cands["XGBoost"], 1.0, 0.5),
        _with_b_scores(cands["LightGBM"], 1.0, 0.4),
        _with_b_scores(cands["RandomForest"], 1.0, 0.4),
        _with_b_scores(cands["GradientBoosting"], 2.0, 0.1),
    ]
    sel = select_champion(tied)
    assert sel.model_type == "RandomForest"  # same RMSE+MAE as LightGBM; earlier order
    assert [r.model_type for r in sel.ranking] == [
        "RandomForest", "LightGBM", "XGBoost", "GradientBoosting"]


def test_champion_ignores_holdout(report: DualProtocolReport) -> None:
    cands = [c.model_copy(update={"protocol_b": c.protocol_b.model_copy(update={
        "metrics": c.protocol_b.metrics.model_copy(update={"holdout": None})})})
        for c in report.candidates]
    assert select_champion(cands) == report.champion


def test_optimism_gap_definition(report: DualProtocolReport) -> None:
    for c in report.candidates:
        a, b = c.protocol_a.metrics.pooled_oof, c.protocol_b.metrics.pooled_oof
        assert c.optimism_gap.rmse_gap == pytest.approx(b.rmse - a.rmse)
        assert c.optimism_gap.mae_gap == pytest.approx(b.mae - a.mae)
        assert a.r2.value is not None and b.r2.value is not None
        assert c.optimism_gap.r2_gap == pytest.approx(a.r2.value - b.r2.value)
        assert c.optimism_gap == optimism_gap(c.protocol_a, c.protocol_b)


def test_optimism_gap_with_undefined_r2(report: DualProtocolReport) -> None:
    c = report.candidates[0]
    undefined = R2Metric(value=None, reason="constant_target",
                         n_samples=c.protocol_b.metrics.pooled_oof.n_samples)
    pooled = c.protocol_b.metrics.pooled_oof.model_copy(update={"r2": undefined})
    b = c.protocol_b.model_copy(update={"metrics": c.protocol_b.metrics.model_copy(
        update={"pooled_oof": pooled})})
    assert optimism_gap(c.protocol_a, b).r2_gap is None


# ============================================================ determinism & JSON


def test_identical_seeds_give_identical_json(
    dev: list[LoadedWell], holdout: LoadedWell, report: DualProtocolReport
) -> None:
    again = run_dual_protocol(dev, holdout, config=_config()).report
    assert again.to_json() == report.to_json()
    assert again.canonical_sha256() == report.canonical_sha256()
    assert again == report


def test_seed_changes_row_folds_but_not_logo_folds(dev_set: DevelopmentSet) -> None:
    a42, a7 = plan_folds("A", dev_set, 42), plan_folds("A", dev_set, 7)
    assert [f.test_idx.tolist() for f in a42] != [f.test_idx.tolist() for f in a7]
    assert [f.test_idx.tolist() for f in a42] == [
        f.test_idx.tolist() for f in plan_folds("A", dev_set, 42)]
    b42, b7 = plan_folds("B", dev_set, 42), plan_folds("B", dev_set, 7)
    assert [f.test_groups for f in b42] == [f.test_groups for f in b7]


def test_json_is_finite_roundtrips_and_uses_spec_field_names(
    report: DualProtocolReport,
) -> None:
    text = report.to_json()
    payload = json.loads(text)
    assert DualProtocolReport.model_validate(payload) == report
    assert "NaN" not in text and "Infinity" not in text
    for retired in ('"p10"', '"p50"', '"p90"'):
        assert retired not in text
    row = payload["candidates"][0]["protocol_b"]["holdout_predictions"][0]
    assert set(row) == {"well_id", "group_key", "depth_m", "measured_toc", "lower_90",
                        "prediction", "upper_90", "residual"}
    scope = payload["candidates"][0]["protocol_b"]["metrics"]["pooled_oof"]
    for key in ("n_samples", "rmse", "mae", "r2", "coverage_90", "coverage_hit_count",
                "mpiw_90"):
        assert key in scope
    assert set(scope["r2"]) == {"value", "reason", "n_samples"}
    conformal = payload["candidates"][0]["protocol_b"]["conformal"]
    assert conformal["alpha"] == 0.1 and conformal["nominal_coverage"] == 0.9
    assert len(report.canonical_sha256()) == 64


def test_contracts_reject_non_finite_and_inconsistent_values() -> None:
    r2 = R2Metric(value=0.5, reason=None, n_samples=3)
    base: dict[str, Any] = {
        "n_samples": 3, "n_wells": 1, "rmse": 0.1, "mae": 0.1, "r2": r2,
        "coverage_90": 1.0, "coverage_hit_count": 3, "mpiw_90": 0.2,
    }
    ScopeMetrics(**base)
    with pytest.raises(ValidationError):
        ScopeMetrics(**{**base, "rmse": float("nan")})
    with pytest.raises(ValidationError):
        ScopeMetrics(**{**base, "mpiw_90": float("inf")})
    with pytest.raises(ValidationError):
        ScopeMetrics(**{**base, "coverage_hit_count": 4})
    with pytest.raises(ValidationError):
        R2Metric(value=None, reason=None, n_samples=1)
    with pytest.raises(ValidationError):
        R2Metric(value=0.1, reason="constant_target", n_samples=5)
    with pytest.raises(ValidationError):
        PredictionRow(well_id="W", group_key="W", depth_m=1.0, measured_toc=1.0,
                      lower_90=2.0, prediction=1.0, upper_90=3.0, residual=0.0)
    with pytest.raises(ValidationError):
        ConformalSummary(alpha=0.05, mapie_version="1", cv_strategy="KFold")
    with pytest.raises(ValidationError):
        ConformalSummary(nominal_coverage=0.95, mapie_version="1", cv_strategy="KFold")


# ============================================================ SPEC 5.4 metric functions


def test_compute_conformal_metrics_by_hand() -> None:
    y = np.array([1.0, 2.0, 3.0, 4.0])
    lo = np.array([0.5, 2.5, 2.0, 4.0])
    hi = np.array([1.5, 3.5, 3.0, 5.0])
    coverage, hits, mpiw = compute_conformal_metrics(y, lo, hi)
    assert (coverage, hits) == (0.75, 3)  # bounds are inclusive
    assert mpiw == pytest.approx(1.0)  # every width is 1.0
    with pytest.raises(NonFiniteMetricError):
        compute_conformal_metrics(np.array([np.nan]), np.array([0.0]), np.array([1.0]))
    with pytest.raises(InsufficientDataError):
        compute_conformal_metrics(np.empty(0), np.empty(0), np.empty(0))


def test_compute_r2_edge_cases() -> None:
    assert compute_r2(np.array([1.0]), np.array([1.0])) == R2Metric(
        value=None, reason="insufficient_samples", n_samples=1)
    assert compute_r2(np.array([2.0, 2.0]), np.array([1.0, 3.0])) == R2Metric(
        value=None, reason="constant_target", n_samples=2)
    r2 = compute_r2(np.array([1.0, 2.0, 3.0]), np.array([1.0, 2.0, 3.0]))
    assert (r2.value, r2.reason, r2.n_samples) == (1.0, None, 3)


class _FakePredictor:
    def __init__(self, pred: list[float], lo: list[float], hi: list[float]) -> None:
        self.pred = np.asarray(pred)
        self.pis = np.stack([np.asarray(lo), np.asarray(hi)], axis=1)[:, :, None]

    def predict_interval(self, X: pd.DataFrame, **kwargs: Any) -> tuple[Any, Any]:
        assert kwargs == {"aggregate_point_predictions": None,
                          "minimize_interval_width": False, "allow_infinite_bounds": False}
        return self.pred, self.pis


def test_predict_intervals_guards() -> None:
    X = pd.DataFrame({"GR": [1.0, 2.0]})
    lo, pred, hi = predict_intervals(_FakePredictor([1.0, 2.0], [0.0, 1.0], [2.0, 3.0]), X)
    assert lo.tolist() == [0.0, 1.0] and pred.tolist() == [1.0, 2.0]
    assert hi.tolist() == [2.0, 3.0]
    with pytest.raises(ConformalFitError, match="Non-finite"):
        predict_intervals(_FakePredictor([1.0, np.inf], [0.0, 1.0], [2.0, 3.0]), X)
    # A point prediction outside the CV+ interval widens the interval (never narrows it).
    lo, pred, hi, widened = predict_intervals_audited(
        _FakePredictor([-1.0, 5.0], [0.0, 1.0], [2.0, 3.0]), X)
    assert (lo.tolist(), pred.tolist(), hi.tolist(), widened) == (
        [-1.0, 1.0], [-1.0, 5.0], [2.0, 5.0], 2)


def test_bracket_prediction_only_widens() -> None:
    lo, pred, hi = np.array([0.0, 1.0, 2.0]), np.array([0.5, 0.5, 4.0]), np.array(
        [1.0, 2.0, 3.0])
    new_lo, new_hi, n = bracket_prediction(lo, pred, hi)
    assert n == 2
    assert new_lo.tolist() == [0.0, 0.5, 2.0] and new_hi.tolist() == [1.0, 2.0, 4.0]
    assert np.all(new_lo <= lo) and np.all(new_hi >= hi)
    assert np.all((new_lo <= pred) & (pred <= new_hi))


def test_fit_conformal_predictor_requirements(dev_set: DevelopmentSet) -> None:
    template = build_pipeline("RandomForest", PREDICTORS, 42, {"n_estimators": 5})
    X, y, g = dev_set.X, dev_set.y, dev_set.groups
    few = y.copy()
    few[9:] = np.nan
    with pytest.raises(InsufficientDataError, match="10 finite"):
        fit_conformal_predictor(template, X, few, "A", 42)
    with pytest.raises(InsufficientDataError, match="well groups"):
        fit_conformal_predictor(template, X, y, "B", 42, None)
    one_group = np.asarray(["SYNWELL01"] * y.size, dtype=object)
    with pytest.raises(InsufficientDataError, match="at least 2"):
        fit_conformal_predictor(template, X, y, "B", 42, one_group)
    # NaN targets are masked out of calibration, not fitted.
    partial = y.copy()
    partial[:5] = np.nan
    predictor = fit_conformal_predictor(template, X, partial, "B", 42, g)
    full, _ = fitted_pipelines(predictor)
    assert full.named_steps["passey"].n_paired_ <= y.size - 5


# ============================================================ leakage firewall


def test_leaky_predictor_blocked_before_any_fit(
    dev: list[LoadedWell], holdout: LoadedWell, no_fit: list[str]
) -> None:
    with pytest.raises(LeakageDetectedError) as err:
        run_dual_protocol(dev, holdout,
                          config=_config(predictor_columns=["GR", "DT", "TOC_EST"]))
    assert err.value.code == "LEAKAGE_DETECTED"
    assert any("TOC_EST" in d["issue"] for d in err.value.details)


@pytest.mark.parametrize("column", ["WELL_ID", "DEPTH_M", "DELTA_LOG_R", "PERM"])
def test_forbidden_predictor_blocked_before_any_fit(
    dev: list[LoadedWell], holdout: LoadedWell, no_fit: list[str], column: str
) -> None:
    with pytest.raises(ForbiddenPredictorRequestError):
        run_dual_protocol(dev, holdout, config=_config(predictor_columns=["GR", column]))


def test_leaky_uploaded_curve_blocks_run(
    pack: dict[str, LoadedWell], holdout: LoadedWell, no_fit: list[str]
) -> None:
    wells = [pack["SYN_WELL_01"], pack["SYN_WELL_02"], pack["SYN_WELL_TRAP_LEAKAGE"]]
    with pytest.raises(LeakageDetectedError):
        run_dual_protocol(wells, holdout, config=_config())


def test_leaky_column_in_matrix_rejected_before_estimator_fit(
    dev_set: DevelopmentSet, preflight_b: RedTeamGateResult,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Even if a leaky column reached the matrix, enforce_predictor_matrix stops it."""
    calls: list[int] = []
    monkeypatch.setattr(ml_pipeline, "fit_conformal_predictor",
                        lambda *a, **k: calls.append(1))
    leaky = dataclasses.replace(dev_set, X=dev_set.X.assign(TOC_PROXY=dev_set.y))
    with pytest.raises(LeakageDetectedError):
        run_protocol("XGBoost", "B", leaky, None, PREDICTORS, 42, preflight=preflight_b,
                     hyperparameters={"n_estimators": 5})
    assert calls == []


def test_pipeline_firewall_blocks_target_inside_fit(dev_set: DevelopmentSet) -> None:
    pipe = build_pipeline("RandomForest", PREDICTORS, 42, {"n_estimators": 5})
    X = dev_set.X.assign(MEASURED_TOC=dev_set.y)
    with pytest.raises(LeakageDetectedError):
        pipe.fit(X, dev_set.y)
    assert not hasattr(pipe.named_steps["model"], "estimators_")
    with pytest.raises(LeakageDetectedError):
        build_pipeline("RandomForest", ["GR", "S1_RATIO"], 42)


def test_predictor_firewall_transformer() -> None:
    fw = PredictorFirewall()
    X = pd.DataFrame({"GR": [1.0, 2.0], "DT": [80.0, np.nan]})
    assert fw.fit(X).transform(X) is X
    assert fw.get_feature_names_out().tolist() == ["GR", "DT"]
    with pytest.raises(MLConfigError, match="differ from the fitted"):
        fw.transform(X[["DT", "GR"]])
    with pytest.raises(MLConfigError, match="DataFrame"):
        fw.transform(X.to_numpy())
    with pytest.raises(MLConfigError, match="DataFrame"):
        PredictorFirewall().fit(X.to_numpy())
    with pytest.raises(MLConfigError, match="before transform"):
        PredictorFirewall().transform(X)
    with pytest.raises(AllNanFeatureError) as err:
        PredictorFirewall().fit(X.assign(DT=np.nan))
    assert err.value.code == "ALL_NAN_FEATURE"
    assert err.value.details == [{"field": "DT",
                                  "issue": "all values are NaN in the training fold"}]
    with pytest.raises(ForbiddenPredictorRequestError):
        PredictorFirewall().fit(X.assign(WELL_ID=1.0))


# ============================================================ assurance gates


def test_grade_d_well_blocks_before_any_fit(
    pack: dict[str, LoadedWell], holdout: LoadedWell, no_fit: list[str]
) -> None:
    wells = [pack["SYN_WELL_01"], pack["SYN_WELL_02"], pack["SYN_WELL_GRADE_D_WASHOUT"]]
    with pytest.raises(DataGradeBlockedError) as err:
        run_dual_protocol(wells, holdout, config=_config())
    assert err.value.result is not None and err.value.result.data_grade == "D"


def test_two_development_wells_are_insufficient(
    dev: list[LoadedWell], holdout: LoadedWell, no_fit: list[str]
) -> None:
    with pytest.raises(InsufficientWellsError):
        run_dual_protocol(dev[:2], holdout, config=_config())


def _certify(dev: list[LoadedWell], holdout: LoadedWell, protocol: Any,
             folds: list[ExecutedFold], dev_set: DevelopmentSet) -> Any:
    return certify_folds(
        experiment_id=EXPERIMENT_ID, protocol=protocol, development_wells=dev,
        holdout_well=holdout, predictor_columns=PREDICTORS, folds=folds,
        development=dev_set, evaluated_at=EVALUATED_AT,
    )


def _fold(k: int, train: list[str], test: list[str]) -> ExecutedFold:
    empty = np.empty(0, dtype=np.intp)
    return ExecutedFold(fold=k, train_idx=empty, test_idx=empty,
                        train_groups=tuple(train), test_groups=tuple(test))


def test_certification_blocks_tampered_folds(
    dev: list[LoadedWell], holdout: LoadedWell, run: DualProtocolRun,
    dev_set: DevelopmentSet,
) -> None:
    executed = run.runs[("RandomForest", "B")].folds
    assert _certify(dev, holdout, "B", executed, dev_set).passed is True
    # Group lists that disagree with the rows (or folds without rows) never reach the
    # gate: certification re-derives every group list from the executed row indices.
    overlapping = [_fold(1, DEV_GROUPS, ["SYNWELL01"]), *executed[1:]]
    relabelled = [dataclasses.replace(executed[0], train_groups=tuple(DEV_GROUPS)),
                  *executed[1:]]
    non_logo = [_fold(1, ["SYNWELL01"], ["SYNWELL02", "SYNWELL03"])]
    holdout_in_a = [_fold(1, [*DEV_GROUPS, HOLDOUT_GROUP], DEV_GROUPS)]
    for protocol, folds in (("B", overlapping), ("B", relabelled), ("B", non_logo),
                            ("A", holdout_in_a)):
        with pytest.raises(FoldIsolationError):
            _certify(dev, holdout, protocol, folds, dev_set)


@pytest.mark.filterwarnings("ignore:The groups parameter is ignored by KFold:UserWarning")
def test_plan_folds_rejects_overlapping_blind_well_split(
    dev_set: DevelopmentSet, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ml_pipeline, "make_cv",
                        lambda protocol, seed: KFold(n_splits=3, shuffle=True,
                                                     random_state=seed))
    with pytest.raises(FoldIsolationError) as err:
        plan_folds("B", dev_set, 42)
    assert isinstance(err.value, AssuranceGateError)


# ============================================================ single-protocol paths


def test_run_protocol_without_holdout_and_without_passey(
    dev: list[LoadedWell], dev_set: DevelopmentSet
) -> None:
    predictors = ["GR", "RHOB", "NPHI"]
    subset = dataclasses.replace(dev_set, X=dev_set.X[predictors])
    prun = run_protocol("LightGBM", "B", subset, None, predictors, 3,
                        preflight=_preflight(dev, "B", predictors=predictors),
                        hyperparameters={"n_estimators": 10})
    r = prun.result
    assert r.metrics.holdout is None and r.holdout_predictions == []
    assert r.derived_features == []
    assert [f.model_seed for f in r.per_fold_metrics] == [1003, 2003, 3003]
    full, _ = fitted_pipelines(prun.final_predictor)
    assert "passey" not in full.named_steps
    assert list(full.named_steps) == ["firewall", "imputer", "scaler", "model"]


def test_run_protocol_requires_full_oof_coverage(
    dev_set: DevelopmentSet, preflight_b: RedTeamGateResult, no_fit: list[str]
) -> None:
    partial = plan_folds("B", dev_set, 42)[:1]
    with pytest.raises(FoldIsolationError) as err:
        run_protocol("RandomForest", "B", dev_set, None, PREDICTORS, 42,
                     preflight=preflight_b, folds=partial,
                     hyperparameters={"n_estimators": 5})
    assert "no OOF fold" in err.value.details[0]["issue"]


def test_all_nan_predictor_in_training_fold_fails_cleanly(
    dev_set: DevelopmentSet, preflight_b: RedTeamGateResult
) -> None:
    X = dev_set.X.copy()
    X.loc[dev_set.groups != "SYNWELL03", "CALI"] = np.nan  # only SYNWELL03 has CALI
    with pytest.raises(AllNanFeatureError):
        run_protocol("RandomForest", "B", dataclasses.replace(dev_set, X=X), None,
                     PREDICTORS, 42, preflight=preflight_b,
                     hyperparameters={"n_estimators": 5})


# ============================================================ data assembly


def test_build_sets_require_finite_targets(
    dev: list[LoadedWell], holdout: LoadedWell
) -> None:
    resolution = resolve_identities(dev, holdout)
    built = build_development_set(dev, resolution, PREDICTORS)
    assert built.group_order == DEV_GROUPS
    assert built.depths.size == built.y.size == len(built.X)
    hold = build_holdout_set(holdout, PREDICTORS)
    assert (hold.well_id, hold.group_key) == ("SYN_WELL_04", HOLDOUT_GROUP)

    no_target = holdout.frame.drop(columns=["MEASURED_TOC"])
    stripped = dataclasses.replace(holdout, frame=no_target)
    with pytest.raises(InsufficientDataError, match="(?i)holdout"):
        build_holdout_set(stripped, PREDICTORS)
    tiny = dataclasses.replace(dev[0], frame=dev[0].frame.iloc[:3])
    with pytest.raises(InsufficientDataError, match="10 finite"):
        build_development_set([tiny], resolve_identities([tiny], None), PREDICTORS)


# ============================================================ models & config


def test_get_model_seed() -> None:
    assert get_model_seed(42, 0) == 42
    assert get_model_seed(42, 3) == 3042


def test_build_estimator_families_are_seeded_and_deterministic() -> None:
    rf = build_estimator("RandomForest", 7)
    assert isinstance(rf, RandomForestRegressor)
    assert (rf.n_estimators, rf.max_depth, rf.min_samples_split, rf.random_state,
            rf.n_jobs) == (500, None, 5, 7, 1)
    gb = build_estimator("GradientBoosting", 7)
    assert isinstance(gb, GradientBoostingRegressor)
    assert (gb.n_estimators, gb.max_depth, gb.learning_rate, gb.subsample,
            gb.random_state) == (500, 5, 0.05, 0.8, 7)
    lgbm = build_estimator("LightGBM", 7)
    assert isinstance(lgbm, LGBMRegressor)
    params = lgbm.get_params()
    assert (params["n_estimators"], params["max_depth"], params["learning_rate"],
            params["num_leaves"], params["random_state"], params["deterministic"]) == (
        500, 6, 0.05, 31, 7, True)
    xgb = build_estimator("XGBoost", 7, {"n_estimators": 9})
    assert isinstance(xgb, XGBRegressor)
    xp = xgb.get_params()
    assert (xp["n_estimators"], xp["max_depth"], xp["learning_rate"], xp["subsample"],
            xp["random_state"]) == (9, 6, 0.1, 0.8, 7)


def test_hyperparameter_overrides_are_validated() -> None:
    assert resolve_hyperparameters("RandomForest", {"n_estimators": 3})["n_estimators"] == 3
    with pytest.raises(MLConfigError) as err:
        resolve_hyperparameters("XGBoost", {"random_state": 1, "n_jobs": 4})
    assert [d["field"] for d in err.value.details] == [
        "hyperparameters.n_jobs", "hyperparameters.random_state"]
    with pytest.raises(MLConfigError, match="numeric"):
        resolve_hyperparameters("LightGBM", {"num_leaves": True})
    with pytest.raises(MLConfigError, match="numeric"):
        resolve_hyperparameters("LightGBM", {"num_leaves": "31"})  # type: ignore[dict-item]
    with pytest.raises(MLConfigError, match="Unknown"):
        resolve_hyperparameters("SVR", None)  # type: ignore[arg-type]


def test_bad_override_fails_before_preflight(
    dev: list[LoadedWell], holdout: LoadedWell, no_fit: list[str]
) -> None:
    with pytest.raises(MLConfigError):
        run_dual_protocol(dev, holdout, config=_config(
            hyperparameters={"XGBoost": {"seed": 1}}))


def test_config_validation() -> None:
    base: dict[str, Any] = {"experiment_id": EXPERIMENT_ID, "predictor_columns": PREDICTORS}
    cfg = DualProtocolConfig(**base)
    assert cfg.model_types == list(MODEL_TYPES) and cfg.conformal_alpha == 0.10
    assert cfg.random_seed == 42 and cfg.evaluated_at is None
    bad: dict[str, Any]
    for bad in ({"conformal_alpha": 0.05}, {"model_types": []},
                {"model_types": ["XGBoost", "XGBoost"]},
                {"evaluated_at": datetime(2026, 1, 1)}):
        with pytest.raises(ValidationError):
            DualProtocolConfig(**{**base, **bad})


def test_single_model_run_and_default_timestamp(
    dev: list[LoadedWell], holdout: LoadedWell
) -> None:
    cfg = DualProtocolConfig(experiment_id=EXPERIMENT_ID, model_types=["RandomForest"],
                             predictor_columns=PREDICTORS,
                             hyperparameters={"RandomForest": {"n_estimators": 5}})
    rep = run_dual_protocol(dev, holdout, config=cfg).report
    assert [c.model_type for c in rep.candidates] == ["RandomForest"]
    assert rep.champion.model_type == "RandomForest"
    assert rep.assurance["B"].evaluated_at.tzinfo is not None
    # A 5-tree forest is noisy enough that CV+ bounds occasionally exclude the full-fit
    # point prediction; those rows are widened, counted, and stay monotone.
    c = rep.candidates[0]
    widened = sum(r.conformal.widened_oof_rows + r.conformal.widened_holdout_rows
                  for r in (c.protocol_a, c.protocol_b))
    assert widened >= 1
    for r in (c.protocol_a, c.protocol_b):
        for p in (*r.oof_predictions, *r.holdout_predictions):
            assert p.lower_90 <= p.prediction <= p.upper_90


# ============================================================ T-10 audit regressions


def _fold_from_rows(k: int, dev_set: DevelopmentSet, test_idx: Any) -> ExecutedFold:
    """An honestly-labelled fold: complement train rows, groups derived from rows."""
    test = np.sort(np.asarray(test_idx, dtype=np.intp))
    train = np.setdiff1d(np.arange(dev_set.y.size, dtype=np.intp), test)
    return ExecutedFold(
        fold=k, train_idx=train, test_idx=test,
        train_groups=tuple(sorted({str(g) for g in dev_set.groups[train]})),
        test_groups=tuple(sorted({str(g) for g in dev_set.groups[test]})),
    )


def _tamper(folds: list[ExecutedFold], k: int, **changes: Any) -> list[ExecutedFold]:
    out = list(folds)
    out[k] = dataclasses.replace(out[k], **changes)
    return out


def test_verify_folds_accepts_executed_folds_and_rederives_groups(
    dev_set: DevelopmentSet,
) -> None:
    for protocol in ("A", "B"):
        planned = plan_folds(protocol, dev_set, 42)
        for got, want in zip(verify_folds(protocol, dev_set, planned), planned, strict=True):
            assert (got.fold, got.train_groups, got.test_groups) == (
                want.fold, want.train_groups, want.test_groups)
            assert np.array_equal(got.train_idx, want.train_idx)
            assert np.array_equal(got.test_idx, want.test_idx)


@pytest.mark.parametrize("case", [
    "intersect", "complement", "relabel", "repeated", "uncovered", "numbering",
    "float_idx", "out_of_range", "dup_idx", "empty", "split_well", "two_wells",
])
def test_verify_folds_rejects_tampered_blind_well_folds(
    dev_set: DevelopmentSet, case: str
) -> None:
    """Critical #1: fold certification is bound to the executed row indices."""
    f = plan_folds("B", dev_set, 42)
    n = dev_set.y.size
    rows_of = {g: np.flatnonzero(dev_set.groups == g) for g in DEV_GROUPS}
    cases: dict[str, tuple[list[ExecutedFold], str]] = {
        "intersect": (_tamper(f, 0, train_idx=np.concatenate(
            [f[0].train_idx, f[0].test_idx[:1]])), "intersect"),
        "complement": (_tamper(f, 0, train_idx=f[0].train_idx[:-1]), "complement"),
        "relabel": (_tamper(f, 0, train_groups=("SYNWELL02",)), "do not match"),
        "repeated": ([f[0], dataclasses.replace(f[0], fold=2), f[2]], "repeat an earlier"),
        "uncovered": (f[:2], "no OOF fold"),
        "numbering": (_tamper(f, 0, fold=7), "consecutive"),
        "float_idx": (_tamper(f, 0, test_idx=f[0].test_idx.astype(float)), "integer"),
        "out_of_range": (_tamper(f, 0, test_idx=np.append(f[0].test_idx, n)), "range"),
        "dup_idx": (_tamper(f, 0, test_idx=np.append(f[0].test_idx, f[0].test_idx[0])),
                    "repeat a row"),
        "empty": ([], "no folds"),
        # Honest labels, but one physical well straddles train and test.
        "split_well": ([_fold_from_rows(1, dev_set, rows_of["SYNWELL01"][:5]), *f[1:]],
                       "both sides"),
        "two_wells": ([_fold_from_rows(1, dev_set, np.concatenate(
            [rows_of["SYNWELL01"], rows_of["SYNWELL02"]])), f[2]], "exactly one well"),
    }
    folds, issue = cases[case]
    with pytest.raises(FoldIsolationError) as err:
        verify_folds("B", dev_set, folds)
    assert issue in err.value.details[0]["issue"]
    assert err.value.code == "UNPROCESSABLE_ENTITY"


def test_verify_folds_rejects_repeated_row_cv_oof_indices(dev_set: DevelopmentSet) -> None:
    f = plan_folds("A", dev_set, 42)
    repeated = [f[0], dataclasses.replace(f[0], fold=2), *f[2:]]
    with pytest.raises(FoldIsolationError, match="not a valid isolated partition"):
        verify_folds("A", dev_set, repeated)


def test_run_protocol_rejects_tampered_logo_train_idx_before_fit(
    dev_set: DevelopmentSet, preflight_b: RedTeamGateResult, no_fit: list[str]
) -> None:
    f = plan_folds("B", dev_set, 42)
    # Leak held-out SYNWELL01 rows into training while keeping the declared groups.
    leaked = _tamper(f, 0, train_idx=np.concatenate([f[0].train_idx, f[0].test_idx[:3]]))
    with pytest.raises(FoldIsolationError):
        run_protocol("RandomForest", "B", dev_set, None, PREDICTORS, 42,
                     preflight=preflight_b, folds=leaked)


def test_run_protocol_rejects_holdout_in_development_set(
    dev_set: DevelopmentSet, holdout: LoadedWell, run: DualProtocolRun, no_fit: list[str]
) -> None:
    """High #1: the reserved holdout and its aliases must be absent from ``dev``."""
    hold = build_holdout_set(holdout, PREDICTORS)
    assert {"SYN_WELL_04", HOLDOUT_GROUP} <= hold.identity_keys
    require_holdout_isolated(dev_set, hold)  # the real split is clean
    require_holdout_isolated(dev_set, None)
    ids = dev_set.well_ids.copy()
    ids[:3] = "SYN_WELL_04"
    members = {**dev_set.group_members, "SYNWELL01": ["SYN_WELL_01", "SYN_WELL_04"]}
    cases: list[tuple[DevelopmentSet, HoldoutSet]] = [
        (dataclasses.replace(dev_set, well_ids=ids), hold),
        (dev_set, dataclasses.replace(hold, identity_keys=hold.identity_keys | {"SYNWELL01"})),
        (dataclasses.replace(dev_set, group_members=members), hold),
        (dataclasses.replace(dev_set, identity_keys=dev_set.identity_keys | {HOLDOUT_GROUP}),
         hold),
    ]
    for d, h in cases:
        with pytest.raises(FoldIsolationError, match="(?i)holdout"):
            run_protocol("RandomForest", "B", d, h, PREDICTORS, 42,
                         preflight=run.preflight["B"])
    # Holdout rows stacked into the development rows are not the preflighted wells.
    stacked = DevelopmentSet(
        X=pd.concat([dev_set.X, hold.X], ignore_index=True),
        y=np.concatenate([dev_set.y, hold.y]),
        groups=np.concatenate([dev_set.groups,
                               np.asarray([HOLDOUT_GROUP] * hold.y.size, dtype=object)]),
        well_ids=np.concatenate([dev_set.well_ids,
                                 np.asarray(["SYN_WELL_04"] * hold.y.size, dtype=object)]),
        depths=np.concatenate([dev_set.depths, hold.depths]),
        group_order=dev_set.group_order, group_members=dev_set.group_members,
    )
    with pytest.raises(AssuranceGateError, match="preflight"):
        run_protocol("RandomForest", "B", stacked, hold, PREDICTORS, 42,
                     preflight=run.preflight["B"])


def _with_blind(result: RedTeamGateResult, **update: Any) -> RedTeamGateResult:
    blind = result.checks.blind_well_integrity.model_copy(update=update)
    checks = result.checks.model_copy(update={"blind_well_integrity": blind})
    return result.model_copy(update={"checks": checks})


def test_run_protocol_requires_bound_passed_preflight(
    dev: list[LoadedWell], dev_set: DevelopmentSet, holdout: LoadedWell,
    run: DualProtocolRun, report: DualProtocolReport, preflight_b: RedTeamGateResult,
    no_fit: list[str],
) -> None:
    """High #1: run_protocol cannot be called as an unguarded bypass of the gate."""
    hold = build_holdout_set(holdout, PREDICTORS)
    good = run.preflight["B"]
    assert good.stage == "preflight" and good.passed
    cases: list[tuple[RedTeamGateResult, HoldoutSet | None, str]] = [
        (report.assurance["B"], hold, "not a passed preflight"),  # evaluation stage
        (good.model_copy(update={"passed": False}), hold, "not a passed preflight"),
        (run.preflight["A"], hold, "protocol"),
        (_preflight(dev, "B", holdout, ["GR", "RHOB"]), hold, "predictor_columns"),
        (_with_blind(good, train_wells=DEV_GROUPS[:2]), hold, "development wells"),
        (preflight_b, hold, "holdout"),  # preflighted without the holdout
        (good, None, "holdout"),  # holdout dropped after preflight
        (_with_blind(good, test_wells=["OTHER"]), hold, "holdout"),
    ]
    for gate, h, issue in cases:
        with pytest.raises(AssuranceGateError, match="preflight") as err:
            run_protocol("RandomForest", "B", dev_set, h, PREDICTORS, 42, preflight=gate)
        assert issue in err.value.details[0]["issue"]


def test_aliased_uploads_are_deduplicated_per_physical_depth(
    pack: dict[str, LoadedWell], holdout: LoadedWell
) -> None:
    """High #2: one physical sample uploaded twice is one development row."""
    base_wells = [pack["SYN_WELL_01"], pack["SYN_WELL_02"], pack["SYN_WELL_03"]]
    base = build_development_set(base_wells, resolve_identities(base_wells, holdout),
                                 PREDICTORS)
    assert base.duplicate_rows_dropped == 0
    n_well_01 = int((base.groups == "SYNWELL01").sum())
    v2 = dataclasses.replace(pack["SYN_WELL_01"], well_id="SYN_WELL_01_V2",
                             curve_version="v2")
    for wells in ([*base_wells, v2], [v2, *base_wells]):  # input-order invariant
        built = build_development_set(wells, resolve_identities(wells, holdout), PREDICTORS)
        assert built.duplicate_rows_dropped == n_well_01
        assert built.y.tolist() == base.y.tolist()
        assert built.depths.tolist() == base.depths.tolist()
        pd.testing.assert_frame_equal(built.X, base.X)
        assert built.group_members["SYNWELL01"] == ["SYN_WELL_01", "SYN_WELL_01_V2"]
        assert set(built.well_ids[built.groups == "SYNWELL01"].tolist()) == {"SYN_WELL_01"}
        samples = list(zip(built.groups.tolist(), built.depths.tolist(), strict=True))
        assert len(set(samples)) == len(samples)
        for f in plan_folds("A", built, 42):
            train = {samples[i] for i in f.train_idx}
            assert not train & {samples[i] for i in f.test_idx}

    # A partially overlapping re-upload contributes only its new depths.
    frame = pack["SYN_WELL_01"].frame.copy()
    half = len(frame) // 2
    frame.loc[frame.index[half:], "DEPTH_M"] += 10_000.0
    partial = dataclasses.replace(v2, frame=frame)
    new_rows = int(np.isfinite(frame["MEASURED_TOC"].to_numpy()[half:]).sum())
    wells = [*base_wells, partial]
    built = build_development_set(wells, resolve_identities(wells, holdout), PREDICTORS)
    assert built.y.size == base.y.size + new_rows
    assert built.duplicate_rows_dropped == n_well_01 - new_rows
    assert set(built.well_ids[built.groups == "SYNWELL01"].tolist()) == {"SYN_WELL_01"}


def test_fit_conformal_predictor_enforces_firewall_without_pipeline_guard(
    dev_set: DevelopmentSet, monkeypatch: pytest.MonkeyPatch
) -> None:
    """High #3: a caller pipeline with no PredictorFirewall still cannot see leaks."""
    constructed: list[int] = []

    def _spy(*args: Any, **kwargs: Any) -> Any:
        constructed.append(1)
        raise AssertionError("MAPIE must not be reached")

    monkeypatch.setattr(ml_conformal, "CrossConformalRegressor", _spy)
    bare = Pipeline([("model", RandomForestRegressor(n_estimators=5, random_state=0))])
    for column, error in (("TOC_PROXY", LeakageDetectedError),
                          ("DEPTH_M", ForbiddenPredictorRequestError),
                          ("WELL_ID", ForbiddenPredictorRequestError)):
        with pytest.raises(error):
            fit_conformal_predictor(bare, dev_set.X.assign(**{column: dev_set.y}),
                                    dev_set.y, "B", 42, dev_set.groups)
    with pytest.raises(MLConfigError, match="DataFrame"):
        fit_conformal_predictor(bare, dev_set.X.to_numpy(), dev_set.y, "A", 42)
    with pytest.raises(MLConfigError, match="aligned"):
        fit_conformal_predictor(bare, dev_set.X, dev_set.y[:-1], "A", 42)
    assert constructed == []


def test_constant_decimal_target_r2_is_undefined() -> None:
    """Medium #1: [0.1, 0.1, 0.1] has float variance ~1e-34, not 0."""
    y = np.full(3, 0.1)
    assert float(np.var(y)) > 0.0  # the old ``var == 0`` check missed this
    assert compute_r2(y, np.array([0.11, 0.09, 0.1])) == R2Metric(
        value=None, reason="constant_target", n_samples=3)
    assert compute_r2(np.full(7, 0.1), np.zeros(7)).reason == "constant_target"


def test_fitted_matrix_matches_declared_predictors(
    dev_set: DevelopmentSet, preflight_b: RedTeamGateResult, no_fit: list[str]
) -> None:
    """Medium #2: extra or missing matrix columns are rejected, never silently fit."""
    with pytest.raises(MLConfigError, match="differ") as err:
        run_protocol("RandomForest", "B", dev_set, None, ["GR", "RHOB", "NPHI"], 42,
                     preflight=preflight_b)
    assert {d["field"] for d in err.value.details} == {"DT", "LOG10_RES", "CALI"}
    assert {d["issue"] for d in err.value.details} == {"in the matrix but not declared"}
    narrow = dataclasses.replace(dev_set, X=dev_set.X[["GR", "RHOB", "NPHI"]])
    with pytest.raises(MLConfigError, match="differ") as err:
        run_protocol("RandomForest", "B", narrow, None, PREDICTORS, 42,
                     preflight=preflight_b)
    assert {d["issue"] for d in err.value.details} == {"declared but absent from the matrix"}
    reordered = dev_set.X[list(reversed(PREDICTORS))]
    assert list(select_declared_predictors(reordered, PREDICTORS).columns) == PREDICTORS


def test_reported_predictors_equal_fitted_columns(run: DualProtocolRun) -> None:
    for prun in run.runs.values():
        for predictor in (*prun.fold_predictors, prun.final_predictor):
            full, inner = fitted_pipelines(predictor)
            for est in (full, *inner):
                fitted = est.named_steps["firewall"].feature_names_in_.tolist()
                assert fitted == prun.result.predictor_columns == PREDICTORS


def test_predictor_columns_must_be_explicit_and_non_empty(
    dev: list[LoadedWell], holdout: LoadedWell, dev_set: DevelopmentSet,
    preflight_b: RedTeamGateResult, monkeypatch: pytest.MonkeyPatch, no_fit: list[str],
) -> None:
    """Medium #3: no implicit cross-well intersection; empty lists are rejected."""
    columns: dict[str, Any]
    for columns in ({}, {"predictor_columns": []}, {"predictor_columns": ["GR", "GR"]},
                    {"predictor_columns": None}):
        with pytest.raises(ValidationError):
            DualProtocolConfig.model_validate({"experiment_id": EXPERIMENT_ID, **columns})
    with pytest.raises(MLConfigError, match="non-empty"):
        run_protocol("RandomForest", "B", dev_set, None, [], 42, preflight=preflight_b)
    with pytest.raises(MLConfigError, match="non-empty"):
        select_declared_predictors(dev_set.X, [])

    real_gate = preflight_gate

    def _diverging_gate(**kwargs: Any) -> RedTeamGateResult:
        result = real_gate(**kwargs)
        if kwargs["protocol"] == "A":
            firewall = result.checks.leakage_firewall.model_copy(
                update={"predictor_columns_used": ["GR"]})
            result = result.model_copy(update={"checks": result.checks.model_copy(
                update={"leakage_firewall": firewall})})
        return result

    monkeypatch.setattr(ml_pipeline, "preflight_gate", _diverging_gate)
    with pytest.raises(MLConfigError, match="non-empty"):
        run_dual_protocol(dev, holdout, config=_config())


@pytest.mark.parametrize(("model_type", "overrides", "message"), [
    ("RandomForest", {"n_estimators": 2**54}, "out of range"),
    ("RandomForest", {"n_estimators": MAX_SAFE_INTEGER + 1}, "out of range"),
    ("RandomForest", {"min_samples_leaf": -(2**54)}, "out of range"),
    ("RandomForest", {"n_estimators": 1.5}, "integer"),
    ("RandomForest", {"n_estimators": 20.0}, "integer"),
    ("RandomForest", {"min_samples_split": 1.5}, "integer"),
    ("RandomForest", {"n_estimators": None}, "null"),
    ("RandomForest", {"n_estimators": 0}, "out of range"),
    ("RandomForest", {"min_samples_split": 1}, "out of range"),
    ("RandomForest", {"max_features": 1.5}, "out of range"),
    ("RandomForest", {"max_features": 0}, "out of range"),
    ("GradientBoosting", {"learning_rate": float("nan")}, "finite"),
    ("GradientBoosting", {"subsample": float("inf")}, "finite"),
    ("GradientBoosting", {"subsample": 1.5}, "out of range"),
    ("GradientBoosting", {"learning_rate": 0.0}, "out of range"),
    ("LightGBM", {"max_depth": None}, "null"),
    ("LightGBM", {"max_depth": 0}, "out of range"),
    ("LightGBM", {"num_leaves": 1}, "out of range"),
    ("XGBoost", {"colsample_bytree": 0}, "out of range"),
    ("XGBoost", {"min_child_weight": -0.5}, "out of range"),
    ("XGBoost", {"n_estimators": False}, "numeric"),
])
def test_hyperparameter_types_and_ranges_are_strict(
    model_type: ModelType, overrides: dict[str, Any], message: str
) -> None:
    """Medium #4: no bool/float/None for integer params; RFC 8785 safe integers only."""
    with pytest.raises(MLConfigError, match=message) as err:
        resolve_hyperparameters(model_type, overrides)
    assert err.value.details == [{"field": f"hyperparameters.{next(iter(overrides))}",
                                  "issue": err.value.details[0]["issue"]}]


def test_accepted_hyperparameters_are_canonicalizable_and_buildable() -> None:
    accepted: list[tuple[ModelType, dict[str, int | float | None]]] = [
        ("RandomForest", {"n_estimators": MAX_N_ESTIMATORS, "max_depth": None,
                          "max_features": 0.5, "min_samples_leaf": 1}),
        ("RandomForest", {"max_features": 3, "max_depth": 4}),
        ("GradientBoosting", {"learning_rate": 1, "subsample": 1.0}),
        ("LightGBM", {"max_depth": -1, "min_child_samples": 0, "colsample_bytree": 0.7}),
        ("XGBoost", {"max_depth": None, "min_child_weight": 0.0}),
    ]
    for model_type, overrides in accepted:
        resolved = resolve_hyperparameters(model_type, overrides)
        assert canonicalize(resolved)  # never raises for an accepted value
        assert build_estimator(model_type, 1, overrides) is not None


def test_config_hyperparameters_are_strict_and_validated_before_preflight(
    dev: list[LoadedWell], holdout: LoadedWell, no_fit: list[str]
) -> None:
    with pytest.raises(ValidationError):  # JSON true is never coerced to 1
        _config(hyperparameters={"RandomForest": {"n_estimators": True}})
    with pytest.raises(MLConfigError, match="integer"):
        run_dual_protocol(dev, holdout, config=_config(
            hyperparameters={"RandomForest": {"n_estimators": 1.5}}))


def test_metrics_and_prediction_rows_join_on_well_id(report: DualProtocolReport) -> None:
    """Low #1: one v1 business ``well_id`` across scopes, folds and prediction rows."""
    for c in report.candidates:
        for r in (c.protocol_a, c.protocol_b):
            m = r.metrics
            row_ids = {p.well_id for p in r.oof_predictions}
            assert {s.well_id for s in m.per_well} == row_ids == set(DEV_WELL_IDS)
            for scope in m.per_well:
                joined = [p for p in r.oof_predictions if p.well_id == scope.well_id]
                assert len(joined) == scope.n_samples
                assert {p.group_key for p in joined} == {scope.physical_well_key}
                assert scope.member_well_ids == [scope.well_id]
            assert m.holdout is not None
            assert m.holdout.well_id == report.holdout_well_id
            assert {p.well_id for p in r.holdout_predictions} == {report.holdout_well_id}
            assert m.holdout.physical_well_key == report.holdout_group
        assert {f.test_well_id for f in c.protocol_b.per_fold_metrics} == set(DEV_WELL_IDS)


def test_inconsistent_well_ids_within_a_physical_well_are_rejected(
    dev_set: DevelopmentSet, preflight_b: RedTeamGateResult, no_fit: list[str]
) -> None:
    ids = dev_set.well_ids.copy()
    ids[np.flatnonzero(dev_set.groups == "SYNWELL01")[0]] = "SYN_WELL_01_V2"
    with pytest.raises(MLConfigError, match="different well ids"):
        run_protocol("RandomForest", "B", dataclasses.replace(dev_set, well_ids=ids), None,
                     PREDICTORS, 42, preflight=preflight_b)


def test_mapie_version_is_pinned(
    dev_set: DevelopmentSet, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Low #2: an unapproved MAPIE release fails closed before any fit."""
    assert APPROVED_MAPIE_VERSION == MAPIE_VERSION == "1.6.0" == mapie.__version__
    assert require_approved_mapie() == "1.6.0"
    monkeypatch.setattr(mapie, "__version__", "1.7.0")
    with pytest.raises(DependencyVersionError) as err:
        require_approved_mapie()
    assert (err.value.code, err.value.http_status) == ("INTERNAL_ERROR", 500)
    template = build_pipeline("RandomForest", PREDICTORS, 42, {"n_estimators": 5})
    with pytest.raises(DependencyVersionError):
        fit_conformal_predictor(template, dev_set.X, dev_set.y, "A", 42)


def test_metric_inputs_must_be_strictly_1d_and_equal_length() -> None:
    """Low #3: (2, 1) vs (2,) must not broadcast into a 2 x 2 comparison."""
    column = np.array([[1.0], [2.0]])
    flat = np.array([1.0, 2.0])
    for call in (
        lambda: compute_conformal_metrics(column, flat - 1.0, flat + 1.0),
        lambda: compute_conformal_metrics(flat, flat - 1.0, column + 1.0),
        lambda: compute_conformal_metrics(flat, flat, np.array([1.0, 2.0, 3.0])),
        lambda: regression_errors(column, flat),
        lambda: compute_r2(column, flat),
    ):
        with pytest.raises(MetricShapeError) as err:
            call()
        assert err.value.code == "INTERNAL_ERROR"
