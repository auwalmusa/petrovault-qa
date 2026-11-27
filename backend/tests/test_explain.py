"""Tests for TreeSHAP petrophysical attribution (Sprint 2, T-11; docs/SPEC.md 5.5).

Runs on the committed T-06 synthetic pack (SYN_WELL_01-03 development, SYN_WELL_04
reserved holdout) and covers all four tree families: exact additivity, global and
per-well attribution consistency, determinism, label/holdout isolation, the SHAP input
rule (transformed matrix incl. DELTA_LOG_R; never WELL_ID/DEPTH_M/leaky columns) and the
domain physics of the synthetic generator (TOC rises with resistivity and falls with
bulk density).
"""

from __future__ import annotations

import dataclasses
import inspect
import json
import math
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd  # type: ignore[import-untyped]
import pytest
import shap  # type: ignore[import-untyped]
from pydantic import ValidationError
from sklearn.base import BaseEstimator, TransformerMixin  # type: ignore[import-untyped]
from sklearn.linear_model import LinearRegression  # type: ignore[import-untyped]
from sklearn.pipeline import Pipeline  # type: ignore[import-untyped]

from backend.app.assurance import ForbiddenPredictorRequestError, LeakageDetectedError
from backend.app.ml import (
    ADDITIVITY_TOLERANCE,
    MODEL_TYPES,
    DevelopmentSet,
    DualProtocolConfig,
    DualProtocolRun,
    ExplainabilityError,
    FeatureAttribution,
    MLConfigError,
    ShapAdditivityError,
    ShapExplanation,
    WellNotExplainedError,
    build_holdout_set,
    build_pipeline,
    explain_champion,
    explain_pipeline,
    explain_protocol_run,
    fitted_pipelines,
    model_family,
    run_dual_protocol,
)
from backend.app.ml.contracts import ModelType
from backend.app.petrophysics import load_las
from backend.app.petrophysics.passey import PasseyDeltaLogRTransformer

PACK = Path(__file__).resolve().parents[2] / "field_packs" / "synthetic_frontier"
PREDICTORS = ["GR", "RHOB", "NPHI", "DT", "LOG10_RES", "CALI"]
FEATURES = [*PREDICTORS, "DELTA_LOG_R"]
EXPERIMENT_ID = uuid.UUID("5d0c1b7e-3f2a-4e6b-9c8d-7a6b5c4d3e2f")
EVALUATED_AT = datetime(2026, 11, 27, 12, 0, tzinfo=UTC)
HOLDOUT_WELL = "SYN_WELL_04"


# ============================================================ fixtures


@pytest.fixture(scope="module")
def run() -> DualProtocolRun:
    wells = [load_las(PACK / f"SYN_WELL_0{i}.las") for i in (1, 2, 3, 4)]
    config = DualProtocolConfig(
        experiment_id=EXPERIMENT_ID, random_seed=42, predictor_columns=PREDICTORS,
        hyperparameters={m: {"n_estimators": 20} for m in MODEL_TYPES},
        evaluated_at=EVALUATED_AT,
    )
    return run_dual_protocol(wells[:3], wells[3], config=config)


@pytest.fixture(scope="module")
def dev(run: DualProtocolRun) -> DevelopmentSet:
    assert run.development is not None
    return run.development


@pytest.fixture(scope="module")
def explanations(run: DualProtocolRun, dev: DevelopmentSet) -> dict[ModelType, ShapExplanation]:
    return {m: explain_protocol_run(run.runs[(m, "B")], dev) for m in MODEL_TYPES}


def _full_pipeline(run: DualProtocolRun, model_type: ModelType) -> Pipeline:
    full, _ = fitted_pipelines(run.runs[(model_type, "B")].final_predictor)
    return full


def _corr(a: Any, b: Any) -> float:
    return float(np.corrcoef(np.asarray(a, dtype=np.float64),
                             np.asarray(b, dtype=np.float64))[0, 1])


# ============================================================ all four families


@pytest.mark.parametrize("model_type", MODEL_TYPES)
def test_every_family_is_explained_with_exact_additivity(
    run: DualProtocolRun, dev: DevelopmentSet,
    explanations: dict[ModelType, ShapExplanation], model_type: ModelType,
) -> None:
    e = explanations[model_type]
    s = e.summary
    assert s.model_type == model_type
    assert s.explainer == "TreeExplainer" and s.feature_perturbation == "tree_path_dependent"
    assert s.features == FEATURES and s.derived_features == ["DELTA_LOG_R"]
    assert e.values.shape == (dev.y.size, len(FEATURES)) and e.values.dtype == np.float64
    assert s.n_samples == dev.y.size and s.n_wells == 3

    # Predictions are the full pipeline's predictions, and SHAP sums reproduce them.
    full = _full_pipeline(run, model_type)
    assert np.array_equal(e.predictions, full.predict(dev.X))
    abs_tol, rel_tol = ADDITIVITY_TOLERANCE[model_type]
    error = np.abs(e.values.sum(axis=1) + s.base_value - e.predictions)
    assert np.all(error <= abs_tol + rel_tol * np.abs(e.predictions))
    assert s.additivity.max_abs_error == pytest.approx(float(error.max()), abs=0.0)
    if model_type != "XGBoost":  # float64 families are additive to machine precision
        assert s.additivity.max_abs_error < 1e-12


@pytest.mark.parametrize("model_type", MODEL_TYPES)
def test_global_importance_is_mean_abs_shap_sorted(
    explanations: dict[ModelType, ShapExplanation], model_type: ModelType
) -> None:
    e = explanations[model_type]
    by_name = {f.feature: f for f in e.summary.feature_importance}
    assert sorted(by_name) == sorted(FEATURES)
    mean_abs, mean = np.mean(np.abs(e.values), axis=0), np.mean(e.values, axis=0)
    for j, name in enumerate(FEATURES):
        assert by_name[name].mean_abs_shap == float(mean_abs[j])
        assert by_name[name].mean_shap == float(mean[j])
    order = [(-f.mean_abs_shap, f.feature) for f in e.summary.feature_importance]
    assert order == sorted(order)


@pytest.mark.parametrize("model_type", MODEL_TYPES)
def test_per_well_attribution_is_consistent_with_global(
    dev: DevelopmentSet, explanations: dict[ModelType, ShapExplanation],
    model_type: ModelType,
) -> None:
    e = explanations[model_type]
    wells = e.summary.per_well
    assert [w.well_id for w in wells] == sorted(set(dev.well_ids.tolist()))
    assert sum(w.n_samples for w in wells) == e.summary.n_samples
    global_mean = {f.feature: f.mean_shap for f in e.summary.feature_importance}
    for name in FEATURES:
        weighted = sum(
            w.n_samples * next(f.mean_shap for f in w.feature_importance if f.feature == name)
            for w in wells
        ) / e.summary.n_samples
        assert weighted == pytest.approx(global_mean[name], rel=1e-9, abs=1e-12)
    for w in wells:
        mask = e.well_ids == w.well_id
        j = FEATURES.index(w.feature_importance[0].feature)
        assert w.feature_importance[0].mean_abs_shap == float(
            np.mean(np.abs(e.values[mask]), axis=0)[j]
        )
        assert w.mean_prediction == float(np.mean(e.predictions[mask]))


def test_explanations_are_deterministic(
    run: DualProtocolRun, dev: DevelopmentSet,
    explanations: dict[ModelType, ShapExplanation],
) -> None:
    for model_type in MODEL_TYPES:
        again = explain_protocol_run(run.runs[(model_type, "B")], dev)
        first = explanations[model_type]
        assert np.array_equal(again.values, first.values)
        assert again.summary.model_dump_json() == first.summary.model_dump_json()


# ============================================================ domain physics


@pytest.mark.parametrize("model_type", MODEL_TYPES)
def test_attributions_follow_source_rock_physics(
    run: DualProtocolRun, dev: DevelopmentSet,
    explanations: dict[ModelType, ShapExplanation], model_type: ModelType,
) -> None:
    """Synthetic TOC is driven by organic richness, which raises resistivity (and the
    Passey separation) and lowers bulk density: SHAP must reflect those signs."""
    e = explanations[model_type]
    assert e.summary.feature_importance[0].feature == "LOG10_RES"
    Xt = _full_pipeline(run, model_type)[:-1].transform(dev.X)
    col = {name: j for j, name in enumerate(FEATURES)}
    assert _corr(Xt[:, col["LOG10_RES"]], e.values[:, col["LOG10_RES"]]) > 0.9
    assert _corr(Xt[:, col["DELTA_LOG_R"]], e.values[:, col["DELTA_LOG_R"]]) > 0.0
    assert _corr(Xt[:, col["RHOB"]], e.values[:, col["RHOB"]]) < -0.3
    resistivity = sum(f.mean_abs_shap for f in e.summary.feature_importance
                      if f.feature in {"LOG10_RES", "DELTA_LOG_R"})
    assert resistivity > 0.5 * sum(f.mean_abs_shap for f in e.summary.feature_importance)


# ============================================================ label / holdout isolation


def test_explainers_accept_no_target_and_never_see_the_holdout(
    run: DualProtocolRun, dev: DevelopmentSet,
    explanations: dict[ModelType, ShapExplanation],
) -> None:
    for fn in (explain_pipeline, explain_protocol_run, explain_champion):
        params = set(inspect.signature(fn).parameters)
        assert not params & {"y", "y_true", "target", "labels", "holdout"}
    e = explanations["LightGBM"]
    assert HOLDOUT_WELL not in set(e.well_ids.tolist())
    assert HOLDOUT_WELL not in {w.well_id for w in e.summary.per_well}
    with pytest.raises(WellNotExplainedError) as err:
        e.well_response(EXPERIMENT_ID, HOLDOUT_WELL)
    assert err.value.code == "NOT_FOUND" and err.value.http_status == 404


def test_explanation_is_independent_of_target_values(
    run: DualProtocolRun, dev: DevelopmentSet,
    explanations: dict[ModelType, ShapExplanation],
) -> None:
    scrambled = dataclasses.replace(dev, y=np.full_like(dev.y, np.nan))
    again = explain_protocol_run(run.runs[("XGBoost", "B")], scrambled)
    assert np.array_equal(again.values, explanations["XGBoost"].values)


# ============================================================ SHAP input rule


def test_reserved_and_leaky_inputs_are_rejected(
    run: DualProtocolRun, dev: DevelopmentSet
) -> None:
    full = _full_pipeline(run, "GradientBoosting")
    ids, depths = dev.well_ids, dev.depths
    with pytest.raises(ExplainabilityError, match="Identifier"):
        explain_pipeline(full, dev.X.assign(WELL_ID="W"), well_ids=ids, depths=depths)
    with pytest.raises(ExplainabilityError, match="Identifier"):
        explain_pipeline(full, dev.X.assign(DEPTH_M=1.0), well_ids=ids, depths=depths)
    with pytest.raises(LeakageDetectedError):
        explain_pipeline(full, dev.X.assign(MEASURED_TOC=1.0), well_ids=ids, depths=depths)
    with pytest.raises(ForbiddenPredictorRequestError):
        explain_pipeline(full, dev.X.assign(DELTA_LOG_R=0.0), well_ids=ids, depths=depths)
    with pytest.raises(ExplainabilityError, match="DataFrame"):
        explain_pipeline(full, dev.X.to_numpy(), well_ids=ids, depths=depths)


def test_pipeline_without_passey_has_no_delta_log_r(dev: DevelopmentSet) -> None:
    predictors = ["GR", "RHOB", "NPHI", "CALI"]
    pipe = build_pipeline("RandomForest", predictors, 7, {"n_estimators": 10})
    pipe.fit(dev.X[predictors], dev.y)
    e = explain_pipeline(pipe, dev.X[predictors], well_ids=dev.well_ids, depths=dev.depths)
    assert e.summary.features == predictors and e.summary.derived_features == []


def test_invalid_pipelines_and_side_cars_are_rejected(
    run: DualProtocolRun, dev: DevelopmentSet
) -> None:
    ids, depths, X = dev.well_ids, dev.depths, dev.X
    full = _full_pipeline(run, "LightGBM")
    with pytest.raises(ExplainabilityError, match="pipeline is required"):
        explain_pipeline(full.steps[-1][1], X, well_ids=ids, depths=depths)
    unfitted = build_pipeline("LightGBM", PREDICTORS, 1, {"n_estimators": 5})
    with pytest.raises(ExplainabilityError, match="fitted"):
        explain_pipeline(unfitted, X, well_ids=ids, depths=depths)
    linear = Pipeline([*full.steps[:-1], ("model", LinearRegression().fit(
        full[:-1].transform(X), dev.y))])
    with pytest.raises(ExplainabilityError, match="not supported"):
        explain_pipeline(linear, X, well_ids=ids, depths=depths)
    with pytest.raises(ExplainabilityError, match="aligned"):
        explain_pipeline(full, X, well_ids=ids[:-1], depths=depths)
    bad_depths = np.asarray(depths, dtype=np.float64).copy()
    bad_depths[0] = np.nan
    with pytest.raises(ExplainabilityError, match="aligned"):
        explain_pipeline(full, X, well_ids=ids, depths=bad_depths)
    with pytest.raises(MLConfigError):  # the pipeline's own firewall pins column order
        explain_pipeline(full, X[PREDICTORS[::-1]], well_ids=ids, depths=depths)
    with pytest.raises(ExplainabilityError):
        model_family(LinearRegression())


def test_additivity_violation_and_non_finite_shap_fail_closed(
    run: DualProtocolRun, dev: DevelopmentSet, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = shap.TreeExplainer
    shift = {"value": 1.0}

    class Skewed:
        def __init__(self, model: Any) -> None:
            self._inner = real(model)
            self.expected_value = self._inner.expected_value

        def shap_values(self, X: Any, check_additivity: bool = False) -> Any:
            return np.asarray(self._inner.shap_values(X, check_additivity=False)) + shift[
                "value"
            ]

    monkeypatch.setattr(shap, "TreeExplainer", Skewed)
    full = _full_pipeline(run, "RandomForest")
    with pytest.raises(ShapAdditivityError) as err:
        explain_pipeline(full, dev.X, well_ids=dev.well_ids, depths=dev.depths)
    assert err.value.code == "INTERNAL_ERROR" and "RandomForest" in err.value.details[0]["issue"]
    shift["value"] = math.nan
    with pytest.raises(ExplainabilityError, match="non-finite"):
        explain_pipeline(full, dev.X, well_ids=dev.well_ids, depths=dev.depths)


# ============================================================ contracts & responses


def test_spec_responses_and_finite_json(
    dev: DevelopmentSet, explanations: dict[ModelType, ShapExplanation]
) -> None:
    e = explanations["GradientBoosting"]
    glob = e.global_response(EXPERIMENT_ID)
    assert glob.scope == "global"
    assert glob.shap_values_summary.total_samples == dev.y.size
    assert glob.shap_values_summary.features == FEATURES
    assert [f.feature for f in glob.feature_importance] == [
        f.feature for f in e.summary.feature_importance
    ]

    well = e.well_response(EXPERIMENT_ID, "SYN_WELL_02")
    mask = e.well_ids == "SYN_WELL_02"
    assert well.scope == "well" and len(well.shap_values) == int(mask.sum())
    first = well.shap_values[0]
    assert list(first) == ["depth_m", *[f"shap_{f}" for f in FEATURES]]
    assert first["depth_m"] == float(dev.depths[mask][0])
    assert first["shap_DT"] == float(e.values[mask][0, FEATURES.index("DT")])

    for payload in (e.summary.model_dump_json(), glob.model_dump_json(),
                    well.model_dump_json()):
        json.loads(payload, parse_constant=lambda c: pytest.fail(f"non-finite {c}"))
    assert "WELL_ID" not in e.summary.features and "DEPTH_M" not in e.summary.features
    with pytest.raises(ValueError):
        e.values[0, 0] = 1.0  # read-only


def test_contracts_reject_non_finite_values() -> None:
    with pytest.raises(ValidationError):
        FeatureAttribution(feature="GR", mean_abs_shap=math.nan, mean_shap=0.0)
    with pytest.raises(ValidationError):
        FeatureAttribution(feature="GR", mean_abs_shap=1.0, mean_shap=math.inf)
    with pytest.raises(ValidationError):
        FeatureAttribution(feature="GR", mean_abs_shap=-1.0, mean_shap=0.0)


def test_explain_champion_and_family_mismatch(
    run: DualProtocolRun, dev: DevelopmentSet
) -> None:
    champion = explain_champion(run)
    assert champion.summary.model_type == run.report.champion.model_type

    protocol_run = run.runs[("RandomForest", "B")]
    lying = dataclasses.replace(
        protocol_run,
        result=protocol_run.result.model_copy(update={"model_type": "XGBoost"}),
    )
    with pytest.raises(ExplainabilityError, match="differs"):
        explain_protocol_run(lying, dev)
    with pytest.raises(ExplainabilityError, match="development"):
        explain_champion(dataclasses.replace(run, development=None))


def test_side_car_frame_is_never_a_shap_input(dev: DevelopmentSet) -> None:
    assert not {"WELL_ID", "DEPTH_M"} & set(pd.Index(dev.X.columns))


# ============================================================ T-11 audit regressions


def _with_holdout(dev: DevelopmentSet) -> DevelopmentSet:
    """``dev`` plus the reserved holdout well's rows appended as one more group."""
    held = build_holdout_set(load_las(PACK / f"{HOLDOUT_WELL}.las"), PREDICTORS)
    n = held.y.size
    return dataclasses.replace(
        dev,
        X=pd.concat([dev.X, held.X], ignore_index=True),
        y=np.concatenate([dev.y, held.y]),
        groups=np.concatenate([dev.groups, np.asarray([held.group_key] * n, dtype=object)]),
        well_ids=np.concatenate([dev.well_ids,
                                 np.asarray([held.well_id] * n, dtype=object)]),
        depths=np.concatenate([dev.depths, held.depths]),
        group_order=[*dev.group_order, held.group_key],
        group_members={**dev.group_members, held.group_key: [held.well_id]},
        identity_keys=dev.identity_keys | held.identity_keys,
    )


def _holdout_issue(err: pytest.ExceptionInfo[ExplainabilityError]) -> str:
    return err.value.details[0]["issue"]


def test_explain_protocol_run_rejects_development_set_with_holdout(
    run: DualProtocolRun, dev: DevelopmentSet
) -> None:
    protocol_run = run.runs[("LightGBM", "B")]
    with pytest.raises(ExplainabilityError) as err:
        explain_protocol_run(protocol_run, _with_holdout(dev))
    assert _holdout_issue(err) == "holdout well or alias in development set"


def test_explain_protocol_run_rejects_holdout_aliases(
    run: DualProtocolRun, dev: DevelopmentSet
) -> None:
    protocol_run = run.runs[("RandomForest", "B")]
    holdout = protocol_run.result.metrics.holdout
    assert holdout is not None and holdout.physical_well_key is not None
    first_group = dev.group_order[0]
    aliased = [
        dataclasses.replace(dev, identity_keys=dev.identity_keys | {HOLDOUT_WELL}),
        dataclasses.replace(dev, group_members={
            **dev.group_members,
            first_group: [*dev.group_members[first_group], HOLDOUT_WELL]}),
        dataclasses.replace(dev, identity_keys=dev.identity_keys
                            | {holdout.physical_well_key}),
    ]
    for bad in aliased:
        with pytest.raises(ExplainabilityError) as err:
            explain_protocol_run(protocol_run, bad)
        assert _holdout_issue(err) == "holdout well or alias in development set"


def test_explain_protocol_run_requires_exact_development_membership(
    run: DualProtocolRun, dev: DevelopmentSet
) -> None:
    protocol_run = run.runs[("XGBoost", "B")]
    keep = dev.groups != dev.group_order[0]
    subset = dataclasses.replace(
        dev, X=dev.X[keep].reset_index(drop=True), y=dev.y[keep], groups=dev.groups[keep],
        well_ids=dev.well_ids[keep], depths=dev.depths[keep],
        group_order=dev.group_order[1:],
        group_members={k: v for k, v in dev.group_members.items()
                       if k != dev.group_order[0]},
    )
    with pytest.raises(ExplainabilityError) as err:
        explain_protocol_run(protocol_run, subset)
    assert _holdout_issue(err) == "development wells differ from the run"

    shifted = dev.depths.copy()
    shifted[0] += 0.5
    with pytest.raises(ExplainabilityError) as err:
        explain_protocol_run(protocol_run, dataclasses.replace(dev, depths=shifted))
    assert _holdout_issue(err) == "development rows differ from the run"


class _SpoofDeltaLogR(TransformerMixin, BaseEstimator):  # type: ignore[misc]
    """Claims ``DELTA_LOG_R`` as an output but is not the Passey transformer."""

    def fit(self, X: pd.DataFrame, y: Any = None) -> _SpoofDeltaLogR:
        self.feature_names_in_ = np.asarray(X.columns, dtype=object)
        return self

    def transform(self, X: pd.DataFrame) -> pd.DataFrame:
        return X.assign(DELTA_LOG_R=0.0)

    def get_feature_names_out(self, input_features: Any = None) -> Any:
        return np.asarray([*self.feature_names_in_, "DELTA_LOG_R"], dtype=object)


class _PasseySubclass(PasseyDeltaLogRTransformer):
    def transform(self, X: pd.DataFrame) -> pd.DataFrame:
        return X.assign(DELTA_LOG_R=0.0)


def test_spoofed_delta_log_r_transformer_is_rejected(
    run: DualProtocolRun, dev: DevelopmentSet
) -> None:
    full = _full_pipeline(run, "GradientBoosting")
    names = [n for n, _ in full.steps]
    assert names[:2] == ["firewall", "passey"]
    firewall, passey = full.steps[0][1], full.steps[1][1]
    spoof = _SpoofDeltaLogR().fit(dev.X)
    sub = _PasseySubclass()
    sub.__dict__.update(passey.__dict__)
    candidates = [
        Pipeline([full.steps[0], ("passey", spoof), *full.steps[2:]]),
        Pipeline([full.steps[0], ("passey", sub), *full.steps[2:]]),
        Pipeline([full.steps[0], ("spoof", spoof), *full.steps[2:]]),
        Pipeline([("firewall", firewall), ("passey", passey), ("again", passey),
                  *full.steps[2:]]),
    ]
    for pipe in candidates:
        with pytest.raises(ExplainabilityError) as err:
            explain_pipeline(pipe, dev.X, well_ids=dev.well_ids, depths=dev.depths)
        assert err.value.details == [{"field": "DELTA_LOG_R",
                                      "issue": "untrusted transformer emits derived feature"}]
    # The genuine Passey step is accepted.
    e = explain_pipeline(full, dev.X, well_ids=dev.well_ids, depths=dev.depths)
    assert e.summary.derived_features == ["DELTA_LOG_R"]
