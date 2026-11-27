"""Deterministic TreeSHAP attribution for fitted PetroVault pipelines (docs/SPEC.md 5.5).

SHAP input rule (SPEC 5.5): attributions are computed by ``shap.TreeExplainer`` on the
fitted pipeline's **transformed** feature matrix - the allowlisted predictors plus the
internal Passey ``DELTA_LOG_R`` when the pipeline derives it - exactly as it is handed
to the final model step. ``WELL_ID`` and ``DEPTH_M`` are never SHAP inputs; they travel
as side-car arrays and ``DEPTH_M`` is attached for display only, after computation.

Label isolation: no function here accepts a target vector. TreeSHAP in its
``tree_path_dependent`` mode uses only the node cover statistics already stored in the
fitted trees, so explaining a model can never fit on (or read) holdout or test labels.
:func:`explain_protocol_run` explains the full-development estimator on development rows
only: the supplied :class:`DevelopmentSet` must match the run's recorded development
rows exactly (wells, physical groups, aliased members and row side-cars) and contain no
identifier of the run's reserved holdout well or any of its aliases.

Derived-feature provenance: ``DELTA_LOG_R`` is accepted as a SHAP feature only when it
is introduced by a genuine :class:`PasseyDeltaLogRTransformer` step (exact type); any
other preprocessing step claiming that output name is rejected.

Determinism and additivity: every supported family (RandomForest, GradientBoosting,
LightGBM, XGBoost) is explained with exact path-dependent TreeSHAP, which is
deterministic. Each row must satisfy ``sum(shap) + base_value == model.predict`` within
a per-family tolerance (:data:`ADDITIVITY_TOLERANCE`); otherwise
:class:`ShapAdditivityError` is raised and no explanation is produced. XGBoost evaluates
its trees and TreeSHAP in float32, hence its looser tolerance; the other three families
are float64 end to end.

Every contract forbids NaN/Infinity (``allow_inf_nan=False``).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Final, Literal
from uuid import UUID

import numpy as np
import numpy.typing as npt
import pandas as pd  # type: ignore[import-untyped]
import shap  # type: ignore[import-untyped]
from lightgbm import LGBMRegressor
from pydantic import BaseModel, ConfigDict, Field
from sklearn.ensemble import (  # type: ignore[import-untyped]
    GradientBoostingRegressor,
    RandomForestRegressor,
)
from sklearn.exceptions import NotFittedError  # type: ignore[import-untyped]
from sklearn.pipeline import Pipeline  # type: ignore[import-untyped]
from sklearn.utils.validation import check_is_fitted  # type: ignore[import-untyped]
from xgboost import XGBRegressor

from backend.app.assurance.leakage import enforce_predictor_matrix
from backend.app.ml.conformal import FloatArray, fitted_pipelines
from backend.app.ml.contracts import ModelType
from backend.app.ml.errors import ExplainabilityError, ShapAdditivityError
from backend.app.ml.pipeline import (
    DevelopmentSet,
    DualProtocolRun,
    ProtocolRun,
    select_declared_predictors,
)
from backend.app.petrophysics.contracts import (
    DELTA_LOG_R,
    DEPTH_COLUMN,
    WELL_ID_COLUMN,
    is_leaky,
)
from backend.app.petrophysics.passey import PasseyDeltaLogRTransformer

ObjectArray = npt.NDArray[np.object_]

SHAP_SCHEMA_VERSION: Final = "t11.1"
SHAP_VERSION: Final[str] = str(shap.__version__)
RESERVED_SIDECARS: Final[frozenset[str]] = frozenset({WELL_ID_COLUMN, DEPTH_COLUMN})

# (absolute, relative) additivity tolerance per family: |sum + base - pred| <= abs + rel*|pred|.
ADDITIVITY_TOLERANCE: Final[dict[ModelType, tuple[float, float]]] = {
    "RandomForest": (1e-9, 1e-9),
    "GradientBoosting": (1e-9, 1e-9),
    "LightGBM": (1e-9, 1e-9),
    "XGBoost": (1e-4, 1e-4),  # float32 tree evaluation and TreeSHAP
}

_FAMILIES: Final[tuple[tuple[type[Any], ModelType], ...]] = (
    (RandomForestRegressor, "RandomForest"),
    (GradientBoostingRegressor, "GradientBoosting"),
    (LGBMRegressor, "LightGBM"),
    (XGBRegressor, "XGBoost"),
)


class WellNotExplainedError(ExplainabilityError):
    """The requested well is not part of the explained (development) rows."""

    code = "NOT_FOUND"
    http_status = 404


# --------------------------------------------------------------------- contracts


class _Contract(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", allow_inf_nan=False)


class FeatureAttribution(_Contract):
    """Global or per-well attribution of one transformed model feature.

    ``mean_abs_shap`` is the SPEC 5.5 importance; ``mean_shap`` (signed) shows whether
    the feature on average pushes the TOC prediction up or down relative to
    ``base_value``.
    """

    feature: str
    mean_abs_shap: float = Field(ge=0.0)
    mean_shap: float


class WellAttribution(_Contract):
    """Per-well SHAP summary (``well_id`` = v1 business well id of the physical well)."""

    well_id: str
    n_samples: int = Field(ge=1)
    mean_prediction: float
    feature_importance: list[FeatureAttribution]


class AdditivityCheck(_Contract):
    """``max |sum(shap) + base_value - prediction|`` against the family tolerance."""

    passed: Literal[True] = True
    max_abs_error: float = Field(ge=0.0)
    abs_tolerance: float = Field(gt=0.0)
    rel_tolerance: float = Field(ge=0.0)


class ShapSummary(_Contract):
    """Global + per-well TreeSHAP summary (``shap_summary.json``, SPEC 1.2.2)."""

    schema_version: Literal["t11.1"] = SHAP_SCHEMA_VERSION
    explainer: Literal["TreeExplainer"] = "TreeExplainer"
    feature_perturbation: Literal["tree_path_dependent"] = "tree_path_dependent"
    model_output: Literal["raw"] = "raw"
    shap_version: str = SHAP_VERSION
    model_type: ModelType
    n_samples: int = Field(ge=1)
    n_wells: int = Field(ge=1)
    features: list[str] = Field(min_length=1)
    derived_features: list[Literal["DELTA_LOG_R"]]
    base_value: float
    feature_importance: list[FeatureAttribution]
    per_well: list[WellAttribution]
    additivity: AdditivityCheck


class ShapValuesSummary(_Contract):
    total_samples: int = Field(ge=1)
    features: list[str]


class GlobalShapResponse(_Contract):
    """SPEC 3.4.4 ``GET /experiments/{id}/shap?scope=global`` body (``mean_shap`` and
    ``base_value`` are additive fields)."""

    experiment_id: UUID
    scope: Literal["global"] = "global"
    base_value: float
    feature_importance: list[FeatureAttribution]
    shap_values_summary: ShapValuesSummary


class WellShapResponse(_Contract):
    """SPEC 3.4.4 ``GET /experiments/{id}/shap?scope=well`` body: one
    ``{depth_m, shap_<feature>...}`` row per sample, in development-row order."""

    experiment_id: UUID
    scope: Literal["well"] = "well"
    well_id: str
    shap_values: list[dict[str, float]]


# --------------------------------------------------------------------- result


@dataclass(frozen=True)
class ShapExplanation:
    """Summary contract plus the raw (read-only) SHAP matrix and its side-cars.

    ``values[i, j]`` is the SHAP value of ``summary.features[j]`` for row ``i``;
    ``well_ids`` / ``depths`` are aligned side-car arrays (never SHAP inputs).
    """

    summary: ShapSummary
    values: FloatArray
    predictions: FloatArray
    well_ids: ObjectArray
    depths: FloatArray

    def global_response(self, experiment_id: UUID) -> GlobalShapResponse:
        return GlobalShapResponse(
            experiment_id=experiment_id,
            base_value=self.summary.base_value,
            feature_importance=self.summary.feature_importance,
            shap_values_summary=ShapValuesSummary(
                total_samples=self.summary.n_samples, features=self.summary.features,
            ),
        )

    def well_response(self, experiment_id: UUID, well_id: str) -> WellShapResponse:
        """Per-depth SHAP rows of one explained well.

        Raises:
            WellNotExplainedError: ``well_id`` is not among the explained rows (e.g.
                the reserved holdout).
        """
        mask = self.well_ids == well_id
        if not bool(mask.any()):
            raise WellNotExplainedError(
                "Well has no SHAP explanation", [{"field": "well_id", "issue": "not found"}]
            )
        keys = [f"shap_{f}" for f in self.summary.features]
        rows = [
            {"depth_m": float(depth), **dict(zip(keys, map(float, row), strict=True))}
            for depth, row in zip(self.depths[mask], self.values[mask], strict=True)
        ]
        return WellShapResponse(experiment_id=experiment_id, well_id=well_id,
                                shap_values=rows)


# --------------------------------------------------------------------- core


def model_family(model: Any) -> ModelType:
    """Supported tree family of a final pipeline step.

    Raises:
        ExplainabilityError: not one of the four supported tree families.
    """
    for cls, name in _FAMILIES:
        if isinstance(model, cls):
            return name
    raise ExplainabilityError(
        "Model family is not supported by TreeSHAP",
        [{"field": "model", "issue": "unsupported model type"}],
    )


def _require_trusted_derivation(pipeline: Pipeline) -> None:
    """Only a genuine Passey transformer may introduce ``DELTA_LOG_R``.

    Walks the fitted preprocessing steps and finds the step whose output names first
    contain ``DELTA_LOG_R``; it must be exactly :class:`PasseyDeltaLogRTransformer`
    (subclasses could override ``transform``) and appear once.
    """
    seen = False
    for _, step in pipeline.steps[:-1]:
        names = [str(n) for n in step.get_feature_names_out()]
        emits = DELTA_LOG_R in names
        if type(step) is PasseyDeltaLogRTransformer:
            if seen or not emits:
                break
            seen = True
        elif emits and not seen:
            break
    else:
        return
    raise ExplainabilityError(
        "Derived feature is not produced by the trusted Passey transformer",
        [{"field": DELTA_LOG_R, "issue": "untrusted transformer emits derived feature"}],
    )


def _transformed_matrix(pipeline: Pipeline, X: pd.DataFrame) -> tuple[FloatArray, list[str]]:
    """The exact matrix the final model step sees, with its feature names."""
    if not isinstance(pipeline, Pipeline) or len(pipeline.steps) < 2:
        raise ExplainabilityError(
            "A fitted preprocessing + model pipeline is required",
            [{"field": "pipeline", "issue": "not a multi-step Pipeline"}],
        )
    if not isinstance(X, pd.DataFrame):
        raise ExplainabilityError(
            "Predictor matrix must be a DataFrame",
            [{"field": "X", "issue": "column names are required"}],
        )
    reserved = sorted(RESERVED_SIDECARS & {str(c) for c in X.columns})
    if reserved:
        raise ExplainabilityError(
            "Identifier columns must not be SHAP inputs",
            [{"field": c, "issue": "side-car column in SHAP input"} for c in reserved],
        )
    predictors = enforce_predictor_matrix(X.columns)  # leakage / allowlist firewall
    try:
        check_is_fitted(pipeline.steps[-1][1])
        _require_trusted_derivation(pipeline)
        Xt = np.asarray(pipeline[:-1].transform(X), dtype=np.float64)
        names = [str(n) for n in pipeline[:-1].get_feature_names_out()]
    except NotFittedError as exc:
        raise ExplainabilityError(
            "Pipeline must be fitted before explanation",
            [{"field": "pipeline", "issue": "not fitted"}],
        ) from exc
    expected = [*predictors, DELTA_LOG_R] if DELTA_LOG_R in names else predictors
    if names != expected or any(is_leaky(n) or n in RESERVED_SIDECARS for n in names):
        raise ExplainabilityError(
            "Transformed features differ from the declared predictors",
            [{"field": "features", "issue": "unexpected transformed feature set"}],
        )
    if Xt.ndim != 2 or Xt.shape != (len(X), len(names)) or not np.isfinite(Xt).all():
        raise ExplainabilityError(
            "Transformed feature matrix is malformed or non-finite",
            [{"field": "X", "issue": "invalid transformed matrix"}],
        )
    return Xt, names


def _attributions(values: FloatArray, names: Sequence[str]) -> list[FeatureAttribution]:
    """Sorted by descending ``mean_abs_shap``; ties broken by feature name."""
    mean_abs = np.mean(np.abs(values), axis=0)
    mean = np.mean(values, axis=0)
    items = [
        FeatureAttribution(feature=n, mean_abs_shap=float(a), mean_shap=float(m))
        for n, a, m in zip(names, mean_abs, mean, strict=True)
    ]
    return sorted(items, key=lambda f: (-f.mean_abs_shap, f.feature))


def explain_pipeline(
    pipeline: Pipeline,
    X: pd.DataFrame,
    *,
    well_ids: Sequence[str] | ObjectArray,
    depths: Sequence[float] | FloatArray,
) -> ShapExplanation:
    """TreeSHAP of a fitted SPEC 2.7 pipeline on rows ``X`` (allowlisted predictors).

    Args:
        pipeline: fitted ``firewall -> [passey] -> imputer -> scaler -> model`` pipeline.
        X: raw predictor rows (no ``WELL_ID`` / ``DEPTH_M`` / leaky columns).
        well_ids: side-car well id per row (grouping for per-well summaries).
        depths: side-car depth per row (display only).

    Raises:
        ExplainabilityError: invalid pipeline/model/matrix or misaligned side-cars.
        ShapAdditivityError: SHAP values do not sum to the model predictions.
        LeakageDetectedError / ForbiddenPredictorRequestError: blocked input column.
    """
    Xt, names = _transformed_matrix(pipeline, X)
    model = pipeline.steps[-1][1]
    family = model_family(model)
    wells = np.asarray([str(w) for w in well_ids], dtype=object)
    depth = np.asarray(depths, dtype=np.float64)
    n = Xt.shape[0]
    if n == 0 or wells.shape != (n,) or depth.shape != (n,) or not np.isfinite(depth).all():
        raise ExplainabilityError(
            "Side-car arrays must be finite and aligned with a non-empty matrix",
            [{"field": "well_ids/depths", "issue": "misaligned or empty"}],
        )

    explainer = shap.TreeExplainer(model)
    values = np.asarray(explainer.shap_values(Xt, check_additivity=False), dtype=np.float64)
    base = np.asarray(explainer.expected_value, dtype=np.float64).reshape(-1)
    prediction = np.asarray(model.predict(Xt), dtype=np.float64).reshape(-1)
    if values.shape != Xt.shape or base.size != 1 or prediction.shape != (n,) or not (
        np.isfinite(values).all() and np.isfinite(base).all()
        and np.isfinite(prediction).all()
    ):
        raise ExplainabilityError(
            "TreeSHAP produced malformed or non-finite attributions",
            [{"field": "shap_values", "issue": "invalid shape or non-finite"}],
        )
    base_value = float(base[0])

    abs_tol, rel_tol = ADDITIVITY_TOLERANCE[family]
    error = np.abs(values.sum(axis=1) + base_value - prediction)
    if not bool(np.all(error <= abs_tol + rel_tol * np.abs(prediction))):
        raise ShapAdditivityError(
            "SHAP values do not reproduce the model predictions",
            [{"field": "shap_values", "issue": f"additivity violated for {family}"}],
        )

    per_well = [
        WellAttribution(
            well_id=str(w), n_samples=int((wells == w).sum()),
            mean_prediction=float(np.mean(prediction[wells == w])),
            feature_importance=_attributions(values[wells == w], names),
        )
        for w in sorted(set(wells.tolist()))
    ]
    summary = ShapSummary(
        model_type=family, n_samples=n, n_wells=len(per_well), features=names,
        derived_features=[DELTA_LOG_R] if DELTA_LOG_R in names else [],
        base_value=base_value, feature_importance=_attributions(values, names),
        per_well=per_well,
        additivity=AdditivityCheck(max_abs_error=float(error.max()),
                                   abs_tolerance=abs_tol, rel_tolerance=rel_tol),
    )
    for arr in (values, prediction, wells, depth):
        arr.setflags(write=False)
    return ShapExplanation(summary=summary, values=values, predictions=prediction,
                           well_ids=wells, depths=depth)


def _membership_error(issue: str) -> ExplainabilityError:
    return ExplainabilityError(
        "Explained rows are not the run's development set",
        [{"field": "development", "issue": issue}],
    )


def require_run_development(run: ProtocolRun, dev: DevelopmentSet) -> None:
    """``dev`` must be exactly the run's development rows and hold no holdout well.

    Checked against the run's own record: the per-well scopes (business id, physical
    key and aliased member uploads), the out-of-fold prediction rows (``well_id``,
    ``group_key``, ``depth_m`` in development order) and the holdout scope / prediction
    rows, whose every identifier must be absent from ``dev``.

    Raises:
        ExplainabilityError: membership differs or a holdout identifier is present.
    """
    result = run.result
    holdout = result.metrics.holdout
    held: set[str] = {r.well_id for r in result.holdout_predictions}
    held |= {r.group_key for r in result.holdout_predictions}
    if holdout is not None:
        held |= {k for k in (holdout.well_id, holdout.physical_well_key) if k is not None}
        held |= set(holdout.member_well_ids)
    dev_ids = (
        {str(w) for w in dev.well_ids.tolist()} | {str(g) for g in dev.groups.tolist()}
        | set(dev.group_order) | set(dev.identity_keys)
        | {m for members in dev.group_members.values() for m in members}
    )
    if held & dev_ids:
        raise _membership_error("holdout well or alias in development set")

    per_well = result.metrics.per_well
    expected_members = {s.physical_well_key: list(s.member_well_ids) for s in per_well}
    if (set(dev.group_order) != set(expected_members)
            or len(dev.group_order) != len(expected_members)
            or {str(w) for w in dev.well_ids.tolist()} != {s.well_id for s in per_well}
            or {k: list(v) for k, v in dev.group_members.items()} != expected_members):
        raise _membership_error("development wells differ from the run")
    rows = [(r.well_id, r.group_key, r.depth_m) for r in result.oof_predictions]
    supplied = list(zip((str(w) for w in dev.well_ids.tolist()),
                        (str(g) for g in dev.groups.tolist()),
                        (float(d) for d in dev.depths.tolist()), strict=True))
    if rows != supplied:
        raise _membership_error("development rows differ from the run")


def explain_protocol_run(run: ProtocolRun, dev: DevelopmentSet) -> ShapExplanation:
    """Explain a protocol run's full-development estimator on the development rows.

    The explained model is the CV+ predictor's single full-fit pipeline (the
    ``ensemble=False`` point estimator, fit on development wells only). ``dev`` must be
    the run's own development set (:func:`require_run_development`); the reserved
    holdout - or any alias of it - is never an input.
    """
    require_run_development(run, dev)
    full, _ = fitted_pipelines(run.final_predictor)
    X = select_declared_predictors(dev.X, list(run.result.predictor_columns))
    explanation = explain_pipeline(full, X, well_ids=dev.well_ids, depths=dev.depths)
    if explanation.summary.model_type != run.result.model_type:
        raise ExplainabilityError(
            "Explained model differs from the run's model family",
            [{"field": "model_type", "issue": "mismatch"}],
        )
    return explanation


def explain_champion(run: DualProtocolRun) -> ShapExplanation:
    """TreeSHAP of the Protocol B champion (SPEC 5.6 ``feature_importance`` source)."""
    if run.development is None:
        raise ExplainabilityError(
            "Run has no development set", [{"field": "development", "issue": "missing"}]
        )
    champion = run.report.champion.model_type
    return explain_protocol_run(run.runs[(champion, "B")], run.development)
