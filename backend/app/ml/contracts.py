"""Pydantic v2 contracts for Dual-Protocol CV and MAPIE conformal inference.

Field names follow docs/SPEC.md Sections 3.4.4 (``GET /experiments/{id}`` and
``/predictions``), 5.3, 5.4 and 5.6 (``metrics.json``): conformal limits are
``lower_90`` / ``prediction`` / ``upper_90`` (the retired ``p10``/``p50``/``p90`` names
are never emitted - the bounds of a 90% conformal interval are not quantiles), R2 is the
``{value, reason, n_samples}`` object, and every scope (``pooled_oof``, ``per_well``,
``holdout``) is reported separately.

The SPEC 5.6 schemas do not set ``additionalProperties: false``; the extra fields here
(fold provenance, model seeds, the optimism gap and champion ranking) are additive.

Every model forbids NaN/Infinity (``allow_inf_nan=False``) and :meth:`DualProtocolReport.
to_json` serializes with ``allow_nan=False`` (SPEC 5.4 finite-JSON rule).
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any, Final, Literal
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictFloat,
    StrictInt,
    field_validator,
    model_validator,
)

from backend.app.assurance.canonical_json import canonicalize
from backend.app.assurance.contracts import PredictorName, Protocol, RedTeamGateResult

ModelType = Literal["RandomForest", "GradientBoosting", "LightGBM", "XGBoost"]
MODEL_TYPES: Final[tuple[ModelType, ...]] = (
    "RandomForest", "GradientBoosting", "LightGBM", "XGBoost"
)
EvaluationLabel = Literal["within_well_interpolation", "blind_well"]
CvStrategy = Literal["KFold", "LeaveOneGroupOut"]
R2Reason = Literal["insufficient_samples", "constant_target"]
# Strict: a JSON ``true`` must never be coerced to ``1`` (or ``1.5`` to an int) before
# ``models.resolve_hyperparameters`` gets to reject it.
HyperparameterValue = StrictInt | StrictFloat | None

ALPHA: Final = 0.10
NOMINAL_COVERAGE: Final = 0.90
CONFORMAL_METHOD: Final = "plus"
COVERAGE_NOTE: Final = (
    "90% is nominal marginal coverage; depth samples within a well are correlated, so "
    "empirical coverage is not an independent-sample guarantee."
)
OOF_INTERVAL_STRATEGY: Final = "nested_cv_plus"
INTERVAL_BRACKETING: Final = "widen_to_prediction"
CHAMPION_CRITERION: Final = "min_protocol_b_pooled_oof_rmse"
CHAMPION_TIE_BREAKERS: Final[tuple[str, ...]] = ("protocol_b_pooled_oof_mae", "model_order")
REPORT_SCHEMA_VERSION: Final = "t10.1"


def evaluation_label(protocol: Protocol) -> EvaluationLabel:
    return "blind_well" if protocol == "B" else "within_well_interpolation"


def cv_strategy(protocol: Protocol) -> CvStrategy:
    return "LeaveOneGroupOut" if protocol == "B" else "KFold"


class _Contract(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", allow_inf_nan=False)


# --------------------------------------------------------------------- metrics (SPEC 5.4)


class R2Metric(_Contract):
    """SPEC 5.4 R2 object; ``value`` is ``None`` exactly when ``reason`` is set."""

    value: float | None
    reason: R2Reason | None
    n_samples: int = Field(ge=0)

    @model_validator(mode="after")
    def _reason_iff_undefined(self) -> R2Metric:
        if (self.value is None) == (self.reason is None):
            raise ValueError("R2 value must be null exactly when a reason is given")
        return self


class ScopeMetrics(_Contract):
    """SPEC 5.6 ``ScopeMetrics`` for one reporting scope.

    ``well_id`` is the v1 business well identifier - the same value carried by
    ``PredictionRow.well_id`` and the report's ``holdout_well_id`` - so scopes and
    prediction rows join directly on ``well_id``. ``physical_well_key`` is the canonical
    physical-well group key (the LOGO grouping unit, ``PredictionRow.group_key``).
    Both are ``None`` for ``pooled_oof``. ``member_well_ids`` lists every business well
    id (aliased upload) that forms the group.
    """

    well_id: str | None = None
    physical_well_key: str | None = None
    member_well_ids: list[str] = Field(default_factory=list)
    n_samples: int = Field(ge=1)
    n_wells: int = Field(ge=1)
    rmse: float = Field(ge=0.0)
    mae: float = Field(ge=0.0)
    r2: R2Metric
    coverage_90: float = Field(ge=0.0, le=1.0)
    coverage_hit_count: int = Field(ge=0)
    mpiw_90: float = Field(ge=0.0)

    @model_validator(mode="after")
    def _counts(self) -> ScopeMetrics:
        if self.coverage_hit_count > self.n_samples or self.r2.n_samples != self.n_samples:
            raise ValueError("hit count / R2 sample count inconsistent with n_samples")
        return self


class MetricsBlock(_Contract):
    """SPEC 5.6 ``metrics``: scopes reported separately, never blended."""

    pooled_oof: ScopeMetrics
    per_well: list[ScopeMetrics]
    holdout: ScopeMetrics | None
    coverage_note: str = COVERAGE_NOTE


class FoldMetrics(_Contract):
    """SPEC 5.6 ``per_fold_metrics`` entry plus the executed fold's provenance.

    ``fold`` is 1-based; ``model_seed = get_model_seed(random_seed, fold)``.
    ``test_well_id`` is the held-out business well id (Protocol B) or ``None``
    (Protocol A); ``train_groups`` / ``test_groups`` are physical-well group keys.
    """

    fold: int = Field(ge=1)
    test_well_id: str | None
    train_groups: list[str]
    test_groups: list[str]
    n_train: int = Field(ge=1)
    n_test: int = Field(ge=1)
    model_seed: int
    rmse: float = Field(ge=0.0)
    mae: float = Field(ge=0.0)
    r2: R2Metric
    coverage_90: float = Field(ge=0.0, le=1.0)
    coverage_hit_count: int = Field(ge=0)
    mpiw_90: float = Field(ge=0.0)


class ConformalSummary(_Contract):
    """SPEC 5.6 ``conformal`` block.

    ``mapie_version`` reports the library actually used (MAPIE 1.x
    ``CrossConformalRegressor``, method ``plus`` - pending SPEC amendment of the 0.8.6
    pin). ``oof_interval_strategy`` documents that OOF intervals come from a CV+ model
    calibrated only on each outer fold's training wells. ``widened_*_rows`` count the
    intervals widened outwards to contain the point prediction (``interval_bracketing``).
    """

    alpha: float = ALPHA
    nominal_coverage: float = NOMINAL_COVERAGE
    mapie_version: str
    method: Literal["plus"] = CONFORMAL_METHOD
    cv_strategy: CvStrategy
    oof_interval_strategy: Literal["nested_cv_plus"] = OOF_INTERVAL_STRATEGY
    interval_bracketing: Literal["widen_to_prediction"] = INTERVAL_BRACKETING
    widened_oof_rows: int = Field(default=0, ge=0)
    widened_holdout_rows: int = Field(default=0, ge=0)

    @field_validator("alpha")
    @classmethod
    def _alpha(cls, v: float) -> float:
        if v != ALPHA:
            raise ValueError("alpha must equal 0.10")
        return v

    @field_validator("nominal_coverage")
    @classmethod
    def _nominal(cls, v: float) -> float:
        if v != NOMINAL_COVERAGE:
            raise ValueError("nominal_coverage must equal 0.90")
        return v


# --------------------------------------------------------------------- predictions


class PredictionRow(_Contract):
    """SPEC 3.4.4 ``/predictions`` row; ``residual = measured_toc - prediction``."""

    well_id: str
    group_key: str
    depth_m: float
    measured_toc: float
    lower_90: float
    prediction: float
    upper_90: float
    residual: float

    @model_validator(mode="after")
    def _monotone(self) -> PredictionRow:
        if not self.lower_90 <= self.prediction <= self.upper_90:
            raise ValueError("lower_90 <= prediction <= upper_90 must hold")
        return self


# --------------------------------------------------------------------- per protocol


class ProtocolResult(_Contract):
    """One model family under one protocol (SPEC 5.6 ``ExperimentMetrics`` subset;
    TreeSHAP ``feature_importance`` is produced by a later task)."""

    protocol: Protocol
    evaluation_label: EvaluationLabel
    model_type: ModelType
    random_seed: int
    predictor_columns: list[PredictorName]
    derived_features: list[Literal["DELTA_LOG_R"]]
    hyperparameters: dict[str, HyperparameterValue]
    metrics: MetricsBlock
    conformal: ConformalSummary
    per_fold_metrics: list[FoldMetrics]
    oof_predictions: list[PredictionRow]
    holdout_predictions: list[PredictionRow]

    @model_validator(mode="after")
    def _labels(self) -> ProtocolResult:
        if self.evaluation_label != evaluation_label(self.protocol):
            raise ValueError("evaluation_label does not match protocol")
        if self.conformal.cv_strategy != cv_strategy(self.protocol):
            raise ValueError("cv_strategy does not match protocol")
        return self


class OptimismGap(_Contract):
    """Leakage-illusion gap between Protocol A and Protocol B pooled OOF metrics.

    Signs are oriented so that a **positive** gap means Protocol A (row CV) looks better
    than blind-well Protocol B: ``rmse_gap = rmse_B - rmse_A``, ``mae_gap = mae_B -
    mae_A``, ``r2_gap = r2_A - r2_B`` (``None`` when either R2 is undefined).
    """

    rmse_gap: float
    mae_gap: float
    r2_gap: float | None


class ModelCandidate(_Contract):
    model_type: ModelType
    protocol_a: ProtocolResult
    protocol_b: ProtocolResult
    optimism_gap: OptimismGap


class ChampionRank(_Contract):
    rank: int = Field(ge=1)
    model_type: ModelType
    protocol_b_pooled_oof_rmse: float
    protocol_b_pooled_oof_mae: float


class ChampionSelection(_Contract):
    """Champion = lowest Protocol B pooled-OOF RMSE; ties -> MAE -> fixed model order.

    The reserved holdout never participates in selection.
    """

    model_type: ModelType
    protocol: Literal["B"] = "B"
    criterion: Literal["min_protocol_b_pooled_oof_rmse"] = CHAMPION_CRITERION
    tie_breakers: list[str] = Field(default_factory=lambda: list(CHAMPION_TIE_BREAKERS))
    ranking: list[ChampionRank]


# --------------------------------------------------------------------- run config / report


class DualProtocolConfig(_Contract):
    """Run configuration (maps onto the SPEC 3.4.4 ``POST /experiments`` fields).

    ``predictor_columns`` is required, non-empty and duplicate-free (SPEC 3.4.4): the
    fitted feature set is always the one explicitly declared, never a cross-well
    intersection computed from the uploaded curves.
    """

    experiment_id: UUID
    random_seed: int = 42
    conformal_alpha: float = ALPHA
    predictor_columns: list[str] = Field(min_length=1)
    model_types: list[ModelType] = Field(default_factory=lambda: list(MODEL_TYPES))
    hyperparameters: dict[ModelType, dict[str, HyperparameterValue]] = Field(
        default_factory=dict
    )
    evaluated_at: datetime | None = None

    @field_validator("conformal_alpha")
    @classmethod
    def _alpha(cls, v: float) -> float:
        if v != ALPHA:
            raise ValueError("conformal_alpha must equal 0.10")
        return v

    @field_validator("predictor_columns")
    @classmethod
    def _predictors(cls, v: list[str]) -> list[str]:
        if len(set(v)) != len(v):
            raise ValueError("predictor_columns must be duplicate-free")
        return v

    @field_validator("model_types")
    @classmethod
    def _models(cls, v: list[ModelType]) -> list[ModelType]:
        if not v or len(set(v)) != len(v):
            raise ValueError("model_types must be non-empty and duplicate-free")
        return v

    @field_validator("evaluated_at")
    @classmethod
    def _utc(cls, v: datetime | None) -> datetime | None:
        if v is not None and v.tzinfo is None:
            raise ValueError("evaluated_at must be timezone-aware")
        return v.astimezone(UTC) if v is not None else None


class DualProtocolReport(_Contract):
    """Complete T-10 run: every candidate under both protocols, champion, assurance."""

    schema_version: Literal["t10.1"] = REPORT_SCHEMA_VERSION
    experiment_id: UUID
    random_seed: int
    predictor_columns: list[PredictorName]
    derived_features: list[Literal["DELTA_LOG_R"]]
    development_groups: list[str]
    well_groups: dict[str, list[str]]
    holdout_well_id: str | None
    holdout_group: str | None
    candidates: list[ModelCandidate]
    champion: ChampionSelection
    assurance: dict[Protocol, RedTeamGateResult]

    def candidate(self, model_type: ModelType) -> ModelCandidate:
        return next(c for c in self.candidates if c.model_type == model_type)

    @property
    def champion_candidate(self) -> ModelCandidate:
        return self.candidate(self.champion.model_type)

    def to_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = self.model_dump(mode="json")
        return payload

    def to_json(self) -> str:
        """Deterministic finite JSON (sorted keys, ``allow_nan=False``)."""
        return json.dumps(self.to_payload(), allow_nan=False, sort_keys=True,
                          separators=(",", ":"))

    def canonical_sha256(self) -> str:
        """SHA-256 of the RFC 8785 canonical JSON (for audit-ledger payloads)."""
        return hashlib.sha256(canonicalize(self.to_payload())).hexdigest()
