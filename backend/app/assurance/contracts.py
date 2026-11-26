"""Pydantic v2 contracts for the Red-Team Assurance Gate (docs/SPEC.md Section 4.1).

Field names, enums and constants follow the SPEC 4.1 JSON schema exactly. The schema
does not set ``additionalProperties: false``, so a few extra diagnostic fields
(``violations``, ``failure_codes``, ``blocking_codes``, ``stage``, sample counts,
``holdout_missing_features``) are included to map gate outcomes onto SPEC 3.3 error codes
without re-deriving them.

Optional SPEC 4.1 properties typed ``number``/``string``/``const false`` (``effect_size``,
``test_distribution``, ``bit_size_in``, ``source_unit``, ``conversion``,
``fold_well_overlap``) are **omitted** from serialized output when absent, never emitted
as ``null``.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, ClassVar, Final, Literal
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SerializerFunctionWrapHandler,
    field_validator,
    model_serializer,
    model_validator,
)

from backend.app.petrophysics.contracts import (
    DEPTH_COLUMN,
    WELL_ID_COLUMN,
    WashoutInterval,
)

LEAKAGE_PATTERN_TEXT: Final = "(?i)(toc|passey|lom|rx_eval|stdev|pyrolysis|s1|s2)"
EXCLUDED_IDENTIFIERS: Final[tuple[str, str]] = (WELL_ID_COLUMN, DEPTH_COLUMN)
GROUP_COLUMN: Final = "physical_well_key"

PredictorName = Literal["GR", "RHOB", "NPHI", "DT", "LOG10_RES", "CALI"]
DataGrade = Literal["A", "B", "C", "D"]
DriftSeverity = Literal["none", "low", "medium", "high"]
Protocol = Literal["A", "B"]
GateStage = Literal["preflight", "evaluation"]
ViolationCode = Literal["LEAKAGE_DETECTED", "FORBIDDEN_PREDICTOR", "VALIDATION_ERROR"]
BlindWellFailureCode = Literal["INSUFFICIENT_WELLS", "HOLDOUT_ALIASES_DEVELOPMENT_WELL",
                               "FOLD_WELL_OVERLAP", "NON_LOGO_FOLDS",
                               "PASSEY_UNFITTABLE_FOLD"]


class _Contract(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", allow_inf_nan=False)

    # Optional schema properties that must be omitted (not ``null``) when absent.
    _omit_if_none: ClassVar[frozenset[str]] = frozenset()

    @model_serializer(mode="wrap")
    def _drop_absent_optionals(self, handler: SerializerFunctionWrapHandler) -> Any:
        data = handler(self)
        if isinstance(data, dict):
            for name in self._omit_if_none:
                if name in data and data[name] is None:
                    del data[name]
        return data


# --------------------------------------------------------------------- leakage firewall


class CurveProvenance(_Contract):
    _omit_if_none = frozenset({"source_unit", "conversion"})

    source_name: str
    canonical_name: str
    source_unit: str | None = None
    conversion: str | None = None


class FirewallViolation(_Contract):
    """One rejected column. ``source`` is where it was found."""

    column: str
    code: ViolationCode
    source: Literal["predictor_columns", "uploaded_curve"]
    well_id: str | None = None
    issue: str


class LeakageFirewallCheck(_Contract):
    passed: bool
    leakage_pattern: Literal["(?i)(toc|passey|lom|rx_eval|stdev|pyrolysis|s1|s2)"] = (
        "(?i)(toc|passey|lom|rx_eval|stdev|pyrolysis|s1|s2)"
    )
    blocked_columns: list[str]
    predictor_columns_used: list[PredictorName]
    derived_features: list[Literal["DELTA_LOG_R"]] = Field(default_factory=list)
    target_column: Literal["MEASURED_TOC"] = "MEASURED_TOC"
    curve_provenance: dict[str, CurveProvenance] = Field(default_factory=dict)
    excluded_identifiers: list[str] = Field(default_factory=lambda: list(EXCLUDED_IDENTIFIERS))
    violations: list[FirewallViolation] = Field(default_factory=list)

    @field_validator("excluded_identifiers")
    @classmethod
    def _const_identifiers(cls, v: list[str]) -> list[str]:
        if tuple(v) != EXCLUDED_IDENTIFIERS:
            raise ValueError("excluded_identifiers must be exactly ['WELL_ID', 'DEPTH_M']")
        return v

    @model_validator(mode="after")
    def _consistent(self) -> LeakageFirewallCheck:
        if self.passed != (not self.blocked_columns and not self.violations):
            raise ValueError("passed must be True iff nothing was blocked")
        if len(set(self.predictor_columns_used)) != len(self.predictor_columns_used):
            raise ValueError("predictor_columns_used must be duplicate-free")
        return self


# --------------------------------------------------------------------- blind well


class BlindWellIntegrityCheck(_Contract):
    """SPEC 4.1: ``fold_well_overlap`` is ``const false``.

    It is ``False`` only when the folds were verified overlap-free; when an overlap (or a
    holdout alias) was detected, or the folds could not be verified, it is ``None`` and
    omitted from the serialized document - ``failure_codes`` carries the reason.
    """

    _omit_if_none = frozenset({"fold_well_overlap"})

    status: Literal["passed", "failed", "not_applicable"]
    passed: bool | None
    protocol: Protocol
    evaluation_label: Literal["within_well_interpolation", "blind_well"]
    cv_strategy: Literal["KFold", "LeaveOneGroupOut"]
    group_column: str = GROUP_COLUMN
    n_development_wells: int = Field(ge=0)
    holdout_well_id: str | None = None
    train_wells: list[str] = Field(default_factory=list)
    test_wells: list[str] = Field(default_factory=list)
    fold_well_overlap: Literal[False] | None = None
    failure_codes: list[BlindWellFailureCode] = Field(default_factory=list)
    # Diagnostic: held-out group of each fold whose training rows cannot fit Passey.
    unfittable_folds: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _consistent(self) -> BlindWellIntegrityCheck:
        if self.protocol == "A":
            if (self.status, self.passed, self.cv_strategy, self.evaluation_label) != (
                "not_applicable", None, "KFold", "within_well_interpolation"
            ):
                raise ValueError("Protocol A is within-well interpolation (not_applicable)")
        else:
            if self.status == "not_applicable" or self.passed != (self.status == "passed"):
                raise ValueError("Protocol B status must be passed/failed with matching flag")
            if (self.cv_strategy, self.evaluation_label) != ("LeaveOneGroupOut", "blind_well"):
                raise ValueError("Protocol B uses LeaveOneGroupOut blind-well evaluation")
            if self.status == "passed" and (
                self.fold_well_overlap is not False or self.failure_codes
            ):
                raise ValueError("A passing blind-well check has verified folds, no failures")
        return self


# --------------------------------------------------------------------- bounds / washout


class ColumnBoundsStats(_Contract):
    min_bound: float
    max_bound: float
    actual_min: float | None
    actual_max: float | None
    out_of_bounds_count: int = Field(ge=0)
    null_count: int = Field(ge=0)
    total_count: int = Field(ge=0)
    passed: bool


class PhysicalBoundsCheck(_Contract):
    passed: bool
    column_stats: dict[str, ColumnBoundsStats]
    # Diagnostic (SPEC 3.4.4): wells lacking a usable MEASURED_TOC target.
    wells_missing_target: list[str] = Field(default_factory=list)


class WashoutAnalysisCheck(_Contract):
    _omit_if_none = frozenset({"bit_size_in"})

    passed: bool
    bit_size_in: float | None = None
    total_intervals: int = Field(ge=0)
    severe_intervals: int = Field(ge=0)
    intervals: list[WashoutInterval]
    affected_depth_fraction: float = Field(ge=0.0, le=1.0)


# --------------------------------------------------------------------- drift


class DriftFlag(_Contract):
    _omit_if_none = frozenset({"effect_size"})

    feature: str
    test_statistic: float
    p_value: float
    effect_size: float | None = None
    drifted: bool
    drift_severity: DriftSeverity
    n_reference: int = Field(ge=0)
    n_test: int = Field(ge=0)

    @model_validator(mode="after")
    def _consistent(self) -> DriftFlag:
        if self.drifted != (self.drift_severity != "none"):
            raise ValueError("drifted must be True iff drift_severity != 'none'")
        return self


class CovariateDriftCheck(_Contract):
    _omit_if_none = frozenset({"test_distribution"})

    passed: bool
    reference_distribution: str
    test_distribution: str | None = None
    drift_flags: list[DriftFlag]
    # Development predictors the reserved holdout does not carry (no finite samples).
    holdout_missing_features: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------- gate result


class AssuranceChecks(_Contract):
    leakage_firewall: LeakageFirewallCheck
    blind_well_integrity: BlindWellIntegrityCheck
    physical_bounds: PhysicalBoundsCheck
    washout_analysis: WashoutAnalysisCheck
    covariate_drift: CovariateDriftCheck


class RedTeamGateResult(_Contract):
    """SPEC 4.1 ``AssuranceGateResult``."""

    experiment_id: UUID
    evaluated_at: datetime
    stage: GateStage
    data_grade: DataGrade
    passed: bool
    checks: AssuranceChecks
    blocking_codes: list[str] = Field(default_factory=list)

    @field_validator("evaluated_at")
    @classmethod
    def _utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("evaluated_at must be timezone-aware")
        return v.astimezone(UTC)

    @model_validator(mode="after")
    def _consistent(self) -> RedTeamGateResult:
        if self.passed != (self.data_grade != "D" and not self.blocking_codes):
            raise ValueError("passed must be False for Grade D or any blocking code")
        return self
