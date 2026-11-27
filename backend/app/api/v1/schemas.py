"""Strict Pydantic v2 request/response schemas for ``/api/v1``.

Every model forbids unknown fields and NaN/Infinity (``allow_inf_nan=False``); JSON
bodies containing ``NaN``/``Infinity`` literals are rejected with 422 before any
service code runs. Response numerics are finite by construction (SPEC 3.4.4).
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictFloat,
    StrictInt,
    StringConstraints,
    field_validator,
)

WellIdStr = Annotated[str, StringConstraints(min_length=1, max_length=64,
                                             pattern=r"^[A-Za-z0-9_-]+$")]
WELL_ID_PATTERN = r"^[A-Za-z0-9_-]{1,64}$"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


class _Out(BaseModel):
    model_config = ConfigDict(allow_inf_nan=False)


# --------------------------------------------------------------------- health


class HealthResponse(_Out):
    status: Literal["ok"]
    timestamp: datetime


class ReadyResponse(_Out):
    status: Literal["ready"]
    checks: dict[str, Literal["ok"]]
    timestamp: datetime


# --------------------------------------------------------------------- wells


class WellCreate(_Strict):
    well_id: WellIdStr
    well_name: Annotated[str, StringConstraints(min_length=1, max_length=255)]
    field_name: Annotated[str, StringConstraints(max_length=255)] | None = None
    operator: Annotated[str, StringConstraints(max_length=255)] | None = None
    spud_date: date | None = None
    latitude: float | None = Field(default=None, ge=-90.0, le=90.0)
    longitude: float | None = Field(default=None, ge=-180.0, le=180.0)
    kb_elevation_m: float | None = None
    total_depth_m: float | None = Field(default=None, gt=0.0)
    osdu_well_id: Annotated[str, StringConstraints(max_length=255)] | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class WellResponse(_Out):
    id: uuid.UUID
    well_id: str
    well_name: str
    tenant_id: str
    created_at: datetime


# --------------------------------------------------------------------- ingest


class IngestForm(_Strict):
    """Multipart form fields of ``POST /wells/{well_id}/curves/ingest`` (SPEC 2.6)."""

    file_format: Literal["LAS", "CSV"]
    depth_unit: Literal["m", "ft"] = "m"
    null_value: float = -999.25
    bit_size_in: float = Field(default=8.5, ge=4.0, le=24.0)


class IngestAccepted(_Out):
    job_id: uuid.UUID
    status: str
    well_id: str
    raw_sha256: str
    message: str


class ErrorBody(_Out):
    code: str
    message: str
    details: list[dict[str, str]] = Field(default_factory=list)


class IngestValidation(_Out):
    row_count: int
    available_mnemonics: list[str]
    dropped_columns: list[str]
    blocked_columns: list[str] = Field(default_factory=list)
    warnings: list[str]


class IngestJobResponse(_Out):
    job_id: uuid.UUID
    status: str
    well_id: str
    curve_version: int | None = None
    sha256: str | None = None
    validation: IngestValidation | None = None
    error: ErrorBody | None = None
    created_at: datetime
    completed_at: datetime | None = None


# --------------------------------------------------------------------- experiments


class ExperimentCreate(_Strict):
    experiment_name: Annotated[str, StringConstraints(min_length=1, max_length=255)]
    protocol: Literal["A", "B"]
    model_type: Literal["RandomForest", "GradientBoosting", "LightGBM", "XGBoost"]
    random_seed: StrictInt = Field(default=42, ge=0, le=2**31 - 1)
    well_ids: list[WellIdStr] = Field(min_length=1, max_length=200)
    holdout_well_id: WellIdStr | None = None
    predictor_columns: list[Annotated[str, StringConstraints(min_length=1, max_length=64)]] \
        = Field(min_length=1, max_length=16)
    hyperparameters: dict[Annotated[str, StringConstraints(max_length=64)],
                          StrictInt | StrictFloat | None] = Field(default_factory=dict)
    conformal_alpha: float = 0.10

    @field_validator("conformal_alpha")
    @classmethod
    def _alpha(cls, v: float) -> float:
        if v != 0.10:
            raise ValueError("conformal_alpha must equal 0.10")
        return v

    @field_validator("predictor_columns")
    @classmethod
    def _unique(cls, v: list[str]) -> list[str]:
        if len(set(v)) != len(v):
            raise ValueError("predictor_columns must be duplicate-free")
        return v


class ExperimentAccepted(_Out):
    id: uuid.UUID
    experiment_name: str
    status: str
    input_manifest_sha256: str
    created_at: datetime
    message: str


class AssuranceSummary(_Out):
    data_grade: str
    passed: bool
    blocking_codes: list[str]
    flags: dict[str, Any]


class ExperimentResponse(_Out):
    id: uuid.UUID
    experiment_name: str
    protocol: str
    model_type: str
    status: str
    holdout_well_id: str | None
    evaluation_label: str
    predictor_columns: list[str]
    input_manifest_sha256: str
    metrics: dict[str, Any] | None = None
    conformal: dict[str, Any] | None = None
    optimism_gap: dict[str, Any] | None = None
    shap_summary: dict[str, Any] | None = None
    assurance: AssuranceSummary | None = None
    export: dict[str, Any] | None = None
    error_code: str | None = None
    error_message: str | None = None
    created_at: datetime
    started_at: datetime | None = None
    completed_at: datetime | None = None


class CancelResponse(_Out):
    id: uuid.UUID
    status: str
    completed_at: datetime | None


class PredictionOut(_Out):
    well_id: str
    depth_m: float
    measured_toc: float
    lower_90: float
    prediction: float
    upper_90: float
    residual: float


class PredictionsResponse(_Out):
    experiment_id: uuid.UUID
    set: Literal["oof", "holdout"]
    holdout_well_id: str | None
    evaluation_label: str
    predictions: list[PredictionOut]
    summary: dict[str, Any]


class ScriptExportResponse(_Out):
    experiment_id: uuid.UUID
    files: dict[str, str]
    verification: dict[str, Any]


class CertificateResponse(_Out):
    certificate: dict[str, Any]


# --------------------------------------------------------------------- audit


class LedgerEntry(_Out):
    sequence: int
    event_id: uuid.UUID
    actor_id: str
    action: str
    resource_type: str
    resource_id: uuid.UUID
    payload_hash: str
    prev_hash: str
    record_hash: str
    created_at: str


class LedgerPage(_Out):
    entries: list[LedgerEntry]
    pagination: dict[str, int]


class VerifyRequest(_Strict):
    from_sequence: StrictInt = Field(default=1, ge=1)
    to_sequence: StrictInt | None = Field(default=None, ge=1)
