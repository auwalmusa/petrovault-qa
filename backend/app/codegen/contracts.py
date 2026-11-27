"""Pydantic v2 contracts of the prediction-parity export bundle (docs/SPEC.md 5.7).

* :class:`PredictorConfig` - ``predictor_config.json`` with exactly the SPEC 5.7.1 keys
  ``{schema_version, experiment_id, predictor_columns, target_column, alpha,
  artifact_sha256, fixture_sha256, expected_sha256, tolerance}``.
* :class:`ParityOutput` - ``parity_expected.json`` (platform) and ``parity_actual.json``
  (template) share one schema: ``row_id, lower_90, prediction, upper_90`` rows plus
  ``coverage_hit_count``.
* :class:`BundleManifest` - ``bundle_manifest.json``: SHA-256 of every bundle file,
  ``signing_key_id`` and ``created_at`` (SPEC 5.7.1), plus additive provenance fields.
  Signed with Ed25519 over its RFC 8785 canonical JSON (``bundle_manifest.sig``).
* :class:`ParityGateResult` - SPEC 5.7.3 step 5 outcome with per-check results.

Approved amendment (pending SPEC text): the fixture is ``parity_fixture.json`` (exact
shortest-round-trip floats, ``null`` for missing predictor values) instead of
``parity_fixture.parquet``, because no Parquet engine is pinned in the runtime stack.
"""

from __future__ import annotations

from typing import Annotated, Any, Final, Literal
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictFloat,
    StrictInt,
    StringConstraints,
    field_validator,
)

from backend.app.assurance.contracts import PredictorName, Protocol
from backend.app.codegen.predictor_template import (
    CONFIG_SCHEMA_VERSION,
    OUTPUT_COLUMNS,
)
from backend.app.ml.contracts import ALPHA, ModelType

Sha256Hex = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
FixtureKind = Literal["synthetic", "real"]

BUNDLE_SCHEMA_VERSION: Final = "pv-bundle-1"
ABS_TOL: Final = 1e-10
REL_TOL: Final = 1e-10

TEMPLATE_FILE: Final = "predictor_template.py"
CONFIG_FILE: Final = "predictor_config.json"
ARTIFACT_FILE: Final = "fitted_pipeline.joblib"
LOCK_FILE: Final = "requirements.lock"
FIXTURE_FILE: Final = "parity_fixture.json"
EXPECTED_FILE: Final = "parity_expected.json"
MANIFEST_FILE: Final = "bundle_manifest.json"
SIGNATURE_FILE: Final = "bundle_manifest.sig"
ACTUAL_FILE: Final = "parity_actual.json"
# Files hashed in the manifest, in SPEC 5.7.1 order.
HASHED_FILES: Final[tuple[str, ...]] = (
    TEMPLATE_FILE, CONFIG_FILE, ARTIFACT_FILE, LOCK_FILE, FIXTURE_FILE, EXPECTED_FILE,
)
BUNDLE_FILES: Final[tuple[str, ...]] = (*HASHED_FILES, MANIFEST_FILE, SIGNATURE_FILE)


class _Contract(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", allow_inf_nan=False)


class Tolerance(_Contract):
    """SPEC 5.7.3: ``abs(actual - expected) <= abs + rel * abs(expected)``."""

    abs: float = ABS_TOL
    rel: float = REL_TOL

    @field_validator("abs", "rel")
    @classmethod
    def _pinned(cls, v: float) -> float:
        if v != ABS_TOL:
            raise ValueError("tolerance is pinned to 1e-10")
        return v


class PredictorConfig(_Contract):
    schema_version: Literal["pv-predictor-config-1"] = CONFIG_SCHEMA_VERSION
    experiment_id: UUID
    predictor_columns: list[PredictorName] = Field(min_length=1)
    target_column: Literal["MEASURED_TOC"] = "MEASURED_TOC"
    alpha: float = ALPHA
    artifact_sha256: Sha256Hex
    fixture_sha256: Sha256Hex
    expected_sha256: Sha256Hex
    tolerance: Tolerance = Field(default_factory=Tolerance)

    @field_validator("alpha")
    @classmethod
    def _alpha(cls, v: float) -> float:
        if v != ALPHA:
            raise ValueError("alpha must equal 0.10")
        return v

    @field_validator("predictor_columns")
    @classmethod
    def _unique(cls, v: list[PredictorName]) -> list[PredictorName]:
        if len(set(v)) != len(v):
            raise ValueError("predictor_columns must be duplicate-free")
        return v


class ParityRow(_Contract):
    """One output row; SPEC 5.7.3 "same dtypes": ``row_id`` is an int (never a bool) and
    the three values are JSON floats (an integer literal such as ``2`` is rejected)."""

    row_id: StrictInt = Field(ge=0)
    lower_90: StrictFloat
    prediction: StrictFloat
    upper_90: StrictFloat

    @field_validator("lower_90", "prediction", "upper_90", mode="before")
    @classmethod
    def _float_dtype(cls, v: Any) -> Any:
        if not isinstance(v, float):
            raise ValueError("must be a float")  # noqa: TRY004 - pydantic needs ValueError
        return v


class ParityOutput(_Contract):
    """Shared schema of ``parity_expected.json`` and the template's actual output.

    Every field is required (no defaults can mask a missing field) and
    ``coverage_hit_count`` is a non-negative integer: a labelled fixture is mandatory,
    so ``null == null`` can never satisfy the hit-count check.
    """

    schema_version: Literal["pv-parity-output-1"]
    columns: list[str]
    rows: list[ParityRow] = Field(min_length=1)
    coverage_hit_count: StrictInt = Field(ge=0)

    @field_validator("columns")
    @classmethod
    def _columns(cls, v: list[str]) -> list[str]:
        if tuple(v) != OUTPUT_COLUMNS:
            raise ValueError("columns must be row_id, lower_90, prediction, upper_90")
        return v


class BundleSource(_Contract):
    """Provenance of the exported artifact (additive to SPEC 5.7.1)."""

    model_type: ModelType
    protocol: Protocol
    predictor_columns: list[PredictorName]
    mapie_version: Literal["1.6.0"]
    report_sha256: Sha256Hex | None = None
    input_dataset_sha256: list[Sha256Hex] = Field(default_factory=list)


class BundleManifest(_Contract):
    schema_version: Literal["pv-bundle-1"] = BUNDLE_SCHEMA_VERSION
    experiment_id: UUID
    created_at: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$")
    signing_key_id: str = Field(min_length=1, max_length=128)
    files: dict[str, Sha256Hex]
    fixture_kind: FixtureKind
    row_count: StrictInt = Field(ge=1)
    coverage_hit_count: StrictInt = Field(ge=0)
    tolerance: Tolerance = Field(default_factory=Tolerance)
    source: BundleSource

    @field_validator("files")
    @classmethod
    def _files(cls, v: dict[str, str]) -> dict[str, str]:
        if set(v) != set(HASHED_FILES):
            raise ValueError("manifest must hash exactly the bundle files")
        return v


class ParityChecks(_Contract):
    """Per-check results of SPEC 5.7.3 (``False`` for checks never reached)."""

    signature_valid: bool = False
    file_hashes_valid: bool = False
    template_exit_ok: bool = False
    schema_match: bool = False
    row_order_match: bool = False
    coverage_hit_count_match: bool = False
    values_within_tolerance: bool = False


class ParityGateResult(_Contract):
    parity_gate_passed: bool
    experiment_id: UUID | None = None
    bundle_manifest_sha256: Sha256Hex | None = None
    fixture_kind: FixtureKind | None = None
    row_count: int = Field(default=0, ge=0)
    coverage_hit_count: int | None = None
    max_abs_diff: float | None = Field(default=None, ge=0.0)
    tolerance: Tolerance = Field(default_factory=Tolerance)
    checks: ParityChecks = Field(default_factory=ParityChecks)
    failure: str | None = None

    def ledger_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = self.model_dump(mode="json")
        return payload
