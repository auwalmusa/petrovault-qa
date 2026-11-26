"""Frozen petrophysics constants and Pydantic v2 contracts (docs/SPEC.md Section 2)."""

from __future__ import annotations

import re
from typing import Final, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

# --------------------------------------------------------------------- SPEC 2.1a

LEAKAGE_PATTERN: Final = re.compile(r"(?i)(toc|passey|lom|rx_eval|stdev|pyrolysis|s1|s2)")

PREDICTOR_ALLOWLIST: Final[frozenset[str]] = frozenset(
    {"GR", "RHOB", "NPHI", "DT", "LOG10_RES", "CALI"}
)
# Deterministic column order for projected frames / predictor matrices.
PREDICTOR_ORDER: Final[tuple[str, ...]] = ("GR", "RHOB", "NPHI", "DT", "LOG10_RES", "CALI")
WELL_ID_COLUMN: Final = "WELL_ID"
DEPTH_COLUMN: Final = "DEPTH_M"
DELTA_LOG_R: Final = "DELTA_LOG_R"
TARGET_COLUMN: Final = "MEASURED_TOC"
RESERVED_NON_PREDICTORS: Final[frozenset[str]] = frozenset(
    {WELL_ID_COLUMN, DEPTH_COLUMN, DELTA_LOG_R}
)


def is_leaky(name: str) -> bool:
    """SPEC 2.1a: substring-search semantics (``search()``, never ``match()``)."""
    return LEAKAGE_PATTERN.search(name) is not None


# --------------------------------------------------------------------- SPEC 2.2 / 2.3

NULL_VALUE: Final = -999.25
PHYSICAL_BOUNDS: Final[dict[str, tuple[float, float]]] = {
    "GR": (0.0, 500.0),
    "RHOB": (1.0, 3.5),
    "NPHI": (-0.15, 1.0),
    "DT": (40.0, 200.0),
    "LOG10_RES": (-2.0, 6.0),
    "CALI": (4.0, 24.0),
    "MEASURED_TOC": (0.0, 30.0),
}
DEPTH_BOUNDS_M: Final[tuple[float, float]] = (0.0, 15000.0)  # exclusive: 0 < DEPTH_M < 15000

# --------------------------------------------------------------------- SPEC 2.5

DEFAULT_BIT_SIZE_IN: Final = 8.5
BIT_SIZE_BOUNDS_IN: Final[tuple[float, float]] = (4.0, 24.0)  # SPEC 2.6 payload bounds
WASHOUT_MINOR_RATIO: Final = 1.1
WASHOUT_MODERATE_RATIO: Final = 1.25
WASHOUT_SEVERE_RATIO: Final = 1.5
WASHOUT_MIN_INTERVAL_M: Final = 0.5

Severity = Literal["minor", "moderate", "severe"]

_WELL_ID_RE: Final = re.compile(r"^[A-Za-z0-9_-]+$")


class CurveIngestPayload(BaseModel):
    """Validated payload for LAS/CSV curve ingest (SPEC 2.6)."""

    well_id: str = Field(..., min_length=1, max_length=64)
    file_format: Literal["LAS", "CSV"] = Field(...)
    depth_unit: Literal["m", "ft"] = Field(default="m")
    null_value: float = Field(default=NULL_VALUE)
    bit_size_in: float = Field(default=DEFAULT_BIT_SIZE_IN, ge=4.0, le=24.0)

    @field_validator("well_id")
    @classmethod
    def validate_well_id(cls, v: str) -> str:
        if not _WELL_ID_RE.match(v):
            raise ValueError("well_id must be alphanumeric with dashes/underscores")
        return v


class WellIdentity(BaseModel):
    """Every normalized physical identifier a LAS header carries (SPEC 5.1.2 step 1).

    ``physical_well_key`` is the single precedence-selected key (UWI > API > WELLID >
    WELL_NAME > WELL); ``header_identifiers`` keeps *each* present header identifier
    normalized with ``physical_well_key()`` so a file carrying only ``WELL`` still aliases
    a file whose UWI-anchored key differs but whose ``WELL`` name matches. ``tokens`` is
    the sorted, de-duplicated set of all of them (always including the physical key).
    """

    model_config = ConfigDict(frozen=True)

    physical_well_key: str
    header_identifiers: dict[str, str] = Field(default_factory=dict)
    tokens: tuple[str, ...] = ()

    @classmethod
    def build(cls, physical_key: str, header_identifiers: dict[str, str]) -> WellIdentity:
        present = {k: v for k, v in header_identifiers.items() if v}
        tokens = tuple(sorted({physical_key, *present.values()} - {""}))
        return cls(physical_well_key=physical_key, header_identifiers=present, tokens=tokens)


class WashoutInterval(BaseModel):
    """One caliper washout interval (SPEC 2.5 dataclass + SPEC 4.1 JSON schema)."""

    model_config = ConfigDict(frozen=True)

    well_id: str
    start_depth_m: float
    end_depth_m: float
    max_caliper_in: float
    bit_size_in: float
    severity: Severity


class WashoutAnalysis(BaseModel):
    """Per-well washout summary feeding the SPEC 4.1 ``WashoutAnalysisCheck``."""

    model_config = ConfigDict(frozen=True)

    well_id: str
    caliper_available: bool
    bit_size_in: float
    total_intervals: int = Field(ge=0)
    severe_intervals: int = Field(ge=0)
    intervals: list[WashoutInterval]
    affected_depth_fraction: float = Field(ge=0.0, le=1.0)


class CurveValidationResult(BaseModel):
    """Result of curve validation (SPEC 2.6, field-for-field).

    ``curve_provenance`` maps canonical name -> {source_name, normalized_name,
    canonical_name, source_unit, target_unit, conversion, alias_registry_version}.
    """

    is_valid: bool
    row_count: int
    depth_range: tuple[float, float]
    available_mnemonics: list[str]
    has_measured_toc: bool
    null_counts: dict[str, int]
    out_of_bounds_counts: dict[str, int]
    washout_intervals: list[WashoutInterval]
    blocked_columns: list[str]
    dropped_columns: list[str]
    curve_provenance: dict[str, dict[str, str]]
    warnings: list[str]
    errors: list[str]
