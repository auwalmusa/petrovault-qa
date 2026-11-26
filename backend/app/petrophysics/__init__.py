"""Petrophysics engine: LAS ingestion, mnemonic normalization, washout flagging and the
fold-isolated Passey DeltaLogR transformer (docs/SPEC.md Section 2)."""

from backend.app.petrophysics.contracts import (
    LEAKAGE_PATTERN,
    PHYSICAL_BOUNDS,
    PREDICTOR_ALLOWLIST,
    RESERVED_NON_PREDICTORS,
    TARGET_COLUMN,
    CurveIngestPayload,
    CurveValidationResult,
    WashoutAnalysis,
    WashoutInterval,
    WellIdentity,
    is_leaky,
)
from backend.app.petrophysics.errors import (
    AmbiguousMappingError,
    DepthValidationError,
    ForbiddenPredictorError,
    LASParseError,
    LasParseError,
    MissingWellIdError,
    NonFiniteValueError,
    PasseyFitError,
    PasseyNotFittedError,
    PetrophysicsError,
    RejectedWellError,
    UnsupportedUnitError,
)
from backend.app.petrophysics.loader import (
    LoadedWell,
    load_las,
    validate_monotone_depth,
)
from backend.app.petrophysics.mnemonics import (
    ALIAS_REGISTRY,
    ALIAS_REGISTRY_VERSION,
    is_leaky_mnemonic,
    normalize_mnemonic,
    physical_well_key,
    resolve_mnemonic,
)
from backend.app.petrophysics.passey import PasseyDeltaLogRTransformer
from backend.app.petrophysics.washout import analyze_washouts, detect_washouts

__all__ = [
    "ALIAS_REGISTRY",
    "ALIAS_REGISTRY_VERSION",
    "LEAKAGE_PATTERN",
    "PHYSICAL_BOUNDS",
    "PREDICTOR_ALLOWLIST",
    "RESERVED_NON_PREDICTORS",
    "TARGET_COLUMN",
    "AmbiguousMappingError",
    "CurveIngestPayload",
    "CurveValidationResult",
    "DepthValidationError",
    "ForbiddenPredictorError",
    "LASParseError",
    "LasParseError",
    "LoadedWell",
    "MissingWellIdError",
    "NonFiniteValueError",
    "PasseyDeltaLogRTransformer",
    "PasseyFitError",
    "PasseyNotFittedError",
    "PetrophysicsError",
    "RejectedWellError",
    "UnsupportedUnitError",
    "WashoutAnalysis",
    "WashoutInterval",
    "WellIdentity",
    "analyze_washouts",
    "detect_washouts",
    "is_leaky",
    "is_leaky_mnemonic",
    "load_las",
    "normalize_mnemonic",
    "physical_well_key",
    "resolve_mnemonic",
    "validate_monotone_depth",
]
