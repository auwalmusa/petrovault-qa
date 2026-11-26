"""LAS 2.0 / 3.0 ingestion, alias resolution, unit standardization and validation.

Pipeline (docs/SPEC.md Sections 2.1-2.5):

1. Strictly pre-process the text (``las_text``): reject duplicate definition/data
   sections (multi-run LAS 3.0), ragged rows and non-numeric tokens; drop unknown
   sections; re-emit canonical titles and whitespace-delimited rows. Then parse with
   lasio (no automatic null substitution).
2. Anchor ``physical_well_key`` to the header identity (UWI > API > WELLID > WELL_NAME >
   WELL); a caller ``well_id`` only changes the display id.
3. Resolve every curve (SPEC 2.1). Duplicate canonical targets (including WELL_ID
   aliases) or duplicate normalized names raise ``AmbiguousMappingError`` *before* any
   curve is classified as projected, target, blocked (leakage regex or reserved name,
   SPEC 2.1a) or dropped (unmapped). Leakage screening NFKC-normalizes the whole raw
   mnemonic *before* unit-suffix stripping (``is_leaky_mnemonic``), identically to the
   assurance gate.
4. Replace null sentinels (-999.25, header ``NULL``, caller ``null_value``) with NaN,
   reject +/-inf, then drop null-depth rows (SPEC 2.3) *before* any null or
   out-of-bounds counting, so discarded rows never contribute to Grade D.
5. Convert units, NaN-out physical-bound violations (SPEC 2.2/2.3), validate
   0 < DEPTH_M < 15000 and strict monotonicity (SPEC 2.4).
6. Detect caliper washouts (SPEC 2.5) on the unit-converted caliper *before* the CALI
   upper-bound mask, so caverns > 24 in still count as severe washouts, and assemble
   ``CurveValidationResult``.
"""

from __future__ import annotations

import hashlib
import logging
import math
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

import lasio  # type: ignore[import-untyped]
import numpy as np
import numpy.typing as npt
import pandas as pd  # type: ignore[import-untyped]

from backend.app.petrophysics.contracts import (
    BIT_SIZE_BOUNDS_IN,
    DEFAULT_BIT_SIZE_IN,
    DEPTH_BOUNDS_M,
    DEPTH_COLUMN,
    NULL_VALUE,
    PHYSICAL_BOUNDS,
    PREDICTOR_ORDER,
    TARGET_COLUMN,
    WELL_ID_COLUMN,
    CurveValidationResult,
    WashoutAnalysis,
    WellIdentity,
)
from backend.app.petrophysics.errors import (
    AmbiguousMappingError,
    DepthValidationError,
    LasParseError,
    MissingWellIdError,
    NonFiniteValueError,
    RejectedWellError,
)
from backend.app.petrophysics.las_text import prepare_las_text
from backend.app.petrophysics.mnemonics import (
    ALIAS_REGISTRY_VERSION,
    CANONICAL_UNITS,
    MM_TO_IN,
    OHMM_TO_LOG10,
    WELL_ID_HEADER_PRECEDENCE,
    UnitConversion,
    is_leaky_mnemonic,
    is_reserved_delta_log_r,
    normalize_mnemonic,
    normalize_unit,
    physical_well_key,
    resolve_mnemonic,
    resolve_unit,
    sanitize_well_id,
)
from backend.app.petrophysics.washout import analyze_washouts

logger = logging.getLogger(__name__)

FloatArray = npt.NDArray[np.float64]

SUPPORTED_LAS_VERSIONS: Final = frozenset({2.0, 3.0})
_PROJECTED_ORDER: Final = (*PREDICTOR_ORDER, TARGET_COLUMN)


@dataclass(frozen=True)
class LoadedWell:
    """A validated, canonical single-well frame plus its validation report.

    ``frame`` columns: ``WELL_ID``, ``DEPTH_M``, allowlisted predictors (SPEC 2.1a order)
    and optionally ``MEASURED_TOC``. Blocked and unmapped curves are never present.

    ``identity`` preserves every normalized header identifier (UWI/API/WELLID/WELL_NAME/
    WELL) next to ``physical_well_key`` so the assurance gate can detect aliasing across
    files that anchor on different identifiers. ``source_curves`` lists every raw curve
    mnemonic as uploaded (index included) so the gate can re-screen all of them, and
    ``curve_version`` is the SHA-256 of the uploaded bytes (content-addressed upload
    version) that keys curve provenance.
    """

    well_id: str
    physical_well_key: str
    las_version: float
    bit_size_in: float
    frame: pd.DataFrame
    validation: CurveValidationResult
    washout: WashoutAnalysis
    error_codes: tuple[str, ...] = field(default_factory=tuple)
    identity: WellIdentity | None = None
    source_curves: tuple[str, ...] = ()
    curve_version: str = ""

    @property
    def identity_tokens(self) -> frozenset[str]:
        """Every normalized physical identifier of this well (never empty)."""
        tokens = set(self.identity.tokens) if self.identity is not None else set()
        return frozenset(tokens | {self.physical_well_key})

    @property
    def predictor_columns(self) -> list[str]:
        return [c for c in PREDICTOR_ORDER if c in self.frame.columns]

    def predictor_frame(self) -> pd.DataFrame:
        """Allowlisted predictors only - never WELL_ID, DEPTH_M or the target.

        Raises:
            RejectedWellError: the well failed validation or the leakage firewall
                (``validation.is_valid`` False or any ``blocked_columns``); such a well
                must never supply training predictors.
        """
        if not self.validation.is_valid or self.validation.blocked_columns:
            raise RejectedWellError(
                "Well failed validation and cannot supply predictors",
                [{"field": c, "issue": "column blocked by the leakage firewall"}
                 for c in self.validation.blocked_columns]
                or [{"field": WELL_ID_COLUMN, "issue": "well failed validation"}],
                code=self.error_codes[0] if self.error_codes else "VALIDATION_ERROR",
            )
        return self.frame.loc[:, self.predictor_columns].copy()

    def target(self) -> pd.Series | None:
        if TARGET_COLUMN not in self.frame.columns:
            return None
        return self.frame[TARGET_COLUMN].copy()


@dataclass
class _Curve:
    source_name: str
    normalized: str
    unit: str
    data: Any


# --------------------------------------------------------------------- parsing


def _decode(raw: bytes) -> str:
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def _read_las(source: Path | bytes) -> tuple[Any, list[str], str]:
    """Return ``(las, warnings, curve_version)``; the version is the bytes' SHA-256."""
    try:
        raw = source.read_bytes() if isinstance(source, Path) else bytes(source)
    except OSError as exc:
        raise LasParseError("LAS file could not be read") from exc
    prepared = prepare_las_text(_decode(raw))
    try:
        las = lasio.read(prepared.text, null_policy="none", ignore_header_errors=False)
    except Exception as exc:  # lasio raises many unrelated types; sanitize them all
        raise LasParseError("LAS file could not be parsed") from exc
    return las, list(prepared.warnings), hashlib.sha256(raw).hexdigest()


def _las_version(las: Any) -> float:
    try:
        version = float(las.version["VERS"].value)
    except (KeyError, TypeError, ValueError) as exc:
        raise LasParseError("LAS version header (VERS) is missing or invalid") from exc
    if version not in SUPPORTED_LAS_VERSIONS:
        raise LasParseError(
            "Unsupported LAS version",
            [{"field": "VERS", "issue": f"version {version} is not one of [2.0, 3.0]"}],
        )
    return version


def _header_value(section: Any, mnemonic: str) -> Any:
    for item in section:
        if normalize_mnemonic(str(item.mnemonic)) == mnemonic:
            return item
    return None


def _header_null(las: Any) -> float | None:
    item = _header_value(las.well, "NULL")
    if item is None:
        return None
    try:
        value = float(item.value)
    except (TypeError, ValueError):
        return None
    return value if math.isfinite(value) else None


def _missing_well_id() -> MissingWellIdError:
    return MissingWellIdError(
        "Well identifier is missing",
        [{"field": WELL_ID_COLUMN, "issue": "no UWI/API/WELLID/WELL_NAME/WELL value"}],
    )


def _header_identifiers(las: Any) -> dict[str, str]:
    """Every present header identifier, normalized with ``physical_well_key()``."""
    found: dict[str, str] = {}
    for mnemonic in WELL_ID_HEADER_PRECEDENCE:
        item = _header_value(las.well, mnemonic)
        if item is not None and (key := physical_well_key(str(item.value))):
            found[mnemonic] = key
    return found


def _resolve_well_id(las: Any, override: str | None) -> tuple[str, str, list[str]]:
    """Return (display well_id, physical_well_key, warnings).

    The physical key is anchored to the header identity (UWI > API > WELLID >
    WELL_NAME > WELL) whenever one is present, so the same LAS bytes always land in the
    same LeaveOneGroupOut group regardless of the caller's ``well_id`` override. The
    override only sets the display id; the caller id keys the well only when the header
    carries no identity.
    """
    warnings: list[str] = []
    header_raw = ""
    for mnemonic in WELL_ID_HEADER_PRECEDENCE:
        item = _header_value(las.well, mnemonic)
        if item is not None and physical_well_key(str(item.value)):
            header_raw = str(item.value)
            break
    header_id = sanitize_well_id(header_raw)
    well_id = sanitize_well_id(override) if override is not None else header_id
    if not well_id:
        raise _missing_well_id()
    if header_raw:
        key = physical_well_key(header_raw)
        if physical_well_key(well_id) != key:
            warnings.append(
                f"Header well identifier '{header_id}' differs from requested '{well_id}'; "
                "physical_well_key follows the header"
            )
    else:
        key = physical_well_key(well_id)
    if not key:
        raise _missing_well_id()
    return well_id, key, warnings


def _resolve_bit_size(las: Any, override: float | None) -> tuple[float, list[str]]:
    lo, hi = BIT_SIZE_BOUNDS_IN
    if override is not None:
        if not (math.isfinite(override) and lo <= override <= hi):
            raise LasParseError(
                "Bit size out of range",
                [{"field": "bit_size_in", "issue": f"must be within [{lo}, {hi}]"}],
            )
        return float(override), []
    item = _header_value(las.params, "BS")
    if item is None:
        item = _header_value(las.well, "BS")
    if item is None:
        return DEFAULT_BIT_SIZE_IN, [f"Bit size (BS) not in header; default {DEFAULT_BIT_SIZE_IN} in used"]
    try:
        value = float(item.value)
    except (TypeError, ValueError):
        value = math.nan
    unit = normalize_unit(str(item.unit or ""))
    if unit == "MM":
        value = float(MM_TO_IN.func(np.asarray([value]))[0])
    elif unit == "CM":
        value *= 0.3937
    elif unit not in ("", "IN", "INCH", "INCHES"):
        value = math.nan
    if not (math.isfinite(value) and lo <= value <= hi):
        return DEFAULT_BIT_SIZE_IN, [
            (
                f"Header bit size (BS) invalid or outside [{lo}, {hi}] in; "
                f"default {DEFAULT_BIT_SIZE_IN} in used"
            )
        ]
    return value, []


# --------------------------------------------------------------------- values


def _to_float(data: Any, name: str) -> FloatArray:
    # Data rows were validated as numeric by ``prepare_las_text``; this is a backstop.
    try:
        return np.asarray(data, dtype=np.float64)
    except (TypeError, ValueError) as exc:
        raise LasParseError(
            "Non-numeric curve values",
            [{"field": name, "issue": "contains non-numeric values"}],
        ) from exc


def _apply_nulls(values: FloatArray, sentinels: list[float]) -> FloatArray:
    out = values.copy()
    for sentinel in sentinels:
        out[np.isclose(out, sentinel, rtol=0.0, atol=1e-9)] = np.nan
    return out


def _non_finite_names(curves: dict[str, FloatArray]) -> list[str]:
    return sorted(name for name, arr in curves.items() if np.isinf(arr).any())


# --------------------------------------------------------------------- classification


@dataclass
class _Classification:
    projected: dict[str, _Curve] = field(default_factory=dict)  # canonical -> curve
    blocked: list[str] = field(default_factory=list)
    leaky: list[str] = field(default_factory=list)
    forbidden: list[str] = field(default_factory=list)
    dropped: list[str] = field(default_factory=list)


def _classify(curves: list[_Curve]) -> _Classification:
    by_normalized: dict[str, list[str]] = {}
    for c in curves:
        by_normalized.setdefault(c.normalized, []).append(c.source_name)
    dup_norm = {k: v for k, v in by_normalized.items() if len(v) > 1}
    if dup_norm:
        raise AmbiguousMappingError(
            "Ambiguous column mapping",
            [{"field": k, "issue": f"source columns {v} normalize to the same name"}
             for k, v in sorted(dup_norm.items())],
        )

    # SPEC 2.1 rule 2: collisions are checked across *every* mapped curve (including
    # WELL_ID / DEPTH_M aliases) before any reserved-name or leakage classification, so
    # e.g. UWI + API is AMBIGUOUS_MAPPING rather than two FORBIDDEN_PREDICTOR hits.
    claims: dict[str, list[str]] = {}
    for c in curves:
        mapped = resolve_mnemonic(c.source_name)
        if mapped is not None:
            claims.setdefault(mapped, []).append(c.source_name)
    ambiguous = {k: v for k, v in claims.items() if len(v) > 1}
    if ambiguous:
        raise AmbiguousMappingError(
            "Ambiguous column mapping",
            [{"field": k, "issue": f"source columns {v} resolve to the same canonical name"}
             for k, v in sorted(ambiguous.items())],
        )

    result = _Classification()
    for c in curves:
        canonical = resolve_mnemonic(c.source_name)
        if canonical == TARGET_COLUMN:
            result.projected[canonical] = c
            continue
        if canonical == WELL_ID_COLUMN or is_reserved_delta_log_r(c.normalized):
            result.forbidden.append(c.source_name)
            result.blocked.append(c.source_name)
            continue
        if is_leaky_mnemonic(c.source_name):
            result.leaky.append(c.source_name)
            result.blocked.append(c.source_name)
            continue
        if canonical is None:
            result.dropped.append(c.source_name)
            continue
        result.projected[canonical] = c
    return result


def _provenance(curve: _Curve, canonical: str, conversion: UnitConversion) -> dict[str, str]:
    return {
        "source_name": curve.source_name,
        "normalized_name": curve.normalized,
        "canonical_name": canonical,
        "source_unit": curve.unit,
        "target_unit": CANONICAL_UNITS[canonical],
        "conversion": conversion.label,
        "alias_registry_version": ALIAS_REGISTRY_VERSION,
    }


# --------------------------------------------------------------------- public API


def validate_monotone_depth(df: pd.DataFrame | Sequence[float] | FloatArray) -> bool:
    """SPEC 2.4: DEPTH_M must be strictly increasing.

    Accepts a frame with a ``DEPTH_M`` column or a bare depth sequence. Returns False
    immediately for an empty index or any NaN/+-inf depth (``np.diff`` comparisons with
    NaN are always False and would otherwise let a NaN gap pass); returns True when
    strictly increasing.

    Raises:
        DepthValidationError: finite depths that are not strictly increasing.
    """
    raw = df[DEPTH_COLUMN] if isinstance(df, pd.DataFrame) else df
    depth = np.asarray(raw, dtype=np.float64).ravel()
    if depth.size == 0 or not np.isfinite(depth).all():
        return False
    bad = np.where(np.diff(depth) <= 0)[0]
    if bad.size:
        shown = bad[:20].tolist()
        raise DepthValidationError(
            "Non-monotonic depth",
            [{"field": DEPTH_COLUMN, "issue": f"Non-monotonic depth at indices {shown}"}],
        )
    return True


def load_las(
    source: Path | str | bytes,
    *,
    well_id: str | None = None,
    depth_unit: str = "m",
    null_value: float = NULL_VALUE,
    bit_size_in: float | None = None,
) -> LoadedWell:
    """Load, normalize and validate a LAS 2.0/3.0 file.

    Args:
        source: path to a LAS file, or raw LAS bytes.
        well_id: business well id override (e.g. from the ingest route); defaults to
            the header UWI/API/WELLID/WELL_NAME/WELL value.
        depth_unit: assumed depth unit when the index curve has no unit ("m" or "ft").
        null_value: additional caller null sentinel (SPEC 2.6 ``null_value``).
        bit_size_in: bit size override; defaults to header ``BS`` or 8.5 in.

    Raises:
        PetrophysicsError subclasses for file-level rejections (parse failure, missing
        well id, ambiguous mapping, unsupported unit, +/-inf, invalid depth).
        Leakage-pattern and reserved-name columns do NOT raise: they are removed, listed
        in ``blocked_columns`` and make ``validation.is_valid`` False.
    """
    if depth_unit.lower() not in ("m", "ft"):
        raise ValueError("depth_unit must be 'm' or 'ft'")
    las, warnings, curve_version = _read_las(
        Path(source) if isinstance(source, str) else source
    )
    version = _las_version(las)
    if len(las.curves) < 2:
        raise LasParseError("LAS file must contain a depth index and at least one curve")

    resolved_id, key, id_warnings = _resolve_well_id(las, well_id)
    warnings += id_warnings
    bit_size, bs_warnings = _resolve_bit_size(las, bit_size_in)
    warnings += bs_warnings

    curves = [
        _Curve(
            source_name=str(c.original_mnemonic or c.mnemonic),
            normalized=normalize_mnemonic(str(c.original_mnemonic or c.mnemonic)),
            unit=str(c.unit or ""),
            data=c.data,
        )
        for c in las.curves
    ]
    index = curves[0]
    if resolve_mnemonic(index.source_name) != DEPTH_COLUMN:
        raise LasParseError(
            "First LAS curve must be a depth index",
            [{"field": index.source_name, "issue": "is not a recognized depth mnemonic"}],
        )
    classification = _classify(curves[1:])
    if is_leaky_mnemonic(index.source_name):
        # e.g. ``DEPTH：ｔｏｃ`` resolves to DEPTH_M only after unit-suffix stripping.
        classification.leaky.insert(0, index.source_name)
        classification.blocked.insert(0, index.source_name)
    if DEPTH_COLUMN in classification.projected:
        other = classification.projected[DEPTH_COLUMN].source_name
        raise AmbiguousMappingError(
            "Ambiguous column mapping",
            [{"field": DEPTH_COLUMN,
              "issue": f"source columns {[index.source_name, other]} resolve to the same "
                       "canonical name"}],
        )

    sentinels = sorted({NULL_VALUE, float(null_value)} | (
        {h} if (h := _header_null(las)) is not None else set()
    ))

    # Values in source units with nulls replaced.
    raw_values: dict[str, FloatArray] = {
        DEPTH_COLUMN: _apply_nulls(_to_float(index.data, DEPTH_COLUMN), sentinels)
    }
    for canonical, curve in classification.projected.items():
        raw_values[canonical] = _apply_nulls(_to_float(curve.data, canonical), sentinels)
    non_finite = _non_finite_names(raw_values)
    if non_finite:
        raise NonFiniteValueError(
            "Non-finite values in curves",
            [{"field": n, "issue": "contains +/-inf values"} for n in non_finite],
        )

    # SPEC 2.3: a null depth rejects the whole row. Drop those rows *before* null /
    # out-of-bounds counting so discarded rows can never contribute to Grade D.
    keep = ~np.isnan(raw_values[DEPTH_COLUMN])
    if not keep.all():
        warnings.append(f"{DEPTH_COLUMN}: {int((~keep).sum())} rows with null depth rejected")
    if not keep.any():
        raise DepthValidationError(
            "No valid depth rows", [{"field": DEPTH_COLUMN, "issue": "all depth values are null"}]
        )
    raw_values = {name: values[keep] for name, values in raw_values.items()}
    rejected_depth_rows = int((~keep).sum())

    provenance: dict[str, dict[str, str]] = {}
    converted: dict[str, FloatArray] = {}
    null_counts: dict[str, int] = {}
    out_of_bounds: dict[str, int] = {}
    washout_caliper: FloatArray | None = None
    sources = {DEPTH_COLUMN: index, **classification.projected}
    for canonical in (DEPTH_COLUMN, *[c for c in _PROJECTED_ORDER if c in sources]):
        curve = sources[canonical]
        conversion = resolve_unit(
            canonical, curve.unit, curve.normalized, default_depth_unit=depth_unit
        )
        if conversion.assumed:
            warnings.append(
                f"{canonical}: source unit missing; assumed conversion '{conversion.label}'"
            )
        values = raw_values[canonical]
        null_counts[canonical] = int(np.isnan(values).sum())
        out = conversion.func(values)
        if canonical == "CALI":
            # SPEC 2.5 runs on the converted caliper *before* the SPEC 2.2 upper-bound
            # mask, so a > 24 in cavern is still reported as a severe washout.
            washout_caliper = np.where(np.isfinite(out) & (out > 0), out, np.nan)
        oob = 0
        if canonical == "LOG10_RES":
            non_positive = int((np.isfinite(values) & (values <= 0)).sum())
            if non_positive and conversion.func is OHMM_TO_LOG10.func:
                oob += non_positive
                warnings.append(
                    f"LOG10_RES: {non_positive} non-positive resistivity values set to NaN"
                )
        if canonical in PHYSICAL_BOUNDS:
            lo, hi = PHYSICAL_BOUNDS[canonical]
            bad = np.isfinite(out) & ((out < lo) | (out > hi))
            n_bad = int(bad.sum())
            if n_bad:
                out = np.where(bad, np.nan, out)
                oob += n_bad
                message = f"{canonical}: {n_bad} values outside physical bounds [{lo}, {hi}]"
                warnings.append(message)
                logger.warning(message)
            out_of_bounds[canonical] = oob
        converted[canonical] = out
        provenance[canonical] = _provenance(curve, canonical, conversion)

    # DEPTH_M null count reports the rejected rows; every other curve counts kept rows.
    null_counts[DEPTH_COLUMN] = rejected_depth_rows

    # SPEC 2.2/2.4: depth bounds and monotonicity on the kept (non-null-depth) rows.
    lo_d, hi_d = DEPTH_BOUNDS_M
    kept_depth = converted[DEPTH_COLUMN]
    if ((kept_depth <= lo_d) | (kept_depth >= hi_d)).any():
        raise DepthValidationError(
            "Depth out of range",
            [{"field": DEPTH_COLUMN, "issue": f"values must satisfy {lo_d} < DEPTH_M < {hi_d}"}],
        )

    columns: dict[str, Any] = {
        WELL_ID_COLUMN: np.full(kept_depth.size, resolved_id, dtype=object),
        DEPTH_COLUMN: kept_depth,
    }
    for canonical in _PROJECTED_ORDER:
        if canonical in converted:
            columns[canonical] = converted[canonical]
    frame = pd.DataFrame(columns)
    if not validate_monotone_depth(frame):  # unreachable: null depths were dropped above
        raise DepthValidationError(
            "Invalid depth index", [{"field": DEPTH_COLUMN, "issue": "non-finite depth"}]
        )

    washout_frame = pd.DataFrame({DEPTH_COLUMN: kept_depth})
    if washout_caliper is not None:
        washout_frame["CALI"] = washout_caliper
    washout = analyze_washouts(washout_frame, well_id=resolved_id, bit_size_in=bit_size)
    if not washout.caliper_available:
        warnings.append("CALI not available; washout detection skipped")

    errors: list[str] = []
    codes: list[str] = []
    if classification.leaky:
        codes.append("LEAKAGE_DETECTED")
        errors.append(
            f"LEAKAGE_DETECTED: Columns {classification.leaky} match leakage pattern"
        )
    if classification.forbidden:
        codes.append("FORBIDDEN_PREDICTOR")
        errors.append(
            f"FORBIDDEN_PREDICTOR: Columns {classification.forbidden} are reserved and "
            "cannot be uploaded"
        )

    available = [c for c in _PROJECTED_ORDER if c in frame.columns]
    validation = CurveValidationResult(
        is_valid=not errors,
        row_count=len(frame),
        depth_range=(float(kept_depth[0]), float(kept_depth[-1])),
        available_mnemonics=available,
        has_measured_toc=TARGET_COLUMN in frame.columns,
        null_counts=null_counts,
        out_of_bounds_counts=out_of_bounds,
        washout_intervals=washout.intervals,
        blocked_columns=classification.blocked,
        dropped_columns=classification.dropped,
        curve_provenance=provenance,
        warnings=warnings,
        errors=errors,
    )
    return LoadedWell(
        well_id=resolved_id,
        physical_well_key=key,
        las_version=version,
        bit_size_in=bit_size,
        frame=frame,
        validation=validation,
        washout=washout,
        error_codes=tuple(codes),
        identity=WellIdentity.build(key, _header_identifiers(las)),
        source_curves=tuple(c.source_name for c in curves),
        curve_version=curve_version,
    )
