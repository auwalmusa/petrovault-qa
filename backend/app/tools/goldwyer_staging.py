"""Deterministic staging of the T-18 Goldwyer benchmark pack (``field_packs/goldwyer_benchmark``).

The raw WAPIMS / GSWA files are **never modified**: each raw file is SHA-256-verified
against ``MANIFEST.sha256``, read into memory, and a new canonical LAS 2.0 document is
emitted as bytes for the unmodified :func:`backend.app.petrophysics.loader.load_las`.

Common staging (both benchmark runs, ``raw`` mode):

1. Drop rows with ``DEPTH <= 0`` (the 0.0 m surface row of Theia 1 / Nicolay 1 /
   Solanum 1; SPEC 2.2 requires ``0 < DEPTH_M``).
2. Project one explicit source curve per canonical slot (:data:`WELLS`). Looma 1 is
   resolved to its ``GR`` curve only, so ``CGR`` / ``SGR`` (also SPEC 2.1 ``GR`` aliases)
   and the secondary ``DEPT`` index never reach the loader (``AMBIGUOUS_MAPPING``).
   Source units are copied verbatim; the loader performs every unit conversion.
3. Write the modal bit size of the well's own ``BS`` curve over the staged rows as the
   ``~Parameter BS`` header (Looma 1 has no ``BS`` curve: loader default 8.5 in).
4. Depth-match Rock-Eval ``TOC`` into ``MEASURED_TOC``: sample depth = midpoint of
   top/base (top when base is blank), matched to the nearest staged log row within
   :data:`MATCH_TOLERANCE_M`. A match also needs *log support* - finite GR plus at least
   one other staged predictor at that row - otherwise the sample is counted and skipped
   (e.g. cuttings above the first logged run).
   Several samples landing on one row are averaged (counted as ``toc_merged``).

QC remediation (``qc`` mode, the ``goldwyer_qc_remediated`` run only) additionally:

5. NaN-masks every predictor / target value outside its SPEC 2.2 physical bounds, in
   canonical units (non-positive resistivity included), using the loader's own unit
   conversions; CALI is left untouched so the gate still sees the true caliper.
6. Drops every row whose ``CALI / bit size`` is at or above the SPEC 2.5 severe ratio
   (1.5), using the same bit size the loader will read from the staged header.

Every masked value and dropped row is counted per well and curve in
:class:`StagingCounts`; nothing is removed silently.
"""

from __future__ import annotations

import hashlib
import math
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Final, Literal

import lasio  # type: ignore[import-untyped]
import numpy as np
import numpy.typing as npt
import pandas as pd  # type: ignore[import-untyped]

from backend.app.petrophysics.contracts import (
    DEFAULT_BIT_SIZE_IN,
    NULL_VALUE,
    PHYSICAL_BOUNDS,
    TARGET_COLUMN,
    WASHOUT_SEVERE_RATIO,
)
from backend.app.petrophysics.mnemonics import normalize_mnemonic, resolve_unit

FloatArray = npt.NDArray[np.float64]
StagingMode = Literal["raw", "qc"]

REPO_ROOT: Final = Path(__file__).resolve().parents[3]
PACK_DIR: Final = REPO_ROOT / "field_packs" / "goldwyer_benchmark"
MATCH_TOLERANCE_M: Final = 0.5
# Tolerance used by the loader's washout classifier (``washout._EPS``).
_RATIO_EPS: Final = 1e-9
# Staged (canonical) mnemonic -> loader canonical name. ``RESD`` is a SPEC 2.1 alias of
# LOG10_RES, so the loader applies the ohm.m -> log10 conversion itself.
STAGED_CANONICAL: Final[dict[str, str]] = {
    "GR": "GR", "RHOB": "RHOB", "NPHI": "NPHI", "DT": "DT", "RESD": "LOG10_RES",
    "CALI": "CALI",
}
QC_MASKED_CURVES: Final = ("GR", "RHOB", "NPHI", "DT", "RESD", TARGET_COLUMN)
LOG_SUPPORT_PRIMARY: Final = "GR"
LOG_SUPPORT_SECONDARY: Final = ("RHOB", "NPHI", "DT", "RESD")
_TARGET_UNIT: Final = "wt%"


@dataclass(frozen=True)
class WellSpec:
    """One benchmark well: raw file names and the explicit staged-curve projection."""

    name: str
    las_file: str
    rock_eval_file: str
    curves: Mapping[str, str]  # staged mnemonic -> raw source mnemonic


_WAPIMS_CURVES: Final = {"GR": "GR", "RHOB": "DENS", "NPHI": "NEUT", "DT": "DTC",
                         "RESD": "RESD", "CALI": "CAL"}
WELLS: Final[tuple[WellSpec, ...]] = (
    WellSpec("Theia_1", "raw/las/Theia_1.las", "raw/rock_eval/Theia_1_rock_eval.xlsx",
             _WAPIMS_CURVES),
    WellSpec("Looma_1", "raw/las/Looma_1.las", "raw/rock_eval/Looma_1_rock_eval.xlsx",
             {"GR": "GR", "RHOB": "RHOB", "NPHI": "NPHI", "DT": "DT", "RESD": "LLD",
              "CALI": "CALI"}),
    WellSpec("Nicolay_1", "raw/las/Nicolay_1.las", "raw/rock_eval/Nicolay_1_rock_eval.xlsx",
             _WAPIMS_CURVES),
    WellSpec("Solanum_1", "raw/las/Solanum_1.las", "raw/rock_eval/Solanum_1_rock_eval.xlsx",
             _WAPIMS_CURVES),
)


class StagingError(RuntimeError):
    """Raw pack integrity or structure problem (manifest mismatch, missing curve...)."""


@dataclass
class StagingCounts:
    """Exact per-well row / value accounting for one staging mode."""

    raw_rows: int = 0
    surface_rows_dropped: int = 0
    severe_washout_rows_dropped: int = 0
    staged_rows: int = 0
    masked_values: dict[str, int] = field(default_factory=dict)
    rock_eval_rows: int = 0
    toc_finite: int = 0
    toc_out_of_log_range: int = 0
    toc_no_log_support: int = 0
    toc_merged: int = 0
    toc_dropped_by_qc: int = 0
    toc_rows_staged: int = 0

    @property
    def masked_total(self) -> int:
        return sum(self.masked_values.values())

    def to_json(self) -> dict[str, Any]:
        return {**asdict(self), "masked_total": self.masked_total}


@dataclass(frozen=True)
class StagedWell:
    name: str
    mode: StagingMode
    las_bytes: bytes
    bit_size_in: float
    bit_size_source: str
    raw_sha256: dict[str, str]
    counts: StagingCounts
    dropped_washout_depths_m: tuple[float, ...] = ()

    @property
    def staged_sha256(self) -> str:
        return hashlib.sha256(self.las_bytes).hexdigest()

    def manifest_entry(self) -> dict[str, Any]:
        return {
            "well": self.name, "mode": self.mode, "staged_sha256": self.staged_sha256,
            "bit_size_in": self.bit_size_in, "bit_size_source": self.bit_size_source,
            "raw_sha256": dict(self.raw_sha256), "counts": self.counts.to_json(),
        }


# --------------------------------------------------------------------- integrity


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_manifest(pack_dir: Path = PACK_DIR) -> dict[str, str]:
    """``MANIFEST.sha256`` as ``{relative path: sha256}`` (``sha256sum`` format)."""
    entries: dict[str, str] = {}
    text = (pack_dir / "MANIFEST.sha256").read_text(encoding="utf-8-sig")
    for line in text.splitlines():
        if not line.strip():
            continue
        digest, _, name = line.strip().partition(" ")
        entries[name.strip().lstrip("*").replace("\\", "/")] = digest.lower()
    return entries


def verify_raw_pack(pack_dir: Path = PACK_DIR) -> dict[str, str]:
    """Fail closed unless every raw file matches ``MANIFEST.sha256`` byte for byte."""
    manifest = read_manifest(pack_dir)
    for spec in WELLS:
        for rel in (spec.las_file, spec.rock_eval_file):
            if rel not in manifest:
                raise StagingError(f"{rel} is not listed in MANIFEST.sha256")
            if sha256_file(pack_dir / rel) != manifest[rel]:
                raise StagingError(f"{rel} does not match MANIFEST.sha256")
    return manifest


# --------------------------------------------------------------------- raw readers


def _read_raw_las(path: Path, spec: WellSpec) -> tuple[pd.DataFrame, dict[str, str],
                                                      dict[str, str]]:
    """Depth + projected source curves (nulls -> NaN), their units, and header ids."""
    las = lasio.read(str(path), ignore_header_errors=False, null_policy="none")
    null = float(las.well["NULL"].value) if "NULL" in las.well else NULL_VALUE
    index = las.curves[0]
    frame = {"DEPTH": np.asarray(index.data, dtype=np.float64)}
    units = {"DEPTH": str(index.unit or "")}
    available = {str(c.original_mnemonic or c.mnemonic): c for c in las.curves[1:]}
    for staged, source in spec.curves.items():
        curve = available.get(source)
        if curve is None:
            raise StagingError(f"{spec.name}: source curve {source!r} not in raw LAS")
        values = np.asarray(curve.data, dtype=np.float64)
        frame[staged] = np.where(np.isclose(values, null) | (values == NULL_VALUE),
                                 np.nan, values)
        units[staged] = str(curve.unit or "")
    bs = available.get("BS")
    if bs is not None:
        values = np.asarray(bs.data, dtype=np.float64)
        frame["BS"] = np.where(np.isclose(values, null), np.nan, values)
    header = {key: str(las.well[key].value).strip()
              for key in ("WELL", "UWI") if key in las.well and str(las.well[key].value).strip()}
    return pd.DataFrame(frame), units, header


def read_rock_eval(path: Path) -> pd.DataFrame:
    """Rock-Eval sample depths (midpoint of top/base, else top) and TOC (wt%)."""
    sheet = pd.read_excel(path, sheet_name=0, engine="openpyxl")
    top = pd.to_numeric(sheet["Top depth (m)"], errors="coerce")
    base = pd.to_numeric(sheet["Base depth (m)"], errors="coerce").fillna(top)
    toc = pd.to_numeric(sheet["TOC"], errors="coerce")
    return pd.DataFrame({"depth_m": ((top + base) / 2.0).to_numpy(dtype=np.float64),
                         "toc": toc.to_numpy(dtype=np.float64)})


# --------------------------------------------------------------------- staging steps


def modal_bit_size(bs: FloatArray | None) -> tuple[float, str]:
    """Most frequent finite ``BS`` value (ties -> smallest); else the loader default."""
    if bs is not None:
        finite = bs[np.isfinite(bs) & (bs > 0)]
        if finite.size:
            values, counts = np.unique(np.round(finite, 4), return_counts=True)
            return float(values[int(np.argmax(counts))]), "BS curve mode"
    return DEFAULT_BIT_SIZE_IN, "loader default (no BS curve)"


def match_toc(
    depth: FloatArray, support: FloatArray, samples: pd.DataFrame, counts: StagingCounts,
    tolerance_m: float = MATCH_TOLERANCE_M,
) -> FloatArray:
    """Nearest-row depth match of Rock-Eval TOC onto ``depth`` (see module docs)."""
    counts.rock_eval_rows = len(samples)
    finite = samples[np.isfinite(samples["depth_m"]) & np.isfinite(samples["toc"])]
    counts.toc_finite = len(finite)
    sums = np.zeros(depth.size)
    hits = np.zeros(depth.size, dtype=np.int64)
    if depth.size:
        for sample_depth, toc in zip(finite["depth_m"], finite["toc"], strict=True):
            i = int(np.argmin(np.abs(depth - sample_depth)))
            if abs(depth[i] - sample_depth) > tolerance_m:
                counts.toc_out_of_log_range += 1
            elif not support[i]:
                counts.toc_no_log_support += 1
            else:
                sums[i] += toc
                hits[i] += 1
    else:
        counts.toc_out_of_log_range = len(finite)
    counts.toc_merged = int(np.sum(np.maximum(hits - 1, 0)))
    target = np.full(depth.size, np.nan)
    target[hits > 0] = sums[hits > 0] / hits[hits > 0]
    return target


def _canonical_values(staged: str, values: FloatArray, unit: str) -> FloatArray:
    canonical = TARGET_COLUMN if staged == TARGET_COLUMN else STAGED_CANONICAL[staged]
    conversion = resolve_unit(canonical, unit, normalize_mnemonic(staged))
    return conversion.func(values)


def qc_mask_values(frame: pd.DataFrame, units: Mapping[str, str],
                   counts: StagingCounts) -> None:
    """NaN-mask SPEC 2.2 out-of-bounds values in place (counted per staged curve)."""
    for staged in QC_MASKED_CURVES:
        raw = frame[staged].to_numpy(dtype=np.float64)
        canonical = TARGET_COLUMN if staged == TARGET_COLUMN else STAGED_CANONICAL[staged]
        lo, hi = PHYSICAL_BOUNDS[canonical]
        with np.errstate(invalid="ignore", divide="ignore"):
            converted = _canonical_values(staged, raw, units.get(staged, ""))
        bad = np.isfinite(raw) & (~np.isfinite(converted) | (converted < lo) | (converted > hi))
        counts.masked_values[staged] = int(bad.sum())
        frame.loc[bad, staged] = np.nan


def severe_washout_rows(frame: pd.DataFrame, cali_unit: str,
                        bit_size_in: float) -> npt.NDArray[np.bool_]:
    """Boolean mask of rows whose caliper ratio is at/above the SPEC 2.5 severe ratio."""
    cali = _canonical_values("CALI", frame["CALI"].to_numpy(dtype=np.float64), cali_unit)
    ratio = cali / bit_size_in
    return np.asarray(np.isfinite(ratio) & (ratio >= WASHOUT_SEVERE_RATIO - _RATIO_EPS))


def _fmt(value: float) -> str:
    return f"{NULL_VALUE:.4f}" if not math.isfinite(value) else f"{value:.6f}"


def render_las(frame: pd.DataFrame, units: Mapping[str, str], header: Mapping[str, str],
               bit_size_in: float, *, mode: StagingMode) -> bytes:
    """Emit a canonical, deterministic LAS 2.0 document (CRLF, WRAP NO, STEP 0)."""
    depth = frame["DEPTH"].to_numpy(dtype=np.float64)
    columns = ["DEPTH", *STAGED_CANONICAL, TARGET_COLUMN]
    unit_of = {**units, TARGET_COLUMN: _TARGET_UNIT}
    lines = [
        "~Version Information",
        " VERS.                 2.0 : CWLS LOG ASCII STANDARD - VERSION 2.0",
        " WRAP.                  NO : ONE LINE PER DEPTH STEP",
        "~Well Information",
        f" STRT.{unit_of['DEPTH']:<6} {depth[0]:.6f} : START DEPTH",
        f" STOP.{unit_of['DEPTH']:<6} {depth[-1]:.6f} : STOP DEPTH",
        f" STEP.{unit_of['DEPTH']:<6} 0.000000 : VARIABLE STEP (STAGED)",
        f" NULL.       {NULL_VALUE:.4f} : NULL VALUE",
        *[f" {key:<4}.       {value} : {key}" for key, value in header.items()],
        "~Curve Information",
        *[f" {name:<13}.{unit_of[name]:<8} : staged {mode}" for name in columns],
        "~Parameter Information",
        f" BS  .IN      {bit_size_in:.4f} : BIT SIZE",
        "~ASCII",
    ]
    data = frame[columns].to_numpy(dtype=np.float64)
    lines += [" ".join(_fmt(v) for v in row) for row in data]
    return ("\r\n".join(lines) + "\r\n").encode("ascii")


def stage_well(spec: WellSpec, mode: StagingMode, pack_dir: Path = PACK_DIR) -> StagedWell:
    """Stage one well in ``raw`` (faithful) or ``qc`` (remediated) mode."""
    counts = StagingCounts()
    frame, units, header = _read_raw_las(pack_dir / spec.las_file, spec)
    counts.raw_rows = len(frame)
    surface = ~(frame["DEPTH"].to_numpy() > 0.0)
    counts.surface_rows_dropped = int(surface.sum())
    frame = frame.loc[~surface].reset_index(drop=True)
    bit_size, bit_source = modal_bit_size(
        frame["BS"].to_numpy(dtype=np.float64) if "BS" in frame else None
    )

    depth = frame["DEPTH"].to_numpy(dtype=np.float64)
    support = np.isfinite(frame[LOG_SUPPORT_PRIMARY].to_numpy(dtype=np.float64)) & np.any(
        np.isfinite(frame[list(LOG_SUPPORT_SECONDARY)].to_numpy(dtype=np.float64)), axis=1
    )
    frame[TARGET_COLUMN] = match_toc(
        depth, support, read_rock_eval(pack_dir / spec.rock_eval_file), counts
    )

    dropped_depths: tuple[float, ...] = ()
    if mode == "qc":
        qc_mask_values(frame, units, counts)
        severe = severe_washout_rows(frame, units["CALI"], bit_size)
        counts.severe_washout_rows_dropped = int(severe.sum())
        counts.toc_dropped_by_qc = int(np.isfinite(frame.loc[severe, TARGET_COLUMN]).sum())
        dropped_depths = tuple(float(d) for d in frame.loc[severe, "DEPTH"])
        frame = frame.loc[~severe].reset_index(drop=True)
    else:
        counts.masked_values = dict.fromkeys(QC_MASKED_CURVES, 0)
    counts.staged_rows = len(frame)
    counts.toc_rows_staged = int(np.isfinite(frame[TARGET_COLUMN]).sum())
    if counts.staged_rows == 0:
        raise StagingError(f"{spec.name}: no rows left after staging")
    return StagedWell(
        name=spec.name, mode=mode,
        las_bytes=render_las(frame, units, header, bit_size, mode=mode),
        bit_size_in=bit_size, bit_size_source=bit_source,
        raw_sha256={"las": sha256_file(pack_dir / spec.las_file),
                    "rock_eval": sha256_file(pack_dir / spec.rock_eval_file)},
        counts=counts, dropped_washout_depths_m=dropped_depths,
    )


def stage_pack(mode: StagingMode, pack_dir: Path = PACK_DIR,
               wells: Sequence[WellSpec] = WELLS) -> list[StagedWell]:
    verify_raw_pack(pack_dir)
    return [stage_well(spec, mode, pack_dir) for spec in wells]
