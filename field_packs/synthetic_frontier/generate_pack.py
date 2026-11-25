"""Deterministic generator for the PetroVault-QA synthetic crash-test pack.

Produces, byte-for-byte reproducibly (seed=42):

* ``SYN_WELL_01.las`` .. ``SYN_WELL_03.las`` - Protocol B development wells
  (01: minor washout, 02: moderate washout, 03: clean).
* ``SYN_WELL_04.las`` - Protocol B holdout well: clean, with a slight isolated GR
  covariate shift (SPEC 4.3 "low" drift). Together, wells 01-04 grade **C** under
  SPEC 4.2 (moderate washout, no severe washout, no high drift) and are trainable.
* ``SYN_WELL_TRAP_LEAKAGE.las`` - forbidden leakage trap carrying ``TOC_PASSEY_PROXY``
  (prefix hit) and ``CALC_PYROLYSIS_IDX`` (substring-only hit: ``re.match`` misses it,
  ``re.search`` catches it).
* ``SYN_WELL_GRADE_D_WASHOUT.las`` - Grade-D crash test with a severe washout
  (caliper/bit size >= 1.60, >= 0.5 m thick) and the matching RHOB degradation.
* ``manifest.json`` - filenames, roles, row counts, null counts, ground-truth washout
  intervals, covariate-shift fixture, leakage-trap curves and SHA-256 of every LAS file.

Ground truth follows docs/SPEC.md Section 2 (physical bounds, -999.25 nulls, monotone
depth, caliper washout thresholds at bit size 8.5 in) and Section 4 (data grade,
leakage regex, KS + Cohen's d drift severities).

LAS files are written by hand with fixed-width formatting, CWLS LAS 2.0 ``\\r\\n``
line endings and no timestamps; ``manifest.json`` uses ``\\n``. Each well draws from
its own ``SeedSequence`` child stream, so output is bit-identical across runs and
platforms and adding a well never perturbs the others. Root ``.gitattributes`` marks
these files ``-text`` so Git preserves their bytes.

Usage::

    python field_packs/synthetic_frontier/generate_pack.py [--output-dir DIR]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

import numpy as np
import numpy.typing as npt

FloatArray = npt.NDArray[np.float64]

SEED: Final = 42
GENERATOR_VERSION: Final = "2.0.0"
NULL_VALUE: Final = -999.25
BIT_SIZE_IN: Final = 8.5
N_ROWS: Final = 120
DEPTH_STEP_M: Final = 0.5
DECIMALS: Final = 4
LAS_EOL: Final = "\r\n"  # CWLS LAS 2.0
JSON_EOL: Final = "\n"

LEAKAGE_PATTERN: Final = re.compile(
    r"(?i)(toc|passey|lom|rx_eval|stdev|pyrolysis|s1|s2)"
)

# docs/SPEC.md Section 2.2 (canonical units; RES_DEEP is checked as log10).
PHYSICAL_BOUNDS: Final[dict[str, tuple[float, float]]] = {
    "GR": (0.0, 500.0),
    "RHOB": (1.0, 3.5),
    "NPHI": (-0.15, 1.0),
    "DT": (40.0, 200.0),
    "LOG10_RES": (-2.0, 6.0),
    "CALI": (4.0, 24.0),
    "MEASURED_TOC": (0.0, 30.0),
}

# docs/SPEC.md Section 2.5 caliper/bit-size ratio thresholds and minimum thickness.
WASHOUT_RATIOS: Final[dict[str, float]] = {
    "minor": 1.1,
    "moderate": 1.25,
    "severe": 1.5,
}
WASHOUT_MIN_INTERVAL_M: Final = 0.5

# Caliper plateau bands (inches) sitting well inside each severity band at 8.5 in bit size:
# minor [9.35, 10.625), moderate [10.625, 12.75), severe [12.75, inf).
# The severe band starts at 13.60 in (ratio 1.60) so the Grade-D trap stays severe even
# under a stricter 1.60 cut-off.
WASHOUT_CALI_BANDS: Final[dict[str, tuple[float, float]]] = {
    "minor": (9.65, 10.25),
    "moderate": (11.10, 12.20),
    "severe": (13.70, 15.20),
}
# Bulk-density degradation (g/cm3) applied inside washouts (pad loses wall contact).
WASHOUT_RHOB_DROP: Final[dict[str, float]] = {
    "minor": 0.04,
    "moderate": 0.10,
    "severe": 0.30,
}

# (mnemonic, unit, description) in LAS column order; DEPTH must be first.
CURVES: Final[tuple[tuple[str, str, str], ...]] = (
    ("DEPTH", "M", "Measured depth"),
    ("GR", "GAPI", "Gamma ray"),
    ("RHOB", "G/C3", "Bulk density"),
    ("NPHI", "V/V", "Neutron porosity (limestone matrix)"),
    ("DT", "US/F", "Compressional sonic slowness"),
    ("RES_DEEP", "OHMM", "Deep resistivity"),
    ("CALI", "IN", "Caliper"),
    ("MEASURED_TOC", "WT%", "Core-measured total organic carbon"),
)
# Prefix hit: LEAKAGE_PATTERN.match() and .search() both catch it.
TRAP_PREFIX_CURVE: Final = ("TOC_PASSEY_PROXY", "WT%", "FORBIDDEN derived target proxy")
# Substring-only hit: .match() misses it, .search() (SPEC 2.1a semantics) catches it.
TRAP_SUBSTRING_CURVE: Final = (
    "CALC_PYROLYSIS_IDX",
    "MG/G",
    "FORBIDDEN pyrolysis-derived index",
)
TRAP_CURVES: Final = (TRAP_PREFIX_CURVE, TRAP_SUBSTRING_CURVE)

ROLE_DEVELOPMENT: Final = "development"
ROLE_HOLDOUT: Final = "holdout"
ROLE_LEAKAGE_TRAP: Final = "leakage_trap"
ROLE_GRADE_D_WASHOUT: Final = "grade_d_washout_trap"


@dataclass(frozen=True)
class WashoutSpec:
    severity: str
    start_index: int
    n_samples: int


@dataclass(frozen=True)
class WellSpec:
    well_id: str
    filename: str
    role: str
    start_depth_m: float
    washouts: tuple[WashoutSpec, ...] = ()
    null_rows: dict[str, tuple[int, ...]] = field(default_factory=dict)
    gr_shift_gapi: float = 0.0
    leakage_trap: bool = False


DEVELOPMENT_WELLS: Final = ("SYN_WELL_01", "SYN_WELL_02", "SYN_WELL_03")
HOLDOUT_WELL: Final = "SYN_WELL_04"
DRIFT_FEATURE: Final = "GR"
DRIFT_SHIFT_GAPI: Final = 10.0
TRAP_FILENAME: Final = "SYN_WELL_TRAP_LEAKAGE.las"
GRADE_D_FILENAME: Final = "SYN_WELL_GRADE_D_WASHOUT.las"

# Order is significant: the i-th spec draws from the i-th SeedSequence child.
WELL_SPECS: Final[tuple[WellSpec, ...]] = (
    WellSpec(
        well_id="SYN_WELL_01",
        filename="SYN_WELL_01.las",
        role=ROLE_DEVELOPMENT,
        start_depth_m=1500.0,
        washouts=(WashoutSpec("minor", 40, 6),),
        null_rows={"DT": (0, 1, 2)},
    ),
    WellSpec(
        well_id="SYN_WELL_02",
        filename="SYN_WELL_02.las",
        role=ROLE_DEVELOPMENT,
        start_depth_m=1520.0,
        washouts=(WashoutSpec("moderate", 70, 8),),
        null_rows={"MEASURED_TOC": (10, 11, 55, 90)},
    ),
    WellSpec(
        well_id="SYN_WELL_03",
        filename="SYN_WELL_03.las",
        role=ROLE_DEVELOPMENT,
        start_depth_m=1490.0,
        null_rows={"NPHI": (60, 61)},
    ),
    WellSpec(
        well_id=HOLDOUT_WELL,
        filename="SYN_WELL_04.las",
        role=ROLE_HOLDOUT,
        start_depth_m=1535.0,
        null_rows={"RES_DEEP": (100,)},
        gr_shift_gapi=DRIFT_SHIFT_GAPI,
    ),
    WellSpec(
        well_id="SYN_WELL_TRAP",
        filename=TRAP_FILENAME,
        role=ROLE_LEAKAGE_TRAP,
        start_depth_m=1600.0,
        leakage_trap=True,
    ),
    WellSpec(
        well_id="SYN_WELL_GRADE_D",
        filename=GRADE_D_FILENAME,
        role=ROLE_GRADE_D_WASHOUT,
        start_depth_m=1510.0,
        washouts=(WashoutSpec("severe", 25, 7),),
    ),
)


def _smooth_process(rng: np.random.Generator, n: int, window: int) -> FloatArray:
    """Autocorrelated latent process: smoothed random walk, standardized."""
    walk = np.cumsum(rng.standard_normal(n + window))
    kernel = np.ones(window, dtype=np.float64) / window
    smoothed = np.convolve(walk, kernel, mode="valid")[:n]
    standardized: FloatArray = (smoothed - smoothed.mean()) / smoothed.std()
    return standardized


def _rank_quantiles(x: FloatArray) -> FloatArray:
    """Map values to fixed plotting-position quantiles so marginals match across wells."""
    ranks = np.argsort(np.argsort(x, kind="stable"), kind="stable").astype(np.float64)
    return (ranks + 0.5) / x.size


def _curve_defs(spec: WellSpec) -> list[tuple[str, str, str]]:
    return list(CURVES) + (list(TRAP_CURVES) if spec.leakage_trap else [])


def _simulate_well(rng: np.random.Generator, spec: WellSpec) -> dict[str, FloatArray]:
    n = N_ROWS
    depth = spec.start_depth_m + DEPTH_STEP_M * np.arange(n, dtype=np.float64)

    # Latent lithology: shale volume and organic richness with identical marginals per well
    # (rank-transformed), so cross-well drift only appears where it is injected deliberately.
    proc_a = _smooth_process(rng, n, window=9)
    proc_b = _smooth_process(rng, n, window=7)
    vsh = 0.10 + 0.75 * _rank_quantiles(proc_a)
    richness = _rank_quantiles(0.6 * proc_a + 0.8 * proc_b) ** 1.4

    noise = rng.standard_normal((7, n))
    gr = 35.0 + 80.0 * vsh + 45.0 * richness + 5.0 * noise[0] + spec.gr_shift_gapi
    rhob = 2.62 - 0.08 * vsh - 0.30 * richness + 0.025 * noise[1]
    nphi = 0.06 + 0.22 * vsh + 0.06 * richness + 0.015 * noise[2]
    dt = 62.0 + 22.0 * vsh + 18.0 * richness + 2.0 * noise[3]
    log10_res = 0.45 + 0.25 * vsh + 1.30 * richness + 0.08 * noise[4]
    cali = np.clip(8.60 + 0.15 * vsh + np.abs(0.08 * noise[5]), 8.45, 9.15)
    toc = np.clip(0.4 + 7.5 * richness + 0.25 * noise[6], 0.05, 15.0)

    for wo in spec.washouts:
        lo, hi = WASHOUT_CALI_BANDS[wo.severity]
        sl = slice(wo.start_index, wo.start_index + wo.n_samples)
        cali[sl] = rng.uniform(lo, hi, wo.n_samples)
        rhob[sl] = rhob[sl] - WASHOUT_RHOB_DROP[wo.severity]

    curves: dict[str, FloatArray] = {
        "DEPTH": depth,
        "GR": gr,
        "RHOB": rhob,
        "NPHI": nphi,
        "DT": dt,
        "RES_DEEP": np.power(10.0, log10_res),
        "CALI": cali,
        "MEASURED_TOC": toc,
    }
    if spec.leakage_trap:
        # Near-perfect functions of the target: exactly what the leakage firewall must block.
        curves[TRAP_PREFIX_CURVE[0]] = np.clip(
            toc + 0.05 * rng.standard_normal(n), 0.0, 30.0
        )
        curves[TRAP_SUBSTRING_CURVE[0]] = 120.0 + 45.0 * toc + 2.0 * rng.standard_normal(n)

    rounded = {k: np.round(v, DECIMALS) for k, v in curves.items()}
    for mnemonic, rows in spec.null_rows.items():
        rounded[mnemonic][list(rows)] = NULL_VALUE
    return rounded


def _fmt(value: float) -> str:
    return f"{value:.{DECIMALS}f}"


def _las_text(spec: WellSpec, curves: dict[str, FloatArray]) -> str:
    curve_defs = _curve_defs(spec)
    depth = curves["DEPTH"]
    lines = [
        "~Version Information",
        " VERS.                 2.0 : CWLS LOG ASCII STANDARD - VERSION 2.0",
        " WRAP.                  NO : ONE LINE PER DEPTH STEP",
        "~Well Information",
        "#MNEM.UNIT       DATA                     : DESCRIPTION",
        f" STRT.M          {_fmt(depth[0]):<24} : START DEPTH",
        f" STOP.M          {_fmt(depth[-1]):<24} : STOP DEPTH",
        f" STEP.M          {_fmt(DEPTH_STEP_M):<24} : STEP",
        f" NULL.           {NULL_VALUE:<24} : NULL VALUE",
        f" COMP.           {'PETROVAULT-QA SYNTHETIC':<24} : COMPANY",
        f" WELL.           {spec.well_id:<24} : WELL",
        f" FLD .           {'SYNTHETIC FRONTIER':<24} : FIELD",
        f" LOC .           {'NONE':<24} : LOCATION",
        f" CTRY.           {'XX':<24} : COUNTRY",
        f" SRVC.           {'GENERATE_PACK':<24} : SERVICE COMPANY",
        f" DATE.           {'2026-01-01':<24} : LOG DATE (FIXED FOR DETERMINISM)",
        f" UWI .           {spec.well_id:<24} : UNIQUE WELL ID",
        "~Curve Information",
        "#MNEM.UNIT       API CODE                 : DESCRIPTION",
    ]
    lines += [f" {m + '.' + u:<21}{'':<19} : {d}" for m, u, d in curve_defs]
    lines += [
        "~Parameter Information",
        f" BS  .IN         {_fmt(BIT_SIZE_IN):<24} : BIT SIZE",
        f" SEED.           {SEED:<24} : GENERATOR SEED",
        "~ASCII",
    ]
    columns = [curves[m] for m, _, _ in curve_defs]
    for i in range(depth.size):
        lines.append(" ".join(f"{_fmt(float(col[i])):>12}" for col in columns))
    return LAS_EOL.join(lines) + LAS_EOL


def _expected_washouts(
    spec: WellSpec, curves: dict[str, FloatArray]
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for wo in spec.washouts:
        sl = slice(wo.start_index, wo.start_index + wo.n_samples)
        out.append(
            {
                "well_id": spec.well_id,
                "start_index": wo.start_index,
                "end_index": wo.start_index + wo.n_samples - 1,
                "start_depth_m": float(curves["DEPTH"][wo.start_index]),
                "end_depth_m": float(
                    curves["DEPTH"][wo.start_index + wo.n_samples - 1]
                ),
                "max_caliper_in": float(curves["CALI"][sl].max()),
                "min_caliper_in": float(curves["CALI"][sl].min()),
                "bit_size_in": BIT_SIZE_IN,
                "severity": wo.severity,
                "rhob_drop_g_cm3": WASHOUT_RHOB_DROP[wo.severity],
            }
        )
    return out


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def generate_pack(output_dir: Path) -> dict[str, Any]:
    """Generate all LAS files and manifest.json into ``output_dir``; return the manifest."""
    output_dir.mkdir(parents=True, exist_ok=True)
    streams = np.random.SeedSequence(SEED).spawn(len(WELL_SPECS))

    wells: list[dict[str, Any]] = []
    for spec, stream in zip(WELL_SPECS, streams, strict=True):
        curves = _simulate_well(np.random.default_rng(stream), spec)
        payload = _las_text(spec, curves).encode("ascii")
        (output_dir / spec.filename).write_bytes(payload)

        curve_defs = _curve_defs(spec)
        wells.append(
            {
                "filename": spec.filename,
                "well_id": spec.well_id,
                "role": spec.role,
                "row_count": int(curves["DEPTH"].size),
                "depth_start_m": float(curves["DEPTH"][0]),
                "depth_stop_m": float(curves["DEPTH"][-1]),
                "depth_step_m": DEPTH_STEP_M,
                "curves": [{"mnemonic": m, "unit": u} for m, u, _ in curve_defs],
                "null_counts": {
                    m: int(np.count_nonzero(curves[m] == NULL_VALUE))
                    for m, _, _ in curve_defs
                },
                "washout_intervals": _expected_washouts(spec, curves),
                "forbidden_curves": [
                    m
                    for m, _, _ in curve_defs
                    if m != "MEASURED_TOC" and LEAKAGE_PATTERN.search(m)
                ],
                "sha256": _sha256(payload),
            }
        )

    grade_d = next(s for s in WELL_SPECS if s.role == ROLE_GRADE_D_WASHOUT)
    manifest: dict[str, Any] = {
        "pack_id": "synthetic_frontier",
        "generator": "field_packs/synthetic_frontier/generate_pack.py",
        "generator_version": GENERATOR_VERSION,
        "seed": SEED,
        "las_version": "2.0",
        "las_line_ending": "CRLF",
        "null_value": NULL_VALUE,
        "depth_unit": "M",
        "bit_size_in": BIT_SIZE_IN,
        "washout_ratio_thresholds": WASHOUT_RATIOS,
        "washout_min_interval_m": WASHOUT_MIN_INTERVAL_M,
        "physical_bounds": {k: list(v) for k, v in PHYSICAL_BOUNDS.items()},
        "resistivity_curve": {
            "mnemonic": "RES_DEEP",
            "unit": "OHMM",
            "canonical": "LOG10_RES",
        },
        "protocol_b": {
            "group_column": "WELL_ID",
            "development_wells": list(DEVELOPMENT_WELLS),
            "holdout_well_id": HOLDOUT_WELL,
            "expected_data_grade": "C",
        },
        "covariate_shift": {
            "well_id": HOLDOUT_WELL,
            "feature": DRIFT_FEATURE,
            "additive_shift": DRIFT_SHIFT_GAPI,
            "reference_wells": list(DEVELOPMENT_WELLS),
            "expected_drift_severity": "low",
        },
        "leakage_trap": {
            "filename": TRAP_FILENAME,
            "well_id": "SYN_WELL_TRAP",
            "forbidden_curves": [c[0] for c in TRAP_CURVES],
            "prefix_match_curves": [TRAP_PREFIX_CURVE[0]],
            "substring_only_curves": [TRAP_SUBSTRING_CURVE[0]],
            "leakage_pattern": LEAKAGE_PATTERN.pattern,
            "match_semantics": "search",
        },
        "grade_d_washout_trap": {
            "filename": grade_d.filename,
            "well_id": grade_d.well_id,
            "role": ROLE_GRADE_D_WASHOUT,
            "expected_data_grade": "D",
            "min_caliper_ratio": WASHOUT_CALI_BANDS["severe"][0] / BIT_SIZE_IN,
        },
        "wells": wells,
    }
    manifest_bytes = (json.dumps(manifest, indent=2) + JSON_EOL).encode("ascii")
    (output_dir / "manifest.json").write_bytes(manifest_bytes)
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__.splitlines()[0] if __doc__ else None
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(__file__).resolve().parent,
        help="Directory to write LAS files and manifest.json (default: this script's folder)",
    )
    args = parser.parse_args()
    manifest = generate_pack(args.output_dir)
    for well in manifest["wells"]:
        print(f"{well['filename']}  rows={well['row_count']}  sha256={well['sha256']}")


if __name__ == "__main__":
    main()
