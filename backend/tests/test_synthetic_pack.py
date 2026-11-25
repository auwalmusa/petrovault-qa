"""Fixture-integrity tests for field_packs/synthetic_frontier (Sprint 1, T-06).

Verifies that the committed synthetic crash-test pack:
* is CWLS LAS 2.0 (CRLF, WRAP NO, consistent STRT/STOP/STEP, expected units) and parses
  cleanly with lasio,
* is bit-identically reproducible from generate_pack.py (seed=42),
* respects docs/SPEC.md Section 2 bounds, null sentinel and monotone depth, with no +/-inf,
* carries the washout, covariate-shift, data-grade and leakage-trap ground truth.

All SPEC thresholds (2.2 physical bounds, 2.5 washout ratios and minimum thickness, 4.3
drift bands) are hardcoded here independently; manifest.json is checked *against* them,
never trusted as their source.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import math
import re
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import lasio  # type: ignore[import-untyped]
import numpy as np
import numpy.typing as npt
import pytest
from scipy.stats import ks_2samp  # type: ignore[import-untyped]

PACK_DIR = Path(__file__).resolve().parents[2] / "field_packs" / "synthetic_frontier"
GENERATOR_PATH = PACK_DIR / "generate_pack.py"

FloatArray = npt.NDArray[np.float64]

# ------------------------------------------------------------ independent SPEC oracle

# SPEC 2.1a: substring-search semantics.
LEAKAGE_PATTERN = re.compile(r"(?i)(toc|passey|lom|rx_eval|stdev|pyrolysis|s1|s2)")

# SPEC 2.2 physical bounds (canonical units).
PHYSICAL_BOUNDS: dict[str, tuple[float, float]] = {
    "GR": (0.0, 500.0),
    "RHOB": (1.0, 3.5),
    "NPHI": (-0.15, 1.0),
    "DT": (40.0, 200.0),
    "LOG10_RES": (-2.0, 6.0),
    "CALI": (4.0, 24.0),
    "MEASURED_TOC": (0.0, 30.0),
}
DEPTH_BOUNDS_M = (0.0, 15000.0)  # SPEC 2.2: 0 < DEPTH_M < 15000
NULL_VALUE = -999.25  # SPEC 2.2/2.3

# SPEC 2.5 washout criteria.
BIT_SIZE_IN = 8.5
WASHOUT_MINOR = 1.1
WASHOUT_MODERATE = 1.25
WASHOUT_SEVERE = 1.5
WASHOUT_MIN_INTERVAL_M = 0.5
# Grade-D trap must stay severe even under a stricter 1.60 cut-off.
GRADE_D_MIN_RATIO = 1.60

# SPEC 4.3 drift bands.
DRIFT_ALPHA = 0.05
D_LOW, D_MEDIUM, D_HIGH = 0.2, 0.5, 0.8

# Expected pack layout.
DEVELOPMENT_FILES = ("SYN_WELL_01.las", "SYN_WELL_02.las", "SYN_WELL_03.las")
HOLDOUT_FILE = "SYN_WELL_04.las"
TRAP_FILE = "SYN_WELL_TRAP_LEAKAGE.las"
GRADE_D_FILE = "SYN_WELL_GRADE_D_WASHOUT.las"
ALL_LAS_FILES = (*DEVELOPMENT_FILES, HOLDOUT_FILE, TRAP_FILE, GRADE_D_FILE)
EXPECTED_ROLES = {
    "SYN_WELL_01.las": "development",
    "SYN_WELL_02.las": "development",
    "SYN_WELL_03.las": "development",
    HOLDOUT_FILE: "holdout",
    TRAP_FILE: "leakage_trap",
    GRADE_D_FILE: "grade_d_washout_trap",
}
# Washout severities per file (SPEC 2.5 oracle output).
EXPECTED_WASHOUTS: dict[str, list[str]] = {
    "SYN_WELL_01.las": ["minor"],
    "SYN_WELL_02.las": ["moderate"],
    "SYN_WELL_03.las": [],
    HOLDOUT_FILE: [],
    TRAP_FILE: [],
    GRADE_D_FILE: ["severe"],
}

# LAS mnemonic -> hardcoded LAS unit.
EXPECTED_UNITS: dict[str, str] = {
    "DEPTH": "M",
    "GR": "GAPI",
    "RHOB": "G/C3",
    "NPHI": "V/V",
    "DT": "US/F",
    "RES_DEEP": "OHMM",
    "CALI": "IN",
    "MEASURED_TOC": "WT%",
}
REQUIRED_CURVES = tuple(EXPECTED_UNITS)
TRAP_PREFIX_CURVE = "TOC_PASSEY_PROXY"
TRAP_SUBSTRING_CURVE = "CALC_PYROLYSIS_IDX"
TRAP_UNITS = {TRAP_PREFIX_CURVE: "WT%", TRAP_SUBSTRING_CURVE: "MG/G"}

# SPEC 2.1a allowlisted predictors: canonical name -> LAS mnemonic.
PREDICTORS: dict[str, str] = {
    "GR": "GR",
    "RHOB": "RHOB",
    "NPHI": "NPHI",
    "DT": "DT",
    "LOG10_RES": "RES_DEEP",
    "CALI": "CALI",
}
# LAS mnemonic -> SPEC 2.2 bounds key.
BOUNDS_KEY = {**{v: k for k, v in PREDICTORS.items()}, "MEASURED_TOC": "MEASURED_TOC"}


# ------------------------------------------------------------------------- fixtures


@pytest.fixture(scope="module")
def manifest() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(
        (PACK_DIR / "manifest.json").read_text(encoding="ascii")
    )
    return data


@pytest.fixture(scope="module")
def las_files() -> dict[str, Any]:
    return {name: lasio.read(str(PACK_DIR / name)) for name in ALL_LAS_FILES}


def _load_generator() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "synthetic_generate_pack", GENERATOR_PATH
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    # dataclasses resolve string annotations via sys.modules
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _curve(las: Any, mnemonic: str) -> FloatArray:
    return np.asarray(las[mnemonic], dtype=np.float64)


def _canonical(las: Any, canonical: str) -> FloatArray:
    """Finite values of an allowlisted predictor in canonical units (SPEC 2.1)."""
    values = _curve(las, PREDICTORS[canonical])
    values = values[np.isfinite(values)]
    if canonical == "LOG10_RES":
        assert np.all(values > 0)
        values = np.log10(values)
    return np.asarray(values, dtype=np.float64)


def _severity(ratio: float) -> str | None:
    if ratio >= WASHOUT_SEVERE:
        return "severe"
    if ratio >= WASHOUT_MODERATE:
        return "moderate"
    if ratio >= WASHOUT_MINOR:
        return "minor"
    return None


def _oracle_washouts(
    depth: FloatArray, cali: FloatArray, bit_size: float = BIT_SIZE_IN
) -> list[tuple[float, float, str]]:
    """Independent SPEC 2.5 reference: run-length encode per-sample severity labels.

    Runs thinner than ``WASHOUT_MIN_INTERVAL_M`` (end_depth - start_depth) are ignored.
    """
    labels = [
        _severity(float(c) / bit_size) if np.isfinite(c) else None for c in cali
    ]
    runs: list[tuple[float, float, str]] = []
    start = 0
    for i in range(1, len(labels) + 1):
        if i == len(labels) or labels[i] != labels[start]:
            label = labels[start]
            top, base = float(depth[start]), float(depth[i - 1])
            if label is not None and base - top >= WASHOUT_MIN_INTERVAL_M:
                runs.append((top, base, label))
            start = i
    return runs


def _drift_severity(train: FloatArray, test: FloatArray) -> tuple[str, float, float]:
    """Exact SPEC 4.3 rule: KS two-sample p-value plus Cohen's d (population variances)."""
    p_value = float(ks_2samp(train, test).pvalue)
    pooled_std = math.sqrt((float(np.var(train)) + float(np.var(test))) / 2.0)
    d = abs(float(np.mean(train)) - float(np.mean(test))) / pooled_std
    if p_value >= DRIFT_ALPHA or d < D_LOW:
        severity = "none"
    elif d < D_MEDIUM:
        severity = "low"
    elif d < D_HIGH:
        severity = "medium"
    else:
        severity = "high"
    return severity, p_value, d


def _grade(washout_severities: list[str], drift_severities: list[str]) -> str:
    """SPEC 4.2 grading, restricted to the washout and drift inputs (other checks pass)."""
    if "severe" in washout_severities or "high" in drift_severities:
        return "D"
    if "moderate" in washout_severities or "medium" in drift_severities:
        return "C"
    if "minor" in washout_severities or "low" in drift_severities:
        return "B"
    return "A"


def _data_rows(name: str) -> list[str]:
    raw = (PACK_DIR / name).read_bytes().decode("ascii")
    return raw.split("~ASCII\r\n", 1)[1].split("\r\n")[:-1]


# ---------------------------------------------------------------- oracle self-tests


def test_washout_oracle_ignores_excursions_thinner_than_min_interval() -> None:
    depth = 1000.0 + 0.5 * np.arange(10, dtype=np.float64)
    cali = np.full(10, 8.6)
    cali[2] = 13.0  # single sample: 0.0 m thick -> ignored
    cali[5:8] = 10.0  # three samples: 1.0 m thick -> minor
    assert _oracle_washouts(depth, cali) == [(1002.5, 1003.5, "minor")]
    cali[5:8] = 8.6
    cali[5:7] = 11.0  # two samples: exactly 0.5 m -> kept
    assert _oracle_washouts(depth, cali) == [(1002.5, 1003.0, "moderate")]


def test_drift_oracle_bands() -> None:
    rng = np.random.default_rng(0)
    base = rng.standard_normal(2000)
    assert _drift_severity(base, base)[0] == "none"
    assert _drift_severity(base, base + 0.3)[0] == "low"
    assert _drift_severity(base, base + 0.65)[0] == "medium"
    assert _drift_severity(base, base + 1.0)[0] == "high"


def test_grade_oracle() -> None:
    assert _grade([], []) == "A"
    assert _grade(["minor"], ["low"]) == "B"
    assert _grade(["minor", "moderate"], ["low"]) == "C"
    assert _grade(["severe"], []) == "D"
    assert _grade([], ["high"]) == "D"


# ------------------------------------------------------------------------ structure


def test_manifest_layout_and_roles(manifest: dict[str, Any]) -> None:
    assert [w["filename"] for w in manifest["wells"]] == list(ALL_LAS_FILES)
    assert {w["filename"]: w["role"] for w in manifest["wells"]} == EXPECTED_ROLES
    assert manifest["seed"] == 42
    assert manifest["las_line_ending"] == "CRLF"
    by_file = {w["filename"]: w["well_id"] for w in manifest["wells"]}
    pb = manifest["protocol_b"]
    assert pb["group_column"] == "WELL_ID"
    assert pb["development_wells"] == [by_file[f] for f in DEVELOPMENT_FILES]
    assert pb["holdout_well_id"] == by_file[HOLDOUT_FILE]
    assert pb["expected_data_grade"] == "C"
    gd = manifest["grade_d_washout_trap"]
    assert gd["filename"] == GRADE_D_FILE
    assert gd["role"] == "grade_d_washout_trap"
    assert gd["expected_data_grade"] == "D"


def test_manifest_constants_agree_with_spec(manifest: dict[str, Any]) -> None:
    assert manifest["null_value"] == NULL_VALUE
    assert manifest["bit_size_in"] == BIT_SIZE_IN
    assert manifest["washout_ratio_thresholds"] == {
        "minor": WASHOUT_MINOR,
        "moderate": WASHOUT_MODERATE,
        "severe": WASHOUT_SEVERE,
    }
    assert manifest["washout_min_interval_m"] == WASHOUT_MIN_INTERVAL_M
    assert manifest["physical_bounds"] == {
        k: list(v) for k, v in PHYSICAL_BOUNDS.items()
    }
    assert manifest["leakage_trap"]["leakage_pattern"] == LEAKAGE_PATTERN.pattern


@pytest.mark.parametrize("name", ALL_LAS_FILES)
def test_las_uses_crlf_line_endings(name: str) -> None:
    raw = (PACK_DIR / name).read_bytes()
    lf = raw.count(b"\n")
    assert lf > 0
    assert raw.count(b"\r\n") == lf  # every LF is part of a CRLF
    assert raw.count(b"\r") == lf  # no bare CR
    assert raw.endswith(b"\r\n")


def test_manifest_uses_lf_line_endings() -> None:
    raw = (PACK_DIR / "manifest.json").read_bytes()
    assert b"\r" not in raw
    assert raw.endswith(b"}\n")


@pytest.mark.parametrize("name", ALL_LAS_FILES)
def test_las_header_is_las20_and_consistent(
    name: str, manifest: dict[str, Any], las_files: dict[str, Any]
) -> None:
    las = las_files[name]
    well = next(w for w in manifest["wells"] if w["filename"] == name)
    assert las.version["VERS"].value == 2.0
    assert str(las.version["WRAP"].value).strip().upper() == "NO"
    assert las.well["WELL"].value == well["well_id"]
    assert float(las.well["NULL"].value) == NULL_VALUE
    assert float(las.params["BS"].value) == BIT_SIZE_IN
    assert las.params["BS"].unit == "IN"

    depth = _curve(las, "DEPTH")
    steps = np.diff(depth)
    for key in ("STRT", "STOP", "STEP"):
        assert las.well[key].unit == "M", key
    assert float(las.well["STRT"].value) == depth[0]
    assert float(las.well["STOP"].value) == depth[-1]
    step = float(las.well["STEP"].value)
    assert step > 0
    assert np.all(steps == step)  # 4-decimal grid: exact equality holds
    assert depth.size == round((depth[-1] - depth[0]) / step) + 1

    expected = dict(EXPECTED_UNITS)
    if name == TRAP_FILE:
        expected.update(TRAP_UNITS)
    assert [c.mnemonic for c in las.curves] == list(expected)
    assert {c.mnemonic: c.unit for c in las.curves} == expected
    assert [c["mnemonic"] for c in well["curves"]] == list(expected)
    assert [c["unit"] for c in well["curves"]] == list(expected.values())
    assert las.data.shape == (well["row_count"], len(expected))


def test_manifest_sha256_matches_committed_files(manifest: dict[str, Any]) -> None:
    for well in manifest["wells"]:
        digest = hashlib.sha256((PACK_DIR / well["filename"]).read_bytes()).hexdigest()
        assert digest == well["sha256"], well["filename"]


def test_regeneration_is_bit_identical(
    tmp_path: Path, manifest: dict[str, Any]
) -> None:
    regenerated = _load_generator().generate_pack(tmp_path)
    produced = sorted(p.name for p in tmp_path.iterdir())
    assert produced == sorted([*ALL_LAS_FILES, "manifest.json"])
    for name in (*ALL_LAS_FILES, "manifest.json"):
        assert (tmp_path / name).read_bytes() == (PACK_DIR / name).read_bytes(), name
    assert regenerated == manifest


# ------------------------------------------------------------------ physical bounds


@pytest.mark.parametrize("name", ALL_LAS_FILES)
def test_no_infinite_values(name: str, las_files: dict[str, Any]) -> None:
    las = las_files[name]
    for curve in las.curves:
        values = _curve(las, curve.mnemonic)
        assert int(np.count_nonzero(np.isposinf(values))) == 0, curve.mnemonic
        assert int(np.count_nonzero(np.isneginf(values))) == 0, curve.mnemonic
    for row in _data_rows(name):
        for token in row.split():
            assert math.isfinite(float(token)), (name, token)


@pytest.mark.parametrize("name", ALL_LAS_FILES)
def test_depth_is_metres_strictly_increasing_and_complete(
    name: str, manifest: dict[str, Any], las_files: dict[str, Any]
) -> None:
    well = next(w for w in manifest["wells"] if w["filename"] == name)
    depth = _curve(las_files[name], "DEPTH")
    assert np.all(np.isfinite(depth))
    assert np.all(np.diff(depth) > 0)
    assert DEPTH_BOUNDS_M[0] < depth[0] and depth[-1] < DEPTH_BOUNDS_M[1]
    assert depth.size == well["row_count"]
    assert depth[0] == well["depth_start_m"] and depth[-1] == well["depth_stop_m"]


@pytest.mark.parametrize("name", ALL_LAS_FILES)
def test_values_within_physical_bounds(name: str, las_files: dict[str, Any]) -> None:
    las = las_files[name]
    for mnemonic, key in BOUNDS_KEY.items():
        values = _curve(las, mnemonic)
        values = values[np.isfinite(values)]
        if mnemonic == "RES_DEEP":
            assert np.all(values > 0)
            values = np.log10(values)
        lo, hi = PHYSICAL_BOUNDS[key]
        assert np.all((values >= lo) & (values <= hi)), (name, mnemonic)


def test_resistivity_has_log_scale_variance(las_files: dict[str, Any]) -> None:
    for name, las in las_files.items():
        log_res = _canonical(las, "LOG10_RES")
        assert log_res.max() - log_res.min() > 1.0, name  # spans more than a decade


def test_null_sentinels_match_manifest(
    manifest: dict[str, Any], las_files: dict[str, Any]
) -> None:
    total_nulls = 0
    for well in manifest["wells"]:
        data_rows = _data_rows(well["filename"])
        assert len(data_rows) == well["row_count"]
        las = las_files[well["filename"]]
        for idx, curve in enumerate(well["curves"]):
            mnemonic = curve["mnemonic"]
            expected = well["null_counts"][mnemonic]
            raw_nulls = sum(
                1 for row in data_rows if float(row.split()[idx]) == NULL_VALUE
            )
            assert raw_nulls == expected, (well["filename"], mnemonic)
            assert int(np.isnan(_curve(las, mnemonic)).sum()) == expected
            total_nulls += expected
        assert well["null_counts"]["DEPTH"] == 0
    assert total_nulls > 0  # the pack exercises null handling


# ------------------------------------------------------------------------- washouts


@pytest.mark.parametrize("name", ALL_LAS_FILES)
def test_washout_intervals_match_oracle_and_manifest(
    name: str, manifest: dict[str, Any], las_files: dict[str, Any]
) -> None:
    well = next(w for w in manifest["wells"] if w["filename"] == name)
    las = las_files[name]
    depth, cali = _curve(las, "DEPTH"), _curve(las, "CALI")
    detected = _oracle_washouts(depth, cali)
    assert [sev for _, _, sev in detected] == EXPECTED_WASHOUTS[name]
    assert detected == [
        (w["start_depth_m"], w["end_depth_m"], w["severity"])
        for w in well["washout_intervals"]
    ]
    for top, base, _ in detected:
        assert base - top >= WASHOUT_MIN_INTERVAL_M
        mask = (depth >= top) & (depth <= base)
        w = next(i for i in well["washout_intervals"] if i["start_depth_m"] == top)
        assert float(cali[mask].max()) == w["max_caliper_in"]
        assert w["bit_size_in"] == BIT_SIZE_IN


def test_grade_d_trap_has_severe_washout_with_rhob_drop(
    las_files: dict[str, Any],
) -> None:
    las = las_files[GRADE_D_FILE]
    depth, cali, rhob = (_curve(las, m) for m in ("DEPTH", "CALI", "RHOB"))
    detected = _oracle_washouts(depth, cali)
    assert len(detected) == 1
    top, base, severity = detected[0]
    assert severity == "severe"
    assert base - top >= WASHOUT_MIN_INTERVAL_M
    inside = (depth >= top) & (depth <= base)
    assert np.all(cali[inside] / BIT_SIZE_IN > GRADE_D_MIN_RATIO)
    # Pad loses wall contact: density reads markedly low across the washout.
    assert float(rhob[inside].mean()) < float(np.median(rhob[~inside])) - 0.1
    assert _grade([severity], []) == "D"


# -------------------------------------------------------- covariate shift & grading


def _stack(las_files: dict[str, Any], names: tuple[str, ...], canonical: str) -> FloatArray:
    return np.concatenate([_canonical(las_files[n], canonical) for n in names])


def test_holdout_drift_is_low_on_gr_only(
    manifest: dict[str, Any], las_files: dict[str, Any]
) -> None:
    shift = manifest["covariate_shift"]
    assert shift["feature"] == "GR"
    assert shift["expected_drift_severity"] == "low"
    severities: dict[str, str] = {}
    for canonical in PREDICTORS:
        train = _stack(las_files, DEVELOPMENT_FILES, canonical)
        test = _stack(las_files, (HOLDOUT_FILE,), canonical)
        severities[canonical], p_value, d = _drift_severity(train, test)
        if canonical == "GR":
            assert p_value < DRIFT_ALPHA and D_LOW <= d < D_MEDIUM
    assert severities == {
        "GR": "low",
        "RHOB": "none",
        "NPHI": "none",
        "DT": "none",
        "LOG10_RES": "none",
        "CALI": "none",
    }


def test_protocol_b_split_is_grade_c_and_trainable(las_files: dict[str, Any]) -> None:
    washouts = [
        sev
        for name in (*DEVELOPMENT_FILES, HOLDOUT_FILE)
        for _, _, sev in _oracle_washouts(
            _curve(las_files[name], "DEPTH"), _curve(las_files[name], "CALI")
        )
    ]
    drift = [
        _drift_severity(
            _stack(las_files, DEVELOPMENT_FILES, c),
            _stack(las_files, (HOLDOUT_FILE,), c),
        )[0]
        for c in PREDICTORS
    ]
    assert "severe" not in washouts
    assert _grade(washouts, drift) == "C"  # not D: passes SPEC 4.2 preflight


# --------------------------------------------------------------------- leakage trap


def test_trap_file_contains_prefix_and_substring_leakage(
    manifest: dict[str, Any], las_files: dict[str, Any]
) -> None:
    trap = manifest["leakage_trap"]
    assert trap["filename"] == TRAP_FILE
    assert trap["forbidden_curves"] == [TRAP_PREFIX_CURVE, TRAP_SUBSTRING_CURVE]
    assert trap["prefix_match_curves"] == [TRAP_PREFIX_CURVE]
    assert trap["substring_only_curves"] == [TRAP_SUBSTRING_CURVE]
    assert trap["match_semantics"] == "search"

    las = las_files[TRAP_FILE]
    mnemonics = [c.mnemonic for c in las.curves]
    blocked = [m for m in mnemonics if m != "MEASURED_TOC" and LEAKAGE_PATTERN.search(m)]
    assert blocked == [TRAP_PREFIX_CURVE, TRAP_SUBSTRING_CURVE]
    well = next(w for w in manifest["wells"] if w["filename"] == TRAP_FILE)
    assert well["forbidden_curves"] == blocked

    # A naive prefix firewall (re.match) catches only the first trap curve.
    assert LEAKAGE_PATTERN.match(TRAP_PREFIX_CURVE) is not None
    assert LEAKAGE_PATTERN.match(TRAP_SUBSTRING_CURVE) is None
    assert LEAKAGE_PATTERN.search(TRAP_SUBSTRING_CURVE) is not None

    # Both are near-deterministic functions of the target: genuine leakage hazards.
    toc = _curve(las, "MEASURED_TOC")
    for mnemonic in blocked:
        assert np.corrcoef(_curve(las, mnemonic), toc)[0, 1] > 0.99, mnemonic


def test_non_trap_wells_have_no_leaky_predictors(manifest: dict[str, Any]) -> None:
    for well in manifest["wells"]:
        if well["filename"] == TRAP_FILE:
            continue
        mnemonics = [c["mnemonic"] for c in well["curves"]]
        assert mnemonics == list(REQUIRED_CURVES)
        assert well["forbidden_curves"] == []
        assert [
            m for m in mnemonics if m != "MEASURED_TOC" and LEAKAGE_PATTERN.search(m)
        ] == []
