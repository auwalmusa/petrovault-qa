"""Unit tests for the petrophysics engine (Sprint 1, T-07; docs/SPEC.md Section 2).

Covers the LAS 2.0/3.0 loader against the committed synthetic pack (manifest ground
truth), SPEC 2.1 alias resolution and unit standardization, SPEC 2.1a leakage /
reserved-name firewall, SPEC 2.3/2.4 null and depth rules, SPEC 2.5 washout detection
and SPEC 2.7 fold isolation of the Passey DeltaLogR transformer.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import math
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import lasio  # type: ignore[import-untyped]
import numpy as np
import pandas as pd  # type: ignore[import-untyped]
import pytest
from pydantic import ValidationError
from sklearn.base import clone  # type: ignore[import-untyped]
from sklearn.exceptions import NotFittedError  # type: ignore[import-untyped]
from sklearn.impute import SimpleImputer  # type: ignore[import-untyped]
from sklearn.linear_model import LinearRegression  # type: ignore[import-untyped]
from sklearn.model_selection import (  # type: ignore[import-untyped]
    LeaveOneGroupOut,
    cross_val_predict,
)
from sklearn.pipeline import Pipeline  # type: ignore[import-untyped]

from backend.app.petrophysics import (
    ALIAS_REGISTRY,
    AmbiguousMappingError,
    CurveIngestPayload,
    DepthValidationError,
    ForbiddenPredictorError,
    LASParseError,
    LasParseError,
    LoadedWell,
    MissingWellIdError,
    NonFiniteValueError,
    PasseyDeltaLogRTransformer,
    PasseyFitError,
    PasseyNotFittedError,
    PetrophysicsError,
    RejectedWellError,
    UnsupportedUnitError,
    analyze_washouts,
    detect_washouts,
    is_leaky,
    is_leaky_mnemonic,
    load_las,
    normalize_mnemonic,
    physical_well_key,
    resolve_mnemonic,
    validate_monotone_depth,
)
from backend.app.petrophysics.mnemonics import resolve_unit

PACK_DIR = Path(__file__).resolve().parents[2] / "field_packs" / "synthetic_frontier"
MANIFEST: dict[str, Any] = json.loads((PACK_DIR / "manifest.json").read_text("utf-8"))
WELLS_BY_FILE: dict[str, dict[str, Any]] = {w["filename"]: w for w in MANIFEST["wells"]}

CORE_FILES = (
    "SYN_WELL_01.las",
    "SYN_WELL_02.las",
    "SYN_WELL_03.las",
    "SYN_WELL_04.las",
    "SYN_WELL_GRADE_D_WASHOUT.las",
)
TRAP_FILE = "SYN_WELL_TRAP_LEAKAGE.las"
# LAS mnemonic in the pack -> canonical name (SPEC 2.1).
PACK_TO_CANONICAL = {
    "DEPTH": "DEPTH_M",
    "GR": "GR",
    "RHOB": "RHOB",
    "NPHI": "NPHI",
    "DT": "DT",
    "RES_DEEP": "LOG10_RES",
    "CALI": "CALI",
    "MEASURED_TOC": "MEASURED_TOC",
}
ALL_PREDICTORS = ["GR", "RHOB", "NPHI", "DT", "LOG10_RES", "CALI"]


# ----------------------------------------------------------------------------- helpers


def make_las(
    curves: Sequence[tuple[str, str]],
    rows: Sequence[Sequence[float | str]],
    *,
    well: dict[str, str] | None = None,
    params: dict[str, tuple[str, str]] | None = None,
    version: str = "2.0",
    null: str = "-999.25",
    dlm: str | None = None,
) -> bytes:
    """Build a small LAS 2.0 or 3.0 document as bytes."""
    well_items = {"UWI": "TEST-01"} if well is None else well
    param_items = {"BS": ("IN", "8.5")} if params is None else params
    v3 = version.startswith("3")
    lines = [
        "~Version Information",
        f" VERS.   {version} : CWLS LOG ASCII STANDARD",
        " WRAP.   NO : ONE LINE PER DEPTH STEP",
    ]
    if dlm is not None:
        lines.append(f" DLM .   {dlm} : DELIMITER")
    depth_unit = curves[0][1]
    lines += [
        "~Well Information",
        f" STRT.{depth_unit}  {rows[0][0]} : START",
        f" STOP.{depth_unit}  {rows[-1][0]} : STOP",
        f" STEP.{depth_unit}  0 : STEP",
        f" NULL.   {null} : NULL VALUE",
    ]
    lines += [f" {k}.   {v} : ID" for k, v in well_items.items()]
    lines.append("~Log_Parameter" if v3 else "~Parameter Information")
    lines += [f" {k}.{u}   {v} : PARAM" for k, (u, v) in param_items.items()]
    lines.append("~Log_Definition" if v3 else "~Curve Information")
    lines += [f" {m}.{u}   : curve" for m, u in curves]
    lines.append("~Log_Data | Log_Definition" if v3 else "~ASCII")
    sep = {"COMMA": ",", "TAB": "\t"}.get(dlm or "", " ")
    lines += [sep.join(str(v) for v in row) for row in rows]
    return ("\r\n".join(lines) + "\r\n").encode("utf-8")


STD_CURVES: list[tuple[str, str]] = [
    ("DEPT", "M"),
    ("GR", "GAPI"),
    ("RHOB", "G/C3"),
    ("NPHI", "V/V"),
    ("DT", "US/F"),
    ("ILD", "OHMM"),
    ("CALI", "IN"),
]


def std_rows(n: int = 6, start: float = 1000.0, step: float = 0.5) -> list[list[float]]:
    return [
        [start + i * step, 80.0 + i, 2.5, 0.2, 70.0 + i, 10.0 * (i + 1), 8.6]
        for i in range(n)
    ]


def load_bytes(data: bytes, **kwargs: Any) -> LoadedWell:
    return load_las(data, **kwargs)


@pytest.fixture(scope="module")
def pack_wells() -> dict[str, LoadedWell]:
    return {name: load_las(PACK_DIR / name) for name in (*CORE_FILES, TRAP_FILE)}


# ------------------------------------------------------------ synthetic pack (end to end)


@pytest.mark.parametrize("filename", CORE_FILES)
def test_pack_well_matches_manifest(pack_wells: dict[str, LoadedWell], filename: str) -> None:
    expected = WELLS_BY_FILE[filename]
    loaded = pack_wells[filename]
    v = loaded.validation

    assert v.is_valid
    assert v.errors == []
    assert loaded.las_version == 2.0
    assert loaded.well_id == expected["well_id"]
    assert loaded.physical_well_key == physical_well_key(expected["well_id"])
    assert loaded.physical_well_key == expected["well_id"].replace("_", "")
    assert loaded.bit_size_in == MANIFEST["bit_size_in"]
    assert v.row_count == expected["row_count"] == len(loaded.frame)
    assert v.depth_range == (expected["depth_start_m"], expected["depth_stop_m"])
    assert np.allclose(np.diff(loaded.frame["DEPTH_M"]), expected["depth_step_m"])
    assert v.null_counts == {
        PACK_TO_CANONICAL[m]: n for m, n in expected["null_counts"].items()
    }
    for canonical, n in v.null_counts.items():
        assert int(loaded.frame[canonical].isna().sum()) == n
    assert v.out_of_bounds_counts == dict.fromkeys(
        [*ALL_PREDICTORS, "MEASURED_TOC"], 0
    )
    assert v.blocked_columns == []
    assert v.dropped_columns == []
    assert v.has_measured_toc
    assert v.available_mnemonics == [*ALL_PREDICTORS, "MEASURED_TOC"]

    got = [i.model_dump() for i in v.washout_intervals]
    want = [
        {
            "well_id": w["well_id"],
            "start_depth_m": w["start_depth_m"],
            "end_depth_m": w["end_depth_m"],
            "max_caliper_in": w["max_caliper_in"],
            "bit_size_in": w["bit_size_in"],
            "severity": w["severity"],
        }
        for w in expected["washout_intervals"]
    ]
    assert got == want
    assert loaded.washout.intervals == v.washout_intervals
    n_affected = sum(w["end_index"] - w["start_index"] + 1 for w in expected["washout_intervals"])
    assert loaded.washout.affected_depth_fraction == pytest.approx(
        n_affected / expected["row_count"]
    )


def test_pack_frame_layout_and_predictor_isolation(pack_wells: dict[str, LoadedWell]) -> None:
    loaded = pack_wells["SYN_WELL_01.las"]
    assert list(loaded.frame.columns) == ["WELL_ID", "DEPTH_M", *ALL_PREDICTORS, "MEASURED_TOC"]
    assert set(loaded.frame["WELL_ID"]) == {"SYN_WELL_01"}
    x = loaded.predictor_frame()
    assert list(x.columns) == ALL_PREDICTORS
    assert not {"WELL_ID", "DEPTH_M", "MEASURED_TOC"} & set(x.columns)
    y = loaded.target()
    assert y is not None
    assert y.name == "MEASURED_TOC"


def test_pack_resistivity_log10_and_provenance(pack_wells: dict[str, LoadedWell]) -> None:
    loaded = pack_wells["SYN_WELL_04.las"]
    raw = lasio.read(str(PACK_DIR / "SYN_WELL_04.las"))["RES_DEEP"]
    expected = np.log10(np.where(raw > 0, raw, np.nan))
    np.testing.assert_allclose(loaded.frame["LOG10_RES"], expected, equal_nan=True)
    prov = loaded.validation.curve_provenance["LOG10_RES"]
    assert prov == {
        "source_name": "RES_DEEP",
        "normalized_name": "RES_DEEP",
        "canonical_name": "LOG10_RES",
        "source_unit": "OHMM",
        "target_unit": "log10(ohm.m)",
        "conversion": "log10(ohm.m)",
        "alias_registry_version": "spec-v1",
    }
    assert loaded.validation.curve_provenance["DEPTH_M"]["source_name"] == "DEPTH"
    assert loaded.validation.curve_provenance["GR"]["conversion"] == "none"


def test_grade_d_washout_is_severe(pack_wells: dict[str, LoadedWell]) -> None:
    analysis = pack_wells["SYN_WELL_GRADE_D_WASHOUT.las"].washout
    assert analysis.caliper_available
    assert analysis.total_intervals == 1
    assert analysis.severe_intervals == 1
    ratio = analysis.intervals[0].max_caliper_in / analysis.bit_size_in
    assert ratio >= MANIFEST["grade_d_washout_trap"]["min_caliper_ratio"]


def test_leakage_trap_columns_blocked(pack_wells: dict[str, LoadedWell]) -> None:
    loaded = pack_wells[TRAP_FILE]
    v = loaded.validation
    forbidden = MANIFEST["leakage_trap"]["forbidden_curves"]
    assert not v.is_valid
    assert v.blocked_columns == forbidden
    assert loaded.error_codes == ("LEAKAGE_DETECTED",)
    assert any(e.startswith("LEAKAGE_DETECTED") for e in v.errors)
    assert not set(forbidden) & set(loaded.frame.columns)
    # Target is exempt from the firewall (SPEC 2.1a) and stays out of the frame's X.
    assert v.has_measured_toc
    assert "MEASURED_TOC" not in loaded.predictor_columns
    # A well that failed the firewall can never supply training predictors.
    with pytest.raises(RejectedWellError) as info:
        loaded.predictor_frame()
    assert info.value.code == "LEAKAGE_DETECTED"


def test_predictor_frame_refuses_rejected_well(pack_wells: dict[str, LoadedWell]) -> None:
    trap = pack_wells[TRAP_FILE]
    with pytest.raises(RejectedWellError) as info:
        trap.predictor_frame()
    assert isinstance(info.value, PetrophysicsError)
    assert isinstance(info.value, ValueError)
    assert [d["field"] for d in info.value.details] == trap.validation.blocked_columns
    # Invalid even without blocked columns -> still refused, generic code.
    invalid = dataclasses.replace(
        pack_wells["SYN_WELL_01.las"],
        validation=pack_wells["SYN_WELL_01.las"].validation.model_copy(
            update={"is_valid": False}
        ),
    )
    with pytest.raises(RejectedWellError) as info2:
        invalid.predictor_frame()
    assert info2.value.code == "VALIDATION_ERROR"
    # A valid well is unaffected.
    assert list(pack_wells["SYN_WELL_01.las"].predictor_frame().columns) == ALL_PREDICTORS


def test_load_from_bytes_and_str_path_match_path() -> None:
    path = PACK_DIR / "SYN_WELL_02.las"
    a = load_las(path)
    b = load_las(path.read_bytes())
    c = load_las(str(path))
    pd.testing.assert_frame_equal(a.frame, b.frame)
    pd.testing.assert_frame_equal(a.frame, c.frame)
    assert a.validation == b.validation == c.validation


# ------------------------------------------------------------ alias normalization


@pytest.mark.parametrize(
    ("raw", "normalized"),
    [
        ("ILD.OHMM", "ILD"),
        ("  ild.ohmm  ", "ILD"),
        ("Res Deep", "RES_DEEP"),
        ("--dt--comp--", "DT_COMP"),
        ("GR:1", "GR"),
        ("ＧＲ", "GR"),  # fullwidth "GR" -> NFKC
        ("nphi-ls", "NPHI_LS"),
        ("Measured Depth", "MEASURED_DEPTH"),
    ],
)
def test_normalize_mnemonic(raw: str, normalized: str) -> None:
    assert normalize_mnemonic(raw) == normalized


@pytest.mark.parametrize(
    ("alias", "canonical"),
    [(a, c) for c, aliases in ALIAS_REGISTRY.items() for a in (c, *aliases)],
)
def test_every_registered_alias_resolves(alias: str, canonical: str) -> None:
    assert resolve_mnemonic(alias) == canonical
    assert resolve_mnemonic(alias.lower() + ".unit") == canonical


def test_unmapped_mnemonic_resolves_to_none() -> None:
    assert resolve_mnemonic("SP") is None


def test_alias_variants_load_to_canonical_columns() -> None:
    curves = [
        ("MEASURED_DEPTH", "M"),
        ("gamma", "API"),
        ("ZDEN", "G/CC"),
        ("TNPH", "DEC"),
        ("DTC", "USEC/FT"),
        ("LLD", "OHM.M"),
        ("HCAL", "INCH"),
        ("LECO_TOC", "WT%"),
        ("SP", "MV"),
    ]
    rows = [[1000 + i, 90, 2.4, 0.25, 80, 20, 8.6, 2.0, -40] for i in range(4)]
    loaded = load_bytes(make_las(curves, rows))
    v = loaded.validation
    assert v.is_valid
    assert v.available_mnemonics == [*ALL_PREDICTORS, "MEASURED_TOC"]
    assert v.dropped_columns == ["SP"]
    assert "SP" not in loaded.frame.columns
    assert {k: p["source_name"] for k, p in v.curve_provenance.items()} == {
        "DEPTH_M": "MEASURED_DEPTH",
        "GR": "GAMMA",
        "RHOB": "ZDEN",
        "NPHI": "TNPH",
        "DT": "DTC",
        "LOG10_RES": "LLD",
        "CALI": "HCAL",
        "MEASURED_TOC": "LECO_TOC",
    }
    np.testing.assert_allclose(loaded.frame["LOG10_RES"], math.log10(20))


@pytest.mark.parametrize(
    "curves",
    [
        [("DEPT", "M"), ("ILD", "OHMM"), ("RT", "OHMM")],  # two resistivity aliases
        [("DEPT", "M"), ("TOC", "WT%"), ("LECO_TOC", "WT%")],  # two target aliases
        [("DEPT", "M"), ("GR", "GAPI"), ("GR", "GAPI")],  # duplicate raw mnemonic
        [("DEPT", "M"), ("SP", "MV"), ("SP", "MV")],  # duplicate even when unmapped
        [("DEPT", "M"), ("MD", "M")],  # second depth column
        [("DEPT", "M"), ("CALI", "IN"), ("HCAL", "IN")],
    ],
)
def test_ambiguous_or_duplicate_mapping_rejected(curves: list[tuple[str, str]]) -> None:
    rows = [[1000 + i, *([10.0] * (len(curves) - 1))] for i in range(3)]
    with pytest.raises(AmbiguousMappingError) as info:
        load_bytes(make_las(curves, rows))
    assert info.value.code == "AMBIGUOUS_MAPPING"
    assert info.value.details


@pytest.mark.parametrize("name", ["DELTA_LOG_R", "DeltaLogR", "Delta-Log-R"])
def test_uploaded_delta_log_r_is_forbidden(name: str) -> None:
    curves = [*STD_CURVES, (name, "")]
    rows = [[*r, 0.5] for r in std_rows()]
    loaded = load_bytes(make_las(curves, rows))
    v = loaded.validation
    assert not v.is_valid
    assert "FORBIDDEN_PREDICTOR" in loaded.error_codes
    assert v.blocked_columns == [name.upper()]
    assert "DELTA_LOG_R" not in loaded.frame.columns
    assert loaded.predictor_columns == ALL_PREDICTORS
    with pytest.raises(RejectedWellError) as info:
        loaded.predictor_frame()
    assert info.value.code == "FORBIDDEN_PREDICTOR"


@pytest.mark.parametrize(
    "extra",
    [
        [("UWI", ""), ("API", "")],
        [("WELLID", ""), ("WELL_NAME", "")],
        [("MD", "M"), ("DEPTH", "M")],
    ],
)
def test_reserved_alias_collision_is_ambiguous_not_forbidden(
    extra: list[tuple[str, str]]
) -> None:
    curves = [*STD_CURVES, *extra]
    rows = [[*r, *([12345] * len(extra))] for r in std_rows()]
    with pytest.raises(AmbiguousMappingError) as info:
        load_bytes(make_las(curves, rows))
    assert info.value.code == "AMBIGUOUS_MAPPING"
    assert [d["field"] for d in info.value.details] == [resolve_mnemonic(extra[0][0])]


def test_well_id_alias_curve_is_forbidden() -> None:
    curves = [*STD_CURVES, ("UWI", "")]
    rows = [[*r, 12345] for r in std_rows()]
    loaded = load_bytes(make_las(curves, rows))
    assert loaded.error_codes == ("FORBIDDEN_PREDICTOR",)
    assert loaded.validation.blocked_columns == ["UWI"]


def test_leakage_regex_uses_search_semantics() -> None:
    assert is_leaky("TOC_PASSEY_PROXY")
    assert is_leaky("CALC_PYROLYSIS_IDX")  # substring only: re.match would miss it
    assert is_leaky("dts1")
    assert not is_leaky("RES_DEEP")
    curves = [*STD_CURVES, ("CALC_PYROLYSIS_IDX", "MG/G"), ("S2", "MG/G")]
    rows = [[*r, 100.0, 3.0] for r in std_rows()]
    loaded = load_bytes(make_las(curves, rows))
    assert loaded.validation.blocked_columns == ["CALC_PYROLYSIS_IDX", "S2"]
    assert loaded.error_codes == ("LEAKAGE_DETECTED",)


# ------------------------------------------------------------ unit standardization


def _single_curve(name: str, unit: str, values: Sequence[float], **kw: Any) -> LoadedWell:
    rows = [[1000.0 + i, v] for i, v in enumerate(values)]
    return load_bytes(make_las([("DEPT", "M"), (name, unit)], rows), **kw)


def test_depth_feet_converted_to_meters() -> None:
    rows = [[3000.0 + i, 80.0] for i in range(4)]
    loaded = load_bytes(make_las([("DEPT", "FT"), ("GR", "GAPI")], rows))
    np.testing.assert_allclose(loaded.frame["DEPTH_M"], [(3000.0 + i) * 0.3048 for i in range(4)])
    assert loaded.validation.curve_provenance["DEPTH_M"]["conversion"] == "ft_to_m(x0.3048)"
    assert loaded.validation.curve_provenance["DEPTH_M"]["source_unit"] == "FT"


def test_depth_ft_alias_and_caller_unit_when_unit_blank() -> None:
    rows = [[3000.0 + i, 80.0] for i in range(3)]
    a = load_bytes(make_las([("DEPTH_FT", ""), ("GR", "GAPI")], rows))
    np.testing.assert_allclose(a.frame["DEPTH_M"].iloc[0], 3000.0 * 0.3048)
    assert any("DEPTH_M: source unit missing" in w for w in a.validation.warnings)
    b = load_bytes(make_las([("DEPT", ""), ("GR", "GAPI")], rows), depth_unit="ft")
    np.testing.assert_allclose(b.frame["DEPTH_M"].iloc[0], 3000.0 * 0.3048)
    c = load_bytes(make_las([("DEPT", ""), ("GR", "GAPI")], rows))
    np.testing.assert_allclose(c.frame["DEPTH_M"].iloc[0], 3000.0)


@pytest.mark.parametrize(
    ("name", "unit", "raw", "expected", "label"),
    [
        ("NPHI", "%", 25.0, 0.25, "percent_to_v/v(x0.01)"),
        ("NPHI", "PU", 30.0, 0.30, "percent_to_v/v(x0.01)"),
        ("RHOB", "KG/M3", 2450.0, 2.45, "kg/m3_to_g/cm3(x0.001)"),
        ("RHOB", "G/C3", 2.45, 2.45, "none"),
        ("DT", "US/M", 250.0, 76.2, "us/m_to_us/ft(x0.3048)"),
        ("DT", "µs/m", 250.0, 76.2, "us/m_to_us/ft(x0.3048)"),
        ("CALI", "MM", 215.9, 215.9 * 0.03937, "mm_to_in(x0.03937)"),
        ("CALI", "CM", 21.59, 21.59 * 0.3937, "cm_to_in(x0.3937)"),
        ("ILD", "OHMM", 100.0, 2.0, "log10(ohm.m)"),
        ("ILD", "Ω·m", 100.0, 2.0, "log10(ohm.m)"),  # Greek omega + middle dot
        ("ILD", "Ω·m", 100.0, 2.0, "log10(ohm.m)"),  # ohm sign U+2126
        ("ILD", "ohm·m", 100.0, 2.0, "log10(ohm.m)"),
        ("ILD", "Ω⋅m", 100.0, 2.0, "log10(ohm.m)"),  # dot operator U+22C5
        ("LOG10_RES", "", 1.5, 1.5, "none"),
        ("LOG10_RES", "log₁₀(Ω·m)", 1.5, 1.5, "none"),  # SPEC 2.1 canonical spelling
        ("LOG10_RES", "log10(ohm.m)", 1.5, 1.5, "none"),
        ("TOC", "WT%", 3.2, 3.2, "none"),
    ],
)
def test_unit_conversions(name: str, unit: str, raw: float, expected: float, label: str) -> None:
    loaded = _single_curve(name, unit, [raw, raw, raw])
    canonical = resolve_mnemonic(name)
    assert canonical is not None
    np.testing.assert_allclose(loaded.frame[canonical], expected)
    prov = loaded.validation.curve_provenance[canonical]
    assert prov["conversion"] == label
    assert prov["canonical_name"] == canonical
    assert prov["source_unit"] == unit


@pytest.mark.parametrize(
    ("canonical", "name", "unit", "label"),
    [
        ("LOG10_RES", "ILD", "Ω·m", "log10(ohm.m)"),
        ("LOG10_RES", "ILD", " Ω · M ", "log10(ohm.m)"),
        ("LOG10_RES", "ILD", "ohm·m", "log10(ohm.m)"),
        ("LOG10_RES", "LOG10_RES", "log₁₀(Ω·m)", "none"),
        ("LOG10_RES", "LOG10_RES", "LOG₁₀(Ω·M)", "none"),
        ("LOG10_RES", "LOG10_RES", "log10(ohm.m)", "none"),
    ],
)
def test_resolve_unit_spec_resistivity_spellings(
    canonical: str, name: str, unit: str, label: str
) -> None:
    assert resolve_unit(canonical, unit, name).label == label


def test_log10_unit_on_raw_resistivity_alias_rejected() -> None:
    # log10 units are only native for a column already named LOG10_RES.
    with pytest.raises(UnsupportedUnitError):
        resolve_unit("LOG10_RES", "log₁₀(Ω·m)", "ILD")


def test_non_positive_resistivity_becomes_nan() -> None:
    loaded = _single_curve("ILD", "OHMM", [10.0, 0.0, -5.0, 100.0])
    np.testing.assert_allclose(loaded.frame["LOG10_RES"], [1.0, np.nan, np.nan, 2.0])
    assert loaded.validation.out_of_bounds_counts["LOG10_RES"] == 2
    assert any("non-positive resistivity" in w for w in loaded.validation.warnings)
    assert loaded.validation.is_valid


def test_blank_unit_assumes_canonical_with_warning() -> None:
    loaded = _single_curve("GR", "", [80.0, 81.0])
    assert loaded.validation.curve_provenance["GR"]["conversion"] == "none"
    assert any(w.startswith("GR: source unit missing") for w in loaded.validation.warnings)
    res = _single_curve("ILD", "", [10.0, 100.0])
    np.testing.assert_allclose(res.frame["LOG10_RES"], [1.0, 2.0])


def test_unsupported_unit_rejected() -> None:
    with pytest.raises(UnsupportedUnitError) as info:
        _single_curve("RHOB", "LB/FT3", [150.0, 150.0])
    assert info.value.details[0]["field"] == "RHOB"


def test_out_of_physical_bounds_set_to_nan() -> None:
    loaded = _single_curve("GR", "GAPI", [80.0, 600.0, -1.0, 90.0])
    np.testing.assert_allclose(loaded.frame["GR"], [80.0, np.nan, np.nan, 90.0])
    assert loaded.validation.out_of_bounds_counts["GR"] == 2
    assert loaded.validation.null_counts["GR"] == 0
    assert any("outside physical bounds" in w for w in loaded.validation.warnings)


# ------------------------------------------------------------ nulls, depth, header rules


def test_custom_header_null_and_default_sentinel() -> None:
    rows = [[1000.0, -9999], [1000.5, -999.25], [1001.0, 80.0], [1001.5, -123]]
    loaded = load_bytes(
        make_las([("DEPT", "M"), ("GR", "GAPI")], rows, null="-9999"), null_value=-123.0
    )
    assert loaded.validation.null_counts["GR"] == 3
    assert loaded.frame["GR"].isna().sum() == 3


def test_null_depth_row_rejected() -> None:
    rows = [[1000.0, 80.0], [-999.25, 81.0], [1001.0, 82.0]]
    loaded = load_bytes(make_las([("DEPT", "M"), ("GR", "GAPI")], rows))
    assert loaded.validation.row_count == 2
    assert loaded.validation.null_counts["DEPTH_M"] == 1
    assert list(loaded.frame["GR"]) == [80.0, 82.0]


def test_all_null_depth_rejected() -> None:
    rows = [[-999.25, 80.0], [-999.25, 81.0]]
    with pytest.raises(DepthValidationError):
        load_bytes(make_las([("DEPT", "M"), ("GR", "GAPI")], rows))


@pytest.mark.parametrize("bad", ["inf", "-inf"])
def test_infinite_values_rejected(bad: str) -> None:
    rows: list[list[float | str]] = [[1000.0, 80.0], [1000.5, bad], [1001.0, 82.0]]
    with pytest.raises(NonFiniteValueError) as info:
        load_bytes(make_las([("DEPT", "M"), ("GR", "GAPI")], rows))
    assert info.value.details == [{"field": "GR", "issue": "contains +/-inf values"}]


@pytest.mark.parametrize(
    ("depths", "bad_index"),
    [([1000.0, 1001.0, 1001.0], 1), ([1000.0, 999.0, 1002.0], 0)],
)
def test_non_monotonic_depth_rejected(depths: list[float], bad_index: int) -> None:
    rows = [[d, 80.0] for d in depths]
    with pytest.raises(DepthValidationError) as info:
        load_bytes(make_las([("DEPT", "M"), ("GR", "GAPI")], rows))
    issue = info.value.details[0]["issue"]
    assert issue == f"Non-monotonic depth at indices [{bad_index}]"


def test_validate_monotone_depth_passes() -> None:
    assert validate_monotone_depth(pd.DataFrame({"DEPTH_M": [1.0, 2.0, 3.0]}))
    assert validate_monotone_depth([1.0, 2.0, 3.0])
    assert validate_monotone_depth(np.array([1.0]))


@pytest.mark.parametrize(
    "depths",
    [
        [1000.0, float("nan"), 999.0],  # NaN gap hides a reversal from np.diff
        [1000.0, float("inf")],
        [float("-inf"), 1000.0],
        [float("nan")],
        [],
    ],
)
def test_validate_monotone_depth_rejects_empty_or_non_finite(depths: list[float]) -> None:
    assert validate_monotone_depth(depths) is False
    assert validate_monotone_depth(pd.DataFrame({"DEPTH_M": np.asarray(depths, float)})) is False


def test_validate_monotone_depth_still_raises_on_reversal() -> None:
    with pytest.raises(DepthValidationError):
        validate_monotone_depth([1000.0, 999.0])


@pytest.mark.parametrize("depth", [0.0, 15000.0, -5.0])
def test_depth_out_of_range_rejected(depth: float) -> None:
    rows = [[depth, 80.0], [20000.0, 81.0]] if depth >= 15000 else [[depth, 80.0], [1.0, 81.0]]
    with pytest.raises(DepthValidationError):
        load_bytes(make_las([("DEPT", "M"), ("GR", "GAPI")], rows))


def test_missing_well_id_rejected() -> None:
    with pytest.raises(MissingWellIdError):
        load_bytes(make_las(STD_CURVES, std_rows(), well={}))
    with pytest.raises(MissingWellIdError):
        load_bytes(make_las(STD_CURVES, std_rows(), well={"WELL": "###"}))


def test_well_id_header_precedence_and_canonical_key() -> None:
    loaded = load_bytes(
        make_las(STD_CURVES, std_rows(), well={"WELL": "Smith 1/A", "API": "42-501-20130"})
    )
    assert loaded.well_id == "42-501-20130"
    assert loaded.physical_well_key == "4250120130"
    by_name = load_bytes(make_las(STD_CURVES, std_rows(), well={"WELL": "Smith 1/A"}))
    assert by_name.well_id == "Smith_1_A"
    assert by_name.physical_well_key == "SMITH1A"
    assert physical_well_key("syn-well-01") == physical_well_key("SYN_WELL_01") == "SYNWELL01"


@pytest.mark.parametrize(
    ("raw", "key"),
    [
        ("42-123-45678-00-00", "42123456780000"),
        ("42123456780000", "42123456780000"),
        (" 42.123.45678/00 00 ", "42123456780000"),
        ("syn-well-01", "SYNWELL01"),
        ("SYN_WELL_01", "SYNWELL01"),
        ("Syn Well 01", "SYNWELL01"),
        ("Ｗｅｌｌ－１", "WELL1"),  # fullwidth -> NFKC/NFKD
        ("Élan-1", "ELAN1"),  # accent folded
        ("###", ""),
    ],
)
def test_physical_well_key_is_uppercase_ascii_alphanumeric(raw: str, key: str) -> None:
    assert physical_well_key(raw) == key


def test_well_override_never_changes_physical_key() -> None:
    data = make_las(STD_CURVES, std_rows(), well={"UWI": "42-123-45678-00-00"})
    plain = load_bytes(data)
    a = load_bytes(data, well_id="LEASE-A-1")
    b = load_bytes(data, well_id="totally_different")
    assert (plain.well_id, a.well_id, b.well_id) == (
        "42-123-45678-00-00", "LEASE-A-1", "totally_different"
    )
    assert plain.physical_well_key == a.physical_well_key == b.physical_well_key
    assert plain.physical_well_key == "42123456780000"
    assert any("physical_well_key follows the header" in w for w in a.validation.warnings)
    # Formatted vs compact API in the header -> same LOGO group.
    compact = load_bytes(make_las(STD_CURVES, std_rows(), well={"API": "42123456780000"}))
    assert compact.physical_well_key == plain.physical_well_key
    groups = np.concatenate(
        [[w.physical_well_key] * len(w.frame) for w in (plain, a, b, compact)]
    )
    assert LeaveOneGroupOut().get_n_splits(groups=groups) == 1


def test_caller_well_id_keys_well_only_without_header_identity() -> None:
    loaded = load_bytes(make_las(STD_CURVES, std_rows(), well={}), well_id="caller-well-7")
    assert loaded.well_id == "caller-well-7"
    assert loaded.physical_well_key == "CALLERWELL7"
    assert not any("differs" in w for w in loaded.validation.warnings)
    # Header present but carrying no alphanumerics counts as absent.
    junk = load_bytes(make_las(STD_CURVES, std_rows(), well={"UWI": "--"}), well_id="W-9")
    assert junk.physical_well_key == "W9"
    with pytest.raises(MissingWellIdError):
        load_bytes(make_las(STD_CURVES, std_rows(), well={}), well_id="___")


def test_well_id_override_and_mismatch_warning() -> None:
    loaded = load_bytes(make_las(STD_CURVES, std_rows()), well_id="OTHER-9")
    assert loaded.well_id == "OTHER-9"
    assert set(loaded.frame["WELL_ID"]) == {"OTHER-9"}
    assert any("differs" in w for w in loaded.validation.warnings)
    same = load_bytes(make_las(STD_CURVES, std_rows()), well_id="test_01")
    assert not any("differs" in w for w in same.validation.warnings)


@pytest.mark.parametrize(
    ("params", "expected", "warns"),
    [
        ({"BS": ("MM", "215.9")}, 215.9 * 0.03937, False),
        ({"BS": ("CM", "31.115")}, 31.115 * 0.3937, False),
        ({"BS": ("IN", "12.25")}, 12.25, False),
        ({"BS": ("IN", "-999.25")}, 8.5, True),
        ({"BS": ("FT", "1")}, 8.5, True),
        ({"BS": ("IN", "abc")}, 8.5, True),
        ({}, 8.5, True),
    ],
)
def test_bit_size_from_header(
    params: dict[str, tuple[str, str]], expected: float, warns: bool
) -> None:
    loaded = load_bytes(make_las(STD_CURVES, std_rows(), params=params))
    assert loaded.bit_size_in == pytest.approx(expected)
    assert loaded.washout.bit_size_in == pytest.approx(expected)
    assert any("bit size" in w.lower() for w in loaded.validation.warnings) == warns


def test_cavern_above_caliper_bound_still_severe_washout() -> None:
    # 1 m interval (1001.0-1002.0 m) at 25-27 in: > 24 in upper bound (SPEC 2.2) but a
    # severe washout (ratio >= 1.5 at 8.5 in, SPEC 2.5) -> must drive Grade D (SPEC 4.2).
    cali = [8.6, 8.6, 25.0, 27.0, 26.0, 8.6, 8.6]
    rows = [[1000.0 + 0.5 * i, 80.0, c] for i, c in enumerate(cali)]
    loaded = load_bytes(make_las([("DEPT", "M"), ("GR", "GAPI"), ("CALI", "IN")], rows))
    w = loaded.washout
    assert (w.total_intervals, w.severe_intervals) == (1, 1)
    interval = w.intervals[0]
    assert (interval.start_depth_m, interval.end_depth_m) == (1001.0, 1002.0)
    assert interval.max_caliper_in == 27.0
    assert interval.severity == "severe"
    assert loaded.validation.washout_intervals == w.intervals
    # Stored frame still masks > 24 in to NaN and records the bounds warning.
    np.testing.assert_allclose(
        loaded.frame["CALI"], [8.6, 8.6, np.nan, np.nan, np.nan, 8.6, 8.6]
    )
    assert loaded.validation.out_of_bounds_counts["CALI"] == 3
    assert any(w.startswith("CALI: 3 values outside physical bounds") for w in
               loaded.validation.warnings)
    assert loaded.validation.is_valid


def test_cavern_detected_after_unit_conversion() -> None:
    # 66.04 cm = 26 in: detection uses the converted (inch) caliper.
    cali = [21.844, 66.04, 66.04, 66.04, 21.844]
    rows = [[1000.0 + 0.5 * i, c] for i, c in enumerate(cali)]
    loaded = load_bytes(make_las([("DEPT", "M"), ("CALI", "CM")], rows))
    assert loaded.washout.severe_intervals == 1
    assert loaded.washout.intervals[0].max_caliper_in == pytest.approx(66.04 * 0.3937)
    assert loaded.frame["CALI"].isna().sum() == 3


def test_bit_size_override() -> None:
    loaded = load_bytes(make_las(STD_CURVES, std_rows()), bit_size_in=6.0)
    assert loaded.bit_size_in == 6.0
    assert loaded.washout.total_intervals == 1  # 8.6 / 6.0 > 1.25 everywhere
    with pytest.raises(LasParseError):
        load_bytes(make_las(STD_CURVES, std_rows()), bit_size_in=30.0)


def test_invalid_depth_unit_argument() -> None:
    with pytest.raises(ValueError, match="depth_unit"):
        load_bytes(make_las(STD_CURVES, std_rows()), depth_unit="yd")


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"this is not a LAS file",
        b"~Version\r\n VERS. 2.0 : x\r\n~Well\r\n~Curve\r\n DEPT.M : d\r\n~ASCII\r\n1 2 3\r\nx\r\n",
    ],
)
def test_unparseable_payload_rejected(payload: bytes) -> None:
    with pytest.raises(LasParseError):
        load_las(payload)


def test_unreadable_path_rejected(tmp_path: Path) -> None:
    with pytest.raises(LasParseError) as info:
        load_las(tmp_path / "missing.las")
    assert str(tmp_path) not in info.value.message


def test_unsupported_las_version_rejected() -> None:
    with pytest.raises(LasParseError, match="Unsupported LAS version"):
        load_bytes(make_las(STD_CURVES, std_rows(), version="1.2"))


def test_first_curve_must_be_depth() -> None:
    with pytest.raises(LasParseError, match="depth index"):
        load_bytes(make_las([("TIME", "S"), ("GR", "GAPI")], [[1, 80], [2, 81]]))


def test_depth_only_file_rejected() -> None:
    with pytest.raises(LasParseError):
        load_bytes(make_las([("DEPT", "M")], [[1000.0], [1001.0]]))


def test_non_numeric_values_rejected() -> None:
    rows: list[list[float | str]] = [[1000.0, 80.0], [1000.5, "abc"], [1001.0, 82.0]]
    with pytest.raises(LasParseError, match="Non-numeric"):
        load_bytes(make_las([("DEPT", "M"), ("GR", "GAPI")], rows))


@pytest.mark.parametrize("dlm", [None, "SPACE", "COMMA", "TAB"])
def test_las3_ingestion(dlm: str | None) -> None:
    curves = [("DEPT", "FT"), ("ILD", "OHMM"), ("DTC", "US/M"), ("HCAL", "CM")]
    rows = [
        [5000.0, 10.0, 250.0, 21.59],
        [5001.0, -9999, 240.0, 30.0],
        [5002.0, 100.0, 230.0, 22.0],
    ]
    data = make_las(
        curves,
        rows,
        version="3.0",
        null="-9999",
        dlm=dlm,
        well={"WELL": "Test Well 3"},
        params={"BS": ("MM", "215.9")},
    )
    loaded = load_las(data)
    assert loaded.las_version == 3.0
    assert loaded.well_id == "Test_Well_3"
    np.testing.assert_allclose(loaded.frame["DEPTH_M"], [5000 * 0.3048, 5001 * 0.3048, 5002 * 0.3048])
    np.testing.assert_allclose(loaded.frame["LOG10_RES"], [1.0, np.nan, 2.0])
    np.testing.assert_allclose(loaded.frame["DT"], [76.2, 73.152, 70.104])
    np.testing.assert_allclose(loaded.frame["CALI"], [21.59 * 0.3937, 30 * 0.3937, 22 * 0.3937])
    assert loaded.bit_size_in == pytest.approx(8.5, abs=1e-3)
    assert loaded.validation.null_counts["LOG10_RES"] == 1


def test_las3_comma_empty_field_is_null() -> None:
    data = make_las(
        [("DEPT", "M"), ("GR", "GAPI"), ("RHOB", "G/C3")],
        [[1000.0, "", 2.5], [1000.5, 80.0, 2.4]],
        version="3.0",
        dlm="COMMA",
    )
    loaded = load_las(data)
    assert loaded.validation.null_counts["GR"] == 1


def _las3_text(*sections: str) -> bytes:
    head = (
        "~Version\r\n VERS.  3.0 : CWLS LOG ASCII STANDARD\r\n WRAP.  NO : ONE LINE\r\n"
        " DLM .  COMMA : DELIMITER\r\n"
        "~Well\r\n STRT.M  1000.0 : START\r\n STOP.M  1001.0 : STOP\r\n"
        " STEP.M  0.5 : STEP\r\n NULL.  -999.25 : NULL\r\n UWI .  RUN-TEST-1 : UWI\r\n"
        "~Log_Parameter\r\n BS .IN  8.5 : BIT SIZE\r\n"
    )
    return (head + "".join(sections)).encode("utf-8")


RUN1 = (
    "~Log_Definition\r\n DEPT.M : depth\r\n GR  .GAPI : gamma\r\n"
    "~Log_Data | Log_Definition\r\n1000.0,80.0\r\n1000.5,81.0\r\n1001.0,82.0\r\n"
)


@pytest.mark.parametrize(
    "second_run",
    [
        # Case variation and a run suffix in the second definition header; its S2 column
        # would otherwise be read under the first run's GR mnemonic.
        (
            "~log_DEFINITION[2]\r\n DEPT.M : depth\r\n S2  .MG/G : pyrolysis S2\r\n"
            "~LOG_DATA[2] | log_definition[2]\r\n1000.0,3.1\r\n1000.5,3.2\r\n"
        ),
        "~Curve\r\n DEPT.M : depth\r\n S2 .MG/G : pyrolysis S2\r\n",
        "~ascii\r\n1000.0,3.1\r\n",
        "~Core_Definition\r\n DEPT.M : depth\r\n S2 .MG/G : s2\r\n",
        "~Core_Data | Core_Definition\r\n1000.0,3.1\r\n",
    ],
)
def test_las3_multiple_definition_or_data_sections_rejected(second_run: str) -> None:
    with pytest.raises(LASParseError) as info:
        load_las(_las3_text(RUN1, second_run))
    assert isinstance(info.value, LasParseError)
    assert "multiple" in info.value.details[0]["issue"]


def test_las3_single_run_baseline_loads() -> None:
    loaded = load_las(_las3_text(RUN1))
    assert list(loaded.frame["GR"]) == [80.0, 81.0, 82.0]
    assert "S2" not in loaded.validation.blocked_columns


def test_las3_unknown_and_comma_bearing_header_sections_untouched() -> None:
    about = (
        "~ABOUT\r\nProduced by vendor, field crew A, B and C\r\n"
        "free text, with, commas and words\r\n"
    )
    params = "~Core_Parameter\r\n NOTE.  a, b, c : comma, laden\r\n"
    other = "~Other\r\nComments, with, commas\r\n"
    data = _las3_text(about, params, RUN1, other)
    data = data.replace(
        b" BS .IN  8.5 : BIT SIZE\r\n",
        b" BS .IN  8.5 : BIT SIZE\r\n CMPY.  Acme, Inc. : COMPANY, LTD\r\n",
    )
    loaded = load_las(data)
    assert list(loaded.frame["GR"]) == [80.0, 81.0, 82.0]
    assert loaded.bit_size_in == 8.5
    assert "2 unrecognized LAS section(s) ignored" in loaded.validation.warnings


def test_las2_about_section_is_not_data() -> None:
    text = make_las(STD_CURVES, std_rows()).decode("utf-8")
    text = text.replace("~ASCII", "~ABOUT\r\nmade by, someone\r\n~ASCII")
    loaded = load_las(text.encode("utf-8"))
    assert loaded.validation.row_count == 6


@pytest.mark.parametrize(
    ("rows", "message"),
    [
        ("1000.0,80.0\r\n1000.5\r\n1001.0,82.0\r\n", "Ragged"),  # short row
        ("1000.0,80.0\r\n1000.5,81.0,99.0\r\n", "Ragged"),  # long row
        ("1000.0,80.0,\r\n", "Ragged"),  # trailing delimiter = extra field
        ("1000.0,Sandy Shale\r\n", "Non-numeric"),  # unquoted multi-word token
        ('1000.0,"80 api"\r\n', "Non-numeric"),  # quoted non-numeric token
        ("1000.0,abc\r\n", "Non-numeric"),
    ],
)
def test_las3_comma_rows_strictly_validated(rows: str, message: str) -> None:
    section = "~Log_Definition\r\n DEPT.M : d\r\n GR.GAPI : g\r\n~Log_Data\r\n" + rows
    with pytest.raises(LasParseError, match=message):
        load_las(_las3_text(section))


def test_las3_quoted_numeric_and_tab_rows() -> None:
    section = '~Log_Definition\r\n DEPT.M : d\r\n GR.GAPI : g\r\n~Log_Data\r\n"1000.0", "80.5"\r\n'
    assert list(load_las(_las3_text(section)).frame["GR"]) == [80.5]
    tab = _las3_text(
        "~Log_Definition\r\n DEPT.M : d\r\n GR.GAPI : g\r\n~Log_Data\r\n1000.0\t80.0\t1\r\n"
    ).replace(b"COMMA", b"TAB")
    with pytest.raises(LasParseError, match="Ragged"):
        load_las(tab)


@pytest.mark.parametrize(
    "row",
    ["1000.0 Sandy Shale", "1000.0 80.0 2.5", "1000.0"],
)
def test_space_delimited_ragged_rows_never_reshaped(row: str) -> None:
    good = [[1000.5, 81.0], [1001.0, 82.0]]
    text = make_las([("DEPT", "M"), ("GR", "GAPI")], good).decode("utf-8")
    text = text.replace("~ASCII\r\n", f"~ASCII\r\n{row}\r\n")
    with pytest.raises(LasParseError):
        load_las(text.encode("utf-8"))


def test_wrapped_las2_validated_by_total_count() -> None:
    base = make_las([("DEPT", "M"), ("GR", "GAPI"), ("RHOB", "G/C3")], [[1.0, 2.0, 2.5]])
    wrapped = base.decode("utf-8").replace("WRAP.   NO", "WRAP.   YES")
    ok = wrapped.replace("1.0 2.0 2.5", "1000.0\r\n80.0 2.5\r\n1000.5\r\n81.0 2.4")
    assert load_las(ok.encode("utf-8")).validation.row_count == 2
    short = wrapped.replace("1.0 2.0 2.5", "1000.0\r\n80.0 2.5\r\n1000.5\r\n81.0")
    with pytest.raises(LasParseError, match="Ragged"):
        load_las(short.encode("utf-8"))
    bad = wrapped.replace("1.0 2.0 2.5", "1000.0\r\n80.0 x")
    with pytest.raises(LasParseError, match="Non-numeric") as info:
        load_las(bad.encode("utf-8"))
    assert info.value.details[0]["field"] == "RHOB"


@pytest.mark.parametrize(
    "mutate",
    [
        lambda t: t.replace("~Curve Information", "~Zzz"),  # no definition section
        lambda t: t.replace("~ASCII", "~Zzz"),  # no data section
        lambda t: t.replace(" DLM .   COMMA", " DLM .   PIPE"),  # unsupported DLM
    ],
)
def test_structural_las_rejections(mutate: Any) -> None:
    text = make_las(STD_CURVES, std_rows(), dlm="COMMA").decode("utf-8")
    with pytest.raises(LasParseError):
        load_las(mutate(text).encode("utf-8"))


def test_empty_curve_definition_rejected() -> None:
    text = "~Version\n VERS. 2.0 : v\n~Well\n UWI. W1 : u\n~Curve\n~ASCII\n1 2\n"
    with pytest.raises(LasParseError, match="depth index"):
        load_las(text.encode("utf-8"))


def test_curve_ingest_payload_contract() -> None:
    p = CurveIngestPayload(well_id="WELL-001", file_format="LAS")
    assert (p.depth_unit, p.null_value, p.bit_size_in) == ("m", -999.25, 8.5)
    with pytest.raises(ValidationError):
        CurveIngestPayload(well_id="bad id!", file_format="LAS")
    with pytest.raises(ValidationError):
        CurveIngestPayload(well_id="W1", file_format="LAS", bit_size_in=30.0)


# ------------------------------------------------------------ washout detection


def _cal_frame(caliper: Sequence[float], step: float = 0.5) -> pd.DataFrame:
    return pd.DataFrame(
        {"DEPTH_M": 1000.0 + step * np.arange(len(caliper)), "CALI": np.asarray(caliper, float)}
    )


def test_single_sample_excursion_ignored() -> None:
    frame = _cal_frame([8.6, 8.6, 13.0, 8.6, 8.6])  # 0 m thick at 0.5 m sampling
    assert detect_washouts(frame) == []


def test_minimum_thickness_boundary() -> None:
    two = detect_washouts(_cal_frame([8.6, 9.5, 9.5, 8.6]), well_id="W")  # exactly 0.5 m
    assert [(i.start_depth_m, i.end_depth_m) for i in two] == [(1000.5, 1001.0)]
    fine = _cal_frame([8.6, 9.5, 9.5, 8.6], step=0.25)  # 0.25 m -> ignored
    assert detect_washouts(fine) == []
    fine3 = _cal_frame([8.6, 9.5, 9.5, 9.5, 8.6], step=0.25)  # 0.5 m -> kept
    assert len(detect_washouts(fine3)) == 1


@pytest.mark.parametrize(
    ("caliper", "severity"),
    [
        (9.35, "minor"),  # ratio == 1.10 exactly
        (9.349, None),
        (10.62, "minor"),
        (10.625, "moderate"),  # ratio == 1.25 exactly
        (12.74, "moderate"),
        (12.75, "severe"),  # ratio == 1.50 exactly
        (20.0, "severe"),
    ],
)
def test_severity_threshold_boundaries(caliper: float, severity: str | None) -> None:
    intervals = detect_washouts(_cal_frame([8.6, caliper, caliper, caliper, 8.6]), well_id="W")
    if severity is None:
        assert intervals == []
    else:
        assert [i.severity for i in intervals] == [severity]
        assert intervals[0].max_caliper_in == caliper
        assert intervals[0].bit_size_in == 8.5
        assert intervals[0].well_id == "W"


def test_run_severity_is_peak_and_nan_breaks_runs() -> None:
    frame = _cal_frame([9.5, 9.6, 13.0, 9.6, np.nan, 11.0, 11.0, 8.6])
    analysis = analyze_washouts(frame, well_id="W")
    assert [(i.start_depth_m, i.end_depth_m, i.severity) for i in analysis.intervals] == [
        (1000.0, 1001.5, "severe"),
        (1002.5, 1003.0, "moderate"),
    ]
    assert analysis.total_intervals == 2
    assert analysis.severe_intervals == 1
    assert analysis.affected_depth_fraction == pytest.approx(6 / 8)


def test_washout_custom_bit_size() -> None:
    frame = _cal_frame([12.0, 12.0, 12.0])
    assert detect_washouts(frame, bit_size_in=12.25) == []
    assert [i.severity for i in detect_washouts(frame, bit_size_in=8.0)] == ["severe"]


@pytest.mark.parametrize(
    "frame",
    [
        pd.DataFrame({"DEPTH_M": [1000.0, 1000.5]}),
        pd.DataFrame({"DEPTH_M": [1000.0, 1000.5], "CALI": [np.nan, np.nan]}),
    ],
)
def test_missing_caliper_handled(frame: pd.DataFrame) -> None:
    analysis = analyze_washouts(frame, well_id="W")
    assert not analysis.caliper_available
    assert analysis.intervals == []
    assert analysis.affected_depth_fraction == 0.0
    assert detect_washouts(frame) == []


def test_loader_without_caliper_warns() -> None:
    loaded = _single_curve("GR", "GAPI", [80.0, 81.0])
    assert not loaded.washout.caliper_available
    assert "CALI not available; washout detection skipped" in loaded.validation.warnings


@pytest.mark.parametrize(
    "kwargs",
    [
        {"bit_size_in": 0.0},
        {"bit_size_in": float("nan")},
        {"minor_threshold": 1.3},
        {"severe_threshold": 1.2},
        {"min_interval_m": -1.0},
    ],
)
def test_washout_parameter_validation(kwargs: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        detect_washouts(_cal_frame([9.0, 9.0]), **kwargs)
    with pytest.raises(ValueError):
        detect_washouts(pd.DataFrame({"DEPTH_M": [1.0]}), **kwargs)


def test_washout_requires_depth_column() -> None:
    with pytest.raises(ValueError, match="DEPTH_M"):
        analyze_washouts(pd.DataFrame({"CALI": [9.0]}), well_id="W")


# ------------------------------------------------------------ Passey DeltaLogR


@pytest.fixture(scope="module")
def dev_frames(pack_wells: dict[str, LoadedWell]) -> dict[str, LoadedWell]:
    return {w.well_id: w for name, w in pack_wells.items() if name in CORE_FILES[:4]}


def _stack(wells: Sequence[LoadedWell]) -> pd.DataFrame:
    return pd.concat([w.predictor_frame() for w in wells], ignore_index=True)


def _expected_baselines(x: pd.DataFrame, p: float = 10) -> tuple[float, float]:
    res = x["LOG10_RES"].to_numpy(float)
    dt = x["DT"].to_numpy(float)
    paired = np.isfinite(res) & np.isfinite(dt)
    return (
        float(np.percentile(res[paired], p, method="linear")),
        float(np.percentile(dt[paired], p, method="linear")),
    )


def _pipeline() -> Any:
    return Pipeline(
        [
            ("passey", PasseyDeltaLogRTransformer(baseline_percentile=10)),
            ("imputer", SimpleImputer(strategy="median")),
            ("model", LinearRegression()),
        ]
    )


def test_passey_clone_safety_inside_pipeline(dev_frames: dict[str, LoadedWell]) -> None:
    wells = list(dev_frames.values())
    x = _stack(wells)
    y = pd.concat([w.target() for w in wells], ignore_index=True)
    mask = y.notna().to_numpy()
    template = _pipeline()
    fitted = clone(template).fit(x[mask], y[mask])
    assert hasattr(fitted.named_steps["passey"], "r_baseline_")
    assert not hasattr(template.named_steps["passey"], "r_baseline_")

    fresh = clone(fitted)
    assert not hasattr(fresh.named_steps["passey"], "r_baseline_")
    assert fresh.named_steps["passey"].get_params() == {"baseline_percentile": 10}
    assert list(fitted[:-1].get_feature_names_out()) == [*ALL_PREDICTORS, "DELTA_LOG_R"]


def test_passey_fold_a_vs_fold_ab_baselines(dev_frames: dict[str, LoadedWell]) -> None:
    a = _stack([dev_frames["SYN_WELL_01"]])
    ab = _stack([dev_frames["SYN_WELL_01"], dev_frames["SYN_WELL_02"]])
    t_a = PasseyDeltaLogRTransformer().fit(a)
    t_ab = PasseyDeltaLogRTransformer().fit(ab)
    assert (t_a.r_baseline_, t_a.dt_baseline_) == pytest.approx(_expected_baselines(a))
    assert (t_ab.r_baseline_, t_ab.dt_baseline_) == pytest.approx(_expected_baselines(ab))
    assert (t_a.r_baseline_, t_a.dt_baseline_) != (t_ab.r_baseline_, t_ab.dt_baseline_)
    # SYN_WELL_01 has 3 null DT rows: only paired finite rows count.
    assert t_a.n_paired_ == 117
    assert t_ab.n_paired_ == 117 + 120


def test_passey_logo_folds_use_training_wells_only(dev_frames: dict[str, LoadedWell]) -> None:
    keys = list(dev_frames)
    wells = [dev_frames[k] for k in keys]
    x = _stack(wells)
    groups = np.concatenate([[w.physical_well_key] * len(w.frame) for w in wells])
    assert not {"WELL_ID", "DEPTH_M"} & set(x.columns)
    template = PasseyDeltaLogRTransformer()
    for train_idx, test_idx in LeaveOneGroupOut().split(x, groups=groups):
        x_train, x_test = x.iloc[train_idx], x.iloc[test_idx]
        held_out = set(groups[test_idx])
        assert held_out.isdisjoint(groups[train_idx])
        t = clone(template).fit(x_train)
        assert (t.r_baseline_, t.dt_baseline_) == pytest.approx(_expected_baselines(x_train))

        snapshot = (t.r_baseline_, t.dt_baseline_, t.n_paired_, list(t.feature_names_in_))
        before = x_test.copy(deep=True)
        out = t.transform(x_test)
        pd.testing.assert_frame_equal(x_test, before)  # input not mutated
        assert "DELTA_LOG_R" not in x_test.columns
        assert snapshot == (t.r_baseline_, t.dt_baseline_, t.n_paired_, list(t.feature_names_in_))
        unseen = _expected_baselines(x_test)
        assert (t.r_baseline_, t.dt_baseline_) != pytest.approx(unseen)
        expected = (x_test["LOG10_RES"] - t.r_baseline_) + 0.02 * (x_test["DT"] - t.dt_baseline_)
        np.testing.assert_allclose(out["DELTA_LOG_R"], expected, equal_nan=True)
        assert list(out.columns) == list(t.get_feature_names_out())


def test_passey_cross_val_predict_protocol_b(dev_frames: dict[str, LoadedWell]) -> None:
    wells = list(dev_frames.values())
    x = _stack(wells)
    y = pd.concat([w.target() for w in wells], ignore_index=True)
    groups = np.concatenate([[w.physical_well_key] * len(w.frame) for w in wells])
    mask = y.notna().to_numpy()
    preds = cross_val_predict(
        clone(_pipeline()), x[mask], y[mask], groups=groups[mask], cv=LeaveOneGroupOut()
    )
    assert preds.shape == (int(mask.sum()),)
    assert np.isfinite(preds).all()


def test_passey_transform_propagates_missing_logs() -> None:
    x = pd.DataFrame({"LOG10_RES": [1.0, np.nan, 1.5, 2.0], "DT": [70.0, 80.0, np.inf, 90.0]})
    t = PasseyDeltaLogRTransformer(baseline_percentile=0).fit(x)
    assert (t.r_baseline_, t.dt_baseline_, t.n_paired_) == (1.0, 70.0, 2)
    out = t.transform(x)
    np.testing.assert_allclose(out["DELTA_LOG_R"], [0.0, np.nan, np.nan, 1.0 + 0.4])


@pytest.mark.parametrize(
    ("frame", "message"),
    [
        (pd.DataFrame({"LOG10_RES": [1.0, 2.0]}), "LOG10_RES' and 'DT"),
        (pd.DataFrame({"DT": [70.0, 80.0]}), "LOG10_RES' and 'DT"),
        (pd.DataFrame({"LOG10_RES": [np.nan, np.nan], "DT": [70.0, 80.0]}), "no finite"),
        (pd.DataFrame({"LOG10_RES": [1.0, 2.0], "DT": [np.nan, np.nan]}), "no finite"),
        (pd.DataFrame({"LOG10_RES": [1.0, np.nan], "DT": [np.nan, 80.0]}), "No paired finite"),
        (pd.DataFrame({"LOG10_RES": [], "DT": []}, dtype=float), "no finite"),
        (
            pd.DataFrame({"LOG10_RES": [1.0], "DT": [70.0], "DELTA_LOG_R": [0.0]}),
            "reserved",
        ),
    ],
)
def test_passey_fit_failures(frame: pd.DataFrame, message: str) -> None:
    with pytest.raises(PasseyFitError, match=message) as info:
        PasseyDeltaLogRTransformer().fit(frame)
    assert isinstance(info.value, ValueError)


@pytest.mark.parametrize("p", [-1, 101, True, "10"])
def test_passey_invalid_percentile(p: Any) -> None:
    x = pd.DataFrame({"LOG10_RES": [1.0, 2.0], "DT": [70.0, 80.0]})
    with pytest.raises(PasseyFitError, match="baseline_percentile"):
        PasseyDeltaLogRTransformer(baseline_percentile=p).fit(x)


def test_passey_requires_dataframe() -> None:
    with pytest.raises(TypeError):
        PasseyDeltaLogRTransformer().fit(np.array([[1.0, 70.0]]))


def test_passey_not_fitted() -> None:
    t = PasseyDeltaLogRTransformer()
    x = pd.DataFrame({"LOG10_RES": [1.0], "DT": [70.0]})
    with pytest.raises(PasseyNotFittedError):
        t.transform(x)
    with pytest.raises(NotFittedError):
        t.transform(x)
    with pytest.raises(RuntimeError):
        t.get_feature_names_out()


def test_passey_transform_column_checks() -> None:
    x = pd.DataFrame({"GR": [80.0, 90.0], "LOG10_RES": [1.0, 2.0], "DT": [70.0, 80.0]})
    t = PasseyDeltaLogRTransformer().fit(x)
    with pytest.raises(ValueError, match="match the columns"):
        t.transform(x[["LOG10_RES", "DT", "GR"]])
    with pytest.raises(PasseyFitError):
        t.transform(x.drop(columns="DT"))
    with pytest.raises(PasseyFitError, match="reserved"):
        t.transform(x.assign(DELTA_LOG_R=0.0))
    assert list(t.get_feature_names_out()) == ["GR", "LOG10_RES", "DT", "DELTA_LOG_R"]
    assert list(t.get_feature_names_out(["GR", "LOG10_RES", "DT"])) == [
        "GR",
        "LOG10_RES",
        "DT",
        "DELTA_LOG_R",
    ]
    with pytest.raises(ValueError, match="input_features"):
        t.get_feature_names_out(["A", "B", "C"])
    assert t.n_features_in_ == 3


def _passey_x(**extra: Any) -> pd.DataFrame:
    base = pd.DataFrame(
        {"GR": [80.0, 90.0, 85.0], "LOG10_RES": [1.0, 2.0, 1.5], "DT": [70.0, 80.0, 75.0]}
    )
    return base.assign(**extra)


@pytest.mark.parametrize(
    ("column", "values", "code"),
    [
        ("MEASURED_TOC", [2.0, 3.0, 4.0], "LEAKAGE_DETECTED"),
        ("TOC_PASSEY_PROXY", [2.0, 3.0, 4.0], "LEAKAGE_DETECTED"),
        ("S2", [3.0, 3.1, 3.2], "LEAKAGE_DETECTED"),
        ("DEPTH_M", [1000.0, 1000.5, 1001.0], "FORBIDDEN_PREDICTOR"),
        ("WELL_ID", [1, 1, 2], "FORBIDDEN_PREDICTOR"),  # numeric WELL_ID
        ("DELTA_LOG_R", [0.0, 0.1, 0.2], "FORBIDDEN_PREDICTOR"),
        ("SP", [-40.0, -41.0, -42.0], "FORBIDDEN_PREDICTOR"),
    ],
)
def test_passey_rejects_non_allowlisted_columns(
    column: str, values: list[float], code: str
) -> None:
    x = _passey_x(**{column: values})
    with pytest.raises(ForbiddenPredictorError) as info:
        PasseyDeltaLogRTransformer().fit(x)
    assert info.value.code == code
    assert isinstance(info.value, PasseyFitError)
    assert isinstance(info.value, ValueError)
    # transform() enforces the same firewall on an already fitted transformer.
    t = PasseyDeltaLogRTransformer().fit(_passey_x())
    with pytest.raises(ForbiddenPredictorError) as info2:
        t.transform(x)
    assert info2.value.code == code


def test_passey_rejects_non_string_and_duplicate_columns() -> None:
    x = _passey_x()
    numeric_name = x.rename(columns={"GR": 0})
    with pytest.raises(ForbiddenPredictorError, match="not allowlisted"):
        PasseyDeltaLogRTransformer().fit(numeric_name)
    dup = pd.concat([x, x[["GR"]]], axis=1)
    with pytest.raises(ForbiddenPredictorError, match="duplicate"):
        PasseyDeltaLogRTransformer().fit(dup)


def test_passey_all_nan_feature_direct() -> None:
    x = _passey_x(GR=[np.nan, np.nan, np.nan])
    with pytest.raises(PasseyFitError, match="no finite values") as info:
        PasseyDeltaLogRTransformer().fit(x)
    assert info.value.code == "ALL_NAN_FEATURE"
    assert info.value.details == [
        {"field": "GR", "issue": "all values are NaN in the training fold"}
    ]


def test_passey_all_nan_feature_inside_pipeline() -> None:
    x = _passey_x(GR=[np.nan, np.nan, np.nan])
    y = pd.Series([1.0, 2.0, 3.0])
    with pytest.raises(PasseyFitError) as info:
        clone(_pipeline()).fit(x, y)
    assert info.value.code == "ALL_NAN_FEATURE"
    # Fold-level: a GR-less training fold fails instead of the imputer dropping GR.
    groups = np.array(["A", "A", "B"])
    x2 = _passey_x(GR=[np.nan, np.nan, 85.0])
    with pytest.raises(PasseyFitError) as info2:
        cross_val_predict(clone(_pipeline()), x2, y, groups=groups, cv=LeaveOneGroupOut())
    assert info2.value.code == "ALL_NAN_FEATURE"


def test_passey_non_numeric_column_rejected() -> None:
    x = _passey_x(GR=["a", "b", "c"])
    with pytest.raises(PasseyFitError, match="not numeric"):
        PasseyDeltaLogRTransformer().fit(x)


# ============================================================ T-09 Sprint 1 cross-module audit

FULLWIDTH_TOC_GR = "GR：ｔｏｃ"  # "GR：ｔｏｃ" -> NFKC "GR:toc" -> normalized "GR"


@pytest.mark.parametrize(
    ("well", "key", "identifiers"),
    [
        ({"UWI": "42-123-45678", "WELL": "FRONTIER 7"}, "4212345678",
         {"UWI": "4212345678", "WELL": "FRONTIER7"}),
        ({"WELL": "FRONTIER 7"}, "FRONTIER7", {"WELL": "FRONTIER7"}),
    ],
)
def test_identity_preserves_every_header_identifier(
    well: dict[str, str], key: str, identifiers: dict[str, str]
) -> None:
    """Critical #1: every normalized header id survives next to physical_well_key."""
    loaded = load_bytes(make_las([("DEPT", "M"), ("GR", "GAPI")],
                                 [[1000.0, 80.0], [1001.0, 81.0]], well=well))
    assert loaded.physical_well_key == key
    assert loaded.identity is not None
    assert loaded.identity.header_identifiers == identifiers
    assert loaded.identity.tokens == tuple(sorted({key, *identifiers.values()}))
    assert "FRONTIER7" in loaded.identity_tokens
    # A caller override changes only the display id, never the identity tokens.
    renamed = load_bytes(make_las([("DEPT", "M"), ("GR", "GAPI")],
                                  [[1000.0, 80.0], [1001.0, 81.0]], well=well),
                         well_id="display-only")
    assert renamed.identity_tokens == loaded.identity_tokens


def test_identity_tokens_fallback_without_identity() -> None:
    loaded = load_bytes(make_las(STD_CURVES[:2], [[1000.0, 80.0], [1001.0, 81.0]]))
    bare = dataclasses.replace(loaded, identity=None)
    assert bare.identity_tokens == frozenset({loaded.physical_well_key})


def test_fullwidth_leaky_curve_blocked_at_ingest() -> None:
    """High #2: NFKC runs before regex + suffix stripping inside the loader."""
    assert normalize_mnemonic(FULLWIDTH_TOC_GR) == "GR"  # the old bypass
    assert is_leaky_mnemonic(FULLWIDTH_TOC_GR)
    loaded = load_bytes(make_las(
        [("DEPT", "M"), (FULLWIDTH_TOC_GR, "GAPI"), ("RHOB", "G/C3")],
        [[1000.0, 80.0, 2.4], [1001.0, 81.0, 2.5]],
    ))
    stored = FULLWIDTH_TOC_GR.upper()  # lasio upper-cases mnemonics: still leaky
    assert loaded.source_curves == ("DEPT", stored, "RHOB")
    assert loaded.validation.blocked_columns == [stored]
    assert loaded.error_codes == ("LEAKAGE_DETECTED",)
    assert not loaded.validation.is_valid
    assert "GR" not in loaded.frame.columns and "GR" not in loaded.validation.curve_provenance
    with pytest.raises(RejectedWellError):
        loaded.predictor_frame()


def test_fullwidth_leaky_depth_index_blocked_at_ingest() -> None:
    index = "DEPT：ｓ１"  # "DEPT：ｓ１" still resolves to DEPTH_M
    loaded = load_bytes(make_las([(index, "M"), ("GR", "GAPI")],
                                 [[1000.0, 80.0], [1001.0, 81.0]]))
    assert loaded.validation.blocked_columns == [index.upper()]
    assert loaded.error_codes == ("LEAKAGE_DETECTED",)


def test_null_depth_rows_dropped_before_out_of_bounds_counting() -> None:
    """Medium #2: a discarded null-depth row can never count as out-of-bounds."""
    rows = [[1000.0, 80.0, 10.0], [-999.25, 9000.0, -5.0], [1001.0, 82.0, 12.0]]
    loaded = load_bytes(make_las([("DEPT", "M"), ("GR", "GAPI"), ("RES_DEEP", "OHMM")], rows))
    v = loaded.validation
    assert v.row_count == 2
    assert v.out_of_bounds_counts == {"GR": 0, "LOG10_RES": 0}
    assert v.null_counts == {"DEPTH_M": 1, "GR": 0, "LOG10_RES": 0}
    assert not any("physical bounds" in w or "non-positive" in w for w in v.warnings)
    assert any("null depth rejected" in w for w in v.warnings)
    # Control: the same out-of-range value on a kept row is still counted.
    kept = load_bytes(make_las([("DEPT", "M"), ("GR", "GAPI")],
                               [[1000.0, 80.0], [1000.5, 9000.0], [1001.0, 82.0]]))
    assert kept.validation.out_of_bounds_counts["GR"] == 1


def test_curve_version_is_content_addressed() -> None:
    data = make_las(STD_CURVES[:2], [[1000.0, 80.0], [1001.0, 81.0]])
    other = make_las(STD_CURVES[:2], [[1000.0, 80.0], [1001.0, 81.5]])
    assert load_bytes(data).curve_version == hashlib.sha256(data).hexdigest()
    assert load_bytes(other).curve_version != load_bytes(data).curve_version
