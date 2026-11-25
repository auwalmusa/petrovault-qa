"""Caliper bad-hole / washout detection (docs/SPEC.md Section 2.5).

Algorithm (deterministic run-length encoding):

1. ``ratio = CALI / bit_size_in``; a sample is flagged when ``ratio >= minor_threshold``.
   NaN caliper samples are never flagged and break a run.
2. Each maximal run of consecutive flagged samples is one candidate interval spanning
   ``[depth[first], depth[last]]``. Its thickness is ``end_depth_m - start_depth_m``;
   intervals thinner than ``min_interval_m`` are discarded (so a lone sample is ignored).
3. Severity comes from the run's peak ratio: minor ``[1.1, 1.25)``, moderate
   ``[1.25, 1.5)``, severe ``>= 1.5``. Threshold boundaries are inclusive.
4. ``affected_depth_fraction`` = samples inside reported intervals / total samples.
"""

from __future__ import annotations

from typing import Final

import numpy as np
import numpy.typing as npt
import pandas as pd  # type: ignore[import-untyped]

from backend.app.petrophysics.contracts import (
    DEFAULT_BIT_SIZE_IN,
    DEPTH_COLUMN,
    WASHOUT_MIN_INTERVAL_M,
    WASHOUT_MINOR_RATIO,
    WASHOUT_MODERATE_RATIO,
    WASHOUT_SEVERE_RATIO,
    Severity,
    WashoutAnalysis,
    WashoutInterval,
)

FloatArray = npt.NDArray[np.float64]

# Absorbs binary floating-point error so a caliper of exactly bit_size * threshold
# (e.g. 9.35 in at 8.5 in) is classified at the threshold, not just below it.
_EPS: Final = 1e-9


def _validate_params(
    bit_size_in: float,
    minor_threshold: float,
    moderate_threshold: float,
    severe_threshold: float,
    min_interval_m: float,
) -> None:
    if not np.isfinite(bit_size_in) or bit_size_in <= 0:
        raise ValueError("bit_size_in must be a positive finite number")
    if not 1.0 < minor_threshold < moderate_threshold < severe_threshold:
        raise ValueError("thresholds must satisfy 1 < minor < moderate < severe")
    if not np.isfinite(min_interval_m) or min_interval_m < 0:
        raise ValueError("min_interval_m must be a non-negative finite number")


def _severity(
    ratio: float, moderate_threshold: float, severe_threshold: float
) -> Severity:
    if ratio >= severe_threshold - _EPS:
        return "severe"
    if ratio >= moderate_threshold - _EPS:
        return "moderate"
    return "minor"


def _runs(flags: npt.NDArray[np.bool_]) -> list[tuple[int, int]]:
    """Inclusive (start, end) index pairs of consecutive True runs."""
    padded = np.concatenate(([False], flags, [False]))
    edges = np.flatnonzero(np.diff(padded.astype(np.int8)))
    return [(int(s), int(e) - 1) for s, e in zip(edges[::2], edges[1::2], strict=True)]


def _detect(
    depth: FloatArray,
    caliper: FloatArray,
    *,
    well_id: str,
    bit_size_in: float,
    minor_threshold: float,
    moderate_threshold: float,
    severe_threshold: float,
    min_interval_m: float,
) -> tuple[list[WashoutInterval], int]:
    _validate_params(bit_size_in, minor_threshold, moderate_threshold, severe_threshold,
                     min_interval_m)
    if depth.shape != caliper.shape:
        raise ValueError("depth and caliper must have the same length")
    ratio = caliper / bit_size_in
    flags = np.isfinite(ratio) & (ratio >= minor_threshold - _EPS)
    intervals: list[WashoutInterval] = []
    affected = 0
    for start, end in _runs(flags):
        thickness = float(depth[end] - depth[start])
        if thickness < min_interval_m - _EPS:
            continue
        max_cal = float(np.max(caliper[start : end + 1]))
        intervals.append(
            WashoutInterval(
                well_id=well_id,
                start_depth_m=float(depth[start]),
                end_depth_m=float(depth[end]),
                max_caliper_in=max_cal,
                bit_size_in=float(bit_size_in),
                severity=_severity(max_cal / bit_size_in, moderate_threshold, severe_threshold),
            )
        )
        affected += end - start + 1
    return intervals, affected


def detect_washouts(
    df: pd.DataFrame,
    bit_size_in: float = DEFAULT_BIT_SIZE_IN,
    minor_threshold: float = WASHOUT_MINOR_RATIO,
    moderate_threshold: float = WASHOUT_MODERATE_RATIO,
    severe_threshold: float = WASHOUT_SEVERE_RATIO,
    min_interval_m: float = WASHOUT_MIN_INTERVAL_M,
    *,
    well_id: str = "",
) -> list[WashoutInterval]:
    """SPEC 2.5 entry point: detect washout intervals in a ``DEPTH_M``/``CALI`` frame.

    Returns an empty list when the frame has no ``CALI`` column.
    """
    return analyze_washouts(
        df,
        well_id=well_id,
        bit_size_in=bit_size_in,
        minor_threshold=minor_threshold,
        moderate_threshold=moderate_threshold,
        severe_threshold=severe_threshold,
        min_interval_m=min_interval_m,
    ).intervals


def analyze_washouts(
    df: pd.DataFrame,
    *,
    well_id: str,
    bit_size_in: float = DEFAULT_BIT_SIZE_IN,
    minor_threshold: float = WASHOUT_MINOR_RATIO,
    moderate_threshold: float = WASHOUT_MODERATE_RATIO,
    severe_threshold: float = WASHOUT_SEVERE_RATIO,
    min_interval_m: float = WASHOUT_MIN_INTERVAL_M,
) -> WashoutAnalysis:
    """Detect washouts and summarize them for the SPEC 4.1 washout_analysis check."""
    if DEPTH_COLUMN not in df.columns:
        raise ValueError("frame must contain a DEPTH_M column")
    depth = df[DEPTH_COLUMN].to_numpy(dtype=np.float64)
    has_caliper = "CALI" in df.columns and bool(
        np.isfinite(df["CALI"].to_numpy(dtype=np.float64)).any()
    )
    if not has_caliper:
        _validate_params(bit_size_in, minor_threshold, moderate_threshold, severe_threshold,
                         min_interval_m)
        return WashoutAnalysis(
            well_id=well_id,
            caliper_available=False,
            bit_size_in=float(bit_size_in),
            total_intervals=0,
            severe_intervals=0,
            intervals=[],
            affected_depth_fraction=0.0,
        )
    caliper = df["CALI"].to_numpy(dtype=np.float64)
    intervals, affected = _detect(
        depth,
        caliper,
        well_id=well_id,
        bit_size_in=bit_size_in,
        minor_threshold=minor_threshold,
        moderate_threshold=moderate_threshold,
        severe_threshold=severe_threshold,
        min_interval_m=min_interval_m,
    )
    n = int(depth.size)
    return WashoutAnalysis(
        well_id=well_id,
        caliper_available=True,
        bit_size_in=float(bit_size_in),
        total_intervals=len(intervals),
        severe_intervals=sum(1 for i in intervals if i.severity == "severe"),
        intervals=intervals,
        affected_depth_fraction=(affected / n) if n else 0.0,
    )
