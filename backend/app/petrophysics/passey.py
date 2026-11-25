"""Fold-isolated Passey DeltaLogR transformer (docs/SPEC.md Section 2.7).

``DELTA_LOG_R = (LOG10_RES - r_baseline_) + 0.02 * (DT - dt_baseline_)``

Baselines are the ``baseline_percentile``-th percentile (linear interpolation) of the
*paired finite* training rows and are computed in ``fit()`` only. ``transform()`` never
touches fitted state and never mutates its input. Use it inside an sklearn ``Pipeline``
that is ``clone()``d per CV fold so baselines never see held-out wells.
"""

from __future__ import annotations

from typing import Any

import numpy as np
import numpy.typing as npt
import pandas as pd  # type: ignore[import-untyped]
from sklearn.base import BaseEstimator, TransformerMixin  # type: ignore[import-untyped]

from backend.app.petrophysics.contracts import (
    DELTA_LOG_R,
    PREDICTOR_ALLOWLIST,
    is_leaky,
)
from backend.app.petrophysics.errors import (
    ForbiddenPredictorError,
    PasseyFitError,
    PasseyNotFittedError,
)

REQUIRED_COLUMNS: tuple[str, str] = ("LOG10_RES", "DT")
DT_COEFFICIENT = 0.02  # Passey et al. (1990) scaling for us/ft sonic with log10(ohm.m)


def _require_frame(X: Any) -> pd.DataFrame:
    if not isinstance(X, pd.DataFrame):
        raise TypeError("PasseyDeltaLogRTransformer requires a pandas DataFrame")
    return X


def _check_columns(X: pd.DataFrame) -> None:
    """SPEC 2.1a firewall at the transformer boundary, then the SPEC 2.7 required logs.

    Only allowlisted acquisition predictors may enter: leakage-regex hits (e.g.
    MEASURED_TOC) raise ``LEAKAGE_DETECTED``; DELTA_LOG_R, WELL_ID, DEPTH_M and any other
    non-allowlisted column raise ``FORBIDDEN_PREDICTOR``.
    """
    names = [str(c) for c in X.columns]
    leaky = [n for n in names if is_leaky(n)]
    if leaky:
        raise ForbiddenPredictorError(
            f"Columns {leaky} match the leakage pattern and cannot be predictors",
            [{"field": n, "issue": "matches leakage pattern"} for n in leaky],
            code="LEAKAGE_DETECTED",
        )
    if DELTA_LOG_R in names:
        raise ForbiddenPredictorError(
            "DELTA_LOG_R is reserved and must not be an input column",
            [{"field": DELTA_LOG_R, "issue": "reserved transformer output"}],
        )
    forbidden = [
        str(c) for c in X.columns if not (isinstance(c, str) and c in PREDICTOR_ALLOWLIST)
    ]
    if forbidden:
        raise ForbiddenPredictorError(
            f"Columns {forbidden} are not allowlisted predictors",
            [{"field": n, "issue": "not in predictor allowlist"} for n in forbidden],
        )
    if len(set(names)) != len(names):
        raise ForbiddenPredictorError("X must not contain duplicate column names")
    missing = [c for c in REQUIRED_COLUMNS if c not in X.columns]
    if missing:
        raise PasseyFitError(f"X must contain 'LOG10_RES' and 'DT' columns; missing {missing}")


def _check_all_nan(X: pd.DataFrame) -> None:
    """SPEC 2.7: any all-NaN predictor in the training fold fails with ALL_NAN_FEATURE."""
    empty: list[str] = []
    for name in X.columns:
        try:
            values = X[name].to_numpy(dtype=np.float64)
        except (TypeError, ValueError) as exc:
            raise PasseyFitError(f"Column {[str(name)]} is not numeric") from exc
        if not np.isfinite(values).any():
            empty.append(str(name))
    if empty:
        raise PasseyFitError(
            f"Columns {empty} have no finite values in the training fold",
            [{"field": n, "issue": "all values are NaN in the training fold"} for n in empty],
            code="ALL_NAN_FEATURE",
        )


class PasseyDeltaLogRTransformer(TransformerMixin, BaseEstimator):  # type: ignore[misc]
    """Computes Passey DeltaLogR from fold-fitted resistivity/sonic baselines.

    Attributes (set by ``fit``):
        r_baseline_: fitted LOG10_RES baseline (log10 ohm.m).
        dt_baseline_: fitted DT baseline (us/ft).
        n_paired_: number of paired finite training rows used.
        feature_names_in_: input column names, in order.
        n_features_in_: number of input columns.
    """

    def __init__(self, baseline_percentile: int = 10) -> None:
        self.baseline_percentile = baseline_percentile

    def fit(self, X: pd.DataFrame, y: Any = None) -> PasseyDeltaLogRTransformer:
        """Fit baselines on training-fold data only."""
        frame = _require_frame(X)
        p = self.baseline_percentile
        if isinstance(p, bool) or not isinstance(p, int | float) or not 0 <= p <= 100:
            raise PasseyFitError("baseline_percentile must be a number in [0, 100]")
        _check_columns(frame)
        _check_all_nan(frame)

        res: npt.NDArray[np.float64] = frame["LOG10_RES"].to_numpy(dtype=np.float64)
        dt: npt.NDArray[np.float64] = frame["DT"].to_numpy(dtype=np.float64)
        paired = np.isfinite(res) & np.isfinite(dt)
        if not paired.any():
            raise PasseyFitError("No paired finite LOG10_RES/DT samples in training fold")

        self.r_baseline_ = float(np.percentile(res[paired], p, method="linear"))
        self.dt_baseline_ = float(np.percentile(dt[paired], p, method="linear"))
        self.n_paired_ = int(paired.sum())
        self.feature_names_in_ = np.asarray(frame.columns, dtype=object)
        self.n_features_in_ = int(frame.shape[1])
        return self

    def _check_fitted(self) -> None:
        if not hasattr(self, "r_baseline_"):
            raise PasseyNotFittedError("Transformer must be fit before transform")

    def transform(self, X: pd.DataFrame) -> pd.DataFrame:
        """Append DELTA_LOG_R using the fitted baselines; returns a new DataFrame."""
        self._check_fitted()
        frame = _require_frame(X)
        _check_columns(frame)
        if list(frame.columns) != list(self.feature_names_in_):
            raise ValueError("X columns must match the columns seen during fit, in order")

        res = frame["LOG10_RES"].to_numpy(dtype=np.float64)
        dt = frame["DT"].to_numpy(dtype=np.float64)
        delta = (res - self.r_baseline_) + DT_COEFFICIENT * (dt - self.dt_baseline_)
        delta = np.where(np.isfinite(res) & np.isfinite(dt), delta, np.nan)

        out = frame.copy()
        out[DELTA_LOG_R] = delta
        return out

    def get_feature_names_out(self, input_features: Any = None) -> npt.NDArray[np.object_]:
        """Input feature names (fit order) with DELTA_LOG_R appended."""
        self._check_fitted()
        if input_features is not None and list(input_features) != list(self.feature_names_in_):
            raise ValueError("input_features do not match feature_names_in_")
        return np.asarray([*self.feature_names_in_, DELTA_LOG_R], dtype=object)
