"""MAPIE CV+ conformal prediction and SPEC 5.4 metrics.

docs/SPEC.md Section 5.3 written against ``mapie==0.8.6``'s ``MapieRegressor``; the
pinned MAPIE 1.6.0 (:data:`APPROVED_MAPIE_VERSION`, enforced before every fit) exposes
the identical CV+ algorithm as ``CrossConformalRegressor``:

==============================================  ===============================================
SPEC 5.3 (0.8.6)                                MAPIE 1.x (used here)
==============================================  ===============================================
``MapieRegressor(method="plus", cv=cv)``        ``CrossConformalRegressor(method="plus", cv=cv)``
``predict(X, alpha=0.10)``                      ``confidence_level=0.90`` at construction
``fit(X, y, groups=g)``                         ``fit_conformalize(X, y, groups=g)``
``ensemble=False``                              ``aggregate_point_predictions=None``
``optimize_beta=False``                         ``minimize_interval_width=False``
``allow_infinite_bounds=False``                 ``allow_infinite_bounds=False``
==============================================  ===============================================

The estimator handed to MAPIE is the **entire** cloned pipeline (firewall, Passey,
imputer, scaler, model), so every MAPIE training fold refits all transformers on its own
rows only. No physical clipping is applied to the bounds (SPEC 5.3). A non-finite result
is a sanitized :class:`ConformalFitError`; ``lower_90 <= prediction <= upper_90`` is
guaranteed by widening (never narrowing) the rare interval that excludes the point
prediction (:func:`bracket_prediction`; pending SPEC 5.3/5.7 amendment).
"""

from __future__ import annotations

from typing import Any, Final

import mapie  # type: ignore[import-untyped]
import numpy as np
import numpy.typing as npt
import pandas as pd  # type: ignore[import-untyped]
from mapie.regression import CrossConformalRegressor  # type: ignore[import-untyped]
from sklearn.base import clone  # type: ignore[import-untyped]
from sklearn.metrics import r2_score  # type: ignore[import-untyped]
from sklearn.model_selection import KFold, LeaveOneGroupOut  # type: ignore[import-untyped]
from sklearn.pipeline import Pipeline  # type: ignore[import-untyped]

from backend.app.assurance.contracts import Protocol
from backend.app.assurance.leakage import enforce_predictor_matrix
from backend.app.ml.contracts import NOMINAL_COVERAGE, R2Metric
from backend.app.ml.errors import (
    ConformalFitError,
    DependencyVersionError,
    InsufficientDataError,
    MetricShapeError,
    MLConfigError,
    NonFiniteMetricError,
)

FloatArray = npt.NDArray[np.float64]

MIN_CALIBRATION_ROWS: Final = 10
N_ROW_FOLDS: Final = 5
# The CV+ semantics mapped in the module docstring were verified against this exact
# release; any other installed version fails closed before fitting.
APPROVED_MAPIE_VERSION: Final = "1.6.0"
MAPIE_VERSION: Final[str] = APPROVED_MAPIE_VERSION


def require_approved_mapie() -> str:
    """Return the pinned MAPIE version, or raise if the installed one has drifted.

    Raises:
        DependencyVersionError: ``mapie.__version__`` != :data:`APPROVED_MAPIE_VERSION`.
    """
    if str(getattr(mapie, "__version__", "")) != APPROVED_MAPIE_VERSION:
        raise DependencyVersionError(
            "Installed conformal library version is not approved",
            [{"field": "mapie_version", "issue": f"expected {APPROVED_MAPIE_VERSION}"}],
        )
    return APPROVED_MAPIE_VERSION


def make_cv(protocol: Protocol, seed: int) -> Any:
    """SPEC 5.1: seeded ``KFold(5)`` for Protocol A, ``LeaveOneGroupOut`` for B."""
    if protocol == "A":
        return KFold(n_splits=N_ROW_FOLDS, shuffle=True, random_state=seed)
    return LeaveOneGroupOut()


def fit_conformal_predictor(
    pipeline_template: Pipeline,
    X_dev: pd.DataFrame,
    y_dev: FloatArray,
    protocol: Protocol,
    seed: int,
    groups: npt.NDArray[np.object_] | None = None,
) -> Any:
    """SPEC 5.3 ``fit_conformal_predictor`` (CV+, alpha = 0.10) on finite-target rows.

    The predictor firewall (:func:`enforce_predictor_matrix`) runs here, on the exact
    matrix handed to MAPIE, so even a caller-built pipeline without a
    ``PredictorFirewall`` step can never be fit on a leaky or reserved column.

    Raises:
        LeakageDetectedError / ForbiddenPredictorRequestError: a blocked matrix column.
        MLConfigError: ``X_dev`` is not a DataFrame or is misaligned with ``y_dev``.
        DependencyVersionError: the installed MAPIE is not the approved version.
        InsufficientDataError: fewer than 10 finite calibration rows, or too few
            rows / groups for the protocol's CV.
    """
    if not isinstance(X_dev, pd.DataFrame):
        raise MLConfigError(
            "Predictor matrix must be a DataFrame",
            [{"field": "X", "issue": "column names are required"}],
        )
    enforce_predictor_matrix(X_dev.columns)
    require_approved_mapie()
    y = np.asarray(y_dev, dtype=np.float64)
    if y.ndim != 1 or y.size != len(X_dev):
        raise MLConfigError(
            "Target must be a 1-D array aligned with the predictor matrix",
            [{"field": "y", "issue": "shape mismatch with X"}],
        )
    finite = np.isfinite(y)
    n_finite = int(finite.sum())
    if n_finite < MIN_CALIBRATION_ROWS:
        raise InsufficientDataError(
            "At least 10 finite calibration rows are required",
            [{"field": "MEASURED_TOC", "issue": f"{n_finite} finite rows"}],
        )
    fit_groups: npt.NDArray[np.object_] | None = None
    if protocol == "B":
        if groups is None:
            raise InsufficientDataError(
                "Protocol B calibration requires well groups",
                [{"field": "groups", "issue": "missing"}],
            )
        fit_groups = np.asarray(groups, dtype=object)[finite]
        n_groups = len(set(fit_groups.tolist()))
        if n_groups < 2:
            raise InsufficientDataError(
                "Protocol B calibration requires at least 2 training wells",
                [{"field": "groups", "issue": f"{n_groups} distinct wells"}],
            )
    predictor = CrossConformalRegressor(
        estimator=clone(pipeline_template),
        confidence_level=NOMINAL_COVERAGE,
        method="plus",
        cv=make_cv(protocol, seed),
        n_jobs=1,
        random_state=seed,
    )
    predictor.fit_conformalize(
        X_dev.loc[finite].reset_index(drop=True), y[finite], groups=fit_groups
    )
    return predictor


def bracket_prediction(
    lower_90: FloatArray, prediction: FloatArray, upper_90: FloatArray
) -> tuple[FloatArray, FloatArray, int]:
    """Widen the interval to contain the point prediction: ``(lower, upper, n_widened)``.

    CV+ bounds are built from the per-fold estimators while the ``ensemble=False`` point
    prediction comes from the full-fit estimator, so the point can (rarely) fall outside
    the interval. Bounds only ever move *outwards*
    (``lower = min(lower, prediction)``, ``upper = max(upper, prediction)``), so the CV+
    marginal-coverage guarantee is preserved and the point prediction is unchanged.
    No physical clipping is applied.
    """
    outside = (lower_90 > prediction) | (prediction > upper_90)
    return (np.minimum(lower_90, prediction), np.maximum(upper_90, prediction),
            int(outside.sum()))


def predict_intervals_audited(
    predictor: Any, X: pd.DataFrame
) -> tuple[FloatArray, FloatArray, FloatArray, int]:
    """:func:`predict_intervals` plus the number of rows whose interval was widened."""
    y_pred, y_pis = predictor.predict_interval(
        X.reset_index(drop=True),
        aggregate_point_predictions=None,  # == ensemble=False (single full-fit estimator)
        minimize_interval_width=False,  # == optimize_beta=False
        allow_infinite_bounds=False,
    )
    prediction = np.asarray(y_pred, dtype=np.float64).reshape(-1)
    pis = np.asarray(y_pis, dtype=np.float64)
    lower_90, upper_90 = pis[:, 0, 0], pis[:, 1, 0]
    if not (np.isfinite(lower_90).all() and np.isfinite(prediction).all()
            and np.isfinite(upper_90).all()):
        raise ConformalFitError(
            "Non-finite prediction or interval bound",
            [{"field": "prediction", "issue": "non-finite value"}],
        )
    lower_90, upper_90, n_widened = bracket_prediction(lower_90, prediction, upper_90)
    return lower_90, prediction, upper_90, n_widened


def predict_intervals(predictor: Any, X: pd.DataFrame) -> tuple[FloatArray, FloatArray,
                                                                 FloatArray]:
    """SPEC 5.3 ``predict_intervals``: ``(lower_90, prediction, upper_90)``, each (n,),
    with ``lower_90 <= prediction <= upper_90`` guaranteed by :func:`bracket_prediction`.

    Raises:
        ConformalFitError: any non-finite prediction or bound.
    """
    lower_90, prediction, upper_90, _ = predict_intervals_audited(predictor, X)
    return lower_90, prediction, upper_90


def fitted_pipelines(predictor: Any) -> tuple[Pipeline, list[Pipeline]]:
    """``(full-fit pipeline, per-CV-fold pipelines)`` of a fitted conformal predictor.

    Single access point for MAPIE internals (used for fold-isolation audits)."""
    ensemble = predictor._mapie_regressor.estimator_
    return ensemble.single_estimator_, list(ensemble.estimators_)


# --------------------------------------------------------------------- SPEC 5.4 metrics


def _require_1d_equal(*arrays: FloatArray) -> None:
    """Every metric input must be strictly 1-D and of one length (no broadcasting)."""
    if any(np.ndim(a) != 1 for a in arrays) or len({np.size(a) for a in arrays}) != 1:
        raise MetricShapeError(
            "Metric inputs must be 1-D arrays of equal length",
            [{"field": "metrics", "issue": "shape mismatch"}],
        )


def _require_finite(*arrays: FloatArray) -> None:
    if not all(np.isfinite(a).all() for a in arrays):
        raise NonFiniteMetricError(
            "Non-finite value in metric inputs",
            [{"field": "metrics", "issue": "NaN or Infinity"}],
        )


def compute_conformal_metrics(
    y_true: FloatArray, lower_90: FloatArray, upper_90: FloatArray
) -> tuple[float, int, float]:
    """SPEC 5.4: ``(coverage_90, coverage_hit_count, mpiw_90)``.

    Raises:
        MetricShapeError: inputs are not 1-D arrays of equal length (e.g. ``(n, 1)``
            against ``(n,)``, which NumPy would otherwise silently broadcast to n x n).
    """
    _require_1d_equal(y_true, lower_90, upper_90)
    _require_finite(y_true, lower_90, upper_90)
    if y_true.size == 0:
        raise InsufficientDataError(
            "Metrics need at least one sample", [{"field": "n_samples", "issue": "0"}]
        )
    in_interval = (y_true >= lower_90) & (y_true <= upper_90)
    return (
        float(np.mean(in_interval)),
        int(np.sum(in_interval)),
        float(np.mean(upper_90 - lower_90)),
    )


def compute_r2(y_true: FloatArray, y_pred: FloatArray) -> R2Metric:
    """SPEC 5.4: R2 object; undefined R2 is ``null`` with a reason, never NaN.

    A constant target is detected by exact value equality, not ``var == 0``: the
    float mean of e.g. ``[0.1, 0.1, 0.1]`` is not exactly 0.1, so its variance is a tiny
    positive number and ``r2_score`` would return a huge negative value instead.
    """
    _require_1d_equal(y_true, y_pred)
    n = int(y_true.size)
    if n < 2:
        return R2Metric(value=None, reason="insufficient_samples", n_samples=n)
    if bool(np.all(y_true == y_true[0])):
        return R2Metric(value=None, reason="constant_target", n_samples=n)
    return R2Metric(value=float(r2_score(y_true, y_pred)), reason=None, n_samples=n)


def regression_errors(y_true: FloatArray, y_pred: FloatArray) -> tuple[float, float]:
    """``(rmse, mae)`` on the point prediction."""
    _require_1d_equal(y_true, y_pred)
    _require_finite(y_true, y_pred)
    residual = y_true - y_pred
    return float(np.sqrt(np.mean(residual**2))), float(np.mean(np.abs(residual)))
