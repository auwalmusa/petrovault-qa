"""Covariate drift detector: two-sample KS test + Cohen's d (docs/SPEC.md Section 4.3).

The reference distribution is the pooled development wells **only**; any development
well whose ``physical_well_key`` equals the holdout's is excluded from the reference so
holdout samples can never leak into the reference statistics (SPEC 5.1.2 step 2).
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from typing import Final

import numpy as np
import numpy.typing as npt
from scipy.stats import ks_2samp  # type: ignore[import-untyped]

from backend.app.assurance.contracts import (
    CovariateDriftCheck,
    DriftFlag,
    DriftSeverity,
)
from backend.app.petrophysics.loader import LoadedWell

FloatArray = npt.NDArray[np.float64]

DRIFT_ALPHA: Final = 0.05
EFFECT_LOW: Final = 0.2
EFFECT_MEDIUM: Final = 0.5
EFFECT_HIGH: Final = 0.8
MIN_SAMPLES: Final = 1
# Relative tolerance below which a group's spread / two constants are float noise.
CONSTANT_RTOL: Final = 1e-9


def classify_drift(p_value: float, effect_size: float, alpha: float = DRIFT_ALPHA) -> DriftSeverity:
    """SPEC 4.3 bands: none if p >= alpha or |d| < 0.2; else low/medium/high by |d|."""
    d = abs(effect_size)
    if p_value >= alpha or d < EFFECT_LOW:
        return "none"
    if d < EFFECT_MEDIUM:
        return "low"
    if d < EFFECT_HIGH:
        return "medium"
    return "high"


def _finite(values: npt.ArrayLike) -> FloatArray:
    arr: FloatArray = np.asarray(values, dtype=np.float64).ravel()
    finite: FloatArray = arr[np.isfinite(arr)]
    return finite


def _is_constant(values: FloatArray) -> bool:
    """All samples equal up to float noise (e.g. ``40.1`` vs ``40.10000000000001``)."""
    lo, hi = float(values.min()), float(values.max())
    return math.isclose(lo, hi, rel_tol=CONSTANT_RTOL, abs_tol=0.0)


def _spread(values: FloatArray) -> tuple[float, float]:
    """``(mean, population variance)``; a constant group has exactly zero variance."""
    if _is_constant(values):
        return float(values[0]), 0.0
    return float(np.mean(values)), float(np.var(values))


def detect_drift(
    train_values: npt.ArrayLike,
    test_values: npt.ArrayLike,
    *,
    feature: str,
    alpha: float = DRIFT_ALPHA,
) -> DriftFlag:
    """SPEC 4.3 ``detect_drift`` on the finite samples of each distribution.

    Cohen's d uses the SPEC pooled standard deviation ``sqrt((var_a + var_b) / 2)``
    (population variances). Groups whose samples are equal up to float noise
    (``CONSTANT_RTOL``) have exactly zero variance, so accumulation artifacts never
    manufacture an effect size. Degenerate cases:

    * no finite sample on either side: no test is possible; reported as ``none`` with
      ``p_value = 1`` and no ``effect_size`` (an all-null predictor separately fails the
      physical-bounds check);
    * singletons are tested normally - a significant KS result is never forced to
      ``none``;
    * zero pooled variance: ``d = 0`` when both constants coincide, otherwise undefined
      (``effect_size`` omitted) and classified ``high`` iff the KS test is significant.
    """
    train = _finite(train_values)
    test = _finite(test_values)
    n_ref, n_test = int(train.size), int(test.size)
    if n_ref < MIN_SAMPLES or n_test < MIN_SAMPLES:
        return DriftFlag(
            feature=feature, test_statistic=0.0, p_value=1.0, effect_size=None,
            drifted=False, drift_severity="none", n_reference=n_ref, n_test=n_test,
        )
    result = ks_2samp(train, test)
    stat, p_value = float(result.statistic), float(result.pvalue)
    mean_ref, var_ref = _spread(train)
    mean_test, var_test = _spread(test)
    pooled_std = math.sqrt((var_ref + var_test) / 2.0)
    effect: float | None
    severity: DriftSeverity
    if pooled_std > 0.0:
        effect = abs(mean_ref - mean_test) / pooled_std
        severity = classify_drift(p_value, effect, alpha)
    elif math.isclose(mean_ref, mean_test, rel_tol=CONSTANT_RTOL, abs_tol=0.0):
        effect, severity = 0.0, "none"
    else:
        effect = None
        severity = "high" if p_value < alpha else "none"
    return DriftFlag(
        feature=feature, test_statistic=stat, p_value=p_value, effect_size=effect,
        drifted=severity != "none", drift_severity=severity,
        n_reference=n_ref, n_test=n_test,
    )


def _column(well: LoadedWell, feature: str) -> FloatArray:
    if feature not in well.frame.columns:
        return np.empty(0, dtype=np.float64)
    return _finite(well.frame[feature].to_numpy(dtype=np.float64))


def evaluate_covariate_drift(
    development_wells: Sequence[LoadedWell],
    holdout_well: LoadedWell | None,
    predictors: Sequence[str],
    *,
    alpha: float = DRIFT_ALPHA,
) -> CovariateDriftCheck:
    """Holdout vs. pooled development wells for every predictor (SPEC 4.1/4.3).

    Without a reserved holdout there is no target distribution: ``drift_flags`` is empty
    and the check passes. ``passed`` is False iff any predictor drifts ``high``.

    ``predictors`` is the development feature set; a predictor the holdout lacks keeps
    its flag (``n_test = 0``) and is listed in ``holdout_missing_features`` - it is never
    dropped from the development features.
    """
    holdout_key = holdout_well.physical_well_key if holdout_well is not None else None
    reference = [w for w in development_wells if w.physical_well_key != holdout_key]
    ref_keys = sorted({w.physical_well_key for w in reference})
    ref_label = ",".join(ref_keys)
    if holdout_well is None:
        return CovariateDriftCheck(
            passed=True, reference_distribution=ref_label, drift_flags=[],
        )
    flags: list[DriftFlag] = []
    missing: list[str] = []
    for feature in predictors:
        ref_values = (
            np.concatenate([_column(w, feature) for w in reference])
            if reference else np.empty(0, dtype=np.float64)
        )
        test_values = _column(holdout_well, feature)
        if test_values.size == 0:
            missing.append(feature)
        flags.append(detect_drift(ref_values, test_values, feature=feature, alpha=alpha))
    return CovariateDriftCheck(
        passed=not any(f.drift_severity == "high" for f in flags),
        reference_distribution=ref_label,
        test_distribution=holdout_well.physical_well_key,
        drift_flags=flags,
        holdout_missing_features=missing,
    )
