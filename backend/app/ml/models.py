"""Model registry, deterministic seeds and the fold-isolated pipeline template.

docs/SPEC.md Section 5.2 defaults and seed propagation; Section 2.7 pipeline layout
(``passey -> imputer -> scaler -> model``) prefixed by :class:`PredictorFirewall`, which
re-runs the assurance ``enforce_predictor_matrix`` guard and the SPEC 2.7
``ALL_NAN_FEATURE`` check on **every** fit - including each fit MAPIE performs
internally - so no leaky or reserved column can ever reach an estimator, and an all-NaN
training-fold predictor fails cleanly instead of being silently dropped by the imputer.

Determinism: every estimator receives an explicit ``random_state``; tree ensembles run
single-threaded (``n_jobs=1``) because multi-threaded prediction accumulation in
RandomForest is not bit-reproducible, and LightGBM uses ``deterministic=True`` with
row-wise histograms.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final, Literal

import numpy as np
import pandas as pd  # type: ignore[import-untyped]
from lightgbm import LGBMRegressor
from sklearn.base import BaseEstimator, TransformerMixin  # type: ignore[import-untyped]
from sklearn.ensemble import (  # type: ignore[import-untyped]
    GradientBoostingRegressor,
    RandomForestRegressor,
)
from sklearn.impute import SimpleImputer  # type: ignore[import-untyped]
from sklearn.pipeline import Pipeline  # type: ignore[import-untyped]
from sklearn.preprocessing import StandardScaler  # type: ignore[import-untyped]
from xgboost import XGBRegressor

from backend.app.assurance.leakage import enforce_predictor_matrix
from backend.app.ml.contracts import MODEL_TYPES, HyperparameterValue, ModelType
from backend.app.ml.errors import AllNanFeatureError, MLConfigError
from backend.app.petrophysics.passey import REQUIRED_COLUMNS, PasseyDeltaLogRTransformer

FOLD_SEED_STRIDE: Final = 1000

# SPEC 5.2 hyperparameter defaults (seed and threading are injected separately).
DEFAULT_HYPERPARAMETERS: Final[dict[ModelType, dict[str, HyperparameterValue]]] = {
    "RandomForest": {"n_estimators": 500, "max_depth": None, "min_samples_split": 5},
    "GradientBoosting": {
        "n_estimators": 500, "max_depth": 5, "learning_rate": 0.05, "subsample": 0.8,
    },
    "LightGBM": {
        "n_estimators": 500, "max_depth": 6, "learning_rate": 0.05, "num_leaves": 31,
    },
    "XGBoost": {
        "n_estimators": 500, "max_depth": 6, "learning_rate": 0.1, "subsample": 0.8,
    },
}

# Tunable keys per family. Seeds, threading and determinism flags are never overridable.
ALLOWED_HYPERPARAMETERS: Final[dict[ModelType, frozenset[str]]] = {
    "RandomForest": frozenset({
        "n_estimators", "max_depth", "min_samples_split", "min_samples_leaf", "max_features",
    }),
    "GradientBoosting": frozenset({
        "n_estimators", "max_depth", "learning_rate", "subsample", "min_samples_split",
        "min_samples_leaf",
    }),
    "LightGBM": frozenset({
        "n_estimators", "max_depth", "learning_rate", "num_leaves", "min_child_samples",
        "colsample_bytree",
    }),
    "XGBoost": frozenset({
        "n_estimators", "max_depth", "learning_rate", "subsample", "colsample_bytree",
        "min_child_weight",
    }),
}


# RFC 8785 (I-JSON) safe-integer range: anything outside cannot be canonicalized.
MAX_SAFE_INTEGER: Final = 2**53 - 1


@dataclass(frozen=True)
class _Rule:
    """Accepted type and range of one tunable hyperparameter.

    ``kind``: ``"int"`` (exact integer only - never a bool or float), ``"float"`` (a
    finite int or float) or ``"int_or_fraction"`` (an integer >= 1 or a float in
    ``(0, 1]``, as scikit-learn's ``max_features``).
    """

    kind: Literal["int", "float", "int_or_fraction"]
    low: float
    high: float = MAX_SAFE_INTEGER
    low_open: bool = False
    nullable: bool = False
    extra: frozenset[int] = frozenset()  # additional allowed integer sentinels


# Sane operational ceilings (Medium #3): an accepted request must not be able to pin a
# worker for hours or exhaust memory (2**53 trees, or trees of depth 2**53).
MAX_N_ESTIMATORS: Final = 2000
MAX_TREE_DEPTH: Final = 32
MAX_NUM_LEAVES: Final = 4096
MAX_MIN_SAMPLES: Final = 100_000

_RULES: Final[dict[str, _Rule]] = {
    "n_estimators": _Rule("int", 1, MAX_N_ESTIMATORS),
    "max_depth": _Rule("int", 1, MAX_TREE_DEPTH, nullable=True),
    "min_samples_split": _Rule("int", 2, MAX_MIN_SAMPLES),
    "min_samples_leaf": _Rule("int", 1, MAX_MIN_SAMPLES),
    "max_features": _Rule("int_or_fraction", 0.0, nullable=True),
    "learning_rate": _Rule("float", 0.0, low_open=True),
    "subsample": _Rule("float", 0.0, 1.0, low_open=True),
    "num_leaves": _Rule("int", 2, MAX_NUM_LEAVES),
    "min_child_samples": _Rule("int", 0, MAX_MIN_SAMPLES),
    "colsample_bytree": _Rule("float", 0.0, 1.0, low_open=True),
    "min_child_weight": _Rule("float", 0.0),
}
# LightGBM spells "no depth limit" as -1, not None.
_FAMILY_RULES: Final[dict[ModelType, dict[str, _Rule]]] = {
    "LightGBM": {"max_depth": _Rule("int", 1, MAX_TREE_DEPTH, extra=frozenset({-1}))},
}


_KNOWN_PARAMETER_NAMES: Final = frozenset(
    {"random_state", "n_jobs", "deterministic", "verbosity", "verbose"}
    | set(_RULES)
    | {k for defaults in DEFAULT_HYPERPARAMETERS.values() for k in defaults}
)


def _rule(model_type: ModelType, key: str) -> _Rule:
    return _FAMILY_RULES.get(model_type, {}).get(key, _RULES[key])


def _hyperparameter_issue(rule: _Rule, value: object) -> tuple[str, str] | None:
    """``(message, issue)`` if ``value`` violates ``rule``; ``None`` if it is accepted."""
    if value is None:
        return None if rule.nullable else ("Hyperparameter value must not be null",
                                           "must not be null")
    if isinstance(value, bool) or not isinstance(value, int | float):
        return "Hyperparameter value must be numeric", "must be a number"
    if isinstance(value, float) and not math.isfinite(value):
        return "Hyperparameter value must be finite", "must be finite"
    if isinstance(value, int) and not -MAX_SAFE_INTEGER <= value <= MAX_SAFE_INTEGER:
        return ("Hyperparameter value is out of range",
                "integer outside the RFC 8785 safe-integer range")
    if rule.kind == "int" and not isinstance(value, int):
        return "Hyperparameter value must be an integer", "must be an integer"
    if isinstance(value, int) and value in rule.extra:
        return None
    if rule.kind == "int_or_fraction":
        ok = value >= 1 if isinstance(value, int) else 0.0 < value <= 1.0
    else:
        above = value > rule.low if rule.low_open else value >= rule.low
        ok = above and value <= rule.high
    return None if ok else ("Hyperparameter value is out of range", "out of range")


def get_model_seed(base_seed: int, fold_index: int) -> int:
    """SPEC 5.2: deterministic per-fold seed for reproducibility."""
    return base_seed + fold_index * FOLD_SEED_STRIDE


def resolve_hyperparameters(
    model_type: ModelType, overrides: Mapping[str, HyperparameterValue] | None = None
) -> dict[str, HyperparameterValue]:
    """SPEC 5.2 defaults merged with validated overrides (sorted for stable output).

    Every override is type- and range-checked here, so an accepted value can never
    surface a raw scikit-learn ``InvalidParameterError`` at fit time nor break RFC 8785
    canonicalization (bools, non-finite floats and integers beyond +/-(2**53 - 1) are
    rejected; integer parameters reject floats such as ``1.5``).

    Raises:
        MLConfigError: unknown model, non-tunable key, or invalid value.
    """
    if model_type not in MODEL_TYPES:
        raise MLConfigError(
            "Unknown model type", [{"field": "model_type", "issue": "not a supported model"}]
        )
    given = dict(overrides or {})
    unknown = sorted(set(given) - ALLOWED_HYPERPARAMETERS[model_type])
    if unknown:
        # Only names from the platform's own catalog are echoed; an arbitrary caller key
        # is reported as ``<unknown>`` (never reflected verbatim into an envelope).
        fields = list(dict.fromkeys(
            f"hyperparameters.{k}" if k in _KNOWN_PARAMETER_NAMES
            else "hyperparameters.<unknown>"
            for k in unknown))
        raise MLConfigError(
            "Hyperparameter is not tunable for this model",
            [{"field": name, "issue": f"not tunable for {model_type}"} for name in fields],
        )
    for key in sorted(given):
        problem = _hyperparameter_issue(_rule(model_type, key), given[key])
        if problem is not None:
            message, issue = problem
            raise MLConfigError(message, [{"field": f"hyperparameters.{key}", "issue": issue}])
    merged = {**DEFAULT_HYPERPARAMETERS[model_type], **given}
    return {k: merged[k] for k in sorted(merged)}


def build_estimator(
    model_type: ModelType,
    seed: int,
    overrides: Mapping[str, HyperparameterValue] | None = None,
) -> Any:
    """Instantiate one unfitted, seeded regressor of ``model_type``."""
    params: dict[str, Any] = dict(resolve_hyperparameters(model_type, overrides))
    if model_type == "RandomForest":
        return RandomForestRegressor(**params, random_state=seed, n_jobs=1)
    if model_type == "GradientBoosting":
        return GradientBoostingRegressor(**params, random_state=seed)
    if model_type == "LightGBM":
        return LGBMRegressor(
            **params, random_state=seed, n_jobs=1, deterministic=True,
            force_row_wise=True, verbose=-1,
        )
    return XGBRegressor(**params, random_state=seed, n_jobs=1, tree_method="hist")


class PredictorFirewall(TransformerMixin, BaseEstimator):  # type: ignore[misc]
    """First pipeline step: allowlist/leakage guard and SPEC 2.7 all-NaN guard.

    ``fit`` runs :func:`enforce_predictor_matrix` (``LEAKAGE_DETECTED`` /
    ``FORBIDDEN_PREDICTOR``) and rejects any predictor with no finite value in the
    training fold (``ALL_NAN_FEATURE``). ``transform`` re-checks the columns and requires
    the fit-time column order. The frame is passed through unchanged.
    """

    def fit(self, X: pd.DataFrame, y: Any = None) -> PredictorFirewall:
        if not isinstance(X, pd.DataFrame):
            raise MLConfigError(
                "Predictor matrix must be a DataFrame",
                [{"field": "X", "issue": "column names are required"}],
            )
        columns = enforce_predictor_matrix(X.columns)
        empty = [
            c for c in columns if not np.isfinite(X[c].to_numpy(dtype=np.float64)).any()
        ]
        if empty:
            raise AllNanFeatureError(
                "Predictor has no finite values in the training fold",
                [{"field": c, "issue": "all values are NaN in the training fold"}
                 for c in empty],
            )
        self.feature_names_in_ = np.asarray(columns, dtype=object)
        self.n_features_in_ = len(columns)
        return self

    def transform(self, X: pd.DataFrame) -> pd.DataFrame:
        if not hasattr(self, "feature_names_in_"):
            raise MLConfigError(
                "PredictorFirewall must be fit before transform",
                [{"field": "X", "issue": "not fitted"}],
            )
        if not isinstance(X, pd.DataFrame):
            raise MLConfigError(
                "Predictor matrix must be a DataFrame",
                [{"field": "X", "issue": "column names are required"}],
            )
        columns = enforce_predictor_matrix(X.columns)
        if columns != list(self.feature_names_in_):
            raise MLConfigError(
                "Predictor columns differ from the fitted columns",
                [{"field": "X", "issue": "columns must match fit-time order"}],
            )
        return X

    def get_feature_names_out(self, input_features: Any = None) -> Any:
        return np.asarray(self.feature_names_in_, dtype=object)


def derives_delta_log_r(predictors: list[str]) -> bool:
    return set(REQUIRED_COLUMNS) <= set(predictors)


def build_pipeline(
    model_type: ModelType,
    predictors: list[str],
    seed: int,
    overrides: Mapping[str, HyperparameterValue] | None = None,
) -> Pipeline:
    """Unfitted SPEC 2.7 template: firewall -> passey (if LOG10_RES+DT) -> median imputer
    -> scaler -> model. Always ``clone()`` it before fitting."""
    enforce_predictor_matrix(predictors)
    steps: list[tuple[str, Any]] = [("firewall", PredictorFirewall())]
    if derives_delta_log_r(predictors):
        steps.append(("passey", PasseyDeltaLogRTransformer(baseline_percentile=10)))
    steps += [
        ("imputer", SimpleImputer(strategy="median")),
        ("scaler", StandardScaler()),
        ("model", build_estimator(model_type, seed, overrides)),
    ]
    return Pipeline(steps)
