"""Sanitized ML-pipeline error types (docs/SPEC.md Sections 2.7, 3.3, 3.5, 5.3, 5.4).

ML failures happen inside the worker and surface as a sanitized ``experiment.fail``
``error_message`` (SPEC 3.5), never as a stack trace. Every error carries a fixed-catalog
``message`` and ``details`` that interpolate only column names, model names, fold numbers
and counts, so they can be copied verbatim into the sanitized envelope.
"""

from __future__ import annotations


class MLError(ValueError):
    """Base class for ML-pipeline rejections; carries a SPEC 3.3-style error code."""

    code: str = "VALIDATION_ERROR"
    http_status: int = 400

    def __init__(
        self,
        message: str,
        details: list[dict[str, str]] | None = None,
        *,
        code: str | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.details: list[dict[str, str]] = list(details or [])
        if code is not None:
            self.code = code


class MLConfigError(MLError):
    """Invalid run configuration: unknown model type, forbidden hyperparameter, alpha."""


class AllNanFeatureError(MLError):
    """SPEC 2.7: a predictor is all-NaN within a training fold (no silent column drop)."""

    code = "ALL_NAN_FEATURE"
    http_status = 422


class InsufficientDataError(MLError):
    """Too few finite-target rows to cross-validate or calibrate (SPEC 5.3)."""

    code = "UNPROCESSABLE_ENTITY"
    http_status = 422


class ConformalFitError(MLError):
    """SPEC 5.3: conformal calibration failed or produced a non-finite / non-monotone
    interval (``lower_90 <= prediction <= upper_90`` is violated)."""

    code = "UNPROCESSABLE_ENTITY"
    http_status = 422


class NonFiniteMetricError(MLError):
    """SPEC 5.4 finite-JSON rule: a metric or prediction is NaN/Infinity."""

    code = "INTERNAL_ERROR"
    http_status = 500


class MetricShapeError(MLError):
    """SPEC 5.4 metric inputs are not strictly 1-D arrays of equal length (no implicit
    NumPy broadcasting of e.g. ``(n, 1)`` against ``(n,)``)."""

    code = "INTERNAL_ERROR"
    http_status = 500


class DependencyVersionError(MLError):
    """The installed conformal library differs from the approved, pinned version."""

    code = "INTERNAL_ERROR"
    http_status = 500


class ExplainabilityError(MLError):
    """SPEC 5.5: TreeSHAP could not be computed on the fitted pipeline (unsupported or
    unfitted model, reserved/leaky SHAP input feature, non-finite attribution)."""

    code = "INTERNAL_ERROR"
    http_status = 500


class ShapAdditivityError(ExplainabilityError):
    """SPEC 5.5: ``sum(SHAP) + base_value`` does not reproduce the model prediction."""
