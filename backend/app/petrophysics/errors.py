"""Sanitized petrophysics error types (docs/SPEC.md Sections 2.1-2.7, 3.3).

Messages are drawn from a fixed catalog and only interpolate column names, counts,
indices and bounds - never file paths, raw payload text or exception internals - so they
can be surfaced verbatim in the sanitized error envelope (SPEC 3.3).
"""

from __future__ import annotations

from sklearn.exceptions import NotFittedError  # type: ignore[import-untyped]


class PetrophysicsError(ValueError):
    """Base class for rejected petrophysical input; carries a SPEC 3.3 error code."""

    code: str = "VALIDATION_ERROR"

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


class LasParseError(PetrophysicsError):
    """The LAS payload could not be parsed or is structurally unsupported."""


# Spelling used in review notes / task descriptions.
LASParseError = LasParseError


class MissingWellIdError(PetrophysicsError):
    """No usable well identifier (SPEC 2.3: null WELL_ID rejects the entire file)."""


class DepthValidationError(PetrophysicsError):
    """Depth index is non-monotonic or outside 0 < DEPTH_M < 15000 (SPEC 2.2, 2.4)."""


class NonFiniteValueError(PetrophysicsError):
    """A projected curve contains +/-inf."""


class UnsupportedUnitError(PetrophysicsError):
    """A mapped curve carries a unit with no SPEC 2.1 conversion to its canonical unit."""


class AmbiguousMappingError(PetrophysicsError):
    """Two source columns resolve (or normalize) to the same name (SPEC 2.1 rule 2)."""

    code = "AMBIGUOUS_MAPPING"


class RejectedWellError(PetrophysicsError):
    """Predictors requested from a well that failed validation / the leakage firewall.

    ``code`` mirrors the well's first error code (``LEAKAGE_DETECTED`` or
    ``FORBIDDEN_PREDICTOR``) so it maps straight onto the SPEC 3.3 envelope.
    """


class PasseyFitError(PetrophysicsError):
    """Passey baselines cannot be fit on the given training fold (SPEC 2.7).

    Raised with ``code="ALL_NAN_FEATURE"`` when any input predictor has no finite value
    in the training fold, so imputers never silently drop it.
    """


class ForbiddenPredictorError(PasseyFitError):
    """A non-allowlisted, reserved or leakage-pattern column reached the transformer.

    ``code`` is ``LEAKAGE_DETECTED`` for leakage-regex hits, else ``FORBIDDEN_PREDICTOR``.
    """

    code = "FORBIDDEN_PREDICTOR"


class PasseyNotFittedError(NotFittedError, RuntimeError):  # type: ignore[misc]
    """transform()/get_feature_names_out() called before fit().

    Subclasses both sklearn's ``NotFittedError`` (sklearn convention) and
    ``RuntimeError`` (SPEC 2.7 reference implementation).
    """
