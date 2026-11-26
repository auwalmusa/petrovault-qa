"""Sanitized assurance-engine error types (docs/SPEC.md Sections 3.3, 4.2, 5.1.2).

Every error carries a SPEC 3.3 error ``code`` and a fixed-catalog ``message``; ``details``
interpolate only column names, check names, counts and sequence numbers, so they can be
surfaced verbatim in the sanitized error envelope (no stack traces, paths or payloads).
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover - typing only
    from backend.app.assurance.contracts import RedTeamGateResult


class AssuranceError(ValueError):
    """Base class for assurance-engine rejections; carries a SPEC 3.3 error code."""

    code: str = "VALIDATION_ERROR"
    http_status: int = 400

    def __init__(
        self,
        message: str,
        details: list[dict[str, str]] | None = None,
        *,
        result: RedTeamGateResult | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.details: list[dict[str, str]] = list(details or [])
        self.result = result


# --------------------------------------------------------------------- Red-Team Gate


class AssuranceGateError(AssuranceError):
    """A hard block raised by the Red-Team Gate at preflight or certification."""


class LeakageDetectedError(AssuranceGateError):
    """A predictor or uploaded curve matched the SPEC 2.1a leakage regex (400)."""

    code = "LEAKAGE_DETECTED"


class ForbiddenPredictorRequestError(AssuranceGateError):
    """A reserved, unknown or duplicate predictor was requested (400)."""

    code = "FORBIDDEN_PREDICTOR"


class InsufficientWellsError(AssuranceGateError):
    """Protocol B with fewer than three distinct development wells (422)."""

    code = "INSUFFICIENT_WELLS"
    http_status = 422


class FoldIsolationError(AssuranceGateError):
    """Reserved-holdout / CV-fold isolation is violated (422).

    Raised when a supplied fold places the reserved holdout (or an alias of it) in a
    Protocol A fold, or a development fold's training rows cannot fit the Passey
    transformer.
    """

    code = "UNPROCESSABLE_ENTITY"
    http_status = 422


class HoldoutAliasError(FoldIsolationError):
    """The reserved holdout shares a normalized physical identifier with a development
    well (same UWI / API / WELL name, even if one file omits the other's anchor) (422)."""


class DataGradeBlockedError(AssuranceGateError):
    """Data Grade D: training refused at preflight / certificate refused (422)."""

    code = "DATA_GRADE_BLOCKED"
    http_status = 422


# --------------------------------------------------------------------- ledger


class CanonicalizationError(ValueError):
    """A value cannot be represented in RFC 8785 canonical JSON."""


class LedgerError(AssuranceError):
    """The audit ledger refused an append or checkpoint."""

    code = "CONFLICT"
    http_status = 409


class CheckpointError(LedgerError):
    """A signed checkpoint could not be created (empty or broken chain, non-monotonic)."""


class LedgerRangeError(AssuranceError):
    """A verification range is invalid, empty or extends past the partition head (400)."""
