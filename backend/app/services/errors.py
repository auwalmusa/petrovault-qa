"""Sanitized service errors and the SPEC 3.3 code -> HTTP status catalog.

Domain errors from the petrophysics, assurance, ML and codegen engines already carry a
SPEC 3.3 ``code``, a fixed-catalog ``message`` and ``details`` that interpolate only
column names, counts and bounds; :func:`from_domain` lifts them into a
:class:`ServiceError` without ever touching ``str(exc)`` of anything else.
"""

from __future__ import annotations

from typing import Final

from backend.app.assurance.errors import AssuranceError
from backend.app.codegen.errors import CodegenError
from backend.app.ml.errors import MLError
from backend.app.petrophysics.errors import PetrophysicsError

STATUS_BY_CODE: Final[dict[str, int]] = {
    "VALIDATION_ERROR": 400,
    "INVALID_PARTITION_HEADER": 400,
    "MISSING_IDEMPOTENCY_KEY": 400,
    "LEAKAGE_DETECTED": 400,
    "FORBIDDEN_PREDICTOR": 400,
    "UNAUTHORIZED": 401,
    "FORBIDDEN": 403,
    "TENANT_MISMATCH": 403,
    "NOT_FOUND": 404,
    "METHOD_NOT_ALLOWED": 405,
    "CONFLICT": 409,
    "IDEMPOTENCY_CONFLICT": 409,
    "PAYLOAD_TOO_LARGE": 413,
    "UNPROCESSABLE_ENTITY": 422,
    "AMBIGUOUS_MAPPING": 422,
    "DATA_GRADE_BLOCKED": 422,
    "INSUFFICIENT_WELLS": 422,
    "ALL_NAN_FEATURE": 422,
    "RATE_LIMITED": 429,
    "INTERNAL_ERROR": 500,
    "SERVICE_UNAVAILABLE": 503,
}

DomainError = PetrophysicsError | AssuranceError | MLError | CodegenError
DOMAIN_ERRORS: Final = (PetrophysicsError, AssuranceError, MLError, CodegenError)


class ServiceError(Exception):
    """An error that is safe to render verbatim in the SPEC 3.3 envelope."""

    def __init__(
        self,
        code: str,
        message: str,
        details: list[dict[str, str]] | None = None,
        *,
        status: int | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code if code in STATUS_BY_CODE else "INTERNAL_ERROR"
        self.message = message if self.code == code else "Internal server error"
        self.details = [
            {"field": str(d.get("field", "")), "issue": str(d.get("issue", ""))}
            for d in (details or [])
        ] if self.code == code else []
        self.status = status if status is not None else STATUS_BY_CODE[self.code]


def not_found() -> ServiceError:
    """Byte-identical 404 for nonexistent and foreign resources (SPEC 3.1)."""
    return ServiceError("NOT_FOUND", "Resource not found")


def from_domain(exc: DomainError) -> ServiceError:
    code = exc.code if exc.code in STATUS_BY_CODE else "UNPROCESSABLE_ENTITY"
    if code == "INTERNAL_ERROR":
        return ServiceError("INTERNAL_ERROR", "Internal server error")
    return ServiceError(code, exc.message, list(exc.details))


class RetryableError(Exception):
    """Transient dependency failure (storage / database): the task retries with backoff.

    ``lease_token`` is the fencing token of the attempt that failed (``None`` when the
    failure happened before a lease was acquired). Retry exhaustion fences its terminal
    ``failed`` transition on exactly this token - never on a token re-read from the
    database - so a stale task can never fail a newer attempt.
    """

    def __init__(self, message: str = "transient dependency failure", *,
                 lease_token: int | None = None) -> None:
        super().__init__(message)
        self.lease_token = lease_token
