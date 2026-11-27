"""Sanitized export / parity-gate error types (docs/SPEC.md Sections 3.3, 5.7).

SPEC 5.7.3: a failed gate blocks ``export/script`` and is reported as a sanitized error.
Every error carries a fixed-catalog ``message`` and ``details`` naming only file names
inside the bundle, column names, package names and counts - never filesystem paths,
library messages or stack traces.
"""

from __future__ import annotations


class CodegenError(ValueError):
    """Base export error; maps to the SPEC 3.3 ``INTERNAL_ERROR`` envelope."""

    code: str = "INTERNAL_ERROR"
    http_status: int = 500

    def __init__(self, message: str, details: list[dict[str, str]] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details: list[dict[str, str]] = list(details or [])


class ExportConfigError(CodegenError):
    """Invalid export request (bad predictors, artifact, fixture source or target dir)."""


class RequirementsLockError(CodegenError):
    """A runtime distribution is missing or has no hash-pinnable wheel (SPEC 5.7.2)."""


class BundleIntegrityError(CodegenError):
    """Signature, manifest or file-hash verification failed (SPEC 5.7.3 step 1)."""


class ParityGateError(CodegenError):
    """The prediction-parity gate did not pass (SPEC 5.7.3 step 5)."""
