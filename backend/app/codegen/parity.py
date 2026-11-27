"""Prediction-parity gate over an exported bundle (docs/SPEC.md Section 5.7.3).

1. **Read once, verify before load** (:func:`load_verified_bundle`): the bundle
   directory holds exactly the SPEC 5.7.1 files, each a regular file (symlinks,
   directories and other non-regular entries are rejected); every file's exact bytes
   are read **once** into memory, and all verification runs on those bytes:
   ``bundle_manifest.json`` is RFC 8785 canonical, schema-valid and its Ed25519
   signature verifies against the offline trust store; every file matches its manifest
   SHA-256; the config's pinned hashes agree with the manifest; the template is
   byte-identical to the repository's fixed template; and the manifest's
   ``fixture_kind``, ``row_count`` and ``coverage_hit_count`` reconcile with the signed
   fixture and expected output. Nothing is deserialized first.
2. **Private staging** (:func:`execute_bundle`): the verified in-memory bytes are written
   into a fresh temporary directory owned by the gate; the caller's bundle directory is
   never reopened after verification, so swapping files there (TOCTOU) cannot change
   what is executed.
3. **Isolated subprocess** (:func:`_execute_template`, private - it is only ever handed
   a staged, verified copy): ``python -I -B predictor_template.py --config --fixture
   --artifact --output`` with an **empty environment** (:func:`isolated_env`: no
   credentials, no ``PYTHONPATH``; ``-I`` also drops the script directory, the CWD and
   user site-packages from ``sys.path``, so ``backend`` is not importable), a dedicated
   temporary working directory and a timeout; on Windows only ``SYSTEMROOT`` is passed
   through. Running as an unprivileged UID without a network namespace, and installing
   the hash-locked wheelhouse into a fresh venv (SPEC 5.7.3 step 2), are provided by
   the gate's container/CI runner; ``python_executable`` selects that venv's
   interpreter.
4. **Compare, no refitting** (:func:`compare_outputs`): exact schema and dtypes (every
   field required), exact ``row_id`` sequence, exact integer ``coverage_hit_count``, and
   every value finite with ``abs(actual - expected) <= 1e-10 + 1e-10 * abs(expected)``.

The gate never raises for a failed check; it returns a :class:`ParityGateResult` with
``parity_gate_passed = False`` and a fixed-catalog ``failure`` token
(:func:`require_parity` turns that - or a result bound to another bundle - into a
sanitized :class:`ParityGateError`).
"""

from __future__ import annotations

import hashlib
import os
import stat
import subprocess
import sys
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import numpy as np
from pydantic import ValidationError

from backend.app.assurance.canonical_json import canonicalize
from backend.app.assurance.errors import CanonicalizationError
from backend.app.assurance.ledger import CheckpointVerifier
from backend.app.codegen import predictor_template as template
from backend.app.codegen.codegen import (
    TEMPLATE_SHA256,
    ExportedBundle,
    template_values_match,
)
from backend.app.codegen.contracts import (
    ACTUAL_FILE,
    ARTIFACT_FILE,
    BUNDLE_FILES,
    CONFIG_FILE,
    EXPECTED_FILE,
    FIXTURE_FILE,
    HASHED_FILES,
    MANIFEST_FILE,
    SIGNATURE_FILE,
    TEMPLATE_FILE,
    BundleManifest,
    ParityChecks,
    ParityGateResult,
    ParityOutput,
    PredictorConfig,
)
from backend.app.codegen.errors import BundleIntegrityError, ParityGateError
from backend.app.ml.conformal import FloatArray

DEFAULT_TIMEOUT_S: Final = 600.0
_VALUE_FIELDS: Final = ("lower_90", "prediction", "upper_90")
_O_NOFOLLOW: Final[int] = getattr(os, "O_NOFOLLOW", 0)
_O_BINARY: Final[int] = getattr(os, "O_BINARY", 0)


@dataclass(frozen=True)
class VerifiedBundle:
    """A bundle whose exact in-memory bytes passed SPEC 5.7.3 step 1."""

    manifest: BundleManifest
    manifest_sha256: str
    config: PredictorConfig
    expected: ParityOutput
    files: Mapping[str, bytes]


class _StageFailure(Exception):
    """Internal: verification failed at a stage with a fixed-catalog ``token``."""

    def __init__(self, token: str, error: BundleIntegrityError) -> None:
        super().__init__(token)
        self.token = token
        self.error = error


def values_match(actual: FloatArray, expected: FloatArray) -> bool:
    """SPEC 5.7.3 value check (verbatim semantics, overflow-safe)."""
    return template_values_match(actual, expected)


def _integrity(message: str, field: str, issue: str) -> BundleIntegrityError:
    return BundleIntegrityError(message, [{"field": field, "issue": issue}])


def _strict_json(data: bytes, field: str) -> Any:
    try:
        return template.parse_json(data)
    except template.TemplateError as exc:
        raise _integrity("Bundle file is not valid JSON", field, exc.code) from exc


# --------------------------------------------------------------------- step 1: read once


def _list_bundle(bundle_dir: Path) -> None:
    try:
        if bundle_dir.is_symlink() or not bundle_dir.is_dir():
            raise _integrity("Bundle directory is not a directory", "bundle",
                             "not a directory")
        present = sorted(p.name for p in bundle_dir.iterdir())
    except OSError as exc:
        raise _integrity("Bundle directory is unreadable", "bundle", "unreadable") from exc
    if present != sorted(BUNDLE_FILES):
        raise _integrity("Bundle file set is incomplete or has extra files",
                         "bundle", "unexpected file set")


def _read_regular_file(path: Path, name: str) -> bytes:
    """Exact bytes of a regular, non-symlink file (checked on the opened descriptor)."""
    try:
        if path.is_symlink() or not path.is_file():
            raise _integrity("Bundle entry is not a regular file", name,
                             "not a regular file")
        fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW | _O_BINARY)
        with os.fdopen(fd, "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise _integrity("Bundle entry is not a regular file", name,
                                 "not a regular file")
            return handle.read()
    except OSError as exc:
        raise _integrity("Bundle entry is unreadable", name, "unreadable") from exc


def _read_bundle(bundle_dir: Path) -> dict[str, bytes]:
    return {name: _read_regular_file(bundle_dir / name, name) for name in BUNDLE_FILES}


# --------------------------------------------------------------------- step 1: verify


def _verify_signature(files: Mapping[str, bytes], verifier: CheckpointVerifier) -> tuple[
    BundleManifest, str
]:
    manifest_bytes = files[MANIFEST_FILE]
    obj = _strict_json(manifest_bytes, MANIFEST_FILE)
    try:
        canonical = canonicalize(obj)
        manifest = BundleManifest.model_validate(obj)
    except (CanonicalizationError, ValidationError) as exc:
        raise _integrity("Bundle manifest is invalid", MANIFEST_FILE, "schema") from exc
    if canonical != manifest_bytes:
        raise _integrity("Bundle manifest is not canonical JSON", MANIFEST_FILE,
                         "not RFC 8785 canonical")
    if not verifier.verify(manifest.signing_key_id, manifest_bytes, files[SIGNATURE_FILE]):
        raise _integrity("Bundle signature is invalid", SIGNATURE_FILE, "bad signature")
    return manifest, hashlib.sha256(manifest_bytes).hexdigest()


def _verify_files(files: Mapping[str, bytes], manifest: BundleManifest) -> PredictorConfig:
    for name in HASHED_FILES:
        if hashlib.sha256(files[name]).hexdigest() != manifest.files[name]:
            raise _integrity("Bundle file hash mismatch", name, "sha256 mismatch")
    if manifest.files[TEMPLATE_FILE] != TEMPLATE_SHA256:
        raise _integrity("Bundle template is not the fixed template", TEMPLATE_FILE,
                         "template bytes differ")
    try:
        config = PredictorConfig.model_validate(_strict_json(files[CONFIG_FILE], CONFIG_FILE))
    except ValidationError as exc:
        raise _integrity("Predictor config is invalid", CONFIG_FILE, "schema") from exc
    pins = {ARTIFACT_FILE: config.artifact_sha256, FIXTURE_FILE: config.fixture_sha256,
            EXPECTED_FILE: config.expected_sha256}
    if (any(manifest.files[name] != digest for name, digest in pins.items())
            or config.experiment_id != manifest.experiment_id
            or list(config.predictor_columns) != list(manifest.source.predictor_columns)):
        raise _integrity("Config pins disagree with the manifest", CONFIG_FILE,
                         "pin mismatch")
    return config


def parse_output(data: bytes) -> ParityOutput | None:
    """Strict schema/dtype parse of a parity output; ``None`` if it does not conform."""
    try:
        return ParityOutput.model_validate(template.parse_json(data))
    except (template.TemplateError, ValidationError):
        return None


def _reconcile_manifest(
    files: Mapping[str, bytes], manifest: BundleManifest, expected: ParityOutput
) -> None:
    """Signed manifest metadata must describe the signed fixture and expected output."""
    fixture = _strict_json(files[FIXTURE_FILE], FIXTURE_FILE)
    rows = fixture.get("rows") if isinstance(fixture, dict) else None
    if (not isinstance(rows, list) or not rows
            or any(not isinstance(r, list) or not r for r in rows)):
        raise _integrity("Parity fixture is malformed", FIXTURE_FILE, "schema")
    fixture_ids = [r[0] for r in rows]
    if (fixture.get("fixture_kind") != manifest.fixture_kind
            or manifest.row_count != len(rows) or len(expected.rows) != len(rows)
            or [r.row_id for r in expected.rows] != fixture_ids
            or manifest.coverage_hit_count != expected.coverage_hit_count
            or expected.coverage_hit_count > len(rows)):
        raise _integrity("Manifest does not reconcile with the fixture and expected output",
                         MANIFEST_FILE, "manifest mismatch")


def _verify(bundle_dir: Path, verifier: CheckpointVerifier,
            checks: dict[str, bool]) -> VerifiedBundle:
    """All of step 1, recording passed checks; raises :class:`_StageFailure`."""
    stage = "signature_invalid"
    try:
        _list_bundle(bundle_dir)
        stage = "bundle_unreadable"
        files = _read_bundle(bundle_dir)
        stage = "signature_invalid"
        manifest, manifest_sha = _verify_signature(files, verifier)
        checks["signature_valid"] = True
        stage = "file_hashes_invalid"
        config = _verify_files(files, manifest)
        checks["file_hashes_valid"] = True
        stage = "expected_invalid"
        expected = parse_output(files[EXPECTED_FILE])
        if expected is None:
            raise _integrity("Expected parity output is invalid", EXPECTED_FILE, "schema")
        stage = "manifest_mismatch"
        _reconcile_manifest(files, manifest, expected)
    except BundleIntegrityError as exc:
        raise _StageFailure(stage, exc) from exc
    return VerifiedBundle(manifest=manifest, manifest_sha256=manifest_sha, config=config,
                          expected=expected, files=dict(files))


def load_verified_bundle(bundle_dir: Path, verifier: CheckpointVerifier) -> VerifiedBundle:
    """SPEC 5.7.3 step 1 over bytes read exactly once.

    Raises:
        BundleIntegrityError: sanitized; any file-set, read, signature, hash, pin,
            schema or manifest-reconciliation failure.
    """
    try:
        return _verify(bundle_dir, verifier, {})
    except _StageFailure as failure:
        raise failure.error from None


def verify_bundle(bundle_dir: Path, verifier: CheckpointVerifier) -> tuple[
    BundleManifest, str, PredictorConfig
]:
    """SPEC 5.7.3 step 1 (signature, then every file) - before any deserialization."""
    verified = load_verified_bundle(bundle_dir, verifier)
    return verified.manifest, verified.manifest_sha256, verified.config


# --------------------------------------------------------------------- steps 2-3: execute


def isolated_env() -> dict[str, str]:
    """Empty environment; on Windows only ``SYSTEMROOT`` (a non-secret OS path that
    Winsock - imported by ``asyncio`` via joblib - needs to initialize)."""
    if os.name == "nt":
        return {"SYSTEMROOT": os.environ.get("SYSTEMROOT", r"C:\Windows")}
    return {}


def _stage(verified: VerifiedBundle, root: Path) -> Path:
    """Write the verified bytes into a private directory under the gate's temp root."""
    staged = root / "bundle"
    staged.mkdir(mode=0o700)
    for name in HASHED_FILES:
        with (staged / name).open("xb") as handle:
            handle.write(verified.files[name])
    return staged


def _execute_template(
    staged_dir: Path, workdir: Path, *, python_executable: str | None,
    timeout_s: float,
) -> bytes:
    """Run the template of a **staged, verified** copy; private by design.

    Raises:
        ParityGateError: the subprocess could not start, timed out or exited non-zero.
    """
    python = python_executable or sys.executable
    output = workdir / ACTUAL_FILE
    argv = [
        python, "-I", "-B", str(staged_dir / TEMPLATE_FILE),
        "--config", str(staged_dir / CONFIG_FILE),
        "--fixture", str(staged_dir / FIXTURE_FILE),
        "--artifact", str(staged_dir / ARTIFACT_FILE),
        "--output", str(output),
    ]
    try:
        # fixed argv, shell=False, isolated env
        proc = subprocess.run(  # nosec B603
            argv, cwd=workdir, env=isolated_env(), capture_output=True, timeout=timeout_s,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ParityGateError("Parity template did not run",
                              [{"field": TEMPLATE_FILE, "issue": "not executed"}]) from exc
    try:
        if proc.returncode != 0:
            raise ParityGateError("Parity template failed",
                                  [{"field": TEMPLATE_FILE, "issue": "non-zero exit"}])
        return _read_regular_file(output, ACTUAL_FILE)
    except BundleIntegrityError as exc:
        raise ParityGateError("Parity template failed",
                              [{"field": TEMPLATE_FILE, "issue": "no output"}]) from exc


def _run_staged(verified: VerifiedBundle, *, python_executable: str | None,
                timeout_s: float) -> bytes:
    with tempfile.TemporaryDirectory(prefix="pv-parity-") as tmp:
        root = Path(tmp)
        staged = _stage(verified, root)
        workdir = root / "work"
        workdir.mkdir(mode=0o700)
        return _execute_template(staged, workdir, python_executable=python_executable,
                                 timeout_s=timeout_s)


def execute_bundle(
    bundle_dir: Path, *, verifier: CheckpointVerifier,
    python_executable: str | None = None, timeout_s: float = DEFAULT_TIMEOUT_S,
) -> bytes:
    """Verify ``bundle_dir`` (step 1), stage the verified bytes privately and run the
    template on that copy; returns the bytes of ``parity_actual.json``.

    Raises:
        BundleIntegrityError: the bundle failed verification (nothing is executed).
        ParityGateError: the template could not run or exited non-zero.
    """
    verified = load_verified_bundle(bundle_dir, verifier)
    return _run_staged(verified, python_executable=python_executable, timeout_s=timeout_s)


# --------------------------------------------------------------------- step 4: compare


def _matrix(out: ParityOutput) -> FloatArray:
    return np.asarray([[getattr(r, f) for f in _VALUE_FIELDS] for r in out.rows],
                      dtype=np.float64)


def _max_abs_diff(a: FloatArray, e: FloatArray) -> float | None:
    """``max |a - e|`` or ``None`` when undefined or not representable (overflow)."""
    if a.shape != e.shape or not (np.isfinite(a).all() and np.isfinite(e).all()):
        return None
    with np.errstate(over="ignore", invalid="ignore"):
        diff = float(np.max(np.abs(a - e)))
    return diff if np.isfinite(diff) else None


def compare_outputs(expected: ParityOutput, actual_bytes: bytes) -> tuple[
    ParityChecks, float | None
]:
    """SPEC 5.7.3 step 4; returns the checks and ``max |actual - expected|``."""
    checks = {"signature_valid": True, "file_hashes_valid": True, "template_exit_ok": True}
    actual = parse_output(actual_bytes)
    if actual is None:
        return ParityChecks(**checks), None
    checks["schema_match"] = True
    checks["row_order_match"] = [r.row_id for r in actual.rows] == [
        r.row_id for r in expected.rows
    ]
    checks["coverage_hit_count_match"] = (
        actual.coverage_hit_count == expected.coverage_hit_count
    )
    if not checks["row_order_match"]:
        return ParityChecks(**checks), None
    a, e = _matrix(actual), _matrix(expected)
    checks["values_within_tolerance"] = values_match(a, e)
    return ParityChecks(**checks), _max_abs_diff(a, e)


# --------------------------------------------------------------------- gate


def run_parity_gate(
    bundle_dir: Path,
    *,
    verifier: CheckpointVerifier,
    python_executable: str | None = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> ParityGateResult:
    """Run SPEC 5.7.3 steps 1, 3, 4 and 5; never refits, never raises for a failure."""
    checks: dict[str, bool] = {}
    try:
        verified = _verify(bundle_dir, verifier, checks)
    except _StageFailure as failure:
        return ParityGateResult(parity_gate_passed=False, checks=ParityChecks(**checks),
                                failure=failure.token)

    manifest = verified.manifest
    base: dict[str, Any] = {
        "experiment_id": manifest.experiment_id,
        "bundle_manifest_sha256": verified.manifest_sha256,
        "fixture_kind": manifest.fixture_kind,
    }
    try:
        actual = _run_staged(verified, python_executable=python_executable,
                             timeout_s=timeout_s)
    except (ParityGateError, OSError):
        return ParityGateResult(parity_gate_passed=False, checks=ParityChecks(**checks),
                                failure="template_failed", **base)
    result_checks, max_diff = compare_outputs(verified.expected, actual)
    passed = all(result_checks.model_dump().values())
    actual_model = parse_output(actual)
    return ParityGateResult(
        parity_gate_passed=passed,
        row_count=len(actual_model.rows) if actual_model is not None else 0,
        coverage_hit_count=(actual_model.coverage_hit_count
                            if actual_model is not None else None),
        max_abs_diff=max_diff, checks=result_checks,
        failure=None if passed else _first_failure(result_checks), **base,
    )


def _first_failure(checks: ParityChecks) -> str:
    for name, ok in checks.model_dump().items():
        if not ok:
            return f"{name}_failed"
    return "unknown"  # pragma: no cover - only called when a check failed


def require_parity(result: ParityGateResult, bundle: ExportedBundle) -> ParityGateResult:
    """Block export unless the gate passed **for this bundle**: ``parity_gate_passed``
    and the result's ``bundle_manifest_sha256`` / ``experiment_id`` equal the bundle's
    (sanitized :class:`ParityGateError` otherwise - fail closed)."""
    return bundle.authorize(result)
