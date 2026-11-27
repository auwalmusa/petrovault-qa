"""Signed prediction-parity export bundle (docs/SPEC.md Section 5.7).

The former per-experiment "bit-identical codegen" is withdrawn by SPEC 5.7. Nothing is
code-generated and nothing is refit here: the bundle pairs the **fixed**
:mod:`predictor_template` (identical bytes for every experiment) with the exact fitted
MAPIE CV+ artifact produced by training, a typed JSON config, a hash-pinned
``requirements.lock``, a deterministic fixture, the platform's expected predictions, and
an Ed25519-signed manifest:

====================================  ================================================
``predictor_template.py``             fixed template (:data:`TEMPLATE_SHA256`)
``predictor_config.json``             :class:`PredictorConfig` (no code, only data)
``fitted_pipeline.joblib``            the trained CV+ predictor, pickle protocol 5
                                      (readable by ``joblib.load``); never refit
``requirements.lock``                 :func:`build_requirements_lock`
``parity_fixture.json``               synthetic (default) or real rows + labels
``parity_expected.json``              platform ``lower_90/prediction/upper_90`` + hits
``bundle_manifest.json``              RFC 8785 canonical JSON, SHA-256 of every file
``bundle_manifest.sig``               raw Ed25519 signature over the manifest bytes
====================================  ================================================

Safe generation: every experiment-specific value is data inside JSON files serialized
with ``json.dumps(allow_nan=False)`` / RFC 8785 - never interpolated into Python source -
and predictor names are re-screened by the leakage firewall. Before signing, the
artifact is reloaded **in-process through the template's own restricted unpickler** and
must reproduce ``parity_expected.json`` under the SPEC 5.7.3 rules (exact schema, row
order and ``coverage_hit_count``; values within ``1e-10 + 1e-10 * |expected|``), so an
artifact that references a non-allowlisted global or diverges under the template's
inference twins is never exported.

Synthetic fixture: each predictor is drawn independently and uniformly between the
finite minimum and maximum of the development matrix (seeded), with a deterministic
sprinkling of missing values to exercise the fitted imputer; no development row is
copied. A predictor whose finite values are all identical (constant, or a single
observation) is drawn from a symmetric band around that value instead, and no draw may
equal it, so the fixture never repeats an observed measurement verbatim. The synthetic ``MEASURED_TOC`` label is the platform prediction plus seeded
Gaussian noise scaled to the interval half-width. ``fixture_kind="real"`` (RBAC
``export:real_data``, enforced by the API layer) uses caller-supplied rows instead.
"""

from __future__ import annotations

import hashlib
import json
import pickle
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Final
from uuid import UUID

import numpy as np
import pandas as pd  # type: ignore[import-untyped]
from pydantic import ValidationError

from backend.app.assurance.canonical_json import canonicalize
from backend.app.assurance.contracts import Protocol
from backend.app.assurance.leakage import enforce_predictor_matrix
from backend.app.assurance.ledger import CheckpointSigner, format_timestamp
from backend.app.codegen import predictor_template as template
from backend.app.codegen.contracts import (
    ABS_TOL,
    ARTIFACT_FILE,
    CONFIG_FILE,
    EXPECTED_FILE,
    FIXTURE_FILE,
    LOCK_FILE,
    MANIFEST_FILE,
    REL_TOL,
    SIGNATURE_FILE,
    TEMPLATE_FILE,
    BundleManifest,
    BundleSource,
    FixtureKind,
    ParityGateResult,
    ParityOutput,
    PredictorConfig,
)
from backend.app.codegen.errors import ExportConfigError, ParityGateError
from backend.app.codegen.requirements import build_requirements_lock
from backend.app.ml.conformal import (
    FloatArray,
    fitted_pipelines,
    predict_intervals_audited,
    require_approved_mapie,
)
from backend.app.ml.contracts import ModelType
from backend.app.ml.pipeline import DualProtocolRun

TEMPLATE_BYTES: Final[bytes] = Path(template.__file__).read_bytes()
TEMPLATE_SHA256: Final[str] = hashlib.sha256(TEMPLATE_BYTES).hexdigest()
DEFAULT_FIXTURE_ROWS: Final = 512
MAX_FIXTURE_ROWS: Final = 100_000
MISSING_EVERY: Final = 17  # every 17th row (offset 5) gets one missing predictor
CONSTANT_BAND: Final = 0.05  # relative half-width of the band around a constant column
Z_90: Final = 1.6448536269514722  # standard-normal 95th percentile


@dataclass(frozen=True)
class ExportedBundle:
    directory: Path
    manifest: BundleManifest
    manifest_sha256: str
    expected: ParityOutput

    def authorize(self, gate: ParityGateResult) -> ParityGateResult:
        """Fail closed unless ``gate`` passed **for this bundle** (same manifest SHA-256
        and experiment id); see :func:`require_bound_parity`."""
        return require_bound_parity(gate, manifest_sha256=self.manifest_sha256,
                                    experiment_id=self.manifest.experiment_id)

    def ledger_payload(self, gate: ParityGateResult) -> dict[str, Any]:
        """``export.script`` audit payload binding the manifest and the gate outcome.

        Raises:
            ParityGateError: the gate failed or belongs to another bundle/experiment.
        """
        self.authorize(gate)
        return {
            "experiment_id": str(self.manifest.experiment_id),
            "bundle_manifest_sha256": self.manifest_sha256,
            "signing_key_id": self.manifest.signing_key_id,
            "fixture_kind": self.manifest.fixture_kind,
            "files": dict(self.manifest.files),
            "row_count": self.manifest.row_count,
            "coverage_hit_count": self.manifest.coverage_hit_count,
            "parity_gate_passed": gate.parity_gate_passed,
            "parity_gate_manifest_sha256": gate.bundle_manifest_sha256,
        }


def require_bound_parity(
    gate: ParityGateResult, *, manifest_sha256: str, experiment_id: UUID
) -> ParityGateResult:
    """The gate must have passed and be bound to exactly this manifest and experiment.

    Raises:
        ParityGateError: sanitized; failed gate or a result of a different bundle.
    """
    if not gate.parity_gate_passed:
        raise ParityGateError("Prediction-parity gate failed",
                              [{"field": "parity_gate", "issue": gate.failure or "failed"}])
    if (gate.bundle_manifest_sha256 != manifest_sha256
            or gate.experiment_id != experiment_id):
        raise ParityGateError(
            "Prediction-parity result does not belong to this bundle",
            [{"field": "parity_gate", "issue": "bundle binding mismatch"}],
        )
    return gate


def dump_json(obj: Any) -> bytes:
    """Deterministic finite JSON (sorted keys, shortest round-trip floats)."""
    try:
        return json.dumps(obj, allow_nan=False, sort_keys=True,
                          separators=(",", ":")).encode("utf-8")
    except ValueError as exc:
        raise ExportConfigError(
            "Export payload contains a non-finite value",
            [{"field": "payload", "issue": "NaN or Infinity"}],
        ) from exc


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _require_artifact(predictor: Any, predictors: list[str]) -> None:
    require_approved_mapie()
    try:
        full, folds = fitted_pipelines(predictor)
        fitted = [str(c) for c in full.steps[0][1].feature_names_in_]
    except (AttributeError, IndexError, TypeError) as exc:
        raise ExportConfigError(
            "Artifact is not a fitted conformal pipeline",
            [{"field": "artifact", "issue": "not a fitted CV+ predictor"}],
        ) from exc
    if fitted != predictors or not folds:
        raise ExportConfigError(
            "Artifact was fitted on different predictors",
            [{"field": "predictor_columns", "issue": "differs from fitted columns"}],
        )


def synthetic_rows(
    reference: pd.DataFrame, predictors: Sequence[str], n_rows: int, seed: int
) -> pd.DataFrame:
    """Seeded synthetic predictor rows within the reference columns' finite ranges."""
    rng = np.random.default_rng(seed)
    columns: dict[str, FloatArray] = {}
    for name in predictors:
        values = reference[name].to_numpy(dtype=np.float64)
        finite = values[np.isfinite(values)]
        if finite.size == 0:
            raise ExportConfigError(
                "Reference column has no finite values",
                [{"field": name, "issue": "all values are NaN"}],
            )
        low, high = float(finite.min()), float(finite.max())
        if low == high:  # constant / single observation: never disclose it verbatim
            half = CONSTANT_BAND * max(abs(low), 1.0)
            draws = rng.uniform(low - half, low + half, n_rows)
            draws[draws == low] = low + half / 2.0
        else:
            draws = rng.uniform(low, high, n_rows)
        columns[name] = draws
    frame = pd.DataFrame(columns, columns=list(predictors))
    for i in range(5, n_rows, MISSING_EVERY):
        frame.iat[i, (i // MISSING_EVERY) % len(predictors)] = np.nan
    return frame


def _cell(value: float) -> float | None:
    return None if not np.isfinite(value) else float(value)


def _fixture_bytes(kind: FixtureKind, X: pd.DataFrame, labels: FloatArray) -> bytes:
    columns = [template.ROW_ID, *X.columns, template.TARGET_COLUMN]
    matrix = X.to_numpy(dtype=np.float64)
    rows = [
        [i, *(_cell(v) for v in matrix[i]), float(labels[i])] for i in range(len(X))
    ]
    return dump_json({"schema_version": template.FIXTURE_SCHEMA_VERSION,
                      "fixture_kind": kind, "columns": columns, "rows": rows})


def _expected(
    lower: FloatArray, prediction: FloatArray, upper: FloatArray, labels: FloatArray
) -> dict[str, Any]:
    return template.build_output(list(range(prediction.size)), lower, prediction, upper,
                                 labels)


def _within_parity(actual: ParityOutput, expected: ParityOutput) -> bool:
    """SPEC 5.7.3 comparison: exact row order and hit count, values within tolerance."""
    if ([r.row_id for r in actual.rows] != [r.row_id for r in expected.rows]
            or actual.coverage_hit_count != expected.coverage_hit_count):
        return False
    fields = ("lower_90", "prediction", "upper_90")

    def matrix(out: ParityOutput) -> FloatArray:
        return np.asarray([[getattr(r, f) for f in fields] for r in out.rows],
                          dtype=np.float64)

    return template_values_match(matrix(actual), matrix(expected))


def template_values_match(actual: FloatArray, expected: FloatArray) -> bool:
    """``abs(actual - expected) <= 1e-10 + 1e-10 * abs(expected)``, finite, same shape;
    overflow-safe (an infinite difference simply fails)."""
    if actual.shape != expected.shape:
        return False
    if not (np.isfinite(actual).all() and np.isfinite(expected).all()):
        return False
    with np.errstate(over="ignore", invalid="ignore"):
        diff = np.abs(actual - expected)
        bound = ABS_TOL + REL_TOL * np.abs(expected)
    return bool(np.all(np.isfinite(diff) & (diff <= bound)))


def _self_check(artifact: bytes, fixture: bytes, predictors: list[str],
                expected: ParityOutput) -> None:
    """Template-path reload + predict must reproduce the platform output under the
    SPEC 5.7.3 rules (the same tolerance the parity gate applies)."""
    try:
        row_ids, X, labels = template.load_fixture(fixture, predictors)
        lo, pred, hi = template.predict(template.load_artifact(artifact), X)
        actual = ParityOutput.model_validate(
            template.build_output(row_ids, lo, pred, hi, labels))
    except template.TemplateError as exc:
        raise ExportConfigError(
            "Artifact is not loadable by the parity template",
            [{"field": "artifact", "issue": exc.code}],
        ) from exc
    except ValidationError as exc:
        raise ExportConfigError(
            "Template predictions diverge from the platform predictions",
            [{"field": "artifact", "issue": "self-check schema mismatch"}],
        ) from exc
    if not _within_parity(actual, expected):
        raise ExportConfigError(
            "Template predictions diverge from the platform predictions",
            [{"field": "artifact", "issue": "self-check mismatch"}],
        )


def _prepare_directory(out_dir: Path) -> None:
    if out_dir.exists() and (not out_dir.is_dir() or any(out_dir.iterdir())):
        raise ExportConfigError(
            "Export directory must be new or empty",
            [{"field": "out_dir", "issue": "not empty"}],
        )
    out_dir.mkdir(parents=True, exist_ok=True)


def export_parity_bundle(
    *,
    experiment_id: UUID,
    predictor: Any,
    predictor_columns: Sequence[str],
    model_type: ModelType,
    protocol: Protocol,
    reference_X: pd.DataFrame,
    out_dir: Path,
    signer: CheckpointSigner,
    wheelhouse: Path,
    created_at: datetime,
    real_rows: tuple[pd.DataFrame, FloatArray] | None = None,
    n_rows: int = DEFAULT_FIXTURE_ROWS,
    fixture_seed: int = 42,
    report_sha256: str | None = None,
    input_dataset_sha256: Sequence[str] = (),
) -> ExportedBundle:
    """Write and sign a SPEC 5.7 bundle for an already-fitted CV+ predictor.

    Raises:
        LeakageDetectedError / ForbiddenPredictorRequestError: blocked predictor name.
        ExportConfigError: invalid artifact, fixture source, directory or self-check.
        RequirementsLockError: runtime closure not hash-pinnable from ``wheelhouse``.
        DependencyVersionError: installed MAPIE is not the approved version.
    """
    predictors = enforce_predictor_matrix(predictor_columns)
    _require_artifact(predictor, predictors)
    kind: FixtureKind = "synthetic" if real_rows is None else "real"
    if real_rows is None:
        if not 1 <= n_rows <= MAX_FIXTURE_ROWS:
            raise ExportConfigError(
                "Fixture row count out of range", [{"field": "n_rows", "issue": "range"}]
            )
        X = synthetic_rows(reference_X, predictors, n_rows, fixture_seed)
    else:
        X_real, y_real = real_rows
        X = X_real.reindex(columns=predictors).reset_index(drop=True)
        labels = np.asarray(y_real, dtype=np.float64)
        if (list(X_real.columns) != predictors or labels.shape != (len(X),)
                or len(X) == 0 or not np.isfinite(labels).all()):
            raise ExportConfigError(
                "Real fixture rows must be aligned, labelled and use the predictors",
                [{"field": "real_rows", "issue": "invalid rows or labels"}],
            )

    lower, prediction, upper, _ = predict_intervals_audited(predictor, X)
    if real_rows is None:
        noise = np.random.default_rng(fixture_seed + 1).standard_normal(prediction.size)
        labels = prediction + noise * (upper - lower) / (2.0 * Z_90)

    fixture = _fixture_bytes(kind, X, labels)
    expected_obj = _expected(lower, prediction, upper, labels)
    expected_model = ParityOutput.model_validate(expected_obj)
    expected = template.dump_output(expected_obj)
    artifact = pickle.dumps(predictor, protocol=5)
    _self_check(artifact, fixture, predictors, expected_model)
    lock = build_requirements_lock(wheelhouse)
    config = dump_json(PredictorConfig(
        experiment_id=experiment_id, predictor_columns=predictors,  # type: ignore[arg-type]
        artifact_sha256=_sha(artifact), fixture_sha256=_sha(fixture),
        expected_sha256=_sha(expected),
    ).model_dump(mode="json"))
    template.validate_config(json.loads(config))  # the template must accept its config

    contents = {
        TEMPLATE_FILE: TEMPLATE_BYTES, CONFIG_FILE: config, ARTIFACT_FILE: artifact,
        LOCK_FILE: lock, FIXTURE_FILE: fixture, EXPECTED_FILE: expected,
    }
    manifest = BundleManifest(
        experiment_id=experiment_id, created_at=format_timestamp(created_at),
        signing_key_id=signer.key_id,
        files={name: _sha(data) for name, data in contents.items()},
        fixture_kind=kind, row_count=len(X),
        coverage_hit_count=expected_model.coverage_hit_count,
        source=BundleSource(
            model_type=model_type, protocol=protocol,
            predictor_columns=predictors,  # type: ignore[arg-type]
            mapie_version=template.APPROVED_MAPIE_VERSION, report_sha256=report_sha256,
            input_dataset_sha256=list(input_dataset_sha256),
        ),
    )
    manifest_bytes = canonicalize(manifest.model_dump(mode="json"))
    _prepare_directory(out_dir)
    for name, data in {**contents, MANIFEST_FILE: manifest_bytes,
                       SIGNATURE_FILE: signer.sign(manifest_bytes)}.items():
        with (out_dir / name).open("xb") as handle:
            handle.write(data)
    return ExportedBundle(directory=out_dir, manifest=manifest,
                          manifest_sha256=_sha(manifest_bytes), expected=expected_model)


def export_run_bundle(
    run: DualProtocolRun,
    *,
    out_dir: Path,
    signer: CheckpointSigner,
    wheelhouse: Path,
    created_at: datetime,
    model_type: ModelType | None = None,
    protocol: Protocol = "B",
    real_rows: tuple[pd.DataFrame, FloatArray] | None = None,
    n_rows: int = DEFAULT_FIXTURE_ROWS,
    input_dataset_sha256: Sequence[str] = (),
) -> ExportedBundle:
    """Export the full-development CV+ predictor of one run (default: the Protocol B
    champion), bound to the run report's canonical SHA-256."""
    if run.development is None:
        raise ExportConfigError(
            "Run has no development set", [{"field": "development", "issue": "missing"}]
        )
    chosen = model_type or run.report.champion.model_type
    protocol_run = run.runs.get((chosen, protocol))
    if protocol_run is None:
        raise ExportConfigError(
            "Run has no such model/protocol", [{"field": "model_type", "issue": "unknown"}]
        )
    return export_parity_bundle(
        experiment_id=run.report.experiment_id,
        predictor=protocol_run.final_predictor,
        predictor_columns=list(protocol_run.result.predictor_columns),
        model_type=chosen, protocol=protocol, reference_X=run.development.X,
        out_dir=out_dir, signer=signer, wheelhouse=wheelhouse, created_at=created_at,
        real_rows=real_rows, n_rows=n_rows, fixture_seed=run.report.random_seed,
        report_sha256=run.report.canonical_sha256(),
        input_dataset_sha256=input_dataset_sha256,
    )
