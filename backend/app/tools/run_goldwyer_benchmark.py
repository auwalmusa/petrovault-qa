"""T-19: Goldwyer benchmark runner - staging, dual-protocol ML, audit ledger, paper artifacts.

Two runs with distinct labels, experiment ids and hash-ledger entries:

``goldwyer_raw_preflight``
    Faithful staging (:mod:`goldwyer_staging` ``raw`` mode) through the unmodified
    loader, then the SPEC 4.1 Red-Team preflight for Protocols A and B. The pack is Data
    Grade D, so :func:`preflight_gate` blocks with ``DATA_GRADE_BLOCKED`` before any fit;
    the block is recorded as ``experiment.fail``. No metrics and no certificate exist for
    this run (SPEC 4.2 forbids certifying Grade D).

``goldwyer_qc_remediated``
    The same staging plus the ledgered QC mask (``qc`` mode: out-of-bounds values
    NaN-masked, severe-washout rows dropped, every value counted). Then
    :func:`run_dual_protocol` (Protocol A row-KFold + Protocol B blind-well LOGO, MAPIE
    CV+, evaluation-stage certification) and :func:`explain_champion` (TreeSHAP).

Ledger: one append-only SHA-256 chain (``pvqa-ledger-v1``) in the
``goldwyer-benchmark`` partition, backed by the in-memory reference store (the runner is
offline; production persists the identical records in PostgreSQL). Every ingest and run
step is appended; the chain is checkpointed with an Ed25519 WORM anchor, verified, and
exported to ``audit_ledger.json``. Event ids and record timestamps derive from the run
labels and ``--as-of``, so a run with a fixed ``--as-of`` and ``--signing-key`` is
byte-reproducible (an ephemeral key is generated otherwise).

Usage::

    python -m backend.app.tools.run_goldwyer_benchmark --as-of 2026-12-06T00:00:00Z \\
        [--signing-key key.pem] [--out-dir papers/artifacts]
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import logging
import sys
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from backend.app.assurance.canonical_json import canonicalize
from backend.app.assurance.contracts import Protocol, RedTeamGateResult
from backend.app.assurance.errors import AssuranceGateError
from backend.app.assurance.grading import preflight_gate, run_red_team_gate
from backend.app.assurance.ledger import (
    AuditLedger,
    AuditRecord,
    Ed25519CheckpointSigner,
    Ed25519CheckpointVerifier,
    InMemoryLedgerStore,
    LedgerAction,
    LedgerVerificationResult,
    ResourceType,
    StoredAnchor,
    format_timestamp,
)
from backend.app.ml import (
    MODEL_TYPES,
    DualProtocolConfig,
    DualProtocolRun,
    ModelType,
    ShapExplanation,
    explain_champion,
    run_dual_protocol,
)
from backend.app.petrophysics.loader import LoadedWell, load_las
from backend.app.reports.certificate import render_certificate_pdf
from backend.app.tools import goldwyer_artifacts as art
from backend.app.tools.goldwyer_staging import (
    PACK_DIR,
    REPO_ROOT,
    StagedWell,
    stage_pack,
)

logger = logging.getLogger("pvqa.goldwyer")

RAW_LABEL: Final = "goldwyer_raw_preflight"
QC_LABEL: Final = "goldwyer_qc_remediated"
TENANT: Final = "goldwyer-benchmark"
ACTOR: Final = "goldwyer-benchmark-runner"
PREDICTORS: Final[tuple[str, ...]] = ("GR", "RHOB", "NPHI", "DT", "LOG10_RES")
NAMESPACE: Final = uuid.UUID("6f1c9a52-4d0e-5b7a-9c1e-7a1f0d2b9e19")
DEFAULT_OUT_DIR: Final = REPO_ROOT / "papers" / "artifacts"
QC_RULES: Final[tuple[str, ...]] = (
    "rows with DEPTH <= 0 m dropped (both runs)",
    "Looma_1 GR resolved to source curve GR; CGR, SGR and secondary DEPT not staged",
    ("Rock-Eval TOC depth-matched (midpoint, nearest log row within 0.5 m, GR plus one "
     "other predictor finite)"),
    "predictor/target values outside SPEC 2.2 bounds NaN-masked (QC run only)",
    "rows with CALI/BS >= 1.5 (SPEC 2.5 severe) dropped (QC run only)",
)


def experiment_uuid(label: str) -> uuid.UUID:
    return uuid.uuid5(NAMESPACE, f"experiment:{label}")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --------------------------------------------------------------------- ledger plumbing


class DeterministicAnchorStore:
    """Write-once in-memory WORM anchor store with content-derived version ids."""

    def __init__(self) -> None:
        self._objects: dict[str, list[StoredAnchor]] = {}

    def put(self, key: str, body: bytes, *, signing_key_id: str) -> str:
        versions = self._objects.setdefault(key, [])
        version_id = sha256_bytes(f"{key}|{len(versions)}|".encode() + body)[:32]
        versions.append(StoredAnchor(key, version_id, bytes(body), signing_key_id))
        return version_id

    def get(self, key: str, version_id: str) -> bytes | None:
        return next((o.body for o in self._objects.get(key, []) if o.version_id == version_id),
                    None)

    def latest(self, prefix: str) -> StoredAnchor | None:
        keys = [k for k, v in self._objects.items() if k.startswith(prefix) and v]
        return self._objects[max(keys)][-1] if keys else None


class TickClock:
    """``as_of`` + one microsecond per call: strictly increasing, reproducible."""

    def __init__(self, as_of: datetime) -> None:
        self._as_of = as_of
        self._ticks = 0

    def __call__(self) -> datetime:
        self._ticks += 1
        return self._as_of + timedelta(microseconds=self._ticks)


class BenchmarkLedger:
    def __init__(self, as_of: datetime, key: Ed25519PrivateKey, key_id: str) -> None:
        self.store = InMemoryLedgerStore()
        self.store.bootstrap_partition(TENANT)
        self.ledger = AuditLedger(self.store, DeterministicAnchorStore(), clock=TickClock(as_of))
        self.signer = Ed25519CheckpointSigner(key, key_id)
        self.verifier = Ed25519CheckpointVerifier({key_id: key.public_key()})
        self.key_id = key_id

    def append(self, label: str, event: str, action: LedgerAction,
               resource_type: ResourceType, resource_id: uuid.UUID,
               payload: dict[str, Any]) -> AuditRecord:
        record = self.ledger.append(
            tenant_id=TENANT, event_id=uuid.uuid5(NAMESPACE, f"{label}:{event}"),
            actor_id=ACTOR, action=action, resource_type=resource_type,
            resource_id=resource_id, payload={"run_label": label, **payload},
        )
        logger.info("ledger #%d %s %s record_hash=%s", record.sequence, action, label,
                    record.record_hash[:16])
        return record

    def checkpoint_and_verify(self, event: str) -> LedgerVerificationResult:
        self.ledger.checkpoint(TENANT, self.signer, self.verifier, actor_id=ACTOR,
                               event_id=uuid.uuid5(NAMESPACE, f"checkpoint:{event}"))
        result = self.ledger.verify(TENANT, self.verifier)
        anchor = result.latest_checkpoint
        if not (result.certified and anchor is not None and anchor.signature_valid):
            raise RuntimeError(f"audit chain verification failed: {result.break_reason}")
        logger.info("ledger verified: %d entries, anchored at #%d", result.verified_entries,
                    anchor.sequence)
        return result

    def records(self) -> list[AuditRecord]:
        return self.store.read(TENANT)


# --------------------------------------------------------------------- configuration


@dataclass(frozen=True)
class BenchmarkConfig:
    as_of: datetime
    out_dir: Path = DEFAULT_OUT_DIR
    pack_dir: Path = PACK_DIR
    random_seed: int = 42
    model_types: tuple[ModelType, ...] = tuple(MODEL_TYPES)
    hyperparameters: dict[ModelType, dict[str, Any]] = field(default_factory=dict)
    signing_key: Ed25519PrivateKey | None = None


@dataclass
class RawOutcome:
    staged: list[StagedWell]
    wells: list[LoadedWell]
    gates: dict[Protocol, RedTeamGateResult]
    blocked_code: str | None


@dataclass
class QcOutcome:
    staged: list[StagedWell]
    wells: list[LoadedWell]
    run: DualProtocolRun
    explanation: ShapExplanation
    metrics: dict[str, Any]
    staging_manifest: dict[str, Any]


@dataclass
class BenchmarkResult:
    raw: RawOutcome
    qc: QcOutcome
    verification: LedgerVerificationResult
    certificate: dict[str, Any]
    artifacts: dict[str, str]


# --------------------------------------------------------------------- runs


def _ingest(ledger: BenchmarkLedger, label: str, staged: Sequence[StagedWell]
            ) -> list[LoadedWell]:
    wells: list[LoadedWell] = []
    for stage in staged:
        well = load_las(stage.las_bytes)
        logger.info("%s: loaded %s (%d rows, key %s, staged sha256 %s)", label, stage.name,
                    well.validation.row_count, well.physical_well_key,
                    stage.staged_sha256[:16])
        ledger.append(
            label, f"ingest:{stage.name}", "curves.ingest", "well_curves",
            uuid.uuid5(NAMESPACE, f"{label}:well:{stage.name}"),
            {**stage.manifest_entry(), "well_id": well.well_id,
             "physical_well_key": well.physical_well_key,
             "curve_version": well.curve_version, "row_count": well.validation.row_count,
             "is_valid": well.validation.is_valid,
             "out_of_bounds_counts": dict(well.validation.out_of_bounds_counts)},
        )
        wells.append(well)
    return wells


def run_raw_preflight(cfg: BenchmarkConfig, ledger: BenchmarkLedger) -> RawOutcome:
    label, experiment_id = RAW_LABEL, experiment_uuid(RAW_LABEL)
    staged = stage_pack("raw", cfg.pack_dir)
    wells = _ingest(ledger, label, staged)
    ledger.append(label, "create", "experiment.create", "experiment", experiment_id,
                  {"experiment_id": str(experiment_id), "predictor_columns": list(PREDICTORS),
                   "wells": [w.well_id for w in wells], "holdout_well_id": None})
    gates: dict[Protocol, RedTeamGateResult] = {
        protocol: run_red_team_gate(
            experiment_id=experiment_id, protocol=protocol, development_wells=wells,
            predictor_columns=list(PREDICTORS), stage="preflight", evaluated_at=cfg.as_of,
        )
        for protocol in ("A", "B")
    }
    blocked: str | None = None
    try:
        preflight_gate(experiment_id=experiment_id, protocol="B", development_wells=wells,
                       holdout_well=None, predictor_columns=list(PREDICTORS),
                       evaluated_at=cfg.as_of)
    except AssuranceGateError as exc:
        blocked = exc.code
    gate_digest = sha256_bytes(canonicalize(
        {p: g.model_dump(mode="json") for p, g in gates.items()}))
    if blocked is not None:
        logger.warning("%s: preflight blocked with %s (Data Grade %s)", label, blocked,
                       gates["B"].data_grade)
        ledger.append(label, "fail", "experiment.fail", "experiment", experiment_id,
                      {"experiment_id": str(experiment_id), "error_code": blocked,
                       "data_grade": gates["B"].data_grade,
                       "blocking_codes": list(gates["B"].blocking_codes),
                       "gate_report_sha256": gate_digest})
    else:  # pragma: no cover - the committed pack is Grade D
        logger.warning("%s: raw pack unexpectedly passed preflight (Grade %s)", label,
                       gates["B"].data_grade)
    return RawOutcome(staged, wells, gates, blocked)


def staging_manifest(raw: Sequence[StagedWell], qc: Sequence[StagedWell]) -> dict[str, Any]:
    return {
        "pack": "field_packs/goldwyer_benchmark",
        "rules": list(QC_RULES),
        RAW_LABEL: [s.manifest_entry() for s in raw],
        QC_LABEL: [s.manifest_entry() for s in qc],
    }


def run_qc_remediated(cfg: BenchmarkConfig, ledger: BenchmarkLedger,
                      raw: RawOutcome) -> QcOutcome:
    label, experiment_id = QC_LABEL, experiment_uuid(QC_LABEL)
    staged = stage_pack("qc", cfg.pack_dir)
    manifest = staging_manifest(raw.staged, staged)
    wells = _ingest(ledger, label, staged)
    ledger.append(label, "create", "experiment.create", "experiment", experiment_id,
                  {"experiment_id": str(experiment_id), "predictor_columns": list(PREDICTORS),
                   "wells": [w.well_id for w in wells], "holdout_well_id": None,
                   "staging_manifest_sha256": sha256_bytes(canonicalize(manifest))})
    ledger.append(label, "start", "experiment.start", "experiment", experiment_id,
                  {"experiment_id": str(experiment_id),
                   "model_types": list(cfg.model_types), "random_seed": cfg.random_seed})
    run = run_dual_protocol(wells, None, config=DualProtocolConfig(
        experiment_id=experiment_id, random_seed=cfg.random_seed,
        predictor_columns=list(PREDICTORS), model_types=list(cfg.model_types),
        hyperparameters=cfg.hyperparameters, evaluated_at=cfg.as_of,
    ))
    champion = run.report.champion.model_type
    logger.info("%s: champion %s (Protocol B pooled RMSE %.4f)", label, champion,
                run.report.champion.ranking[0].protocol_b_pooled_oof_rmse)
    explanation = explain_champion(run)
    result_b = run.runs[(champion, "B")].result
    metrics = art.build_metrics_json(str(experiment_id), cfg.as_of, result_b, explanation)
    unexpected = art.unexpected_violations(metrics, art.load_spec_metrics_schema())
    if unexpected:
        raise art.ArtifactError(f"metrics.json violates SPEC 5.6: {unexpected}")
    ledger.append(label, "complete", "experiment.complete", "experiment", experiment_id, {
        "experiment_id": str(experiment_id), "champion": champion,
        "data_grade": run.report.assurance["B"].data_grade,
        "metrics_sha256": sha256_bytes(canonicalize(metrics)),
        "report_sha256": run.report.canonical_sha256(),
        "staging_manifest_sha256": sha256_bytes(canonicalize(manifest)),
    })
    return QcOutcome(staged, wells, run, explanation, metrics, manifest)


def build_certificate(cfg: BenchmarkConfig, ledger: BenchmarkLedger, qc: QcOutcome,
                      verification: LedgerVerificationResult,
                      key: Ed25519PrivateKey) -> dict[str, Any]:
    """Ed25519-signed certificate body mirroring ``services.exports.export_certificate``."""
    report = qc.run.report
    champion = report.champion.model_type
    result = qc.run.runs[(champion, "B")].result
    anchor = verification.latest_checkpoint
    if anchor is None:  # pragma: no cover - checkpoint_and_verify guarantees an anchor
        raise RuntimeError("no verified checkpoint")
    manifest_sha = sha256_bytes(canonicalize(qc.staging_manifest))
    body: dict[str, Any] = {
        "experiment_id": str(experiment_uuid(QC_LABEL)),
        "experiment_name": QC_LABEL,
        "issued_at": format_timestamp(cfg.as_of),
        "protocol": "B",
        "model_type": champion,
        "random_seed": result.random_seed,
        "evaluation_label": result.evaluation_label,
        "data_grade": report.assurance["B"].data_grade,
        "predictor_columns": list(result.predictor_columns),
        "hyperparameters": dict(result.hyperparameters),
        "input_manifest_sha256": manifest_sha,
        "metrics": result.metrics.model_dump(mode="json"),
        "input_staging": {
            "run_label": QC_LABEL,
            "staging_manifest_sha256": manifest_sha,
            "rules": list(QC_RULES),
            "wells": [{"well": s.name, "staged_sha256": s.staged_sha256,
                       **s.counts.to_json()} for s in qc.staged],
        },
        "audit_chain_valid": verification.valid,
        "audit_chain_length": verification.verified_entries,
        "anchored_checkpoint": {"sequence": anchor.sequence, "record_hash": anchor.record_hash,
                                "anchor_version_id": anchor.anchor_version_id},
        "signature_algorithm": "Ed25519",
        "signing_key_id": ledger.key_id,
    }
    signature = key.sign(canonicalize(body))
    return {**body, "signature": base64.b64encode(signature).decode("ascii")}


# --------------------------------------------------------------------- artifacts


def _write(out_dir: Path, name: str, data: bytes | str, written: dict[str, str]) -> Path:
    path = out_dir / name
    payload = data.encode("utf-8") if isinstance(data, str) else data
    path.write_bytes(payload)
    written[name] = sha256_bytes(payload)
    logger.info("wrote %s (%d bytes)", path, len(payload))
    return path


def _record_figure(path: Path, written: dict[str, str]) -> None:
    written[path.name] = sha256_bytes(path.read_bytes())
    logger.info("wrote %s", path)


def export_artifacts(cfg: BenchmarkConfig, raw: RawOutcome, qc: QcOutcome,
                     ledger: BenchmarkLedger, verification: LedgerVerificationResult,
                     certificate: dict[str, Any], key: Ed25519PrivateKey) -> dict[str, str]:
    out = cfg.out_dir
    out.mkdir(parents=True, exist_ok=True)
    written: dict[str, str] = {}
    report = qc.run.report
    champion = report.champion.model_type
    result_b = qc.run.runs[(champion, "B")].result

    _write(out, "metrics.json", art.dumps_finite(qc.metrics), written)
    _write(out, "staging_manifest.json", art.dumps_finite(qc.staging_manifest), written)
    _write(out, "raw_preflight_gate.json", art.dumps_finite(
        {"run_label": RAW_LABEL, "experiment_id": str(experiment_uuid(RAW_LABEL)),
         "blocked_code": raw.blocked_code,
         "gates": {p: g.model_dump(mode="json") for p, g in raw.gates.items()}}), written)
    _write(out, "dual_protocol_report.json", art.dumps_finite(
        {"run_label": QC_LABEL, **report.to_payload()}), written)
    _write(out, "certificate.json", art.dumps_finite(certificate), written)
    _write(out, "certificate.pdf", render_certificate_pdf(certificate), written)
    _write(out, "certificate_signing_key.pub.pem", key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo), written)

    tables = {
        "table_goldwyer_staging.tex": art.staging_table(raw.staged, qc.staged),
        "table_goldwyer_raw_preflight.tex": art.raw_preflight_table(raw.gates["B"], "B",
                                                                    raw.wells),
        "table_goldwyer_dual_protocol.tex": art.dual_protocol_table(report),
        "table_goldwyer_per_well.tex": art.per_well_table(result_b),
        "table_goldwyer_shap.tex": art.shap_table(qc.explanation),
    }
    for name, text in tables.items():
        _write(out, name, text, written)

    figures: list[Path] = [
        art.raw_preflight_figure(raw.wells, raw.staged, PREDICTORS,
                                 out / "fig_goldwyer_raw_preflight_qc.png"),
        art.shap_global_figure(qc.explanation, out / "fig_goldwyer_shap_global.png"),
        art.shap_per_well_figure(qc.explanation, out / "fig_goldwyer_shap_per_well.png"),
    ]
    for well, stage in zip(qc.wells, qc.staged, strict=True):
        figures.append(art.depth_profile_figure(
            well, result_b, stage, PREDICTORS,
            out / f"fig_goldwyer_depth_profile_{stage.name}.png"))
    for path in figures:
        _record_figure(path, written)

    _write(out, "audit_ledger.json", art.dumps_finite({
        "tenant_id": TENANT, "record_version": "pvqa-ledger-v1",
        "records": [r.model_dump(mode="json") for r in ledger.records()],
        "verification": verification.model_dump(mode="json"),
    }), written)
    summary = {
        "task": "T-19",
        "as_of": format_timestamp(cfg.as_of),
        "runs": {
            RAW_LABEL: {
                "experiment_id": str(experiment_uuid(RAW_LABEL)),
                "data_grade": raw.gates["B"].data_grade,
                "blocked_code": raw.blocked_code,
                "blocking_codes": list(raw.gates["B"].blocking_codes),
            },
            QC_LABEL: {
                "experiment_id": str(experiment_uuid(QC_LABEL)),
                "data_grade": report.assurance["B"].data_grade,
                "champion": champion,
                "ranking": [r.model_dump(mode="json") for r in report.champion.ranking],
                "holdout_well_id": None,
            },
        },
        "ledger": {"entries": verification.verified_entries, "valid": verification.valid,
                   "verification_scope": verification.verification_scope,
                   "signing_key_id": ledger.key_id},
        "spec_deviations": [{
            "path": "metrics.json conformal.mapie_version",
            "spec": "SPEC 5.6 const 0.8.6",
            "exported": qc.metrics["conformal"]["mapie_version"],
            "reason": "approved runtime is MAPIE 1.6.0 (backend/app/ml/conformal.py); "
                      "SPEC amendment pending",
        }],
        "artifacts_sha256": dict(sorted(written.items())),
    }
    _write(out, "benchmark_summary.json", art.dumps_finite(summary), written)
    return written


# --------------------------------------------------------------------- orchestration


def key_id_for(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(serialization.Encoding.Raw,
                                        serialization.PublicFormat.Raw)
    return f"goldwyer-benchmark-{sha256_bytes(raw)[:16]}"


def run_benchmark(cfg: BenchmarkConfig) -> BenchmarkResult:
    key = cfg.signing_key or Ed25519PrivateKey.generate()
    ledger = BenchmarkLedger(cfg.as_of, key, key_id_for(key))
    logger.info("T-19 Goldwyer benchmark as of %s (seed %d, models %s)",
                format_timestamp(cfg.as_of), cfg.random_seed, ",".join(cfg.model_types))
    raw = run_raw_preflight(cfg, ledger)
    qc = run_qc_remediated(cfg, ledger, raw)
    verification = ledger.checkpoint_and_verify("certification")
    certificate = build_certificate(cfg, ledger, qc, verification, key)
    pdf = render_certificate_pdf(certificate)
    ledger.append(QC_LABEL, "certificate", "export.certificate", "experiment",
                  experiment_uuid(QC_LABEL),
                  {"experiment_id": str(experiment_uuid(QC_LABEL)), "format": "pdf",
                   "data_grade": certificate["data_grade"],
                   "anchored_sequence": certificate["anchored_checkpoint"]["sequence"],
                   "certificate_json_sha256": sha256_bytes(canonicalize(certificate)),
                   "certificate_pdf_sha256": sha256_bytes(pdf),
                   "signing_key_id": ledger.key_id})
    final = ledger.checkpoint_and_verify("final")
    artifacts = export_artifacts(cfg, raw, qc, ledger, final, certificate, key)
    return BenchmarkResult(raw, qc, final, certificate, artifacts)


def _parse_as_of(text: str | None) -> datetime:
    if text is None:
        return datetime.now(UTC)
    value = datetime.fromisoformat(text)  # Python >= 3.11 accepts a trailing "Z"
    if value.tzinfo is None:
        raise argparse.ArgumentTypeError("--as-of must include a timezone")
    return value.astimezone(UTC)


def _load_key(path: str | None) -> Ed25519PrivateKey | None:
    if path is None:
        return None
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise argparse.ArgumentTypeError("--signing-key must be an Ed25519 PEM private key")
    return key


def parse_args(argv: Sequence[str] | None = None) -> BenchmarkConfig:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--as-of", help="ISO-8601 UTC timestamp for all records (default now)")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--pack-dir", type=Path, default=PACK_DIR)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--models", default=",".join(MODEL_TYPES),
                        help="comma-separated model families (default: all four)")
    parser.add_argument("--n-estimators", type=int, default=None,
                        help="override n_estimators for every family (smoke runs only)")
    parser.add_argument("--signing-key", help="Ed25519 PEM private key (default: ephemeral)")
    args = parser.parse_args(argv)
    models = tuple(m.strip() for m in args.models.split(",") if m.strip())
    unknown = [m for m in models if m not in MODEL_TYPES]
    if unknown:
        parser.error(f"unknown model families: {unknown}")
    overrides: dict[ModelType, dict[str, Any]] = (
        {m: {"n_estimators": args.n_estimators} for m in models}  # type: ignore[misc]
        if args.n_estimators is not None else {}
    )
    return BenchmarkConfig(
        as_of=_parse_as_of(args.as_of), out_dir=args.out_dir, pack_dir=args.pack_dir,
        random_seed=args.seed, model_types=models,  # type: ignore[arg-type]
        hyperparameters=overrides, signing_key=_load_key(args.signing_key),
    )


def main(argv: Sequence[str] | None = None,
         runner: Callable[[BenchmarkConfig], BenchmarkResult] = run_benchmark) -> int:
    logging.basicConfig(level=logging.INFO, stream=sys.stderr,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    cfg = parse_args(argv)
    result = runner(cfg)
    logger.info("done: %d artifacts in %s; ledger %d entries valid=%s", len(result.artifacts),
                cfg.out_dir, result.verification.verified_entries, result.verification.valid)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
