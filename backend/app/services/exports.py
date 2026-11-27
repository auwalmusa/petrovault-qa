"""Script-bundle and assurance-certificate exports (SPEC 3.4.4, 5.7).

``export/script`` serves the signed prediction-parity bundle produced (and gated) by
the worker: every file is read version-pinned and SHA-256-verified, the bundle's
Ed25519 manifest signature and file hashes are re-verified, and ``export.script`` is
appended to the ledger.

``export/certificate`` enforces the issuance preconditions: experiment ``completed``;
the evaluation-stage Red-Team result passes the certification gate (Grade D ->
``422 DATA_GRADE_BLOCKED``); the audit chain verifies; a signed WORM checkpoint covers
the ``experiment.complete`` record (written first if absent); and the experiment row
is bound to that *verified* record - its ``metrics_json`` digest, data grade, report
digest and input-manifest digest (itself recomputed from the frozen manifest) must
equal the audited payload, so a row edited after completion fails closed with
``409 CONFLICT``. The certificate document
is Ed25519-signed over its RFC 8785 canonical JSON, rendered to PDF, stored in
``petrovault-certs`` and audited as ``export.certificate``.
"""

from __future__ import annotations

import base64
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Literal

from sqlalchemy import select

from backend.app.assurance.canonical_json import canonicalize
from backend.app.assurance.contracts import RedTeamGateResult
from backend.app.assurance.grading import certification_gate
from backend.app.assurance.ledger import (
    AuditRecord,
    compute_payload_hash,
    format_timestamp,
)
from backend.app.codegen import BUNDLE_FILES, verify_bundle
from backend.app.db.models import AuditLedgerRow, Experiment, ExperimentInputManifest
from backend.app.db.session import tenant_transaction
from backend.app.reports.certificate import render_certificate_pdf
from backend.app.runtime import Runtime
from backend.app.services import ledger
from backend.app.services.context import Principal
from backend.app.services.errors import DOMAIN_ERRORS, ServiceError, from_domain
from backend.app.services.experiments import (
    artifacts,
    manifest_digest,
    metrics_digest,
    read_artifact,
    require_experiment,
)
from backend.app.storage.broker import StoredObject
from backend.app.storage.keys import CERTS_BUCKET, certificate_key
from backend.app.storage.object_store import StorageError

SIGNATURE_ALGORITHM: Final = "Ed25519"


def _require_completed(experiment: Experiment) -> None:
    if experiment.status != "completed" or experiment.metrics_json is None:
        raise ServiceError("CONFLICT", "Experiment has not completed",
                           [{"field": "status", "issue": experiment.status}])


# --------------------------------------------------------------------- script bundle


@dataclass(frozen=True)
class ScriptExport:
    experiment_id: uuid.UUID
    files: dict[str, str]
    verification: dict[str, Any]


def export_script(runtime: Runtime, principal: Principal, experiment_id: uuid.UUID,
                  *, include_real_rows: bool) -> ScriptExport:
    tenant = principal.tenant_id
    if include_real_rows and "export:real_data" not in principal.permissions:
        raise ServiceError("FORBIDDEN", "Insufficient permission for this operation",
                           [{"field": "include_real_rows", "issue": "requires export:real_data"}])
    with tenant_transaction(runtime.session_factory, tenant) as session:
        experiment = require_experiment(session, tenant, experiment_id)
        _require_completed(experiment)
        rows = artifacts(session, tenant, experiment_id)
    bundle_rows = {name: rows.get(f"export:{name}") for name in BUNDLE_FILES}
    if include_real_rows or any(row is None for row in bundle_rows.values()):
        raise ServiceError(
            "CONFLICT", "Export bundle not available",
            [{"field": "export", "issue": "real-row fixtures are not exported"
              if include_real_rows else "no parity-gated bundle for this experiment"}],
        )
    files = {name: read_artifact(runtime, row) for name, row in bundle_rows.items()
             if row is not None}
    with tempfile.TemporaryDirectory(prefix="pvqa-verify-") as tmp:
        for name, data in files.items():
            (Path(tmp) / name).write_bytes(data)
        try:
            manifest, manifest_sha, _ = verify_bundle(Path(tmp),
                                                      runtime.keyring.export_verifier)
        except DOMAIN_ERRORS as exc:
            raise from_domain(exc) from None
    export_summary = (experiment.metrics_json or {}).get("export") or {}
    verification = {
        "fixture_kind": manifest.fixture_kind,
        "parity_gate_passed": bool(export_summary.get("parity_gate_passed")),
        "row_count": manifest.row_count,
        "coverage_hit_count": manifest.coverage_hit_count,
        "tolerance": manifest.tolerance.model_dump(mode="json"),
        "bundle_manifest_sha256": manifest_sha,
        "signing_key_id": manifest.signing_key_id,
    }
    with tenant_transaction(runtime.session_factory, tenant) as session:
        ledger.append(
            runtime, session, tenant_id=tenant, actor_id=principal.actor_id,
            action="export.script", resource_type="experiment", resource_id=experiment_id,
            payload={"experiment_id": str(experiment_id), **verification,
                     "files": dict(manifest.files)},
        )
    return ScriptExport(
        experiment_id=experiment_id,
        files={name: base64.b64encode(data).decode("ascii") for name, data in files.items()},
        verification=verification,
    )


# --------------------------------------------------------------------- certificate


@dataclass(frozen=True)
class CertificateExport:
    certificate: dict[str, Any]
    pdf: bytes


def _complete_record(runtime: Runtime, tenant: str,
                     experiment_id: uuid.UUID) -> AuditRecord:
    with tenant_transaction(runtime.session_factory, tenant) as session:
        row = session.execute(
            select(AuditLedgerRow).where(
                AuditLedgerRow.tenant_id == tenant,
                AuditLedgerRow.resource_id == experiment_id,
                AuditLedgerRow.action == "experiment.complete",
            )
        ).scalar_one_or_none()
        if row is None:  # pragma: no cover - committed with the completed transition
            raise ServiceError("CONFLICT", "Experiment completion is not audited")
        return AuditRecord(
            tenant_id=row.tenant_id, sequence=row.sequence, event_id=row.event_id,
            actor_id=row.actor_id, action=row.action,  # type: ignore[arg-type]
            resource_type=row.resource_type,  # type: ignore[arg-type]
            resource_id=row.resource_id, payload_json=dict(row.payload_json),
            payload_hash=row.payload_hash, prev_hash=row.prev_hash,
            record_hash=row.record_hash, created_at=row.created_at,
        )


def _binding_failure(issue: str) -> ServiceError:
    return ServiceError("CONFLICT", "Experiment does not match its audited completion",
                        [{"field": "experiment", "issue": issue}])


def _check_binding(record: AuditRecord, experiment: Experiment,
                   manifest: ExperimentInputManifest | None, metrics: dict[str, Any],
                   gate: RedTeamGateResult) -> None:
    """Fail closed unless the row matches the verified ``experiment.complete`` payload."""
    if (compute_payload_hash(record.payload_json) != record.payload_hash
            or record.expected_record_hash() != record.record_hash):
        raise _binding_failure("completion record does not verify")
    payload = record.payload_json
    if manifest is None:
        raise _binding_failure("input manifest missing")
    try:
        manifest_sha = manifest_digest(manifest)
        row_metrics_sha = metrics_digest(metrics)
    except Exception:  # noqa: BLE001 -  # non-canonical stored JSON is itself drift
        raise _binding_failure("stored content is not canonical") from None
    checks = (
        ("experiment_id", payload.get("experiment_id") == str(experiment.id)),
        ("metrics", payload.get("metrics_sha256") == row_metrics_sha),
        ("report_sha256", payload.get("report_sha256") == metrics.get("report_sha256")),
        ("data_grade", payload.get("data_grade") == gate.data_grade),
        ("input_manifest_sha256",
         payload.get("input_manifest_sha256") == manifest.manifest_sha256 == manifest_sha),
    )
    for name, ok in checks:
        if not ok:
            raise _binding_failure(f"{name} differs from the audited completion")


def export_certificate(runtime: Runtime, principal: Principal,
                       experiment_id: uuid.UUID,
                       fmt: Literal["pdf", "json"]) -> CertificateExport:
    tenant = principal.tenant_id
    with tenant_transaction(runtime.session_factory, tenant) as session:
        experiment = require_experiment(session, tenant, experiment_id)
        _require_completed(experiment)
        manifest = session.get(ExperimentInputManifest, experiment.input_manifest_fk)
    metrics: dict[str, Any] = dict(experiment.metrics_json or {})
    gate = RedTeamGateResult.model_validate(metrics["assurance"][experiment.protocol])
    try:
        certification_gate(gate)
    except DOMAIN_ERRORS as exc:
        raise from_domain(exc) from None

    complete_seq = _complete_record(runtime, tenant, experiment_id).sequence
    result = ledger.verify(runtime, tenant)
    anchor = result.latest_checkpoint
    if result.valid and (anchor is None or anchor.sequence < complete_seq):
        ledger.checkpoint(runtime, tenant, principal.actor_id)
        result = ledger.verify(runtime, tenant)
        anchor = result.latest_checkpoint
    if not result.valid or anchor is None or not anchor.signature_valid:
        raise ServiceError("CONFLICT", "Audit chain verification failed",
                           [{"field": "audit_ledger",
                             "issue": result.break_reason or "no verified checkpoint"}])
    if anchor.sequence < complete_seq:
        raise ServiceError("CONFLICT", "Audit chain verification failed",
                           [{"field": "audit_ledger", "issue": "completion not anchored"}])
    # Read back after verification and re-check the record's own hashes, then bind.
    record = _complete_record(runtime, tenant, experiment_id)
    if record.sequence != complete_seq:  # pragma: no cover - append-only ledger
        raise _binding_failure("completion record moved")
    _check_binding(record, experiment, manifest, metrics, gate)

    body: dict[str, Any] = {
        "experiment_id": str(experiment_id),
        "experiment_name": experiment.experiment_name,
        "issued_at": format_timestamp(runtime.clock()),
        "protocol": experiment.protocol,
        "model_type": experiment.model_type,
        "random_seed": experiment.random_seed,
        "evaluation_label": metrics["evaluation_label"],
        "data_grade": gate.data_grade,
        "predictor_columns": list(experiment.predictor_columns),
        "hyperparameters": metrics.get("hyperparameters", {}),
        "input_manifest_sha256": manifest.manifest_sha256 if manifest else None,
        "metrics": metrics["metrics"],
        "audit_chain_valid": result.valid,
        "audit_chain_length": result.verified_entries,
        "anchored_checkpoint": {"sequence": anchor.sequence,
                                "record_hash": anchor.record_hash,
                                "anchor_version_id": anchor.anchor_version_id},
        "signature_algorithm": SIGNATURE_ALGORITHM,
        "signing_key_id": runtime.keyring.export.key_id,
    }
    signature = runtime.keyring.export.sign(canonicalize(body))
    certificate = {**body, "signature": base64.b64encode(signature).decode("ascii")}
    pdf = render_certificate_pdf(certificate)
    try:
        with runtime.broker.unit_of_work() as uow:
            stored_json = uow.put(CERTS_BUCKET, certificate_key(tenant, experiment_id, "json"),
                                  canonicalize(certificate))
            stored_pdf = uow.put(CERTS_BUCKET, certificate_key(tenant, experiment_id, "pdf"),
                                 pdf)
            with tenant_transaction(runtime.session_factory, tenant,
                                    before_commit=uow.mark_commit_started) as session:
                ledger.append(
                    runtime, session, tenant_id=tenant, actor_id=principal.actor_id,
                    action="export.certificate", resource_type="experiment",
                    resource_id=experiment_id,
                    payload={"experiment_id": str(experiment_id), "format": fmt,
                             "data_grade": gate.data_grade,
                             "anchored_sequence": anchor.sequence,
                             "certificate_json": _ref(stored_json),
                             "certificate_pdf": _ref(stored_pdf),
                             "signing_key_id": runtime.keyring.export.key_id},
                )
    except StorageError:
        raise ServiceError("SERVICE_UNAVAILABLE", "Object storage unavailable",
                           [{"field": "minio", "issue": "unavailable"}]) from None
    return CertificateExport(certificate=certificate, pdf=pdf)


def _ref(stored: StoredObject) -> dict[str, Any]:
    return {"version_id": stored.version_id, "sha256": stored.sha256,
            "size_bytes": stored.size_bytes}
