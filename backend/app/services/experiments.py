"""Experiments: acceptance (SPEC 3.4.4), the async ML run (SPEC 3.5) and result reads.

**Acceptance** (single transaction, before 202): idempotency check -> resolve every
well's current curve version under the tenant context -> load the frozen inputs from
their SHA-256-verified Parquet objects -> preflight Red-Team gate for *both* protocols
(the Dual-Protocol run always executes A and B) -> freeze an
``experiment_input_manifests`` row (curve versions, object version ids, digests,
effective feature schema, split definition) -> ``experiments`` row + idempotency key +
``experiment.create`` audit record -> enqueue the opaque experiment id.

**Run** (worker): resolve tenant from the DB row -> lease + fencing token ->
``experiment.start`` -> verify the frozen manifest (recomputed ``manifest_sha256``,
linked ``experiment_input_curves`` rows, experiment row vs manifest, every object key
inside the active tenant's prefix; any mismatch fails the job closed) -> rebuild every
input well *only* from the manifest
(version-pinned, digest-verified Parquet) -> Dual-Protocol CV + MAPIE CV+ conformal
(``run_dual_protocol``, holdout reserved, folds certified) -> TreeSHAP of the requested
protocol's full-development estimator -> optional signed prediction-parity bundle +
subprocess parity gate -> attempt-specific artifacts -> one fenced publish transaction
(``completed`` + artifact rows + ``experiment.complete``) -> signed WORM checkpoint.
A superseded or cancelled attempt publishes nothing and its objects are discarded.
The lease is renewed between phases; losing it fences the attempt.
"""

from __future__ import annotations

import io
import json
import logging
import tempfile
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Final, Literal, cast

import joblib  # type: ignore[import-untyped]
import pandas as pd  # type: ignore[import-untyped]
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from backend.app.assurance.canonical_json import canonicalize
from backend.app.assurance.contracts import Protocol, RedTeamGateResult
from backend.app.assurance.grading import preflight_gate
from backend.app.codegen import BUNDLE_FILES, export_run_bundle, run_parity_gate
from backend.app.db.models import (
    Experiment,
    ExperimentArtifact,
    ExperimentInputCurve,
    ExperimentInputManifest,
    IdempotencyKey,
    WellCurves,
)
from backend.app.db.session import tenant_transaction
from backend.app.ml.conformal import fitted_pipelines
from backend.app.ml.contracts import (
    DualProtocolConfig,
    HyperparameterValue,
    ModelType,
    ProtocolResult,
    cv_strategy,
    evaluation_label,
)
from backend.app.ml.explain import ShapExplanation, explain_protocol_run
from backend.app.ml.models import resolve_hyperparameters
from backend.app.ml.pipeline import DualProtocolRun, run_dual_protocol
from backend.app.petrophysics.contracts import TARGET_COLUMN
from backend.app.petrophysics.loader import LoadedWell
from backend.app.runtime import Runtime
from backend.app.services import jobs, ledger
from backend.app.services.context import Principal
from backend.app.services.errors import (
    DOMAIN_ERRORS,
    RetryableError,
    ServiceError,
    from_domain,
    not_found,
)
from backend.app.services.wells import find_well, latest_curves
from backend.app.storage.broker import StoredObject, UnitOfWork, sha256_hex
from backend.app.storage.keys import (
    CURVES_BUCKET,
    EXPORTS_BUCKET,
    MODELS_BUCKET,
    SHAP_BUCKET,
    attempt_prefix,
    export_key,
)
from backend.app.storage.object_store import StorageError
from backend.app.storage.parquet import decode_well, frame_to_parquet, parquet_to_frame

logger = logging.getLogger(__name__)

OPERATION: Final = "experiment.create"
GROUP_KEY: Final = "physical_well_key"


class _Fenced(Exception):
    """A newer attempt or a cancellation won; this attempt must publish nothing."""


@dataclass(frozen=True)
class ExperimentSpec:
    experiment_name: str
    protocol: Protocol
    model_type: ModelType
    random_seed: int
    well_ids: list[str]
    predictor_columns: list[str]
    holdout_well_id: str | None = None
    hyperparameters: dict[str, HyperparameterValue] = field(default_factory=dict)
    conformal_alpha: float = 0.10

    def canonical(self) -> dict[str, Any]:
        return {
            "experiment_name": self.experiment_name, "protocol": self.protocol,
            "model_type": self.model_type, "random_seed": self.random_seed,
            "well_ids": list(self.well_ids), "holdout_well_id": self.holdout_well_id,
            "predictor_columns": list(self.predictor_columns),
            "hyperparameters": dict(self.hyperparameters),
            "conformal_alpha": self.conformal_alpha,
        }


@dataclass(frozen=True)
class FrozenInput:
    curves: WellCurves
    well_id: str
    well: LoadedWell


# --------------------------------------------------------------------- acceptance


def _unprocessable(details: list[dict[str, str]]) -> ServiceError:
    return ServiceError("UNPROCESSABLE_ENTITY", "Experiment inputs are not usable", details)


def _validate_spec(spec: ExperimentSpec) -> list[str]:
    """Request-level rules; returns the de-duplicated well id list."""
    wells = list(dict.fromkeys(spec.well_ids))
    if spec.holdout_well_id is not None and spec.holdout_well_id not in wells:
        raise ServiceError("VALIDATION_ERROR", "Request validation failed",
                           [{"field": "holdout_well_id", "issue": "must be one of well_ids"}])
    try:
        resolve_hyperparameters(spec.model_type, spec.hyperparameters)
    except DOMAIN_ERRORS as exc:
        raise from_domain(exc) from None
    return wells


def _load_frozen(runtime: Runtime, session: Session, tenant: str,
                 well_ids: list[str]) -> list[FrozenInput]:
    problems: list[dict[str, str]] = []
    selected: list[tuple[str, WellCurves]] = []
    for well_id in well_ids:
        well = find_well(session, tenant, well_id)
        curves = latest_curves(session, tenant, well.id) if well is not None else None
        if curves is None or not curves.has_measured_toc:
            problems.append({"field": "well_ids",
                             "issue": f"well '{well_id}' has no current curve version with "
                                      f"{TARGET_COLUMN}"})
            continue
        selected.append((well_id, curves))
    if problems:
        raise _unprocessable(problems)
    frozen = []
    for well_id, curves in selected:
        body = runtime.broker.read_verified(curves.minio_bucket, curves.minio_key,
                                            curves.minio_version_id, curves.sha256_hash)
        frozen.append(FrozenInput(curves, well_id, decode_well(body)))
    return frozen


def _preflight(experiment_id: uuid.UUID, spec: ExperimentSpec, dev: list[LoadedWell],
               holdout: LoadedWell | None, now: datetime) -> dict[str, RedTeamGateResult]:
    results: dict[str, RedTeamGateResult] = {}
    for protocol in ("B", "A") if spec.protocol == "B" else ("A", "B"):
        try:
            results[protocol] = preflight_gate(
                experiment_id=experiment_id, protocol=protocol,
                development_wells=dev, holdout_well=holdout,
                predictor_columns=spec.predictor_columns, evaluated_at=now,
            )
        except DOMAIN_ERRORS as exc:
            raise from_domain(exc) from None
    return results


MANIFEST_FIELDS: Final = ("curve_inputs_json", "feature_schema_json", "split_definition_json")


def manifest_digest(manifest: ExperimentInputManifest | dict[str, Any]) -> str:
    """SHA-256 over the canonical manifest content (the frozen, immutable inputs)."""
    if isinstance(manifest, dict):
        content = {k: manifest[k] for k in MANIFEST_FIELDS}
    else:
        content = {k: getattr(manifest, k) for k in MANIFEST_FIELDS}
    return sha256_hex(canonicalize(content))


def _manifest(spec: ExperimentSpec, frozen: list[FrozenInput],
              predictors: list[str], dev_ids: list[str]) -> dict[str, Any]:
    curve_inputs = [{
        "well_id": f.well_id, "physical_well_key": f.well.physical_well_key,
        "well_curves_id": str(f.curves.id), "curve_version": f.curves.curve_version,
        "minio_key": f.curves.minio_key, "minio_version_id": f.curves.minio_version_id,
        "sha256": f.curves.sha256_hash,
    } for f in frozen]
    feature_schema = {
        "predictor_columns": predictors, "target_column": TARGET_COLUMN,
        "derived_features": ["DELTA_LOG_R"] if {"LOG10_RES", "DT"} <= set(predictors) else [],
        "provenance": {f.well_id: dict(f.curves.curve_provenance_json) for f in frozen},
    }
    split = {
        "protocol": spec.protocol, "cv_strategy": cv_strategy(spec.protocol),
        "dual_protocol": True, "random_seed": spec.random_seed, "group_key": GROUP_KEY,
        "development_wells": dev_ids, "holdout_well_id": spec.holdout_well_id,
        "model_type": spec.model_type,
    }
    return {"curve_inputs_json": curve_inputs, "feature_schema_json": feature_schema,
            "split_definition_json": split}


def accept_experiment(runtime: Runtime, principal: Principal, spec: ExperimentSpec,
                      idempotency_key: str) -> tuple[Experiment, bool]:
    """Returns ``(experiment, replayed)``; enqueues newly accepted experiments."""
    tenant = principal.tenant_id
    well_ids = _validate_spec(spec)
    digest = sha256_hex(canonicalize({"method": "POST", "route": "/api/v1/experiments",
                                      "body": spec.canonical()}))
    experiment_id = uuid.uuid4()
    now = runtime.clock()
    try:
        with tenant_transaction(runtime.session_factory, tenant) as session:
            replay = _replay(session, principal, idempotency_key, digest)
            if replay is not None:
                return replay, True
            frozen = _load_frozen(runtime, session, tenant, well_ids)
            by_id = {f.well_id: f for f in frozen}
            dev_ids = [w for w in well_ids if w != spec.holdout_well_id]
            dev = [by_id[w].well for w in dev_ids]
            holdout = by_id[spec.holdout_well_id].well if spec.holdout_well_id else None
            gates = _preflight(experiment_id, spec, dev, holdout, now)
            predictors: list[str] = list(gates[spec.protocol].checks.leakage_firewall
                              .predictor_columns_used)
            content = _manifest(spec, frozen, predictors, dev_ids)
            manifest = ExperimentInputManifest(
                id=uuid.uuid4(), tenant_id=tenant, **content,
                manifest_sha256=manifest_digest(content), created_at=now,
            )
            session.add(manifest)
            session.flush()
            for f in frozen:
                session.add(ExperimentInputCurve(tenant_id=tenant, manifest_fk=manifest.id,
                                                 well_curves_fk=f.curves.id))
            experiment = Experiment(
                id=experiment_id, tenant_id=tenant, experiment_name=spec.experiment_name,
                protocol=spec.protocol, model_type=spec.model_type,
                random_seed=spec.random_seed, status="pending", well_ids_included=dev_ids,
                holdout_well_id=spec.holdout_well_id, predictor_columns=predictors,
                target_column=TARGET_COLUMN, hyperparameters_json=dict(spec.hyperparameters),
                conformal_alpha=0.10, input_manifest_fk=manifest.id, lease_token=0,
                attempt=0, created_at=now, created_by=principal.actor_id,
            )
            session.add(experiment)
            session.add(IdempotencyKey(
                tenant_id=tenant, principal_sub=principal.actor_id, operation=OPERATION,
                idempotency_key=idempotency_key, request_digest=digest,
                job_id=experiment_id, created_at=now,
            ))
            session.flush()
            ledger.append(
                runtime, session, tenant_id=tenant, actor_id=principal.actor_id,
                action="experiment.create", resource_type="experiment",
                resource_id=experiment_id,
                payload={"experiment_id": str(experiment_id),
                         "input_manifest_sha256": manifest.manifest_sha256,
                         "protocol": spec.protocol, "model_type": spec.model_type,
                         "random_seed": spec.random_seed, "predictor_columns": predictors,
                         "development_wells": dev_ids,
                         "holdout_well_id": spec.holdout_well_id,
                         "preflight_data_grade": {p: g.data_grade
                                                  for p, g in sorted(gates.items())}},
                event=ledger.event_id(experiment_id, "experiment.create"),
            )
    except IntegrityError:  # concurrent request with the same Idempotency-Key
        with tenant_transaction(runtime.session_factory, tenant) as session:
            replay = _replay(session, principal, idempotency_key, digest)
        if replay is None:  # pragma: no cover - other integrity failure
            raise
        return replay, True
    except (StorageError, OperationalError):
        raise ServiceError("SERVICE_UNAVAILABLE", "Dependency unavailable",
                           [{"field": "storage", "issue": "unavailable"}]) from None
    try:
        runtime.dispatcher.enqueue_experiment(experiment_id)
    except Exception:  # durable row; the recovery scan re-enqueues it
        logger.exception("experiment enqueue failed; left pending for recovery")
    return experiment, False


def _replay(session: Session, principal: Principal, key: str,
            digest: str) -> Experiment | None:
    existing = session.get(IdempotencyKey,
                           (principal.tenant_id, principal.actor_id, OPERATION, key))
    if existing is None:
        return None
    if existing.request_digest != digest:
        raise ServiceError("IDEMPOTENCY_CONFLICT",
                           "Idempotency-Key was reused with a different request",
                           [{"field": "Idempotency-Key", "issue": "request digest differs"}])
    return session.get(Experiment, existing.job_id)


# --------------------------------------------------------------------- reads


def require_experiment(session: Session, tenant: str, experiment_id: uuid.UUID) -> Experiment:
    experiment = session.execute(
        select(Experiment).where(Experiment.tenant_id == tenant,
                                 Experiment.id == experiment_id)
    ).scalar_one_or_none()
    if experiment is None:
        raise not_found()
    return experiment


def get_experiment(runtime: Runtime, principal: Principal,
                   experiment_id: uuid.UUID) -> tuple[Experiment, ExperimentInputManifest]:
    with tenant_transaction(runtime.session_factory, principal.tenant_id) as session:
        experiment = require_experiment(session, principal.tenant_id, experiment_id)
        manifest = session.get(ExperimentInputManifest, experiment.input_manifest_fk)
        if manifest is None:  # pragma: no cover - FK integrity
            raise not_found()
        return experiment, manifest


def artifacts(session: Session, tenant: str,
              experiment_id: uuid.UUID) -> dict[str, ExperimentArtifact]:
    rows = session.execute(
        select(ExperimentArtifact).where(ExperimentArtifact.tenant_id == tenant,
                                         ExperimentArtifact.experiment_fk == experiment_id)
    ).scalars()
    return {row.kind: row for row in rows}


def read_artifact(runtime: Runtime, row: ExperimentArtifact) -> bytes:
    try:
        return runtime.broker.read_verified(row.bucket, row.key, row.version_id, row.sha256)
    except StorageError:
        raise ServiceError("SERVICE_UNAVAILABLE", "Object storage unavailable",
                           [{"field": "minio", "issue": "unavailable"}]) from None


def _completed_artifact(runtime: Runtime, principal: Principal, experiment_id: uuid.UUID,
                        kind: str) -> tuple[Experiment, bytes]:
    with tenant_transaction(runtime.session_factory, principal.tenant_id) as session:
        experiment = require_experiment(session, principal.tenant_id, experiment_id)
        if experiment.status != "completed":
            raise ServiceError("CONFLICT", "Experiment has not completed",
                               [{"field": "status", "issue": experiment.status}])
        row = artifacts(session, principal.tenant_id, experiment_id).get(kind)
    if row is None:  # pragma: no cover - written with the completed transition
        raise not_found()
    return experiment, read_artifact(runtime, row)


def predictions(runtime: Runtime, principal: Principal, experiment_id: uuid.UUID,
                which: Literal["oof", "holdout"],
                well_id: str | None) -> tuple[Experiment, list[dict[str, Any]]]:
    experiment, body = _completed_artifact(runtime, principal, experiment_id, "predictions")
    frame = parquet_to_frame(body)
    frame = frame[frame["set"] == which]
    if well_id is not None:
        frame = frame[frame["well_id"] == well_id]
    columns = ["well_id", "depth_m", "measured_toc", "lower_90", "prediction", "upper_90",
               "residual"]
    rows = cast(list[dict[str, Any]], frame[columns].to_dict(orient="records"))
    return experiment, rows


def shap_summary(runtime: Runtime, principal: Principal,
                 experiment_id: uuid.UUID) -> dict[str, Any]:
    _, body = _completed_artifact(runtime, principal, experiment_id, "shap_summary")
    return cast(dict[str, Any], json.loads(body))


def shap_well(runtime: Runtime, principal: Principal, experiment_id: uuid.UUID,
              well_id: str) -> list[dict[str, Any]]:
    _, body = _completed_artifact(runtime, principal, experiment_id, "shap_values")
    frame = parquet_to_frame(body)
    frame = frame[frame["well_id"] == well_id]
    if frame.empty:
        raise not_found()
    return cast(list[dict[str, Any]],
                frame.drop(columns=["well_id"]).to_dict(orient="records"))


def cancel(runtime: Runtime, principal: Principal, experiment_id: uuid.UUID) -> Experiment:
    tenant = principal.tenant_id
    with tenant_transaction(runtime.session_factory, tenant) as session:
        experiment = require_experiment(session, tenant, experiment_id)
        if experiment.created_by != principal.actor_id and not principal.has_role("admin"):
            raise ServiceError("FORBIDDEN", "Insufficient permission for this operation")
        if not jobs.finish(session, Experiment, tenant_id=tenant, job_id=experiment_id,
                           status="cancelled", now=runtime.clock(), token=None):
            raise ServiceError("CONFLICT", "Experiment already in a terminal state",
                               [{"field": "status", "issue": experiment.status}])
        ledger.append(
            runtime, session, tenant_id=tenant, actor_id=principal.actor_id,
            action="experiment.cancel", resource_type="experiment",
            resource_id=experiment_id, payload={"experiment_id": str(experiment_id)},
            event=ledger.event_id(experiment_id, "experiment.cancel"),
        )
        session.refresh(experiment)
        return experiment


# --------------------------------------------------------------------- worker


@dataclass
class _Attempt:
    tenant: str
    experiment_id: uuid.UUID
    lease: jobs.Lease
    actor: str
    protocol: Protocol
    model_type: ModelType
    seed: int
    predictors: list[str]
    hyperparameters: dict[str, HyperparameterValue]
    holdout_well_id: str | None
    curve_inputs: list[dict[str, Any]]
    manifest_sha256: str = ""
    integrity_issue: str | None = None


def run_experiment_job(runtime: Runtime, job_id: uuid.UUID) -> str:
    """Execute one experiment attempt; returns the resulting status (or ``skipped``).

    Raises:
        RetryableError: transient storage/database failure (the task retries).
    """
    try:
        attempt = _start(runtime, job_id)
    except (StorageError, OperationalError) as exc:
        raise RetryableError("transient dependency failure") from exc
    if attempt is None:
        return "skipped"
    if attempt.integrity_issue is not None:
        logger.error("experiment input manifest failed verification: %s",
                     attempt.integrity_issue)
        return _fail(runtime, attempt, _integrity_error())
    try:
        wells = _load_inputs(runtime, attempt)
        _renew(runtime, attempt)
        run, explanation = _execute(runtime, attempt, wells)
        _renew(runtime, attempt)
        export = _export(runtime, attempt, run)
        _renew(runtime, attempt)
    except _Fenced:
        return "skipped"
    except (StorageError, OperationalError) as exc:
        return _transient(runtime, attempt, exc)
    except DOMAIN_ERRORS as exc:
        return _fail(runtime, attempt, from_domain(exc))
    except Exception:  # never leak internals; logged server-side only
        logger.exception("experiment run failed")
        return _fail(runtime, attempt, ServiceError("INTERNAL_ERROR", "Internal server error"))
    try:
        return _publish(runtime, attempt, run, explanation, export)
    except _Fenced:
        return "skipped"
    except (StorageError, OperationalError, IntegrityError) as exc:
        return _transient(runtime, attempt, exc)


def _integrity_error() -> ServiceError:
    return ServiceError("CONFLICT", "Experiment input manifest failed integrity verification",
                        [{"field": "input_manifest", "issue": "integrity check failed"}])


def _renew(runtime: Runtime, attempt: _Attempt) -> None:
    """Extend this attempt's lease between phases; a lost lease fences the attempt."""
    with tenant_transaction(runtime.session_factory, attempt.tenant) as session:
        if not jobs.renew_lease(session, Experiment, attempt.lease, now=runtime.clock(),
                                lease_seconds=runtime.settings.lease_seconds):
            raise _Fenced()


def _transient(runtime: Runtime, attempt: _Attempt, exc: Exception) -> str:
    """Release the lease for a retry, or fail terminally once attempts are exhausted.

    The raised :class:`RetryableError` carries this attempt's fencing token.
    """
    if attempt.lease.attempt >= runtime.settings.max_attempts:
        return _fail(runtime, attempt, ServiceError(
            "SERVICE_UNAVAILABLE", "Dependency unavailable after retries"))
    with tenant_transaction(runtime.session_factory, attempt.tenant) as session:
        jobs.release_lease(session, Experiment, attempt.lease)
    raise RetryableError("transient dependency failure",
                         lease_token=attempt.lease.token) from exc


def fail_exhausted(runtime: Runtime, job_id: uuid.UUID, lease_token: int | None) -> None:
    """Retries exhausted: terminal ``failed`` with a sanitized message (SPEC 3.5).

    Fenced strictly on ``lease_token`` - the token of the attempt whose retries ran out,
    never one re-read from the database - so it cannot fail a newer attempt. Without a
    token nothing is touched (the recovery scan owns the job).
    """
    if lease_token is None:
        return
    with runtime.session_factory() as session:
        tenant = jobs.resolve_tenant(session, Experiment, job_id)
    if tenant is None:
        return
    with tenant_transaction(runtime.session_factory, tenant) as session:
        experiment = session.get(Experiment, job_id)
        if experiment is None:
            return
        token, actor = lease_token, experiment.created_by
        if jobs.finish(session, Experiment, tenant_id=tenant, job_id=job_id, status="failed",
                       now=runtime.clock(), token=token, allow_pending=True,
                       values={"error_code": "SERVICE_UNAVAILABLE",
                               "error_message": "Dependency unavailable after retries"}):
            ledger.append(
                runtime, session, tenant_id=tenant, actor_id=actor,
                action="experiment.fail", resource_type="experiment", resource_id=job_id,
                payload={"experiment_id": str(job_id), "code": "SERVICE_UNAVAILABLE"},
                event=ledger.event_id(job_id, "experiment.fail", str(token)),
            )


def _start(runtime: Runtime, job_id: uuid.UUID) -> _Attempt | None:
    settings = runtime.settings
    with runtime.session_factory() as session:
        tenant = jobs.resolve_tenant(session, Experiment, job_id)
    if tenant is None:
        return None
    with tenant_transaction(runtime.session_factory, tenant) as session:
        lease = jobs.acquire_lease(
            session, Experiment, tenant_id=tenant, job_id=job_id,
            worker_id=settings.worker_id, now=runtime.clock(),
            lease_seconds=settings.lease_seconds, max_attempts=settings.max_attempts,
        )
        if lease is None:
            return None
        experiment = session.get(Experiment, job_id)
        manifest = (session.get(ExperimentInputManifest, experiment.input_manifest_fk)
                    if experiment is not None else None)
        if experiment is None or manifest is None:  # pragma: no cover - FK integrity
            return None
        session.refresh(experiment)
        issue = _verify_manifest(session, tenant, experiment, manifest)
        ledger.append(
            runtime, session, tenant_id=tenant, actor_id=experiment.created_by,
            action="experiment.start", resource_type="experiment", resource_id=job_id,
            payload={"experiment_id": str(job_id), "lease_token": lease.token,
                     "attempt": lease.attempt, "worker_id": settings.worker_id,
                     "input_manifest_sha256": manifest.manifest_sha256},
            event=ledger.event_id(job_id, "experiment.start", str(lease.token)),
        )
        split = manifest.split_definition_json
        return _Attempt(
            tenant=tenant, experiment_id=job_id, lease=lease, actor=experiment.created_by,
            protocol=cast(Protocol, experiment.protocol),
            model_type=cast(ModelType, experiment.model_type), seed=experiment.random_seed,
            predictors=list(manifest.feature_schema_json["predictor_columns"]),
            hyperparameters=dict(experiment.hyperparameters_json),
            holdout_well_id=cast(str | None, split.get("holdout_well_id")),
            curve_inputs=list(manifest.curve_inputs_json),
            manifest_sha256=manifest.manifest_sha256, integrity_issue=issue,
        )


def tenant_prefix(tenant: str) -> str:
    return f"{tenant}/"


def _verify_manifest(session: Session, tenant: str, experiment: Experiment,
                     manifest: ExperimentInputManifest) -> str | None:
    """Fail-closed integrity check of the frozen inputs; returns the first issue.

    * the stored ``manifest_sha256`` equals the digest recomputed from the content;
    * the experiment row agrees with the manifest (protocol, seed, model, holdout,
      predictors) - the row cannot drift from what was frozen and audited;
    * every manifest entry names a ``well_curves`` row of this tenant that is linked
      through ``experiment_input_curves`` and whose bucket/key/version/digest match;
    * every object key lies inside the active tenant's prefix.
    """
    if manifest.tenant_id != tenant:
        return "manifest tenant mismatch"
    try:
        recomputed = manifest_digest(manifest)
    except Exception:  # noqa: BLE001 -  # non-canonicalizable content is itself tampering
        return "manifest content is not canonical"
    if recomputed != manifest.manifest_sha256:
        return "manifest digest mismatch"
    split = manifest.split_definition_json
    expected = (experiment.protocol, experiment.random_seed, experiment.model_type,
                experiment.holdout_well_id, list(experiment.predictor_columns))
    frozen = (split.get("protocol"), split.get("random_seed"), split.get("model_type"),
              split.get("holdout_well_id"),
              list(manifest.feature_schema_json.get("predictor_columns", [])))
    if expected != frozen:
        return "experiment row drifted from manifest"
    linked = set(session.execute(
        select(ExperimentInputCurve.well_curves_fk).where(
            ExperimentInputCurve.tenant_id == tenant,
            ExperimentInputCurve.manifest_fk == manifest.id)
    ).scalars())
    entries = list(manifest.curve_inputs_json)
    try:
        referenced = {uuid.UUID(str(item["well_curves_id"])) for item in entries}
    except (KeyError, ValueError):
        return "manifest entry malformed"
    if not entries or referenced != linked or len(referenced) != len(entries):
        return "linked curve rows mismatch"
    prefix = tenant_prefix(tenant)
    for item in entries:
        key = str(item.get("minio_key", ""))
        if not key.startswith(prefix) or ".." in key.split("/"):
            return "object key outside tenant prefix"
        row = session.get(WellCurves, uuid.UUID(str(item["well_curves_id"])))
        if row is None or row.tenant_id != tenant or (
            row.minio_bucket, row.minio_key, row.minio_version_id, row.sha256_hash,
        ) != (CURVES_BUCKET, key, str(item.get("minio_version_id")),
              str(item.get("sha256"))):
            return "linked curve row mismatch"
    return None


def _load_inputs(runtime: Runtime, attempt: _Attempt) -> dict[str, LoadedWell]:
    """Rebuild every input only from the frozen manifest (version-pinned, verified).

    Defense in depth: every key is re-checked against the active tenant's prefix
    immediately before the read.
    """
    prefix = tenant_prefix(attempt.tenant)
    if any(not str(item["minio_key"]).startswith(prefix) for item in attempt.curve_inputs):
        raise _integrity_error()
    return {
        str(item["well_id"]): decode_well(runtime.broker.read_verified(
            CURVES_BUCKET, str(item["minio_key"]), str(item["minio_version_id"]),
            str(item["sha256"]),
        ))
        for item in attempt.curve_inputs
    }


def _execute(runtime: Runtime, attempt: _Attempt,
             wells: dict[str, LoadedWell]) -> tuple[DualProtocolRun, ShapExplanation]:
    dev = [w for well_id, w in wells.items() if well_id != attempt.holdout_well_id]
    holdout = wells.get(attempt.holdout_well_id) if attempt.holdout_well_id else None
    config = DualProtocolConfig(
        experiment_id=attempt.experiment_id, random_seed=attempt.seed,
        predictor_columns=attempt.predictors, model_types=[attempt.model_type],
        hyperparameters={attempt.model_type: attempt.hyperparameters},
        evaluated_at=runtime.clock(),
    )
    run = run_dual_protocol(dev, holdout, config=config)
    if run.development is None:  # pragma: no cover - always set by run_dual_protocol
        raise ServiceError("INTERNAL_ERROR", "Internal server error")
    explanation = explain_protocol_run(run.runs[(attempt.model_type, attempt.protocol)],
                                       run.development)
    return run, explanation


@dataclass(frozen=True)
class _ExportResult:
    files: dict[str, bytes]
    summary: dict[str, Any]


def _export(runtime: Runtime, attempt: _Attempt, run: DualProtocolRun) -> _ExportResult | None:
    """Signed SPEC 5.7 bundle + subprocess parity gate (needs the offline wheelhouse)."""
    wheelhouse = runtime.settings.wheelhouse_path
    if wheelhouse is None:
        return None
    with tempfile.TemporaryDirectory(prefix="pvqa-export-") as tmp:
        out_dir = Path(tmp) / "bundle"
        bundle = export_run_bundle(
            run, out_dir=out_dir, signer=runtime.keyring.export, wheelhouse=wheelhouse,
            created_at=runtime.clock(), model_type=attempt.model_type,
            protocol=attempt.protocol,
            input_dataset_sha256=[str(i["sha256"]) for i in attempt.curve_inputs],
        )
        gate = run_parity_gate(out_dir, verifier=runtime.keyring.export_verifier)
        summary: dict[str, Any] = {
            "parity_gate_passed": gate.parity_gate_passed,
            "failure": gate.failure,
            "bundle_manifest_sha256": bundle.manifest_sha256,
            "signing_key_id": bundle.manifest.signing_key_id,
            "fixture_kind": bundle.manifest.fixture_kind,
            "row_count": bundle.manifest.row_count,
            "coverage_hit_count": bundle.manifest.coverage_hit_count,
        }
        if not gate.parity_gate_passed:
            return _ExportResult({}, summary)
        bundle.authorize(gate)
        files = {name: (out_dir / name).read_bytes() for name in BUNDLE_FILES}
    return _ExportResult(files, summary)


def _fail(runtime: Runtime, attempt: _Attempt, error: ServiceError) -> str:
    with tenant_transaction(runtime.session_factory, attempt.tenant) as session:
        if not jobs.finish(session, Experiment, tenant_id=attempt.tenant,
                           job_id=attempt.experiment_id, status="failed", now=runtime.clock(),
                           token=attempt.lease.token,
                           values={"error_code": error.code, "error_message": error.message}):
            return "skipped"
        ledger.append(
            runtime, session, tenant_id=attempt.tenant, actor_id=attempt.actor,
            action="experiment.fail", resource_type="experiment",
            resource_id=attempt.experiment_id,
            payload={"experiment_id": str(attempt.experiment_id), "code": error.code,
                     "attempt": attempt.lease.attempt},
            event=ledger.event_id(attempt.experiment_id, "experiment.fail",
                                  str(attempt.lease.token)),
        )
    return "failed"


def _prediction_frame(result: ProtocolResult) -> pd.DataFrame:
    rows = [{"set": which, **row.model_dump()}
            for which, items in (("oof", result.oof_predictions),
                                 ("holdout", result.holdout_predictions))
            for row in items]
    return pd.DataFrame(rows, columns=["set", "well_id", "group_key", "depth_m",
                                       "measured_toc", "lower_90", "prediction", "upper_90",
                                       "residual"])


def _shap_frame(explanation: ShapExplanation) -> pd.DataFrame:
    frame = pd.DataFrame(explanation.values,
                         columns=[f"shap_{f}" for f in explanation.summary.features])
    frame.insert(0, "depth_m", explanation.depths.astype(float))
    frame.insert(0, "well_id", [str(w) for w in explanation.well_ids.tolist()])
    return frame


def _joblib_bytes(obj: Any) -> bytes:
    sink = io.BytesIO()
    joblib.dump(obj, sink)
    return sink.getvalue()


def _metrics(attempt: _Attempt, run: DualProtocolRun, explanation: ShapExplanation,
             export: _ExportResult | None) -> dict[str, Any]:
    report = run.report
    candidate = report.candidate(attempt.model_type)
    result = candidate.protocol_a if attempt.protocol == "A" else candidate.protocol_b
    gate = report.assurance[attempt.protocol]
    summary = explanation.summary
    return {
        "schema_version": "t13.1",
        "protocol": attempt.protocol,
        "evaluation_label": evaluation_label(attempt.protocol),
        "model_type": attempt.model_type,
        "random_seed": attempt.seed,
        "predictor_columns": list(result.predictor_columns),
        "derived_features": list(result.derived_features),
        "hyperparameters": dict(result.hyperparameters),
        "metrics": result.metrics.model_dump(mode="json"),
        "conformal": result.conformal.model_dump(mode="json"),
        "per_fold_metrics": [f.model_dump(mode="json") for f in result.per_fold_metrics],
        "optimism_gap": candidate.optimism_gap.model_dump(mode="json"),
        "champion": report.champion.model_dump(mode="json"),
        "report_sha256": report.canonical_sha256(),
        "data_grade": gate.data_grade,
        "assurance": {p: g.model_dump(mode="json") for p, g in report.assurance.items()},
        "shap": {
            "model_type": summary.model_type, "base_value": summary.base_value,
            "n_samples": summary.n_samples, "features": list(summary.features),
            "feature_importance": [f.model_dump(mode="json")
                                   for f in summary.feature_importance],
            "additivity": summary.additivity.model_dump(mode="json"),
        },
        "export": export.summary if export is not None else None,
    }


def _publish(runtime: Runtime, attempt: _Attempt, run: DualProtocolRun,
             explanation: ShapExplanation, export: _ExportResult | None) -> str:
    protocol_run = run.runs[(attempt.model_type, attempt.protocol)]
    full_pipeline, _ = fitted_pipelines(protocol_run.final_predictor)
    metrics = _metrics(attempt, run, explanation, export)
    tenant, exp_id, token = attempt.tenant, attempt.experiment_id, attempt.lease.token
    prefix = attempt_prefix(tenant, exp_id, token)
    planned: list[tuple[str, str, str, bytes]] = [
        ("pipeline", MODELS_BUCKET, f"{prefix}pipeline.joblib", _joblib_bytes(full_pipeline)),
        ("conformal_predictor", MODELS_BUCKET, f"{prefix}conformal_predictor.joblib",
         _joblib_bytes(protocol_run.final_predictor)),
        ("predictions", MODELS_BUCKET, f"{prefix}predictions.parquet",
         frame_to_parquet(_prediction_frame(protocol_run.result),
                          {"petrovault:experiment_id": str(exp_id)})),
        ("shap_values", SHAP_BUCKET, f"{prefix}shap_values.parquet",
         frame_to_parquet(_shap_frame(explanation),
                          {"petrovault:experiment_id": str(exp_id)})),
        ("shap_summary", SHAP_BUCKET, f"{prefix}shap_summary.json",
         canonicalize(explanation.summary.model_dump(mode="json"))),
    ]
    if export is not None:
        planned += [(f"export:{name}", EXPORTS_BUCKET, export_key(tenant, exp_id, name), data)
                    for name, data in export.files.items()]
    with runtime.broker.unit_of_work() as uow:
        stored = _upload(uow, planned)
        now = runtime.clock()
        with tenant_transaction(runtime.session_factory, tenant,
                                before_commit=uow.mark_commit_started) as session:
            if not jobs.finish(session, Experiment, tenant_id=tenant, job_id=exp_id,
                               status="completed", now=now, token=token,
                               values={"metrics_json": metrics,
                                       "minio_model_key": stored["conformal_predictor"].key,
                                       "minio_shap_key": stored["shap_values"].key}):
                raise _Fenced()
            for kind, obj in stored.items():
                session.add(ExperimentArtifact(
                    id=uuid.uuid4(), tenant_id=tenant, experiment_fk=exp_id,
                    lease_token=token, kind=kind, bucket=obj.bucket, key=obj.key,
                    version_id=obj.version_id, sha256=obj.sha256, size_bytes=obj.size_bytes,
                    created_at=now,
                ))
            session.flush()
            pooled = metrics["metrics"]["pooled_oof"]
            ledger.append(
                runtime, session, tenant_id=tenant, actor_id=attempt.actor,
                action="experiment.complete", resource_type="experiment", resource_id=exp_id,
                payload={"experiment_id": str(exp_id), "lease_token": token,
                         "input_manifest_sha256": attempt.manifest_sha256,
                         "metrics_sha256": metrics_digest(metrics),
                         "report_sha256": metrics["report_sha256"],
                         "data_grade": metrics["data_grade"],
                         "pooled_oof_rmse": pooled["rmse"],
                         "pooled_oof_coverage_90": pooled["coverage_90"],
                         "parity_gate_passed": (export.summary["parity_gate_passed"]
                                                if export is not None else None),
                         "artifacts": {k: v.sha256 for k, v in sorted(stored.items())}},
                event=ledger.event_id(exp_id, "experiment.complete", str(token)),
            )
    try:
        ledger.checkpoint(runtime, tenant, attempt.actor,
                          ledger.event_id(exp_id, "ledger.checkpoint", str(token)))
    except Exception:  # certificate issuance re-anchors if this anchor is missing
        logger.exception("post-completion ledger checkpoint failed")
    return "completed"


def metrics_digest(metrics: dict[str, Any]) -> str:
    """SHA-256 of the canonical ``metrics_json`` bound into ``experiment.complete``."""
    return sha256_hex(canonicalize(metrics))


def _upload(uow: UnitOfWork, planned: list[tuple[str, str, str, bytes]]
            ) -> dict[str, StoredObject]:
    return {kind: uow.put(bucket, key, data) for kind, bucket, key, data in planned}
