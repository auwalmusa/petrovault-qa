"""Curve ingest: synchronous acceptance (SPEC 3.4.3) and the async worker step.

Acceptance (before 202): resolve the well and check idempotency under the tenant
context (a replay returns the original job without staging anything) -> stage the raw
upload in ``petrovault-raw`` via the broker (SHA-256 computed before the PUT and
verified by the store from the write itself; the API identity is write-only on the
raw bucket) -> re-check idempotency + one transaction inserting ``ingest_jobs`` +
``idempotency_keys`` + the ``curves.ingest`` audit record -> enqueue the opaque job id.
A staged raw object whose transaction fails (or that a replay made redundant) is
discarded / recorded as an orphan.

Worker: lease (fencing token) -> verified raw read -> ``load_las`` (alias resolution,
units, physical bounds, monotone depth, leakage firewall) -> on success the normalized
Parquet is written to ``petrovault-curves`` and, in one transaction, the
``well_curves`` row, the fenced ``succeeded`` transition and the ``curves.version``
audit record commit together (the Parquet version is discarded if that transaction
fails). Invalid content never reaches ``petrovault-curves``: the job fails with a
sanitized envelope plus a ``curves.ingest_failed`` audit record.
"""

from __future__ import annotations

import logging
import re
import unicodedata
import uuid
from dataclasses import dataclass
from typing import Any, Final, Literal

import numpy as np
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from backend.app.assurance.canonical_json import canonicalize
from backend.app.db.models import IdempotencyKey, IngestJob, Well, WellCurves
from backend.app.db.session import tenant_transaction
from backend.app.petrophysics.contracts import TARGET_COLUMN
from backend.app.petrophysics.errors import PetrophysicsError
from backend.app.petrophysics.loader import LoadedWell, load_las
from backend.app.runtime import Runtime
from backend.app.services import jobs, ledger
from backend.app.services.context import Principal
from backend.app.services.errors import (
    RetryableError,
    ServiceError,
    from_domain,
    not_found,
)
from backend.app.services.wells import require_well
from backend.app.storage.broker import StoredObject, sha256_hex
from backend.app.storage.keys import CURVES_BUCKET, RAW_BUCKET, curves_key, raw_key
from backend.app.storage.object_store import StorageError
from backend.app.storage.parquet import encode_well

logger = logging.getLogger(__name__)

OPERATION: Final = "curves.ingest"
_FILENAME_UNSAFE: Final = re.compile(r"[^A-Za-z0-9._-]+")


class _Fenced(Exception):
    """A newer attempt holds the lease; this attempt must publish nothing."""


@dataclass(frozen=True)
class IngestRequest:
    file_format: Literal["LAS", "CSV"]
    depth_unit: Literal["m", "ft"] = "m"
    null_value: float = -999.25
    bit_size_in: float = 8.5
    filename: str = ""

    def fields(self) -> dict[str, Any]:
        return {"file_format": self.file_format, "depth_unit": self.depth_unit,
                "null_value": self.null_value, "bit_size_in": self.bit_size_in}


def sanitize_filename(name: str | None) -> str:
    """Display-only metadata (never part of an object key)."""
    text = unicodedata.normalize("NFKC", name or "").replace("\\", "/").rsplit("/", 1)[-1]
    return _FILENAME_UNSAFE.sub("_", text).strip("._")[:128]


def request_digest(well_id: str, request: IngestRequest, file_sha256: str) -> str:
    return sha256_hex(canonicalize({
        "method": "POST", "route": "/api/v1/wells/{well_id}/curves/ingest",
        "well_id": well_id, "fields": request.fields(), "file_sha256": file_sha256,
    }))


def _idempotency(session: Session, principal: Principal, key: str) -> IdempotencyKey | None:
    return session.get(IdempotencyKey, (principal.tenant_id, principal.actor_id, OPERATION, key))


def _replay(session: Session, principal: Principal, existing: IdempotencyKey,
            digest: str) -> IngestJob:
    if existing.request_digest != digest:
        raise ServiceError("IDEMPOTENCY_CONFLICT",
                           "Idempotency-Key was reused with a different request",
                           [{"field": "Idempotency-Key", "issue": "request digest differs"}])
    job = session.get(IngestJob, existing.job_id)
    if job is None or job.tenant_id != principal.tenant_id:  # pragma: no cover - FK integrity
        raise not_found()
    return job


def accept_ingest(
    runtime: Runtime, principal: Principal, *, well_id: str, body: bytes,
    request: IngestRequest, idempotency_key: str,
) -> tuple[IngestJob, Well, bool]:
    """Returns ``(job, well, replayed)``; enqueues the job when newly accepted."""
    tenant = principal.tenant_id
    if request.file_format != "LAS":
        raise ServiceError("VALIDATION_ERROR", "Request validation failed",
                           [{"field": "file_format",
                             "issue": "only LAS ingest is supported in this release"}])
    if not body:
        raise ServiceError("VALIDATION_ERROR", "Request validation failed",
                           [{"field": "file", "issue": "uploaded file is empty"}])
    job_id = uuid.uuid4()
    file_sha = sha256_hex(body)
    digest = request_digest(well_id, request, file_sha)
    try:
        # Replay check first: a replayed request never stages a fresh raw version.
        with tenant_transaction(runtime.session_factory, tenant) as session:
            well = require_well(session, tenant, well_id)
            existing = _idempotency(session, principal, idempotency_key)
            if existing is not None:
                return _replay(session, principal, existing, digest), well, True
    except OperationalError:
        raise ServiceError("SERVICE_UNAVAILABLE", "Database unavailable",
                           [{"field": "database", "issue": "unavailable"}]) from None

    replayed: IngestJob | None = None
    try:
        with runtime.broker.unit_of_work() as uow:
            staged = uow.put(RAW_BUCKET, raw_key(tenant, well.well_id, job_id, file_sha, "las"),
                             body, {"ingest-job-id": str(job_id)})
            try:
                with tenant_transaction(runtime.session_factory, tenant,
                                        before_commit=uow.mark_commit_started) as session:
                    existing = _idempotency(session, principal, idempotency_key)
                    if existing is not None:  # a concurrent request won since the check
                        replayed = _replay(session, principal, existing, digest)
                    else:
                        _insert_job(runtime, session, principal, job_id, well, staged,
                                    request, idempotency_key, digest)
            except IntegrityError:  # concurrent request with the same key (pre-commit)
                with tenant_transaction(runtime.session_factory, tenant) as session:
                    existing = _idempotency(session, principal, idempotency_key)
                    if existing is None:  # pragma: no cover - other integrity failure
                        raise
                    replayed = _replay(session, principal, existing, digest)
            if replayed is not None:
                runtime.broker.discard(staged)  # never referenced: the original job wins
    except StorageError:
        raise ServiceError("SERVICE_UNAVAILABLE", "Object storage unavailable",
                           [{"field": "minio", "issue": "unavailable"}]) from None
    except OperationalError:
        raise ServiceError("SERVICE_UNAVAILABLE", "Database unavailable",
                           [{"field": "database", "issue": "unavailable"}]) from None
    if replayed is not None:
        return replayed, well, True
    with tenant_transaction(runtime.session_factory, tenant) as session:
        job = session.get(IngestJob, job_id)
    if job is None:  # pragma: no cover - committed above
        raise not_found()
    try:
        runtime.dispatcher.enqueue_ingest(job_id)
    except Exception:  # the job is durable; the recovery scan re-enqueues it
        logger.exception("ingest enqueue failed; job left pending for recovery")
    return job, well, False


def _insert_job(
    runtime: Runtime, session: Session, principal: Principal, job_id: uuid.UUID,
    well: Well, staged: StoredObject, request: IngestRequest, key: str, digest: str,
) -> None:
    now = runtime.clock()
    session.add(IngestJob(
        id=job_id, tenant_id=principal.tenant_id, well_fk=well.id, status="pending",
        raw_minio_key=staged.key, raw_version_id=staged.version_id,
        raw_sha256=staged.sha256,
        request_json={**request.fields(), "filename": request.filename},
        lease_token=0, attempt=0, created_by=principal.actor_id, created_at=now,
    ))
    session.add(IdempotencyKey(
        tenant_id=principal.tenant_id, principal_sub=principal.actor_id,
        operation=OPERATION, idempotency_key=key, request_digest=digest, job_id=job_id,
        created_at=now,
    ))
    session.flush()
    ledger.append(
        runtime, session, tenant_id=principal.tenant_id, actor_id=principal.actor_id,
        action="curves.ingest", resource_type="ingest_job", resource_id=job_id,
        payload={"ingest_job_id": str(job_id), "well_id": well.well_id,
                 "raw_bucket": RAW_BUCKET, "raw_sha256": staged.sha256,
                 "raw_version_id": staged.version_id, "raw_size_bytes": staged.size_bytes,
                 **request.fields()},
        event=ledger.event_id(job_id, "curves.ingest"),
    )


def get_job(runtime: Runtime, principal: Principal,
            job_id: uuid.UUID) -> tuple[IngestJob, Well, WellCurves | None]:
    with tenant_transaction(runtime.session_factory, principal.tenant_id) as session:
        job = session.execute(
            select(IngestJob).where(IngestJob.tenant_id == principal.tenant_id,
                                    IngestJob.id == job_id)
        ).scalar_one_or_none()
        if job is None:
            raise not_found()
        well = session.get(Well, job.well_fk)
        curves = session.get(WellCurves, job.well_curves_fk) if job.well_curves_fk else None
        if well is None:  # pragma: no cover - FK integrity
            raise not_found()
        return job, well, curves


# --------------------------------------------------------------------- worker


def _depth_step(well: LoadedWell) -> float | None:
    depth = well.frame["DEPTH_M"].to_numpy(dtype=np.float64)
    if depth.size < 2:
        return None
    steps = np.diff(depth)
    return round(float(steps[0]), 4) if np.allclose(steps, steps[0], atol=1e-6) else None


def _failure_envelope(exc: Exception) -> dict[str, Any]:
    if isinstance(exc, PetrophysicsError):
        error = from_domain(exc)
        return {"code": error.code, "message": error.message, "details": error.details}
    return {"code": "VALIDATION_ERROR", "message": "Curve file could not be parsed",
            "details": [{"field": "file", "issue": "unreadable or unsupported LAS content"}]}


def _rejection_envelope(well: LoadedWell) -> dict[str, Any]:
    code = well.error_codes[0] if well.error_codes else "VALIDATION_ERROR"
    blocked = list(well.validation.blocked_columns)
    issue = (f"Columns {blocked} match leakage pattern" if code == "LEAKAGE_DETECTED"
             else f"Columns {blocked} are reserved and cannot be uploaded")
    message = ("Blocked columns detected in input" if code == "LEAKAGE_DETECTED"
               else "Reserved columns detected in input")
    return {"code": code, "message": message,
            "details": [{"field": "columns", "issue": issue}]}


def run_ingest_job(runtime: Runtime, job_id: uuid.UUID) -> str:
    """Execute one ingest attempt; returns the resulting status (or ``skipped``).

    Raises:
        RetryableError: transient storage/database failure (the task retries).
    """
    settings = runtime.settings
    try:
        with runtime.session_factory() as session:
            tenant = jobs.resolve_tenant(session, IngestJob, job_id)
        if tenant is None:
            return "skipped"
        with tenant_transaction(runtime.session_factory, tenant) as session:
            lease = jobs.acquire_lease(
                session, IngestJob, tenant_id=tenant, job_id=job_id,
                worker_id=settings.worker_id, now=runtime.clock(),
                lease_seconds=settings.lease_seconds, max_attempts=settings.max_attempts,
            )
            if lease is None:
                return "skipped"
            job = session.get(IngestJob, job_id)
            well = session.get(Well, job.well_fk) if job is not None else None
            if job is None or well is None:  # pragma: no cover - FK integrity
                return "skipped"
            raw_ref = StoredObject(RAW_BUCKET, job.raw_minio_key, job.raw_version_id,
                                   job.raw_sha256, 0)
            params = dict(job.request_json)
            well_pk, business_id, created_by = well.id, well.well_id, job.created_by
    except (StorageError, OperationalError) as exc:
        raise RetryableError("transient dependency failure") from exc
    try:
        raw = runtime.broker.read(raw_ref)
        _renew(runtime, tenant, lease)
    except _Fenced:
        return "skipped"
    except (StorageError, OperationalError) as exc:
        return _transient(runtime, tenant, lease, created_by, exc)

    try:
        loaded = load_las(raw, well_id=business_id, depth_unit=str(params["depth_unit"]),
                          null_value=float(params["null_value"]),
                          bit_size_in=float(params["bit_size_in"]))
    except Exception as exc:  # client content: every parse failure is sanitized
        if not isinstance(exc, PetrophysicsError):
            logger.info("unparseable LAS upload rejected", exc_info=True)
        return _fail(runtime, tenant, job_id, lease, created_by, _failure_envelope(exc), None)
    if not loaded.validation.is_valid or loaded.validation.blocked_columns:
        return _fail(runtime, tenant, job_id, lease, created_by,
                     _rejection_envelope(loaded),
                     loaded.validation.model_dump(mode="json"))
    try:
        _renew(runtime, tenant, lease)
        return _publish(runtime, tenant, job_id, lease, created_by, well_pk, business_id,
                        loaded)
    except _Fenced:
        return "skipped"
    except (StorageError, OperationalError, IntegrityError) as exc:
        return _transient(runtime, tenant, lease, created_by, exc)


UNAVAILABLE_ENVELOPE: Final[dict[str, Any]] = {
    "code": "SERVICE_UNAVAILABLE", "message": "Dependency unavailable after retries",
    "details": [],
}


def _renew(runtime: Runtime, tenant: str, lease: jobs.Lease) -> None:
    """Extend this attempt's lease between phases; a lost lease fences the attempt."""
    with tenant_transaction(runtime.session_factory, tenant) as session:
        if not jobs.renew_lease(session, IngestJob, lease, now=runtime.clock(),
                                lease_seconds=runtime.settings.lease_seconds):
            raise _Fenced()


def _transient(runtime: Runtime, tenant: str, lease: jobs.Lease, actor: str,
               exc: Exception) -> str:
    """Release the lease for a retry, or fail terminally once attempts are exhausted.

    The raised :class:`RetryableError` carries this attempt's fencing token so retry
    exhaustion can only ever fail *this* attempt.
    """
    if lease.attempt >= runtime.settings.max_attempts:
        return _fail(runtime, tenant, lease.job_id, lease, actor, UNAVAILABLE_ENVELOPE, None)
    with tenant_transaction(runtime.session_factory, tenant) as session:
        jobs.release_lease(session, IngestJob, lease)
    raise RetryableError("transient dependency failure", lease_token=lease.token) from exc


def _fail(runtime: Runtime, tenant: str, job_id: uuid.UUID, lease: jobs.Lease,
          actor: str, envelope: dict[str, Any], validation: dict[str, Any] | None) -> str:
    with tenant_transaction(runtime.session_factory, tenant) as session:
        if not jobs.finish(session, IngestJob, tenant_id=tenant, job_id=job_id,
                           status="failed", now=runtime.clock(), token=lease.token,
                           values={"error_json": envelope,
                                   "validation_result_json": validation}):
            return "skipped"
        ledger.append(
            runtime, session, tenant_id=tenant, actor_id=actor,
            action="curves.ingest_failed", resource_type="ingest_job", resource_id=job_id,
            payload={"ingest_job_id": str(job_id), "code": envelope["code"],
                     "attempt": lease.attempt},
            event=ledger.event_id(job_id, "curves.ingest_failed", str(lease.token)),
        )
    return "failed"


def _publish(runtime: Runtime, tenant: str, job_id: uuid.UUID, lease: jobs.Lease,
             actor: str, well_pk: uuid.UUID, business_id: str, loaded: LoadedWell) -> str:
    with tenant_transaction(runtime.session_factory, tenant) as session:
        current = session.execute(
            select(func.max(WellCurves.curve_version))
            .where(WellCurves.tenant_id == tenant, WellCurves.well_fk == well_pk)
        ).scalar_one_or_none()
    version = int(current or 0) + 1
    now = runtime.clock()
    curves_id = uuid.uuid4()
    parquet = encode_well(loaded, version=version, created_at=now,
                          osdu_welllog_id=str(curves_id))
    validation = loaded.validation
    with runtime.broker.unit_of_work() as uow:
        stored = uow.put(CURVES_BUCKET, curves_key(tenant, business_id, version), parquet,
                         {"ingest-job-id": str(job_id)})
        with tenant_transaction(runtime.session_factory, tenant,
                                before_commit=uow.mark_commit_started) as session:
            job = session.get(IngestJob, job_id)
            if job is None:  # pragma: no cover - row cannot vanish
                raise _Fenced()
            session.add(WellCurves(
                id=curves_id, well_fk=well_pk, tenant_id=tenant, curve_version=version,
                minio_bucket=CURVES_BUCKET, minio_key=stored.key,
                minio_version_id=stored.version_id, raw_las_key=job.raw_minio_key,
                raw_version_id=job.raw_version_id, raw_sha256=job.raw_sha256,
                curve_provenance_json=validation.curve_provenance,
                row_count=validation.row_count,
                depth_min_m=validation.depth_range[0], depth_max_m=validation.depth_range[1],
                depth_step_m=_depth_step(loaded),
                available_mnemonics=list(validation.available_mnemonics),
                has_measured_toc=TARGET_COLUMN in validation.available_mnemonics,
                sha256_hash=stored.sha256, osdu_welllog_id=str(curves_id), created_at=now,
            ))
            session.flush()
            if not jobs.finish(session, IngestJob, tenant_id=tenant, job_id=job_id,
                               status="succeeded", now=now, token=lease.token,
                               values={"well_curves_fk": curves_id,
                                       "validation_result_json":
                                           validation.model_dump(mode="json")}):
                raise _Fenced()
            well = session.get(Well, well_pk)
            if well is not None:
                well.physical_well_key = loaded.physical_well_key
                well.updated_at = now
            ledger.append(
                runtime, session, tenant_id=tenant, actor_id=actor,
                action="curves.version", resource_type="well_curves", resource_id=curves_id,
                payload={"ingest_job_id": str(job_id), "well_id": business_id,
                         "curve_version": version, "bucket": CURVES_BUCKET,
                         "minio_version_id": stored.version_id, "sha256": stored.sha256,
                         "raw_sha256": loaded.curve_version, "row_count": validation.row_count,
                         "available_mnemonics": list(validation.available_mnemonics),
                         "physical_well_key": loaded.physical_well_key},
                event=ledger.event_id(job_id, "curves.version", str(lease.token)),
            )
    return "succeeded"

