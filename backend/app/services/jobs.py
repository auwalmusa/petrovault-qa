"""Lease, fencing-token and terminal-transition primitives (SPEC 1.1.3, 3.5).

All transitions are single conditional ``UPDATE`` statements with bound parameters:

* :func:`acquire_lease` - ``pending`` (or ``running`` with an expired lease) ->
  ``running``; increments the monotonic fencing token and the attempt counter, bounded
  by ``max_attempts``; returns the new token or ``None``.
* :func:`renew_lease` - extends the lease only while the caller holds the token.
* :func:`finish` - first terminal commit wins: requires a non-terminal status and (for
  anything but ``cancelled``) the caller's fencing token; the loser observes zero rows
  and must publish nothing.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Final

from sqlalchemy import and_, func, or_, select, update
from sqlalchemy.orm import Session

from backend.app.db.models import Experiment, IngestJob

JobModel = type[Experiment] | type[IngestJob]

@dataclass(frozen=True)
class Lease:
    job_id: uuid.UUID
    tenant_id: str
    token: int
    attempt: int


def acquire_lease(
    session: Session, model: JobModel, *, tenant_id: str, job_id: uuid.UUID,
    worker_id: str, now: datetime, lease_seconds: int, max_attempts: int,
) -> Lease | None:
    stmt = (
        update(model)
        .where(
            model.tenant_id == tenant_id, model.id == job_id,
            or_(model.status == "pending",
                and_(model.status == "running", model.lease_expires_at < now)),
            model.attempt < max_attempts,
        )
        .values(
            status="running", lease_token=model.lease_token + 1, lease_owner=worker_id,
            lease_expires_at=now + timedelta(seconds=lease_seconds),
            attempt=model.attempt + 1,
            **({"started_at": func.coalesce(Experiment.started_at, now)}
               if model is Experiment else {}),
        )
        .returning(model.lease_token, model.attempt)
        .execution_options(synchronize_session=False)
    )
    row = session.execute(stmt).first()
    if row is None:
        return None
    return Lease(job_id, tenant_id, int(row[0]), int(row[1]))


def renew_lease(session: Session, model: JobModel, lease: Lease, *, now: datetime,
                lease_seconds: int) -> bool:
    result = session.execute(
        update(model)
        .where(model.tenant_id == lease.tenant_id, model.id == lease.job_id,
               model.status == "running", model.lease_token == lease.token)
        .values(lease_expires_at=now + timedelta(seconds=lease_seconds))
        .execution_options(synchronize_session=False)
    )
    return bool(getattr(result, "rowcount", 0))


def finish(
    session: Session, model: JobModel, *, tenant_id: str, job_id: uuid.UUID,
    status: str, now: datetime, token: int | None, values: dict[str, Any] | None = None,
    allow_pending: bool = False,
) -> bool:
    """Conditional terminal transition; ``token=None`` only for ``cancelled``.

    ``allow_pending`` lets the retry-exhaustion path fail a job whose lease was
    released (``pending``) as long as no newer attempt bumped the fencing token.
    """
    if token is None and status != "cancelled":
        raise ValueError("only cancellation may finish without a fencing token")
    conditions = [model.tenant_id == tenant_id, model.id == job_id,
                  model.status.in_(("pending", "running"))]
    if token is not None:
        conditions.append(model.lease_token == token)
        if not allow_pending:
            conditions.append(model.status == "running")
    result = session.execute(
        update(model).where(*conditions)
        .values(status=status, completed_at=now, lease_owner=None, lease_expires_at=None,
                **(values or {}))
        .returning(model.id)
        .execution_options(synchronize_session=False)
    )
    return result.first() is not None


@dataclass(frozen=True)
class StalledJob:
    """Minimal routing tuple returned by the recovery scan (no payload data)."""

    tenant_id: str
    job_id: uuid.UUID
    status: str
    attempt: int
    lease_token: int


RECOVERY_BATCH: Final = 100


def stalled_jobs(session: Session, model: JobModel, *, now: datetime,
                 pending_grace_seconds: int = 300,
                 limit: int = RECOVERY_BATCH) -> list[StalledJob]:
    """Recovery scan: expired ``running`` leases and stale ``pending`` jobs.

    A ``pending`` job is only returned when its recovery dispatch marker (see
    :func:`mark_redispatched`) has lapsed, and at most ``limit`` jobs are returned per
    scan (oldest first), so a backlog can never flood the queue on every beat tick.

    On PostgreSQL the scan runs before any tenant context exists (all partitions), so it
    goes through the locked-down ``SECURITY DEFINER`` function
    ``petrovault.find_stalled_jobs`` (owned by the BYPASSRLS resolver role, EXECUTE
    granted to the worker role only) which returns only the routing tuple.
    """
    cutoff = now - timedelta(seconds=pending_grace_seconds)
    if session.get_bind().dialect.name == "postgresql":  # pragma: no cover - PostgreSQL
        kind = "experiment" if model is Experiment else "ingest_job"
        scan = func.petrovault.find_stalled_jobs(kind, now, cutoff, limit).table_valued(
            "tenant_id", "job_id", "status", "attempt", "lease_token")
        rows = session.execute(
            select(scan.c.tenant_id, scan.c.job_id, scan.c.status, scan.c.attempt,
                   scan.c.lease_token)
        ).all()
    else:
        rows = session.execute(
            select(model.tenant_id, model.id, model.status, model.attempt,
                   model.lease_token).where(or_(
                and_(model.status == "running", model.lease_expires_at < now),
                and_(model.status == "pending", model.created_at < cutoff,
                     or_(model.lease_expires_at.is_(None), model.lease_expires_at < now)),
            )).order_by(model.created_at).limit(limit)
        ).all()
    return [StalledJob(str(t), uuid.UUID(str(i)), str(s), int(a), int(k))
            for t, i, s, a, k in rows]


def mark_redispatched(session: Session, model: JobModel, job: StalledJob, *,
                      now: datetime, cooldown_seconds: int) -> bool:
    """Stamp a ``pending`` job's recovery dispatch marker before re-enqueueing it.

    ``lease_expires_at`` is otherwise always ``NULL`` on a pending row; the stamp makes
    the scan skip the job until ``now + cooldown`` and is conditional on the observed
    fencing token, so a concurrent acquisition wins and the job is not re-sent.
    """
    result = session.execute(
        update(model)
        .where(model.tenant_id == job.tenant_id, model.id == job.job_id,
               model.status == "pending", model.lease_token == job.lease_token)
        .values(lease_expires_at=now + timedelta(seconds=cooldown_seconds))
        .execution_options(synchronize_session=False)
    )
    return bool(getattr(result, "rowcount", 0))


def fail_attempts_exhausted(session: Session, model: JobModel, job: StalledJob, *,
                            now: datetime, values: dict[str, Any]) -> bool:
    """Terminal ``failed`` for a stalled job that already used ``max_attempts``.

    Fenced on the observed token and on the lease still being expired (``running``)
    or the job still being ``pending``, so a live attempt is never killed.
    """
    stale = or_(model.status == "pending",
                and_(model.status == "running", model.lease_expires_at < now))
    result = session.execute(
        update(model)
        .where(model.tenant_id == job.tenant_id, model.id == job.job_id,
               model.lease_token == job.lease_token, stale)
        .values(status="failed", completed_at=now, lease_owner=None, lease_expires_at=None,
                **values)
        .returning(model.id)
        .execution_options(synchronize_session=False)
    )
    return result.first() is not None


def resolve_tenant(session: Session, model: JobModel, job_id: uuid.UUID) -> str | None:
    """Tenant of a job, resolved from the DB row (never from the task message).

    On PostgreSQL the lookup runs before any tenant context exists, so it goes through
    the ``SECURITY DEFINER`` function ``petrovault.resolve_job_tenant`` (created by the
    migration) which returns only the partition id of one job.
    """
    if session.get_bind().dialect.name == "postgresql":  # pragma: no cover - PostgreSQL
        kind = "experiment" if model is Experiment else "ingest_job"
        value = session.execute(
            select(func.petrovault.resolve_job_tenant(kind, job_id))
        ).scalar_one_or_none()
    else:
        value = session.execute(
            select(model.tenant_id).where(model.id == job_id)
        ).scalar_one_or_none()
    return None if value is None else str(value)


def release_lease(session: Session, model: JobModel, lease: Lease) -> bool:
    """Return a leased job to ``pending`` after a transient failure so the retried
    task can re-acquire it (which increments the fencing token)."""
    result = session.execute(
        update(model)
        .where(model.tenant_id == lease.tenant_id, model.id == lease.job_id,
               model.status == "running", model.lease_token == lease.token)
        .values(status="pending", lease_owner=None, lease_expires_at=None)
        .execution_options(synchronize_session=False)
    )
    return bool(getattr(result, "rowcount", 0))
