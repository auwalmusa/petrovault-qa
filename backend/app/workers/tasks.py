"""Celery tasks: thin, idempotent wrappers around the service-layer job steps.

Each task receives exactly one argument - the opaque job id as a string - and resolves
everything else (tenant, inputs, curve versions, split) from the database. Transient
dependency failures retry with exponential backoff (30 s base, 10 min cap,
``max_retries = 3``); validation/data errors fail immediately inside the service and
never retry. Exhausted retries transition the job to ``failed``, fenced on the failing
attempt's own lease token.
"""

from __future__ import annotations

import logging
import uuid
from typing import Any, Final, cast

from sqlalchemy.exc import OperationalError

from backend.app.assurance.ledger import LedgerAction
from backend.app.db.models import Experiment, IngestJob
from backend.app.db.session import tenant_transaction
from backend.app.runtime import Runtime, get_runtime
from backend.app.services import experiments, ingest, jobs, ledger
from backend.app.services.errors import RetryableError
from backend.app.workers.celery_app import EXPERIMENT_TASK, INGEST_TASK, RECOVERY_TASK

logger = logging.getLogger(__name__)

MAX_RETRIES: Final = 3
BACKOFF_BASE_S: Final = 30
BACKOFF_CAP_S: Final = 600
RECOVERY_BATCH: Final = jobs.RECOVERY_BATCH
RECOVERY_PENDING_GRACE_S: Final = 300


def backoff_seconds(retries: int) -> int:
    return int(min(BACKOFF_CAP_S, BACKOFF_BASE_S * (2 ** max(0, retries))))


def _job_id(raw: str) -> uuid.UUID:
    return uuid.UUID(str(raw))


def execute_ingest(runtime: Runtime, job_id: str) -> str:
    return ingest.run_ingest_job(runtime, _job_id(job_id))


def execute_experiment(runtime: Runtime, job_id: str) -> str:
    return experiments.run_experiment_job(runtime, _job_id(job_id))


def fail_ingest_exhausted(runtime: Runtime, job_id: str, lease_token: int | None) -> None:
    """Retries exhausted: terminal ``failed`` fenced on the attempt's own token.

    ``lease_token`` is the token of the attempt whose retries ran out (carried by its
    :class:`RetryableError`); it is never re-read from the database, so a stale task
    can never fail a newer attempt. Without a token (the failure happened before a
    lease was acquired) nothing is touched - the recovery scan owns that job.
    """
    if lease_token is None:
        return
    job = _job_id(job_id)
    with runtime.session_factory() as session:
        tenant = jobs.resolve_tenant(session, IngestJob, job)
    if tenant is None:
        return
    with tenant_transaction(runtime.session_factory, tenant) as session:
        row = session.get(IngestJob, job)
        if row is None:
            return
        actor = row.created_by
        if not jobs.finish(session, IngestJob, tenant_id=tenant, job_id=job, status="failed",
                           now=runtime.clock(), token=lease_token, allow_pending=True,
                           values={"error_json": dict(ingest.UNAVAILABLE_ENVELOPE)}):
            return
        ledger.append(runtime, session, tenant_id=tenant, actor_id=actor,
                      action="curves.ingest_failed", resource_type="ingest_job",
                      resource_id=job, payload={"ingest_job_id": str(job),
                                                "code": "SERVICE_UNAVAILABLE"},
                      event=ledger.event_id(job, "curves.ingest_failed", str(lease_token)))


MAX_ATTEMPTS_ENVELOPE: Final[dict[str, Any]] = {
    "code": "MAX_ATTEMPTS_EXCEEDED", "message": "Job exceeded its maximum attempts",
    "details": [],
}


def _safe_enqueue(enqueue: Any, job_id: uuid.UUID) -> bool:
    try:
        enqueue(job_id)
    except Exception:  # one bad job never stops the scan; it is retried next tick
        logger.exception("recovery re-enqueue failed")
        return False
    return True


def _fail_max_attempts(runtime: Runtime, model: jobs.JobModel, job: jobs.StalledJob) -> bool:
    """Stalled job that already used every attempt: terminal ``failed`` (no re-enqueue)."""
    now = runtime.clock()
    values: dict[str, Any] = (
        {"error_json": dict(MAX_ATTEMPTS_ENVELOPE)} if model is IngestJob
        else {"error_code": "MAX_ATTEMPTS_EXCEEDED",
              "error_message": "Job exceeded its maximum attempts"})
    with tenant_transaction(runtime.session_factory, job.tenant_id) as session:
        row = cast(IngestJob | Experiment | None, session.get(model, job.job_id))
        if row is None or not jobs.fail_attempts_exhausted(session, model, job, now=now,
                                                           values=values):
            return False
        is_ingest = model is IngestJob
        action: LedgerAction = "curves.ingest_failed" if is_ingest else "experiment.fail"
        key = "ingest_job_id" if is_ingest else "experiment_id"
        ledger.append(runtime, session, tenant_id=job.tenant_id, actor_id=row.created_by,
                      action=action, resource_type="ingest_job" if is_ingest else "experiment",
                      resource_id=job.job_id,
                      payload={key: str(job.job_id), "code": "MAX_ATTEMPTS_EXCEEDED",
                               "attempt": job.attempt},
                      event=ledger.event_id(job.job_id, action, str(job.lease_token)))
    return True


def _recover(runtime: Runtime, model: jobs.JobModel, enqueue: Any,
             counts: dict[str, int], name: str) -> None:
    settings = runtime.settings
    now = runtime.clock()
    with runtime.session_factory() as session:
        stalled = jobs.stalled_jobs(session, model, now=now,
                                    pending_grace_seconds=RECOVERY_PENDING_GRACE_S,
                                    limit=RECOVERY_BATCH)
    for job in stalled:
        if job.attempt >= settings.max_attempts:
            # Re-enqueueing could never acquire a lease again (attempts are bounded):
            # fail it terminally instead of looping forever.
            if _fail_max_attempts(runtime, model, job):
                counts["failed"] += 1
            continue
        if job.status == "pending":
            with tenant_transaction(runtime.session_factory, job.tenant_id) as session:
                if not jobs.mark_redispatched(session, model, job, now=now,
                                              cooldown_seconds=RECOVERY_PENDING_GRACE_S):
                    continue
        if _safe_enqueue(enqueue, job.job_id):
            counts[name] += 1


def recover_stalled(runtime: Runtime) -> dict[str, int]:
    """Recovery scan (SPEC 3.5), bounded per tick.

    * expired-lease ``running`` and stale ``pending`` jobs with attempts left are
      re-enqueued (a pending job at most once per grace window - its dispatch marker
      keeps a backlog from flooding the queue on every beat tick);
    * jobs that already used ``max_attempts`` are failed with the sanitized
      ``MAX_ATTEMPTS_EXCEEDED`` code instead of being re-enqueued forever.
    """
    counts = {"ingest": 0, "experiments": 0, "failed": 0}
    _recover(runtime, IngestJob, runtime.dispatcher.enqueue_ingest, counts, "ingest")
    _recover(runtime, Experiment, runtime.dispatcher.enqueue_experiment, counts,
             "experiments")
    return counts


def _run_with_retry(task: Any, step: Any, exhausted: Any, job_id: str) -> str:
    runtime = get_runtime()
    try:
        return str(step(runtime, job_id))
    except (RetryableError, OperationalError) as exc:
        if task.request.retries >= MAX_RETRIES:
            token = exc.lease_token if isinstance(exc, RetryableError) else None
            exhausted(runtime, job_id, token)
            return "failed"
        raise task.retry(exc=exc, countdown=backoff_seconds(task.request.retries),
                         max_retries=MAX_RETRIES) from None


def _ingest_curves(task: Any, job_id: str) -> str:
    return _run_with_retry(task, execute_ingest, fail_ingest_exhausted, job_id)


def _fail_experiment_exhausted(runtime: Runtime, job_id: str,
                               lease_token: int | None) -> None:
    experiments.fail_exhausted(runtime, _job_id(job_id), lease_token)


def _run_experiment(task: Any, job_id: str) -> str:
    return _run_with_retry(task, execute_experiment, _fail_experiment_exhausted, job_id)


def _recover_stalled_jobs() -> dict[str, int]:
    return recover_stalled(get_runtime())


def register_tasks(app: Any) -> None:
    """Register the module-level task callables (one callable per task name)."""
    app.task(name=INGEST_TASK, bind=True, acks_late=True,
             max_retries=MAX_RETRIES)(_ingest_curves)
    app.task(name=EXPERIMENT_TASK, bind=True, acks_late=True,
             max_retries=MAX_RETRIES)(_run_experiment)
    app.task(name=RECOVERY_TASK)(_recover_stalled_jobs)


class CeleryDispatcher:
    """:class:`~backend.app.runtime.TaskDispatcher` sending only opaque job ids."""

    def __init__(self, app: Any) -> None:
        self._app = app

    def enqueue_ingest(self, job_id: uuid.UUID) -> None:
        self._app.tasks[INGEST_TASK].apply_async(args=[str(job_id)])

    def enqueue_experiment(self, job_id: uuid.UUID) -> None:
        self._app.tasks[EXPERIMENT_TASK].apply_async(args=[str(job_id)])

