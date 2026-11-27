"""Celery application (docs/SPEC.md Section 3.5).

* JSON only: ``task_serializer = result_serializer = "json"``,
  ``accept_content = ["json"]`` - pickle is never accepted, so a forged message
  cannot deserialize arbitrary objects.
* At-least-once delivery: ``task_acks_late``, ``task_reject_on_worker_lost``,
  ``worker_prefetch_multiplier = 1``; tasks are idempotent and fenced by the DB lease
  token, so redelivery is safe.
* Deterministic execution: messages carry only the opaque job id; every input is
  re-loaded from the frozen DB manifest; estimators run single-threaded (``n_jobs=1``)
  with fixed seeds.
* ``task_always_eager`` (tests / local) runs tasks synchronously in-process.
* Standalone workers: ``celery -A backend.app.workers.celery_app:app worker`` never runs
  the FastAPI factory, so every pool process builds its runtime on Celery's
  ``worker_process_init`` signal (and lazily on first ``get_runtime()`` for pools that
  do not emit it).
"""

from __future__ import annotations

from typing import Any, Final

from celery import Celery  # type: ignore[import-untyped]
from celery.signals import worker_process_init  # type: ignore[import-untyped]

from backend.app.config import Settings

APP_NAME: Final = "petrovault"
INGEST_TASK: Final = "petrovault.ingest_curves"
EXPERIMENT_TASK: Final = "petrovault.run_experiment"
RECOVERY_TASK: Final = "petrovault.recover_stalled_jobs"
RECOVERY_INTERVAL_S: Final = 60.0


def celery_config(settings: Settings) -> dict[str, Any]:
    return {
        "broker_url": settings.redis_url,
        "result_backend": settings.celery_result_backend,
        "task_serializer": "json",
        "result_serializer": "json",
        "accept_content": ["json"],
        "result_accept_content": ["json"],
        "task_acks_late": True,
        "task_reject_on_worker_lost": True,
        "worker_prefetch_multiplier": 1,
        "task_always_eager": settings.celery_always_eager,
        "task_eager_propagates": True,
        "task_store_eager_result": False,
        "task_track_started": True,
        "task_ignore_result": True,
        "worker_hijack_root_logger": False,
        "enable_utc": True,
        "timezone": "UTC",
        "beat_schedule": {
            "recover-stalled-jobs": {"task": RECOVERY_TASK, "schedule": RECOVERY_INTERVAL_S},
        },
    }


def create_celery(settings: Settings) -> Any:
    app = Celery(APP_NAME, set_as_current=False)
    app.conf.update(celery_config(settings))
    from backend.app.workers.tasks import register_tasks

    register_tasks(app)
    return app


def init_worker_process(**_: Any) -> None:
    """``worker_process_init`` handler: boot the process runtime (worker identity)."""
    from backend.app.runtime import ensure_runtime

    ensure_runtime()


worker_process_init.connect(init_worker_process, weak=False)


def __getattr__(name: str) -> Any:  # pragma: no cover - CLI entry point (live services)
    """``celery -A backend.app.workers.celery_app:app``: built from the environment."""
    if name == "app":
        import os

        os.environ.setdefault("PV_PROCESS_ROLE", "worker")
        return create_celery(Settings.from_env())
    raise AttributeError(name)
