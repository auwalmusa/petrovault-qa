"""Pod start-up gate: ``python -m backend.app.db.bootstrap_gate`` (SPEC 6.2, amendment A-T20).

Runs as the ``wait-for-bootstrap`` initContainer of the Helm ``api``, ``worker`` and
``scheduler`` Deployments, with the pod's own least-privilege identities. It exits 0
only once:

* **database** - the schema revision in ``petrovault.alembic_version`` equals the
  Alembic head *of this image* (exact match, so a pod never starts against a schema
  that is behind - or ahead of - the code it ships), and
* **minio** - the ``petrovault-ledger-anchors`` bucket answers ``HeadBucket`` for the
  ledger-verifier identity, which the MinIO bootstrap Job creates only after every
  bucket, Object Lock rule and policy is in place (same probe as ``/readyz``).

It retries until ``--timeout`` and then exits 1, so Kubernetes keeps the main container
from starting. Output names only the failing check (no URLs, credentials or exception
text).
"""

from __future__ import annotations

import argparse
import sys
import time
from collections.abc import Callable, Sequence
from typing import Final

from sqlalchemy import Engine

from backend.app.db import migrate
from backend.app.storage.keys import ANCHORS_BUCKET
from backend.app.storage.object_store import ObjectStore

DEFAULT_TIMEOUT_S: Final = 1200.0
DEFAULT_INTERVAL_S: Final = 5.0


def pending_checks(engine: Engine, verifier: ObjectStore) -> list[str]:
    """Names of the bootstrap conditions that are not (yet) satisfied."""
    pending: list[str] = []
    try:
        if not migrate.is_at_head(engine):
            pending.append("database")
    except Exception:  # noqa: BLE001 - unreachable/unmigrated both mean "not yet"
        pending.append("database")
    try:
        verifier.check((ANCHORS_BUCKET,))
    except Exception:  # noqa: BLE001 - any failure means "not bootstrapped yet"
        pending.append("minio")
    return pending


def wait_for_bootstrap(
    engine: Engine, verifier: ObjectStore, *, timeout: float = DEFAULT_TIMEOUT_S,
    interval: float = DEFAULT_INTERVAL_S,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    log: Callable[[str], None] = print,
) -> bool:
    """Poll until every check passes (True) or ``timeout`` seconds elapse (False)."""
    deadline = clock() + timeout
    while True:
        pending = pending_checks(engine, verifier)
        if not pending:
            log("bootstrap gate: schema at head, MinIO bootstrapped")
            return True
        if clock() >= deadline:
            log("bootstrap gate: TIMED OUT waiting for " + ", ".join(pending))
            return False
        log("bootstrap gate: waiting for " + ", ".join(pending))
        sleep(interval)


def _production_parts() -> tuple[Engine, ObjectStore]:  # pragma: no cover - live services
    from backend.app.config import Settings, enforce_transport_security
    from backend.app.db.session import create_db_engine
    from backend.app.storage.s3 import S3ObjectStore

    settings = Settings.from_env()
    enforce_transport_security(settings)
    if not settings.minio_endpoint:
        raise SystemExit("bootstrap gate: MINIO_ENDPOINT is required")
    credentials = settings.credentials_for("verifier")
    store = S3ObjectStore.from_settings(
        endpoint=settings.minio_endpoint, access_key=credentials.access_key,
        secret_key=credentials.secret_key, region=settings.minio_region,
        ca_file=settings.minio_ca_file,
    )
    return create_db_engine(settings.database_url), store


def main(argv: Sequence[str] | None = None,
         parts: Callable[[], tuple[Engine, ObjectStore]] = _production_parts) -> int:
    parser = argparse.ArgumentParser(prog="backend.app.db.bootstrap_gate")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_S,
                        help="seconds to wait before failing (default: 1200)")
    parser.add_argument("--interval", type=float, default=DEFAULT_INTERVAL_S,
                        help="seconds between checks (default: 5)")
    args = parser.parse_args(argv)
    engine, verifier = parts()
    try:
        ok = wait_for_bootstrap(engine, verifier, timeout=args.timeout,
                                interval=args.interval,
                                log=lambda line: print(line, file=sys.stderr, flush=True))
    finally:
        engine.dispose()
    return 0 if ok else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
