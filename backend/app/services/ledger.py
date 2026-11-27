"""Hash-chained audit ledger wiring (SPEC 1.1.4-1.1.6, 3.4.5).

Appends always run inside the caller's open transaction (same transaction as the
audited state change). Checkpoints and verification run in their own transactions,
each reading one ``REPEATABLE READ`` snapshot (PostgreSQL). Checkpoints serialize per
partition with a *session-level* advisory lock taken on a separate connection
**before** the snapshot transaction starts - a transaction-scoped lock taken inside a
``REPEATABLE READ`` transaction would be acquired after the snapshot was fixed and so
could not see a concurrent checkpoint that committed while it waited.

Anchors are read and written through the runtime's verifier storage identity
(``petrovault-ledger-anchors``) and checked only against the *checkpoint* trust store.

Mirror reconciliation: a checkpoint that wrote its WORM anchor but crashed before the
``ledger_checkpoints`` mirror row committed leaves a valid anchor without a mirror -
even after later appends. :func:`reconcile_mirror` (run before verification and before
checkpointing) re-creates the mirror row from the WORM object once the anchor's
signature verifies under the checkpoint keys and it matches the verified chain prefix,
and audits the repair as ``ledger.checkpoint``.

Event ids are deterministic per audited step (``uuid5`` over the resource id, action
and attempt discriminator) so a retried task reuses the same ``event_id`` and the
ledger's event idempotency returns the original record instead of double-appending.
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from typing import Any, Final, TypeVar

from sqlalchemy import func, select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from backend.app.assurance.ledger import (
    ANCHOR_BUCKET,
    LEDGER_ID,
    AuditLedger,
    AuditRecord,
    LedgerAction,
    LedgerCheckpoint,
    LedgerVerificationResult,
    ResourceType,
    ledger_resource_id,
    verify_chain,
)
from backend.app.db.ledger_store import SqlLedgerStore
from backend.app.db.models import AuditLedgerRow
from backend.app.db.session import tenant_transaction
from backend.app.runtime import Runtime
from backend.app.storage.anchors import ObjectStoreAnchorStore

EVENT_NAMESPACE: Final = uuid.UUID("5f0c8f0e-3b8e-4d8a-9a51-7d1f6c2b9e41")
_CHECKPOINT_LOCK_NAMESPACE: Final = 0x5056_5141  # "PVQA" (matches SqlLedgerStore)
_SERIALIZATION_RETRIES: Final = 3
_SERIALIZATION_FAILURES: Final = frozenset({"40001", "40P01"})

T = TypeVar("T")


def event_id(resource_id: uuid.UUID, action: str, discriminator: str = "") -> uuid.UUID:
    return uuid.uuid5(EVENT_NAMESPACE, f"{resource_id}/{action}/{discriminator}")


def _anchors(runtime: Runtime) -> ObjectStoreAnchorStore:
    return ObjectStoreAnchorStore(runtime.anchor_broker.store)


def ledger(runtime: Runtime, session: Session) -> AuditLedger:
    return AuditLedger(SqlLedgerStore(session), _anchors(runtime), clock=runtime.clock)


def append(
    runtime: Runtime, session: Session, *, tenant_id: str, actor_id: str,
    action: LedgerAction, resource_type: ResourceType, resource_id: uuid.UUID,
    payload: Mapping[str, Any], event: uuid.UUID | None = None,
) -> AuditRecord:
    return ledger(runtime, session).append(
        tenant_id=tenant_id, event_id=event or uuid.uuid4(), actor_id=actor_id,
        action=action, resource_type=resource_type, resource_id=resource_id,
        payload=payload,
    )


# --------------------------------------------------------------------- locking


_process_guard = threading.Lock()
_process_locks: dict[str, threading.Lock] = {}


def _process_lock(tenant_id: str) -> threading.Lock:
    with _process_guard:
        return _process_locks.setdefault(tenant_id, threading.Lock())


@contextmanager
def checkpoint_lock(runtime: Runtime, tenant_id: str) -> Iterator[None]:
    """Serialize checkpoint/reconcile per partition *before* any snapshot is taken.

    In-process threads share a lock; across processes PostgreSQL's session-level
    ``pg_advisory_lock`` is held on a dedicated connection for the whole critical
    section and released explicitly (or when that connection closes).
    """
    with _process_lock(tenant_id):
        if runtime.engine.dialect.name != "postgresql":
            yield
            return
        with runtime.engine.connect() as lock_conn:  # pragma: no cover - PostgreSQL
            key = (_CHECKPOINT_LOCK_NAMESPACE, func.hashtext(tenant_id))
            lock_conn.execute(select(func.pg_advisory_lock(*key)))
            lock_conn.commit()
            try:
                yield
            finally:
                lock_conn.execute(select(func.pg_advisory_unlock(*key)))
                lock_conn.commit()


def _is_serialization_failure(exc: DBAPIError) -> bool:
    code = getattr(exc.orig, "sqlstate", None) or getattr(exc.orig, "pgcode", None)
    return str(code) in _SERIALIZATION_FAILURES


def _retry_serialization(step: Callable[[], T]) -> T:
    """Re-run a ``REPEATABLE READ`` unit that lost a write race to a concurrent append."""
    for attempt in range(_SERIALIZATION_RETRIES):
        try:
            return step()
        except DBAPIError as exc:
            if attempt + 1 >= _SERIALIZATION_RETRIES or not _is_serialization_failure(exc):
                raise
    raise AssertionError("unreachable")  # pragma: no cover


# --------------------------------------------------------------------- reconcile


def _reconcile_in(runtime: Runtime, session: Session, tenant_id: str, actor_id: str) -> bool:
    store = SqlLedgerStore(session)
    audit = AuditLedger(store, _anchors(runtime), clock=runtime.clock)
    worm = audit.worm_anchor(tenant_id)
    if worm is None:
        return False
    sequence = worm.document.sequence
    mirror = store.latest_checkpoint(tenant_id)
    if mirror is not None and mirror.sequence >= sequence:
        return False  # consistent, or a conflict verification must report - never "fix"
    records = store.read(tenant_id, 1, sequence)
    check = verify_chain(tenant_id, records, anchor=worm,
                         verifier=runtime.keyring.checkpoint_verifier,
                         complete=False, expected_last=sequence, now=runtime.clock())
    status = check.latest_checkpoint
    if (not check.valid or status is None or not status.signature_valid
            or status.matches_ledger is not True):
        return False  # an unverifiable anchor is reported by verify, not mirrored
    row = LedgerCheckpoint(
        tenant_id=tenant_id, sequence=sequence, record_hash=worm.document.record_hash,
        anchor_minio_key=worm.anchor_minio_key, anchor_version_id=worm.anchor_version_id,
        signing_key_id=worm.signing_key_id, created_at=runtime.clock(),
    )
    store.save_checkpoint(row)
    audit.append(
        tenant_id=tenant_id,
        event_id=event_id(uuid.uuid5(EVENT_NAMESPACE, worm.anchor_minio_key),
                          "ledger.checkpoint", worm.anchor_version_id),
        actor_id=actor_id, action="ledger.checkpoint", resource_type="ledger",
        resource_id=ledger_resource_id(tenant_id),
        payload={"ledger_id": LEDGER_ID, "sequence": row.sequence, "record_hash": row.record_hash,
                 "anchor_bucket": ANCHOR_BUCKET, "anchor_minio_key": row.anchor_minio_key,
                 "anchor_version_id": row.anchor_version_id,
                 "signing_key_id": row.signing_key_id, "reconciled": True},
    )
    return True


def _reconcile_locked(runtime: Runtime, tenant_id: str, actor_id: str) -> bool:
    def step() -> bool:
        with tenant_transaction(runtime.session_factory, tenant_id,
                                repeatable_read=True) as session:
            return _reconcile_in(runtime, session, tenant_id, actor_id)

    return _retry_serialization(step)


def reconcile_mirror(runtime: Runtime, tenant_id: str,
                     actor_id: str = "system:ledger-reconcile") -> bool:
    """Re-create a missing ``ledger_checkpoints`` mirror row from a verified WORM anchor.

    Returns ``True`` when a mirror row was written.
    """
    with checkpoint_lock(runtime, tenant_id):
        return _reconcile_locked(runtime, tenant_id, actor_id)


# --------------------------------------------------------------------- checkpoint / verify


def checkpoint(runtime: Runtime, tenant_id: str, actor_id: str,
               event: uuid.UUID | None = None) -> LedgerCheckpoint:
    """Anchor the partition head in WORM storage (+ mirror row + audit record)."""
    event = event or uuid.uuid4()
    with checkpoint_lock(runtime, tenant_id):
        _reconcile_locked(runtime, tenant_id, actor_id)

        def step() -> LedgerCheckpoint:
            with tenant_transaction(runtime.session_factory, tenant_id,
                                    repeatable_read=True) as session:
                audit = AuditLedger(SqlLedgerStore(session), _anchors(runtime),
                                    clock=runtime.clock)
                return audit.checkpoint(tenant_id, runtime.keyring.checkpoint,
                                        runtime.keyring.checkpoint_verifier,
                                        actor_id=actor_id, event_id=event)

        return _retry_serialization(step)


def verify(runtime: Runtime, tenant_id: str, from_sequence: int = 1,
           to_sequence: int | None = None) -> LedgerVerificationResult:
    reconcile_mirror(runtime, tenant_id)
    with tenant_transaction(runtime.session_factory, tenant_id,
                            repeatable_read=True) as session:
        return ledger(runtime, session).verify(
            tenant_id, runtime.keyring.checkpoint_verifier,
            from_sequence=from_sequence, to_sequence=to_sequence,
        )


def head_sequence(session: Session, tenant_id: str) -> int:
    value = session.execute(
        select(func.max(AuditLedgerRow.sequence)).where(AuditLedgerRow.tenant_id == tenant_id)
    ).scalar_one_or_none()
    return int(value or 0)
