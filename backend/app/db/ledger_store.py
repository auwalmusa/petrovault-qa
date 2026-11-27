"""SQL :class:`~backend.app.assurance.ledger.LedgerStore` (SPEC 1.1.4-1.1.6).

The store works inside the caller's transaction and never commits: an audit record is
appended in the *same* transaction as the audited state change (well / curve / job /
experiment row), so either both commit or neither does. ``append`` locks the partition
head with ``SELECT ... FOR UPDATE`` (serializing concurrent appends per partition),
returns the existing record for a replayed ``event_id``, then inserts the record and
advances the head.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from typing import Final

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.app.assurance.errors import CheckpointError, LedgerError
from backend.app.assurance.ledger import (
    GENESIS_HASH,
    AuditRecord,
    LedgerCheckpoint,
    LedgerHead,
    LedgerSnapshot,
)
from backend.app.db.base import utcnow
from backend.app.db.models import AuditLedgerHead, AuditLedgerRow, LedgerCheckpointRow

_CHECKPOINT_LOCK_NAMESPACE: Final = 0x5056_5141  # "PVQA"


def bootstrap_partition(session: Session, tenant_id: str) -> bool:
    """Create the partition's ``audit_ledger_heads`` row (migration/bootstrap job only).

    Returns ``True`` when the row was created, ``False`` when it already existed.
    """
    if session.get(AuditLedgerHead, tenant_id) is not None:
        return False
    session.add(AuditLedgerHead(tenant_id=tenant_id, last_sequence=0,
                                last_record_hash=GENESIS_HASH, updated_at=utcnow()))
    session.flush()
    return True


def _to_record(row: AuditLedgerRow) -> AuditRecord:
    return AuditRecord(
        tenant_id=row.tenant_id, sequence=row.sequence, event_id=row.event_id,
        actor_id=row.actor_id, action=row.action,  # type: ignore[arg-type]
        resource_type=row.resource_type,  # type: ignore[arg-type]
        resource_id=row.resource_id, payload_json=dict(row.payload_json),
        payload_hash=row.payload_hash, prev_hash=row.prev_hash,
        record_hash=row.record_hash, created_at=row.created_at,
    )


def _to_checkpoint(row: LedgerCheckpointRow) -> LedgerCheckpoint:
    return LedgerCheckpoint(
        tenant_id=row.tenant_id, sequence=row.sequence, record_hash=row.record_hash,
        anchor_minio_key=row.anchor_minio_key, anchor_version_id=row.anchor_version_id,
        signing_key_id=row.signing_key_id, created_at=row.created_at,
    )


class SqlLedgerStore:
    """Ledger persistence over one SQLAlchemy session (caller owns the transaction)."""

    def __init__(self, session: Session) -> None:
        self._session = session

    # ----------------------------------------------------------------- helpers

    def _head_row(self, tenant_id: str, *, for_update: bool) -> AuditLedgerHead:
        stmt = select(AuditLedgerHead).where(AuditLedgerHead.tenant_id == tenant_id)
        if for_update:
            stmt = stmt.with_for_update()
        row = self._session.execute(stmt).scalar_one_or_none()
        if row is None:
            raise LedgerError(
                "Ledger partition is not bootstrapped",
                [{"field": "tenant_id", "issue": "no audit_ledger_heads row"}],
            )
        return row

    def lock_checkpoints(self, tenant_id: str) -> None:
        """Serialize checkpoint creation per partition (``pg_advisory_xact_lock``)."""
        if self._session.get_bind().dialect.name == "postgresql":
            self._session.execute(select(func.pg_advisory_xact_lock(
                _CHECKPOINT_LOCK_NAMESPACE, func.hashtext(tenant_id)
            )))

    # ----------------------------------------------------------------- LedgerStore

    def append(
        self, tenant_id: str, event_id: uuid.UUID, build: Callable[[LedgerHead], AuditRecord]
    ) -> tuple[AuditRecord, bool]:
        head_row = self._head_row(tenant_id, for_update=True)
        existing = self.find_event(tenant_id, event_id)
        if existing is not None:
            return existing, False
        head = LedgerHead(tenant_id, head_row.last_sequence, head_row.last_record_hash)
        record = build(head)
        if (
            record.tenant_id != tenant_id
            or record.event_id != event_id
            or record.sequence != head.last_sequence + 1
            or record.prev_hash != head.last_record_hash
        ):
            raise LedgerError(
                "Ledger append does not extend the partition head",
                [{"field": "sequence", "issue": f"expected {head.last_sequence + 1}"}],
            )
        self._session.add(AuditLedgerRow(
            tenant_id=record.tenant_id, sequence=record.sequence, event_id=record.event_id,
            actor_id=record.actor_id, action=record.action,
            resource_type=record.resource_type, resource_id=record.resource_id,
            payload_json=dict(record.payload_json), payload_hash=record.payload_hash,
            prev_hash=record.prev_hash, record_hash=record.record_hash,
            created_at=record.created_at,
        ))
        head_row.last_sequence = record.sequence
        head_row.last_record_hash = record.record_hash
        head_row.updated_at = utcnow()
        self._session.flush()
        return record, True

    def head(self, tenant_id: str) -> LedgerHead:
        row = self._head_row(tenant_id, for_update=False)
        return LedgerHead(tenant_id, row.last_sequence, row.last_record_hash)

    def read(
        self, tenant_id: str, from_sequence: int = 1, to_sequence: int | None = None
    ) -> list[AuditRecord]:
        stmt = (select(AuditLedgerRow)
                .where(AuditLedgerRow.tenant_id == tenant_id,
                       AuditLedgerRow.sequence >= from_sequence)
                .order_by(AuditLedgerRow.sequence))
        if to_sequence is not None:
            stmt = stmt.where(AuditLedgerRow.sequence <= to_sequence)
        return [_to_record(r) for r in self._session.execute(stmt).scalars()]

    def snapshot(
        self, tenant_id: str, from_sequence: int = 1, to_sequence: int | None = None
    ) -> LedgerSnapshot:
        """Consistent read; the caller opens the transaction ``REPEATABLE READ``."""
        head = self.head(tenant_id)
        predecessor = None
        if from_sequence > 1:
            found = self.read(tenant_id, from_sequence - 1, from_sequence - 1)
            predecessor = found[0] if found else None
        return LedgerSnapshot(
            head=head, records=self.read(tenant_id, from_sequence, to_sequence),
            predecessor=predecessor, checkpoint=self.latest_checkpoint(tenant_id),
        )

    def find_event(self, tenant_id: str, event_id: uuid.UUID) -> AuditRecord | None:
        row = self._session.execute(
            select(AuditLedgerRow).where(AuditLedgerRow.tenant_id == tenant_id,
                                         AuditLedgerRow.event_id == event_id)
        ).scalar_one_or_none()
        return _to_record(row) if row is not None else None

    def latest_checkpoint(self, tenant_id: str) -> LedgerCheckpoint | None:
        row = self._session.execute(
            select(LedgerCheckpointRow).where(LedgerCheckpointRow.tenant_id == tenant_id)
            .order_by(LedgerCheckpointRow.sequence.desc()).limit(1)
        ).scalar_one_or_none()
        return _to_checkpoint(row) if row is not None else None

    def get_checkpoint(self, tenant_id: str, sequence: int) -> LedgerCheckpoint | None:
        row = self._session.get(LedgerCheckpointRow, (tenant_id, sequence))
        return _to_checkpoint(row) if row is not None else None

    def save_checkpoint(self, checkpoint: LedgerCheckpoint) -> None:
        latest = self.latest_checkpoint(checkpoint.tenant_id)
        if latest is not None and checkpoint.sequence <= latest.sequence:
            raise CheckpointError(
                "Checkpoint anchors must be monotonic",
                [{"field": "sequence", "issue": f"must exceed {latest.sequence}"}],
            )
        self._session.add(LedgerCheckpointRow(
            tenant_id=checkpoint.tenant_id, sequence=checkpoint.sequence,
            record_hash=checkpoint.record_hash, anchor_minio_key=checkpoint.anchor_minio_key,
            anchor_version_id=checkpoint.anchor_version_id,
            signing_key_id=checkpoint.signing_key_id, created_at=checkpoint.created_at,
        ))
        self._session.flush()
