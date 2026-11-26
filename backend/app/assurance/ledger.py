"""Append-only SHA-256 hash-chained audit ledger with signed checkpoints.

Implements docs/SPEC.md Sections 1.1.4-1.1.6 and 3.4.5:

* record format ``pvqa-ledger-v1``: ``payload_hash`` = SHA-256 of the RFC 8785 canonical
  payload; ``record_hash`` = SHA-256 of the length-prefixed, ``|``-joined field string;
  per-partition gapless sequences starting at 1; ``prev_hash`` of sequence 1 is 64 zeros;
* a storage-agnostic :class:`LedgerStore` Protocol whose ``append`` contract mirrors the
  PostgreSQL ``SELECT ... FOR UPDATE`` head lock (Sprint 3 plugs in the SQL store), plus
  a thread-safe :class:`InMemoryLedgerStore`;
* Ed25519 checkpoint anchors over the RFC 8785 JSON of
  ``{ledger_id, tenant_id, sequence, record_hash}``, self-verified before being written
  to a WORM :class:`AnchorStore` and mirrored as ``ledger_checkpoints`` rows; the WORM
  listing (not the mirror) is authoritative for the latest anchor; checkpoint creation is
  serialized per tenant partition (the SQL store takes the equivalent
  ``pg_advisory_xact_lock`` on the partition), so concurrent checkpoint calls can never
  write diverging WORM versions for one sequence;
* :func:`verify_chain`, which recomputes every hash and reports payload / record-hash
  tampering, tenant relabelling, broken ``prev_hash`` links, sequence gaps or
  reordering, missing requested records, cross-partition splices, checkpoint signature
  or content mismatches, stale mirrors, and the unanchored tail.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import threading
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated, Any, Final, Literal, Protocol, cast

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

from backend.app.assurance.canonical_json import MAX_SAFE_INTEGER, canonicalize
from backend.app.assurance.errors import (
    CanonicalizationError,
    CheckpointError,
    LedgerError,
    LedgerRangeError,
)

RECORD_VERSION: Final = "pvqa-ledger-v1"
LEDGER_ID: Final = "petrovault-audit-v1"
GENESIS_HASH: Final = "0" * 64
ANCHOR_BUCKET: Final = "petrovault-ledger-anchors"

Sha256Hex = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
TenantId = Annotated[str, StringConstraints(min_length=1, max_length=64)]

LedgerAction = Literal[
    "well.create", "well.update", "well.delete",
    "curves.ingest", "curves.ingest_failed", "curves.version",
    "experiment.create", "experiment.start", "experiment.complete", "experiment.fail",
    "experiment.cancel",
    "export.script", "export.certificate",
    "ledger.verify", "ledger.checkpoint",
]
ResourceType = Literal["well", "well_curves", "ingest_job", "experiment", "ledger"]
BreakReason = Literal[
    "record_hash_mismatch", "payload_hash_mismatch", "prev_hash_mismatch",
    "sequence_gap", "checkpoint_mismatch", "checkpoint_signature_invalid",
]
VerificationScope = Literal["full", "range", "partial"]


# --------------------------------------------------------------------- hashing


def format_timestamp(value: datetime) -> str:
    """``YYYY-MM-DDTHH:MM:SS.ffffffZ`` in UTC with exactly six fractional digits."""
    if value.tzinfo is None:
        raise ValueError("timestamps must be timezone-aware")
    utc = value.astimezone(UTC)
    return f"{utc:%Y-%m-%dT%H:%M:%S}.{utc.microsecond:06d}Z"


def compute_payload_hash(payload: Mapping[str, Any]) -> str:
    """SHA-256 of the RFC 8785 canonical payload (rejects NaN/Infinity)."""
    return hashlib.sha256(canonicalize(payload)).hexdigest()


def _field(value: str) -> str:
    return f"{len(value.encode('utf-8'))}:{value}"


def compute_record_hash(
    tenant_id: str,
    sequence: int,
    event_id: str,
    actor_id: str,
    action: str,
    resource_type: str,
    resource_id: str,
    payload_hash: str,
    prev_hash: str,
    created_at_utc: str,
) -> str:
    """SPEC 1.1.4 ``pvqa-ledger-v1`` record hash (length-prefixed, ``|``-joined)."""
    fields = [
        RECORD_VERSION, tenant_id, str(sequence), event_id, actor_id, action,
        resource_type, resource_id, payload_hash, prev_hash, created_at_utc,
    ]
    canonical = "|".join(_field(f) for f in fields)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------- models


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class AuditRecord(_Model):
    """One ``audit_ledger`` row (the surrogate ``id`` is not part of the chain)."""

    tenant_id: TenantId
    sequence: int = Field(ge=1)
    event_id: uuid.UUID
    actor_id: Annotated[str, StringConstraints(min_length=1, max_length=255)]
    action: LedgerAction
    resource_type: ResourceType
    resource_id: uuid.UUID
    payload_json: dict[str, Any]
    payload_hash: Sha256Hex
    prev_hash: Sha256Hex
    record_hash: Sha256Hex
    created_at: datetime

    @field_validator("created_at")
    @classmethod
    def _utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("created_at must be timezone-aware")
        return v.astimezone(UTC)

    def expected_record_hash(self, tenant_id: str | None = None) -> str:
        """Recompute ``record_hash`` from the stored fields.

        ``tenant_id`` overrides the stored partition id (diagnostics only); the verifier
        hashes the *stored* label and separately requires it to equal the partition being
        verified, so neither a relabelled record nor a cross-partition splice validates.
        """
        return compute_record_hash(
            tenant_id if tenant_id is not None else self.tenant_id,
            self.sequence, str(self.event_id), self.actor_id, self.action,
            self.resource_type, str(self.resource_id), self.payload_hash, self.prev_hash,
            format_timestamp(self.created_at),
        )


@dataclass(frozen=True)
class LedgerHead:
    """``audit_ledger_heads`` row."""

    tenant_id: str
    last_sequence: int
    last_record_hash: str


class SignedCheckpoint(_Model):
    """WORM anchor document (SPEC 3.4.5)."""

    ledger_id: Literal["petrovault-audit-v1"] = LEDGER_ID
    tenant_id: TenantId
    sequence: int = Field(ge=1)
    record_hash: Sha256Hex
    signature: str

    def signing_input(self) -> bytes:
        return checkpoint_signing_input(
            self.ledger_id, self.tenant_id, self.sequence, self.record_hash
        )


class LedgerCheckpoint(_Model):
    """``ledger_checkpoints`` mirror row (SPEC 1.1.6)."""

    tenant_id: TenantId
    sequence: int = Field(ge=1)
    record_hash: Sha256Hex
    anchor_minio_key: Annotated[str, StringConstraints(min_length=1, max_length=1024)]
    anchor_version_id: Annotated[str, StringConstraints(min_length=1, max_length=255)]
    signing_key_id: Annotated[str, StringConstraints(min_length=1, max_length=128)]
    created_at: datetime


@dataclass(frozen=True)
class CheckpointAnchor:
    """An anchor document as read back from WORM storage plus its object metadata."""

    document: SignedCheckpoint
    signing_key_id: str
    anchor_version_id: str
    anchor_minio_key: str = ""


@dataclass(frozen=True)
class StoredAnchor:
    """One WORM object version: key, version id, raw body and signing-key metadata."""

    key: str
    version_id: str
    body: bytes
    signing_key_id: str


@dataclass(frozen=True)
class LedgerSnapshot:
    """One consistent read (SPEC 3.4.5 ``REPEATABLE READ``) of a partition.

    ``records`` are the requested range, ``predecessor`` the record at
    ``from_sequence - 1`` (``None`` for ``from_sequence = 1`` or when it is missing),
    ``checkpoint`` the latest ``ledger_checkpoints`` mirror row.
    """

    head: LedgerHead
    records: list[AuditRecord]
    predecessor: AuditRecord | None = None
    checkpoint: LedgerCheckpoint | None = None


class CheckpointStatus(_Model):
    sequence: int
    record_hash: str
    signature_valid: bool
    matches_ledger: bool | None
    anchor_version_id: str


class UnanchoredTail(_Model):
    from_sequence: int
    to_sequence: int
    count: int = Field(ge=1)


class LedgerVerificationResult(_Model):
    """``POST /audit/ledger/verify`` response body (SPEC 3.4.5).

    ``verification_scope`` (additive diagnostic) states what ``valid`` certifies:

    * ``full`` - every record from genesis to the partition head, checked against the
      latest WORM anchor;
    * ``range`` - the requested range, rooted either at genesis or at a verified WORM
      anchor covering the predecessor, with the anchor checked;
    * ``partial`` - only the internal links of the range were checked: its predecessor
      is not backed by a verified anchor and/or the anchor lies outside the range.
      ``valid = True`` with ``partial`` scope never certifies the chain.
    """

    valid: bool
    verification_scope: VerificationScope
    verified_entries: int = Field(ge=0)
    first_sequence: int | None
    last_sequence: int | None
    break_at_sequence: int | None = None
    break_reason: BreakReason | None = None
    expected_hash: str | None = None
    actual_hash: str | None = None
    latest_checkpoint: CheckpointStatus | None = None
    unanchored_tail: UnanchoredTail | None = None
    verification_timestamp: datetime

    @property
    def certified(self) -> bool:
        """True only for a valid chain whose prefix is anchored (scope ``full``/``range``)."""
        return self.valid and self.verification_scope != "partial"


# --------------------------------------------------------------------- signing


def checkpoint_signing_input(
    ledger_id: str, tenant_id: str, sequence: int, record_hash: str
) -> bytes:
    """RFC 8785 JSON of ``{ledger_id, tenant_id, sequence, record_hash}``."""
    return canonicalize({
        "ledger_id": ledger_id, "tenant_id": tenant_id,
        "sequence": sequence, "record_hash": record_hash,
    })


class CheckpointSigner(Protocol):
    key_id: str

    def sign(self, message: bytes) -> bytes: ...


class CheckpointVerifier(Protocol):
    def verify(self, key_id: str, message: bytes, signature: bytes) -> bool: ...


class Ed25519CheckpointSigner:
    """Offline Ed25519 checkpoint signing key (local PKI)."""

    def __init__(self, private_key: Ed25519PrivateKey, key_id: str) -> None:
        self._private_key = private_key
        self.key_id = key_id

    def sign(self, message: bytes) -> bytes:
        return self._private_key.sign(message)

    def public_key(self) -> Ed25519PublicKey:
        return self._private_key.public_key()


class Ed25519CheckpointVerifier:
    """Verifies anchors against a ``signing_key_id -> public key`` trust store."""

    def __init__(self, public_keys: Mapping[str, Ed25519PublicKey]) -> None:
        self._keys = dict(public_keys)

    def verify(self, key_id: str, message: bytes, signature: bytes) -> bool:
        key = self._keys.get(key_id)
        if key is None:
            return False
        try:
            key.verify(signature, message)
        except InvalidSignature:
            return False
        return True


def _decode_signature(text: str) -> bytes | None:
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None


def _signature_valid(anchor: CheckpointAnchor, verifier: CheckpointVerifier | None) -> bool:
    signature = _decode_signature(anchor.document.signature)
    return bool(
        verifier is not None
        and signature is not None
        and verifier.verify(anchor.signing_key_id, anchor.document.signing_input(), signature)
    )


# --------------------------------------------------------------------- storage


class LedgerStore(Protocol):
    """Persistence contract for the ledger (in-memory now, PostgreSQL in Sprint 3).

    ``append`` must run atomically per partition: lock the head row
    (``SELECT ... FOR UPDATE``), return the existing record unchanged when
    ``event_id`` was already appended (idempotent retry), otherwise call ``build`` with
    the locked head, insert the record and advance the head - all in one transaction.

    ``snapshot`` must read the head, the range, its predecessor and the latest mirror
    checkpoint in one consistent snapshot (``REPEATABLE READ``). Returned records must
    be isolated from the stored rows: mutating them can never alter the ledger.
    """

    def append(
        self, tenant_id: str, event_id: uuid.UUID, build: Callable[[LedgerHead], AuditRecord]
    ) -> tuple[AuditRecord, bool]: ...

    def head(self, tenant_id: str) -> LedgerHead: ...

    def read(
        self, tenant_id: str, from_sequence: int = 1, to_sequence: int | None = None
    ) -> list[AuditRecord]: ...

    def snapshot(
        self, tenant_id: str, from_sequence: int = 1, to_sequence: int | None = None
    ) -> LedgerSnapshot: ...

    def find_event(self, tenant_id: str, event_id: uuid.UUID) -> AuditRecord | None: ...

    def latest_checkpoint(self, tenant_id: str) -> LedgerCheckpoint | None: ...

    def get_checkpoint(self, tenant_id: str, sequence: int) -> LedgerCheckpoint | None: ...

    def save_checkpoint(self, checkpoint: LedgerCheckpoint) -> None: ...


class AnchorStore(Protocol):
    """WORM object storage (MinIO Object Lock COMPLIANCE) for checkpoint anchors.

    The WORM bucket - not the ``ledger_checkpoints`` mirror - is authoritative for which
    anchor is the latest: ``latest`` lists ``prefix`` (``ListObjectVersions``) and
    returns the newest version of the greatest key (keys embed the zero-padded
    sequence).
    """

    def put(self, key: str, body: bytes, *, signing_key_id: str) -> str:
        """Store ``body`` (with ``signing_key_id`` object metadata); return the version id."""
        ...

    def get(self, key: str, version_id: str) -> bytes | None: ...

    def latest(self, prefix: str) -> StoredAnchor | None: ...


class InMemoryAnchorStore:
    """Write-once in-memory anchor store (each put creates a new immutable version)."""

    def __init__(self) -> None:
        self._objects: dict[str, list[StoredAnchor]] = {}
        self._lock = threading.Lock()

    def put(self, key: str, body: bytes, *, signing_key_id: str) -> str:
        version_id = uuid.uuid4().hex
        with self._lock:
            self._objects.setdefault(key, []).append(
                StoredAnchor(key, version_id, bytes(body), signing_key_id)
            )
        return version_id

    def get(self, key: str, version_id: str) -> bytes | None:
        with self._lock:
            for obj in self._objects.get(key, []):
                if obj.version_id == version_id:
                    return obj.body
        return None

    def latest(self, prefix: str) -> StoredAnchor | None:
        with self._lock:
            keys = [k for k, versions in self._objects.items()
                    if k.startswith(prefix) and versions]
            return self._objects[max(keys)][-1] if keys else None


def _isolated(record: AuditRecord) -> AuditRecord:
    return record.model_copy(deep=True)


class InMemoryLedgerStore:
    """Thread-safe in-memory :class:`LedgerStore` honouring the SPEC 1.1.4 constraints.

    Partitions must be bootstrapped (head row created) before the first append, exactly
    as the migration job does for ``audit_ledger_heads``. Records are deep-copied on the
    way in and out, so callers can never mutate a stored audit record.
    """

    def __init__(self) -> None:
        self._guard = threading.Lock()
        self._locks: dict[str, threading.Lock] = {}
        self._heads: dict[str, LedgerHead] = {}
        self._records: dict[str, list[AuditRecord]] = {}
        self._events: dict[str, dict[uuid.UUID, AuditRecord]] = {}
        self._checkpoints: dict[str, list[LedgerCheckpoint]] = {}

    def bootstrap_partition(self, tenant_id: str) -> None:
        with self._guard:
            if tenant_id in self._heads:
                return
            self._locks[tenant_id] = threading.Lock()
            self._heads[tenant_id] = LedgerHead(tenant_id, 0, GENESIS_HASH)
            self._records[tenant_id] = []
            self._events[tenant_id] = {}
            self._checkpoints[tenant_id] = []

    def _partition_lock(self, tenant_id: str) -> threading.Lock:
        with self._guard:
            lock = self._locks.get(tenant_id)
        if lock is None:
            raise LedgerError(
                "Ledger partition is not bootstrapped",
                [{"field": "tenant_id", "issue": "no audit_ledger_heads row"}],
            )
        return lock

    def append(
        self, tenant_id: str, event_id: uuid.UUID, build: Callable[[LedgerHead], AuditRecord]
    ) -> tuple[AuditRecord, bool]:
        with self._partition_lock(tenant_id):  # == SELECT ... FOR UPDATE on the head
            existing = self._events[tenant_id].get(event_id)
            if existing is not None:
                return _isolated(existing), False
            head = self._heads[tenant_id]
            record = _isolated(build(head))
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
            self._records[tenant_id].append(record)
            self._events[tenant_id][event_id] = record
            self._heads[tenant_id] = LedgerHead(tenant_id, record.sequence, record.record_hash)
            return _isolated(record), True

    def head(self, tenant_id: str) -> LedgerHead:
        with self._partition_lock(tenant_id):
            return self._heads[tenant_id]

    def _range(
        self, tenant_id: str, from_sequence: int, to_sequence: int | None
    ) -> list[AuditRecord]:
        return [
            _isolated(r) for r in self._records[tenant_id]
            if r.sequence >= from_sequence and (to_sequence is None or r.sequence <= to_sequence)
        ]

    def read(
        self, tenant_id: str, from_sequence: int = 1, to_sequence: int | None = None
    ) -> list[AuditRecord]:
        with self._partition_lock(tenant_id):
            return self._range(tenant_id, from_sequence, to_sequence)

    def snapshot(
        self, tenant_id: str, from_sequence: int = 1, to_sequence: int | None = None
    ) -> LedgerSnapshot:
        with self._partition_lock(tenant_id):
            predecessor = None
            if from_sequence > 1:
                found = self._range(tenant_id, from_sequence - 1, from_sequence - 1)
                predecessor = found[0] if found else None
            rows = self._checkpoints[tenant_id]
            return LedgerSnapshot(
                head=self._heads[tenant_id],
                records=self._range(tenant_id, from_sequence, to_sequence),
                predecessor=predecessor,
                checkpoint=rows[-1] if rows else None,
            )

    def find_event(self, tenant_id: str, event_id: uuid.UUID) -> AuditRecord | None:
        with self._partition_lock(tenant_id):
            record = self._events[tenant_id].get(event_id)
            return _isolated(record) if record is not None else None

    def latest_checkpoint(self, tenant_id: str) -> LedgerCheckpoint | None:
        with self._partition_lock(tenant_id):
            rows = self._checkpoints[tenant_id]
            return rows[-1] if rows else None

    def get_checkpoint(self, tenant_id: str, sequence: int) -> LedgerCheckpoint | None:
        with self._partition_lock(tenant_id):
            return next(
                (r for r in self._checkpoints[tenant_id] if r.sequence == sequence), None
            )

    def save_checkpoint(self, checkpoint: LedgerCheckpoint) -> None:
        with self._partition_lock(checkpoint.tenant_id):
            rows = self._checkpoints[checkpoint.tenant_id]
            if rows and checkpoint.sequence <= rows[-1].sequence:
                raise CheckpointError(
                    "Checkpoint anchors must be monotonic",
                    [{"field": "sequence", "issue": f"must exceed {rows[-1].sequence}"}],
                )
            rows.append(checkpoint)


# --------------------------------------------------------------------- verification


def _tail(last_sequence: int | None, anchored: int) -> UnanchoredTail | None:
    if last_sequence is None or last_sequence <= anchored:
        return None
    return UnanchoredTail(
        from_sequence=anchored + 1, to_sequence=last_sequence, count=last_sequence - anchored
    )


def verify_chain(
    tenant_id: str,
    records: Sequence[AuditRecord],
    *,
    anchor: CheckpointAnchor | None = None,
    verifier: CheckpointVerifier | None = None,
    start_sequence: int = 1,
    start_prev_hash: str = GENESIS_HASH,
    complete: bool = True,
    expected_last: int | None = None,
    expected_last_hash: str | None = None,
    now: datetime | None = None,
) -> LedgerVerificationResult:
    """Recompute and check every link of a partition chain, then the latest anchor.

    Per record, in order: ``sequence`` must equal the expected gapless value
    (``sequence_gap``: deletion, duplication or reordering); ``payload_hash`` must equal
    SHA-256 of the canonical payload (``payload_hash_mismatch``); ``prev_hash`` must equal
    the previous record's hash (``prev_hash_mismatch``); the stored ``tenant_id`` must be
    the partition under verification and ``record_hash`` recomputed over that stored
    label must match (``record_hash_mismatch`` - catches relabelling and cross-partition
    splices).

    ``expected_last`` (the requested ``to_sequence`` or the head's ``last_sequence``)
    turns missing trailing records - or records beyond the head - into a
    ``sequence_gap``; ``expected_last_hash`` (the head's ``last_record_hash``) must match
    the last verified record.

    Then the anchor: its Ed25519 signature must verify (``checkpoint_signature_invalid``)
    and its ``tenant_id``/``sequence``/``record_hash`` must match the verified chain - or,
    when it anchors ``start_sequence - 1``, the seeded predecessor hash
    (``checkpoint_mismatch`` - catches truncation and consistent full-chain rewrites).
    Records after the anchored sequence are reported as ``unanchored_tail``; see
    :class:`LedgerVerificationResult` for ``verification_scope``.

    Args:
        complete: ``records`` runs to the partition head (``to_sequence`` was null), so
            an anchor beyond the last record means the chain was truncated.
    """
    verified_at = now or datetime.now(UTC)
    first = records[0].sequence if records else None
    last = max(r.sequence for r in records) if records else None

    break_at: int | None = None
    reason: BreakReason | None = None
    expected_hash: str | None = None
    actual_hash: str | None = None
    verified: dict[int, str] = {}
    expected_seq, expected_prev = start_sequence, start_prev_hash
    for record in records:
        if record.sequence != expected_seq or (
            expected_last is not None and record.sequence > expected_last
        ):
            break_at, reason = expected_seq, "sequence_gap"
            break
        payload_hash = compute_payload_hash(record.payload_json)
        if payload_hash != record.payload_hash:
            break_at, reason = expected_seq, "payload_hash_mismatch"
            expected_hash, actual_hash = payload_hash, record.payload_hash
            break
        if record.prev_hash != expected_prev:
            break_at, reason = expected_seq, "prev_hash_mismatch"
            expected_hash, actual_hash = expected_prev, record.prev_hash
            break
        record_hash = record.expected_record_hash(
            None if record.tenant_id == tenant_id else tenant_id
        )
        if record.tenant_id != tenant_id or record_hash != record.record_hash:
            break_at, reason = expected_seq, "record_hash_mismatch"
            expected_hash, actual_hash = record_hash, record.record_hash
            break
        verified[record.sequence] = record.record_hash
        expected_seq, expected_prev = expected_seq + 1, record.record_hash

    if reason is None and expected_last is not None and expected_seq <= expected_last:
        break_at, reason = expected_seq, "sequence_gap"  # requested records are missing
    if (
        reason is None and expected_last_hash is not None and verified
        and expected_prev != expected_last_hash
    ):
        break_at, reason = expected_seq - 1, "record_hash_mismatch"  # head row disagrees
        expected_hash, actual_hash = expected_last_hash, expected_prev

    status: CheckpointStatus | None = None
    anchored = start_sequence - 1
    prefix_anchored = start_sequence == 1
    anchor_in_scope = True
    if anchor is not None:
        doc = anchor.document
        signature_valid = _signature_valid(anchor, verifier)
        outside_range = doc.sequence < start_sequence - 1 or (
            not complete and (last is None or doc.sequence > last)
        )
        matches: bool | None
        if doc.tenant_id != tenant_id:
            matches = False
        elif doc.sequence in verified:
            matches = verified[doc.sequence] == doc.record_hash
        elif start_sequence > 1 and doc.sequence == start_sequence - 1:
            matches = start_prev_hash == doc.record_hash  # anchors the predecessor
        elif reason is None and outside_range:
            matches = None  # anchor lies outside the requested range
        else:
            matches = False  # chain broke before the anchor, or anchor beyond the head
        status = CheckpointStatus(
            sequence=doc.sequence, record_hash=doc.record_hash,
            signature_valid=signature_valid, matches_ledger=matches,
            anchor_version_id=anchor.anchor_version_id,
        )
        anchor_in_scope = matches is not None
        if signature_valid and matches is True:
            anchored = doc.sequence
            prefix_anchored = True
        if reason is None and not signature_valid:
            break_at, reason = doc.sequence, "checkpoint_signature_invalid"
        elif reason is None and matches is False:
            break_at, reason = doc.sequence, "checkpoint_mismatch"
            expected_hash = doc.record_hash
            actual_hash = verified.get(doc.sequence)

    scope: VerificationScope
    if not prefix_anchored or not anchor_in_scope:
        scope = "partial"
    elif start_sequence == 1 and complete:
        scope = "full"
    else:
        scope = "range"
    return LedgerVerificationResult(
        valid=reason is None,
        verification_scope=scope,
        verified_entries=len(verified),
        first_sequence=first,
        last_sequence=last,
        break_at_sequence=break_at,
        break_reason=reason,
        expected_hash=expected_hash,
        actual_hash=actual_hash,
        latest_checkpoint=status,
        unanchored_tail=_tail(last, max(anchored, start_sequence - 1)),
        verification_timestamp=verified_at,
    )


def _broken(
    result: LedgerVerificationResult,
    at: int,
    reason: BreakReason,
    expected_hash: str | None = None,
    actual_hash: str | None = None,
    *,
    override: bool = False,
) -> LedgerVerificationResult:
    """Mark a result as broken; an earlier break wins unless ``override`` is set."""
    if not result.valid and not override:
        return result
    return result.model_copy(update={
        "valid": False, "break_at_sequence": at, "break_reason": reason,
        "expected_hash": expected_hash, "actual_hash": actual_hash,
    })


# --------------------------------------------------------------------- service


def ledger_resource_id(tenant_id: str) -> uuid.UUID:
    """Stable ``resource_id`` for ``resource_type='ledger'`` records of a partition."""
    return uuid.uuid5(uuid.NAMESPACE_URL, f"{LEDGER_ID}/{tenant_id}")


def anchor_prefix(tenant_id: str) -> str:
    """WORM listing prefix for a partition's anchors inside :data:`ANCHOR_BUCKET`."""
    return f"{tenant_id}/checkpoints/"


def anchor_key(tenant_id: str, sequence: int) -> str:
    """Object key inside :data:`ANCHOR_BUCKET` (SPEC 3.4.5)."""
    return f"{anchor_prefix(tenant_id)}{sequence:020d}.json"


def _parse_int(text: str) -> int | float:
    """JSON integer hook: canonical text beyond 2**53 can only come from a double."""
    value = int(text)
    return value if abs(value) <= MAX_SAFE_INTEGER else float(text)


def load_canonical_payload(canonical: bytes) -> dict[str, Any]:
    """Parse RFC 8785 bytes back into a payload that re-canonicalizes byte-for-byte.

    ES number serialization prints large finite doubles (``1e20``) as plain digits;
    reading those as Python ints would exceed the safe-integer range and fail
    re-canonicalization during verification, so they are restored as floats.

    Raises:
        CanonicalizationError: the payload does not round-trip exactly.
    """
    payload = cast(dict[str, Any], json.loads(canonical, parse_int=_parse_int))
    if canonicalize(payload) != canonical:
        raise CanonicalizationError("Payload does not round-trip through canonical JSON")
    return payload


MirrorIssue = Literal["mirror_missing", "mirror_mismatch"]


class AuditLedger:
    """Append / verify / checkpoint service over a :class:`LedgerStore`."""

    def __init__(
        self,
        store: LedgerStore,
        anchors: AnchorStore,
        *,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._store = store
        self._anchors = anchors
        self._clock = clock
        self._checkpoint_guard = threading.Lock()
        self._checkpoint_locks: dict[str, threading.Lock] = {}

    def _checkpoint_lock(self, tenant_id: str) -> threading.Lock:
        """Per-partition lock serializing verify -> sign -> WORM put -> mirror -> audit."""
        with self._checkpoint_guard:
            lock = self._checkpoint_locks.get(tenant_id)
            if lock is None:
                lock = self._checkpoint_locks[tenant_id] = threading.Lock()
            return lock

    def append(
        self,
        *,
        tenant_id: str,
        event_id: uuid.UUID,
        actor_id: str,
        action: LedgerAction,
        resource_type: ResourceType,
        resource_id: uuid.UUID,
        payload: Mapping[str, Any],
    ) -> AuditRecord:
        """Append one record (idempotent per ``event_id``) and return it.

        The stored ``payload_json`` is the canonical form re-parsed (large doubles kept
        as floats), so what is stored re-canonicalizes byte-for-byte to what was hashed.
        """
        canonical = canonicalize(payload)
        stored_payload = load_canonical_payload(canonical)
        payload_hash = hashlib.sha256(canonical).hexdigest()
        created_at = self._clock()
        created_text = format_timestamp(created_at)

        def build(head: LedgerHead) -> AuditRecord:
            sequence = head.last_sequence + 1
            return AuditRecord(
                tenant_id=tenant_id, sequence=sequence, event_id=event_id,
                actor_id=actor_id, action=action, resource_type=resource_type,
                resource_id=resource_id, payload_json=stored_payload,
                payload_hash=payload_hash, prev_hash=head.last_record_hash,
                record_hash=compute_record_hash(
                    tenant_id, sequence, str(event_id), actor_id, action, resource_type,
                    str(resource_id), payload_hash, head.last_record_hash, created_text,
                ),
                created_at=created_at,
            )

        record, _ = self._store.append(tenant_id, event_id, build)
        return record

    # ------------------------------------------------------------- anchors

    def worm_anchor(self, tenant_id: str) -> CheckpointAnchor | None:
        """The latest anchor as listed directly in WORM storage (authoritative)."""
        stored = self._anchors.latest(anchor_prefix(tenant_id))
        if stored is None:
            return None
        try:
            document = SignedCheckpoint.model_validate_json(stored.body)
        except ValueError:
            document = None
        if (
            document is None or document.tenant_id != tenant_id
            or stored.key != anchor_key(tenant_id, document.sequence)
        ):
            # Unparseable or mis-keyed object: surface it as an unverifiable anchor.
            sequence_text = stored.key.rsplit("/", 1)[-1].removesuffix(".json")
            document = SignedCheckpoint(
                tenant_id=tenant_id,
                sequence=max(1, int(sequence_text)) if sequence_text.isdigit() else 1,
                record_hash=document.record_hash if document else GENESIS_HASH,
                signature="",
            )
        return CheckpointAnchor(document, stored.signing_key_id, stored.version_id, stored.key)

    def _mirror_anchor(self, row: LedgerCheckpoint) -> CheckpointAnchor:
        body = self._anchors.get(row.anchor_minio_key, row.anchor_version_id)
        if body is None:
            # The WORM object is missing: surface it as an unverifiable anchor.
            document = SignedCheckpoint(
                tenant_id=row.tenant_id, sequence=row.sequence,
                record_hash=row.record_hash, signature="",
            )
        else:
            document = SignedCheckpoint.model_validate_json(body)
        return CheckpointAnchor(
            document, row.signing_key_id, row.anchor_version_id, row.anchor_minio_key
        )

    def _anchor_state(
        self, tenant_id: str, mirror: LedgerCheckpoint | None
    ) -> tuple[CheckpointAnchor | None, MirrorIssue | None]:
        """Resolve the authoritative anchor and check the DB mirror against it.

        WORM wins: the mirror row must name exactly the latest WORM object (sequence,
        record hash, key, version id, signing key). A missing or stale mirror is an
        issue, never a reason to fall back to an older prefix. A mirror row whose WORM
        object is absent yields an unverifiable (unsigned) anchor.
        """
        worm = self.worm_anchor(tenant_id)
        if worm is None:
            return (self._mirror_anchor(mirror) if mirror is not None else None), None
        if mirror is None:
            return worm, "mirror_missing"
        consistent = (
            mirror.sequence, mirror.record_hash, mirror.anchor_minio_key,
            mirror.anchor_version_id, mirror.signing_key_id,
        ) == (
            worm.document.sequence, worm.document.record_hash, worm.anchor_minio_key,
            worm.anchor_version_id, worm.signing_key_id,
        )
        return worm, None if consistent else "mirror_mismatch"

    def latest_anchor(self, tenant_id: str) -> CheckpointAnchor | None:
        """The anchor verification uses: latest in WORM, else the mirror's object."""
        anchor, _ = self._anchor_state(tenant_id, self._store.latest_checkpoint(tenant_id))
        return anchor

    # ------------------------------------------------------------- verify

    def verify(
        self,
        tenant_id: str,
        verifier: CheckpointVerifier,
        *,
        from_sequence: int = 1,
        to_sequence: int | None = None,
    ) -> LedgerVerificationResult:
        """``POST /audit/ledger/verify`` for one partition.

        Head, range, predecessor and mirror come from one store snapshot; the anchor is
        the latest one listed in WORM. With ``from_sequence > 1`` the stored predecessor
        seeds the link check and the result is ``partial`` unless a verified WORM anchor
        covers it (see :class:`LedgerVerificationResult`).

        Raises:
            LedgerRangeError: ``from_sequence < 1``, ``to_sequence < from_sequence``, or
                an explicit range starting or ending past the partition head.
        """
        if from_sequence < 1 or (to_sequence is not None and to_sequence < from_sequence):
            raise LedgerRangeError(
                "Invalid verification range",
                [{"field": "from_sequence", "issue": "must be >= 1 and <= to_sequence"}],
            )
        snap = self._store.snapshot(tenant_id, from_sequence, to_sequence)
        head = snap.head
        full = from_sequence == 1 and to_sequence is None
        end = head.last_sequence if to_sequence is None else to_sequence
        if not full and (from_sequence > head.last_sequence or end > head.last_sequence):
            raise LedgerRangeError(
                "Verification range is empty or extends past the partition head",
                [{"field": "to_sequence" if to_sequence is not None else "from_sequence",
                  "issue": f"partition head is {head.last_sequence}"}],
            )
        anchor, mirror_issue = self._anchor_state(tenant_id, snap.checkpoint)
        predecessor = snap.predecessor
        start_prev = GENESIS_HASH
        if predecessor is not None:
            start_prev = predecessor.record_hash
        result = verify_chain(
            tenant_id, snap.records, anchor=anchor, verifier=verifier,
            start_sequence=from_sequence, start_prev_hash=start_prev,
            complete=to_sequence is None, expected_last=end,
            expected_last_hash=head.last_record_hash if to_sequence is None else None,
            now=self._clock(),
        )
        # A defective predecessor precedes (and explains) any break inside the range.
        if from_sequence > 1:
            if predecessor is None or predecessor.sequence != from_sequence - 1:
                result = _broken(result, from_sequence - 1, "sequence_gap", override=True)
            elif predecessor.tenant_id != tenant_id:
                result = _broken(result, from_sequence - 1, "record_hash_mismatch",
                                 predecessor.expected_record_hash(tenant_id),
                                 predecessor.record_hash, override=True)
        if mirror_issue is not None and anchor is not None:
            result = _broken(
                result, anchor.document.sequence, "checkpoint_mismatch",
                anchor.document.record_hash,
                snap.checkpoint.record_hash if snap.checkpoint is not None else None,
            )
        return result

    # ------------------------------------------------------------- checkpoint

    def checkpoint(
        self,
        tenant_id: str,
        signer: CheckpointSigner,
        verifier: CheckpointVerifier,
        *,
        actor_id: str,
        event_id: uuid.UUID,
    ) -> LedgerCheckpoint:
        """Anchor the current head: verify, sign, self-check, write WORM, mirror, audit.

        Serialized per tenant partition: concurrent calls for one partition run one at a
        time, each re-reading the head and WORM state under the lock, so two callers can
        never both anchor the same sequence (which would write two WORM versions of one
        key and leave the mirror pointing at the older one - ``checkpoint_mismatch``).
        A caller queued behind another checkpoint anchors the new head (which includes
        the first caller's ``ledger.checkpoint`` record).

        Idempotent and crash-safe:

        * a retry whose ``event_id`` already produced a ``ledger.checkpoint`` record
          returns that checkpoint's mirror row;
        * if the latest WORM anchor already covers the current head (a previous attempt
          wrote WORM but crashed before the mirror row and/or the audit record), the
          missing pieces are completed from the WORM object instead of failing the
          monotonicity check.

        Raises:
            CheckpointError: empty partition, a broken chain, a mirror that conflicts
                with WORM, a non-monotonic anchor, or a signature that does not verify
                under ``verifier`` and ``signer.key_id`` (checked before any WORM write).
            LedgerError: ``event_id`` was already used by a different action.
        """
        with self._checkpoint_lock(tenant_id):
            return self._checkpoint_locked(
                tenant_id, signer, verifier, actor_id=actor_id, event_id=event_id
            )

    def _checkpoint_locked(
        self,
        tenant_id: str,
        signer: CheckpointSigner,
        verifier: CheckpointVerifier,
        *,
        actor_id: str,
        event_id: uuid.UUID,
    ) -> LedgerCheckpoint:
        done = self._store.find_event(tenant_id, event_id)
        if done is not None:
            return self._completed_checkpoint(tenant_id, done)

        snap = self._store.snapshot(tenant_id)
        if not snap.records:
            raise CheckpointError(
                "Cannot checkpoint an empty ledger",
                [{"field": "sequence", "issue": "partition has no records"}],
            )
        anchor, mirror_issue = self._anchor_state(tenant_id, snap.checkpoint)
        result = verify_chain(
            tenant_id, snap.records, anchor=anchor, verifier=verifier,
            expected_last=snap.head.last_sequence,
            expected_last_hash=snap.head.last_record_hash, now=self._clock(),
        )
        if not result.valid:
            raise CheckpointError(
                "Refusing to anchor an invalid chain",
                [{"field": "sequence",
                  "issue": f"{result.break_reason} at {result.break_at_sequence}"}],
            )
        head = snap.records[-1]

        if anchor is not None and anchor.document.sequence == head.sequence:
            # Same-head retry: WORM already holds a verified anchor for this head.
            row = self._repair_mirror(tenant_id, anchor, snap.checkpoint, mirror_issue)
            self._append_checkpoint_record(tenant_id, row, actor_id, event_id)
            return row
        if mirror_issue is not None:
            raise CheckpointError(
                "Checkpoint mirror is inconsistent with WORM storage",
                [{"field": "ledger_checkpoints", "issue": mirror_issue}],
            )
        if anchor is not None and head.sequence <= anchor.document.sequence:
            raise CheckpointError(
                "Checkpoint anchors must be monotonic",
                [{"field": "sequence", "issue": f"must exceed {anchor.document.sequence}"}],
            )

        unsigned = checkpoint_signing_input(LEDGER_ID, tenant_id, head.sequence,
                                            head.record_hash)
        signature = signer.sign(unsigned)
        if not verifier.verify(signer.key_id, unsigned, signature):
            raise CheckpointError(
                "Checkpoint signature does not verify under the configured key",
                [{"field": "signing_key_id", "issue": "signature self-check failed"}],
            )
        document = SignedCheckpoint(
            tenant_id=tenant_id, sequence=head.sequence, record_hash=head.record_hash,
            signature=base64.b64encode(signature).decode("ascii"),
        )
        key = anchor_key(tenant_id, head.sequence)
        version_id = self._anchors.put(
            key, canonicalize(document.model_dump()), signing_key_id=signer.key_id
        )
        row = LedgerCheckpoint(
            tenant_id=tenant_id, sequence=head.sequence, record_hash=head.record_hash,
            anchor_minio_key=key, anchor_version_id=version_id,
            signing_key_id=signer.key_id, created_at=self._clock(),
        )
        self._store.save_checkpoint(row)
        self._append_checkpoint_record(tenant_id, row, actor_id, event_id)
        return row

    def _completed_checkpoint(self, tenant_id: str, record: AuditRecord) -> LedgerCheckpoint:
        sequence = record.payload_json.get("sequence")
        if record.action != "ledger.checkpoint" or not isinstance(sequence, int):
            raise LedgerError(
                "Event id already used by a different ledger action",
                [{"field": "event_id", "issue": "not a ledger.checkpoint event"}],
            )
        row = self._store.get_checkpoint(tenant_id, sequence)
        if row is None:
            raise CheckpointError(
                "Checkpoint audit record has no mirror row",
                [{"field": "sequence", "issue": f"no ledger_checkpoints row {sequence}"}],
            )
        return row

    def _repair_mirror(
        self,
        tenant_id: str,
        anchor: CheckpointAnchor,
        mirror: LedgerCheckpoint | None,
        issue: MirrorIssue | None,
    ) -> LedgerCheckpoint:
        if issue is None and mirror is not None:
            return mirror
        if mirror is not None and mirror.sequence >= anchor.document.sequence:
            raise CheckpointError(
                "Checkpoint mirror is inconsistent with WORM storage",
                [{"field": "ledger_checkpoints", "issue": "mirror_mismatch"}],
            )
        row = LedgerCheckpoint(
            tenant_id=tenant_id, sequence=anchor.document.sequence,
            record_hash=anchor.document.record_hash,
            anchor_minio_key=anchor.anchor_minio_key,
            anchor_version_id=anchor.anchor_version_id,
            signing_key_id=anchor.signing_key_id, created_at=self._clock(),
        )
        self._store.save_checkpoint(row)
        return row

    def _append_checkpoint_record(
        self, tenant_id: str, row: LedgerCheckpoint, actor_id: str, event_id: uuid.UUID
    ) -> None:
        self.append(
            tenant_id=tenant_id, event_id=event_id, actor_id=actor_id,
            action="ledger.checkpoint", resource_type="ledger",
            resource_id=ledger_resource_id(tenant_id),
            payload={
                "ledger_id": LEDGER_ID, "sequence": row.sequence,
                "record_hash": row.record_hash, "anchor_bucket": ANCHOR_BUCKET,
                "anchor_minio_key": row.anchor_minio_key,
                "anchor_version_id": row.anchor_version_id,
                "signing_key_id": row.signing_key_id,
            },
        )
