"""Storage broker: the single path for object reads/writes (SPEC 1.2.4).

* **Content addressing** - every write computes SHA-256 over the exact bytes *before*
  the ``PUT``, stores it as object metadata and hands it to the store, which has the
  server verify the uploaded bytes (S3 ``x-amz-checksum-sha256``) and checks the PUT
  response (version id, returned checksum / ETag). No ``GetObject`` is needed, so
  write-only identities (the API on ``petrovault-raw``, the worker on artifact
  buckets) can write under least privilege. Every read names an exact version and
  verifies the digest recorded in the DB manifest row before returning bytes.
* **Atomic DB + object writes** - :meth:`StorageBroker.unit_of_work` tracks the object
  versions written while a DB transaction is open. Tracked versions are deleted only
  on a *confirmed* pre-commit rollback. Once ``COMMIT`` has been sent (see
  :meth:`UnitOfWork.mark_commit_started`, wired to ``tenant_transaction``'s
  ``before_commit``) a failure is ambiguous - the rows referencing the objects may be
  durable - so nothing is deleted and each version is logged (bucket, key, version id)
  for the privileged janitor to reconcile. If the runtime identity may not delete
  (production least privilege), the orphan is likewise logged.
"""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field

from backend.app.storage.object_store import (
    IntegrityViolation,
    ObjectStore,
    StorageAccessDenied,
    StorageError,
)

logger = logging.getLogger(__name__)

SHA256_METADATA_KEY = "sha256"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class StoredObject:
    bucket: str
    key: str
    version_id: str
    sha256: str
    size_bytes: int


@dataclass
class UnitOfWork:
    """Objects written inside one DB transaction (discarded only on confirmed rollback)."""

    broker: StorageBroker
    written: list[StoredObject] = field(default_factory=list)
    commit_started: bool = False

    def put(self, bucket: str, key: str, body: bytes,
            metadata: Mapping[str, str] | None = None) -> StoredObject:
        stored = self.broker.put(bucket, key, body, metadata)
        self.written.append(stored)
        return stored

    def mark_commit_started(self) -> None:
        """``before_commit`` hook: from here on a failure is ambiguous, never cleaned."""
        self.commit_started = True


def _log_fields(stored: StoredObject) -> dict[str, str]:
    return {"orphan_bucket": stored.bucket, "orphan_key": stored.key,
            "orphan_version_id": stored.version_id, "orphan_sha256": stored.sha256}


class StorageBroker:
    def __init__(self, store: ObjectStore) -> None:
        self.store = store
        self.orphans: list[StoredObject] = []

    def put(self, bucket: str, key: str, body: bytes,
            metadata: Mapping[str, str] | None = None) -> StoredObject:
        digest = sha256_hex(body)  # computed over the exact bytes before the PUT
        version_id = self.store.put(bucket, key, body,
                                    {**dict(metadata or {}), SHA256_METADATA_KEY: digest},
                                    sha256=digest)
        if not version_id:
            raise IntegrityViolation("object store returned no version id")
        return StoredObject(bucket, key, version_id, digest, len(body))

    def read(self, ref: StoredObject) -> bytes:
        return self.read_verified(ref.bucket, ref.key, ref.version_id, ref.sha256)

    def read_verified(self, bucket: str, key: str, version_id: str, sha256: str) -> bytes:
        body = self.store.get(bucket, key, version_id).body
        if sha256_hex(body) != sha256:
            raise IntegrityViolation("stored object failed SHA-256 verification")
        return body

    def discard(self, stored: StoredObject) -> None:
        """Remove an unreferenced version; record it as an orphan if that is refused."""
        try:
            self.store.delete_version(stored.bucket, stored.key, stored.version_id)
        except (StorageAccessDenied, StorageError):
            self.orphans.append(stored)
            logger.warning(
                "orphaned object version could not be deleted; recorded for janitor: "
                "bucket=%s key=%s version_id=%s", stored.bucket, stored.key,
                stored.version_id, extra=_log_fields(stored))

    def retain_ambiguous(self, stored: StoredObject) -> None:
        """Commit outcome unknown: keep the version (it may be referenced) and log it."""
        self.orphans.append(stored)
        logger.error(
            "commit outcome ambiguous; object version retained for reconciliation: "
            "bucket=%s key=%s version_id=%s", stored.bucket, stored.key,
            stored.version_id, extra=_log_fields(stored))

    @contextmanager
    def unit_of_work(self) -> Iterator[UnitOfWork]:
        """``with broker.unit_of_work() as uow`` around a DB transaction.

        Enter the unit of work *outside* the DB transaction and open the transaction
        with ``before_commit=uow.mark_commit_started`` so a rollback is told apart from
        a commit whose outcome is unknown.
        """
        uow = UnitOfWork(self)
        try:
            yield uow
        except BaseException:
            for stored in reversed(uow.written):
                if uow.commit_started:
                    self.retain_ambiguous(stored)
                else:
                    self.discard(stored)
            raise
