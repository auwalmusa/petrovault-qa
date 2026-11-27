"""Versioned object-store contract plus a hermetic in-memory implementation.

Buckets are always versioned (SPEC 1.2.1): every ``put`` creates a new immutable
version and returns its id; reads always name an exact version. ``delete_version`` is
used only for orphan cleanup (an object written for a transaction that then rolled
back); runtime identities may lack ``s3:DeleteObjectVersion`` (SPEC 1.2.4), in which
case the implementation raises :class:`StorageAccessDenied` and the broker records the
orphan for the privileged janitor instead.
"""

from __future__ import annotations

import hashlib
import threading
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Protocol


class StorageError(Exception):
    """Base storage failure (sanitized; never carries keys or endpoints in ``str``)."""


class StorageUnavailable(StorageError):
    """Transient dependency failure (retryable)."""


class ObjectNotFound(StorageError):
    """The requested bucket/key/version does not exist."""


class IntegrityViolation(StorageError):
    """Stored bytes do not match the expected SHA-256."""


class StorageAccessDenied(StorageError):
    """The runtime identity is not permitted to perform the operation."""


@dataclass(frozen=True)
class ObjectVersion:
    bucket: str
    key: str
    version_id: str
    body: bytes
    metadata: dict[str, str] = field(default_factory=dict)


class ObjectStore(Protocol):
    def put(self, bucket: str, key: str, body: bytes,
            metadata: Mapping[str, str] | None = None, *, sha256: str | None = None) -> str:
        """Write a new version; returns its version id.

        With ``sha256`` the store must reject the write (:class:`IntegrityViolation`)
        unless the bytes it persisted hash to that digest - verified from the write
        itself, never by a follow-up ``GetObject``.
        """
        ...

    def get(self, bucket: str, key: str, version_id: str) -> ObjectVersion: ...

    def latest(self, bucket: str, prefix: str) -> ObjectVersion | None:
        """Newest version of the lexicographically greatest key under ``prefix``."""
        ...

    def delete_version(self, bucket: str, key: str, version_id: str) -> None: ...

    def check(self, buckets: tuple[str, ...]) -> None:
        """Readiness: every bucket exists (raises :class:`StorageUnavailable`)."""
        ...


FaultHook = Callable[[str, str, str], None]


class InMemoryObjectStore:
    """Thread-safe versioned object store for tests and local development.

    ``fault`` is an optional hook ``(operation, bucket, key)`` invoked before every
    operation; tests use it to inject outages, corruption or access-denied failures.
    ``allow_delete=False`` mirrors the production least-privilege identities.
    """

    def __init__(self, buckets: tuple[str, ...] = (), *, allow_delete: bool = True) -> None:
        self._lock = threading.Lock()
        self._objects: dict[tuple[str, str], list[ObjectVersion]] = {}
        self._buckets = set(buckets)
        self.allow_delete = allow_delete
        self.fault: FaultHook | None = None
        # Test hook: simulate bytes corrupted in transit (what the server receives).
        self.put_transform: Callable[[bytes], bytes] | None = None

    def _hook(self, operation: str, bucket: str, key: str) -> None:
        if self.fault is not None:
            self.fault(operation, bucket, key)

    def create_bucket(self, bucket: str) -> None:
        with self._lock:
            self._buckets.add(bucket)

    def put(self, bucket: str, key: str, body: bytes,
            metadata: Mapping[str, str] | None = None, *, sha256: str | None = None) -> str:
        self._hook("put", bucket, key)
        version_id = uuid.uuid4().hex
        received = self.put_transform(body) if self.put_transform is not None else body
        if sha256 is not None and hashlib.sha256(received).hexdigest() != sha256:
            raise IntegrityViolation("uploaded bytes failed SHA-256 verification")
        body = received
        with self._lock:
            if bucket not in self._buckets:
                raise ObjectNotFound("bucket does not exist")
            self._objects.setdefault((bucket, key), []).append(
                ObjectVersion(bucket, key, version_id, bytes(body), dict(metadata or {}))
            )
        return version_id

    def get(self, bucket: str, key: str, version_id: str) -> ObjectVersion:
        self._hook("get", bucket, key)
        with self._lock:
            for version in self._objects.get((bucket, key), []):
                if version.version_id == version_id:
                    return version
        raise ObjectNotFound("object version not found")

    def latest(self, bucket: str, prefix: str) -> ObjectVersion | None:
        self._hook("list", bucket, prefix)
        with self._lock:
            keys = [k for (b, k), versions in self._objects.items()
                    if b == bucket and k.startswith(prefix) and versions]
            return self._objects[(bucket, max(keys))][-1] if keys else None

    def delete_version(self, bucket: str, key: str, version_id: str) -> None:
        self._hook("delete", bucket, key)
        if not self.allow_delete:
            raise StorageAccessDenied("delete not permitted")
        with self._lock:
            versions = self._objects.get((bucket, key), [])
            self._objects[(bucket, key)] = [v for v in versions if v.version_id != version_id]

    def check(self, buckets: tuple[str, ...]) -> None:
        self._hook("check", "", "")
        with self._lock:
            missing = set(buckets) - self._buckets
        if missing:
            raise StorageUnavailable("bucket missing")

    # ----------------------------------------------------------------- test helpers

    def versions(self, bucket: str, key: str) -> list[ObjectVersion]:
        with self._lock:
            return list(self._objects.get((bucket, key), []))

    def keys(self, bucket: str) -> list[str]:
        with self._lock:
            return sorted(k for (b, k), v in self._objects.items() if b == bucket and v)

    def overwrite_body(self, bucket: str, key: str, version_id: str, body: bytes) -> None:
        """Simulate at-rest corruption of one stored version."""
        with self._lock:
            versions = self._objects[(bucket, key)]
            self._objects[(bucket, key)] = [
                ObjectVersion(v.bucket, v.key, v.version_id, body, v.metadata)
                if v.version_id == version_id else v
                for v in versions
            ]
