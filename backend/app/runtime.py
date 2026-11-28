"""Process runtime: settings, DB, storage brokers, signing keys and the task dispatcher.

The API and the Celery worker share one :class:`Runtime`. Production builds it from the
environment (:func:`production_runtime`); tests build it from hermetic parts (SQLite,
:class:`InMemoryObjectStore`, generated Ed25519 keys) and register it with
:func:`set_runtime` so eager Celery tasks resolve the same instance. A standalone
Celery worker (no FastAPI process) initializes its runtime itself through
:func:`ensure_runtime` (``worker_process_init`` + lazy fallback in :func:`get_runtime`).
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from sqlalchemy import Engine

from backend.app.assurance.ledger import (
    Ed25519CheckpointSigner,
    Ed25519CheckpointVerifier,
)
from backend.app.config import Settings, StorageRole, enforce_transport_security
from backend.app.db.session import (
    SessionFactory,
    create_db_engine,
    create_session_factory,
)
from backend.app.storage.broker import StorageBroker
from backend.app.storage.keys import ALL_BUCKETS
from backend.app.storage.object_store import InMemoryObjectStore, ObjectStore


class TaskDispatcher(Protocol):
    """Enqueues opaque job ids only (SPEC 3.5); nothing else is ever sent."""

    def enqueue_ingest(self, job_id: uuid.UUID) -> None: ...

    def enqueue_experiment(self, job_id: uuid.UUID) -> None: ...


@dataclass
class RecordingDispatcher:
    """Dispatcher that only records job ids (tests that drive workers manually)."""

    ingest: list[uuid.UUID] = field(default_factory=list)
    experiments: list[uuid.UUID] = field(default_factory=list)

    def enqueue_ingest(self, job_id: uuid.UUID) -> None:
        self.ingest.append(job_id)

    def enqueue_experiment(self, job_id: uuid.UUID) -> None:
        self.experiments.append(job_id)


@dataclass(frozen=True)
class Keyring:
    """Offline Ed25519 keys (local PKI) with *separate* trust stores.

    * ``checkpoint`` signs ledger checkpoints; :attr:`checkpoint_verifier` trusts only
      checkpoint keys (the active one plus ``checkpoint_trust``, e.g. rotated keys).
    * ``export`` signs prediction-parity bundles and assurance certificates;
      :attr:`export_verifier` trusts only export keys.

    A key of one trust domain can never validate an artifact of the other: an anchor
    signed with the export key is ``checkpoint_signature_invalid``, and a bundle or
    certificate signed with the checkpoint key does not verify.
    """

    checkpoint: Ed25519CheckpointSigner
    export: Ed25519CheckpointSigner
    checkpoint_trust: Mapping[str, Ed25519PublicKey] = field(default_factory=dict)
    export_trust: Mapping[str, Ed25519PublicKey] = field(default_factory=dict)

    def __post_init__(self) -> None:
        overlap = ({self.checkpoint.key_id, *self.checkpoint_trust}
                   & {self.export.key_id, *self.export_trust})
        if overlap:
            raise ValueError("a key id cannot be trusted for both checkpoints and exports")

    @property
    def checkpoint_verifier(self) -> Ed25519CheckpointVerifier:
        return Ed25519CheckpointVerifier({
            **self.checkpoint_trust, self.checkpoint.key_id: self.checkpoint.public_key(),
        })

    @property
    def export_verifier(self) -> Ed25519CheckpointVerifier:
        return Ed25519CheckpointVerifier({
            **self.export_trust, self.export.key_id: self.export.public_key(),
        })

    @classmethod
    def generate(cls, prefix: str = "pv-test") -> Keyring:
        return cls(
            checkpoint=Ed25519CheckpointSigner(Ed25519PrivateKey.generate(),
                                               f"{prefix}-checkpoint-ed25519"),
            export=Ed25519CheckpointSigner(Ed25519PrivateKey.generate(),
                                           f"{prefix}-export-ed25519"),
        )

    @classmethod
    def from_pem_files(cls, checkpoint: tuple[Path, str], export: tuple[Path, str]) -> Keyring:
        def load(path: Path, key_id: str) -> Ed25519CheckpointSigner:
            key = load_pem_private_key(path.read_bytes(), password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise TypeError("signing keys must be Ed25519")
            return Ed25519CheckpointSigner(key, key_id)

        return cls(checkpoint=load(*checkpoint), export=load(*export))


ReadinessCheck = Callable[[], None]


@dataclass
class Runtime:
    """Process wiring.

    ``broker`` is bound to this process's storage identity (API or worker);
    ``verifier_broker`` to the WORM-anchor verifier identity used for ledger
    checkpoints and verification (``None``: reuse ``broker``, as in tests).
    """

    settings: Settings
    engine: Engine
    session_factory: SessionFactory
    broker: StorageBroker
    keyring: Keyring
    dispatcher: TaskDispatcher
    verifier_broker: StorageBroker | None = None
    redis_check: ReadinessCheck | None = None
    clock: Callable[[], datetime] = field(default=lambda: datetime.now(UTC))

    @property
    def anchor_broker(self) -> StorageBroker:
        """Broker for ``petrovault-ledger-anchors`` (verifier identity when bound)."""
        return self.verifier_broker if self.verifier_broker is not None else self.broker

    @classmethod
    def build(
        cls, settings: Settings, *, store: ObjectStore | None = None,
        keyring: Keyring | None = None, dispatcher: TaskDispatcher | None = None,
        engine: Engine | None = None, verifier_store: ObjectStore | None = None,
    ) -> Runtime:
        db = engine or create_db_engine(settings.database_url)
        if store is None:
            store = InMemoryObjectStore(ALL_BUCKETS)
        return cls(
            settings=settings, engine=db, session_factory=create_session_factory(db),
            broker=StorageBroker(store), keyring=keyring or Keyring.generate(),
            dispatcher=dispatcher or RecordingDispatcher(),
            verifier_broker=StorageBroker(verifier_store) if verifier_store else None,
        )


def production_runtime(settings: Settings) -> Runtime:  # pragma: no cover - live services
    """Runtime wired to MinIO (role-bound identities), PEM keys and Celery.

    Shared by the API (``create_app``) and a standalone worker (:func:`ensure_runtime`),
    so both refuse plaintext dependency URLs outside ``local-dev`` (SPEC 6.1.4) before
    opening any connection.
    """
    import os

    from backend.app.storage.s3 import S3ObjectStore
    from backend.app.workers.celery_app import create_celery
    from backend.app.workers.tasks import CeleryDispatcher

    enforce_transport_security(settings)
    if not settings.minio_endpoint:
        raise RuntimeError("MINIO_ENDPOINT is required")
    endpoint = settings.minio_endpoint

    def store_for(role: StorageRole) -> S3ObjectStore:
        credentials = settings.credentials_for(role)
        return S3ObjectStore.from_settings(
            endpoint=endpoint, access_key=credentials.access_key,
            secret_key=credentials.secret_key, region=settings.minio_region,
            ca_file=settings.minio_ca_file,
        )

    keyring = Keyring.from_pem_files(
        (Path(os.environ["PV_CHECKPOINT_KEY_FILE"]), os.environ["PV_CHECKPOINT_KEY_ID"]),
        (Path(os.environ["PV_EXPORT_KEY_FILE"]), os.environ["PV_EXPORT_KEY_ID"]),
    )
    celery = create_celery(settings)

    def redis_check() -> None:
        with celery.connection_for_write() as connection:
            connection.ensure_connection(max_retries=1)

    runtime = Runtime.build(settings, store=store_for(settings.process_role),
                            verifier_store=store_for("verifier"), keyring=keyring,
                            dispatcher=CeleryDispatcher(celery))
    runtime.redis_check = redis_check
    return runtime


RuntimeFactory = Callable[[], Runtime]


def _default_factory() -> Runtime:  # pragma: no cover - live services
    return production_runtime(Settings.from_env())


_lock = threading.RLock()
_runtime: Runtime | None = None
_factory: RuntimeFactory = _default_factory


def set_runtime(runtime: Runtime | None) -> None:
    global _runtime
    with _lock:
        _runtime = runtime


def set_runtime_factory(factory: RuntimeFactory | None) -> None:
    """Override how an unset runtime is built (tests); ``None`` restores production."""
    global _factory
    with _lock:
        _factory = factory if factory is not None else _default_factory


def ensure_runtime() -> Runtime:
    """Return the process runtime, building it from the factory on first use.

    Called from Celery's ``worker_process_init`` so a standalone worker (no FastAPI
    process, hence no ``create_app``) boots its runtime in every pool process, and
    lazily from :func:`get_runtime` for pools that never emit that signal.
    """
    global _runtime
    with _lock:
        if _runtime is None:
            _runtime = _factory()
        return _runtime


def get_runtime() -> Runtime:
    return ensure_runtime()
