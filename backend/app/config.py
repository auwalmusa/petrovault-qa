"""Runtime settings loaded from the environment (docs/SPEC.md Section 6.1.3).

Secrets are read from ``*_FILE`` paths (Docker/Kubernetes secrets) in preference to
plain variables, so credentials never need to appear in the process environment. Every
value has a hermetic default suitable for local tests; production deployments supply
all of them through the compose/Helm manifests.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, Literal

AuthMode = Literal["development", "disabled"]
ProcessRole = Literal["api", "worker"]
StorageRole = Literal["api", "worker", "verifier"]
STORAGE_ROLES: Final[tuple[StorageRole, ...]] = ("api", "worker", "verifier")

DEFAULT_MAX_UPLOAD_BYTES: Final = 100 * 1024 * 1024  # SPEC 3.4.3: 100 MB
DEFAULT_LEASE_SECONDS: Final = 300  # SPEC 3.5: 5 minutes
DEFAULT_MAX_ATTEMPTS: Final = 3  # SPEC 3.5: max_retries = 3


def _read(env: Mapping[str, str], name: str, default: str | None = None) -> str | None:
    """``NAME_FILE`` (secret file, trailing newline stripped) wins over ``NAME``."""
    path = env.get(f"{name}_FILE")
    if path:
        return Path(path).read_text(encoding="utf-8").strip()
    return env.get(name, default)


def _bool(value: str | None, default: bool) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _csv(value: str | None, default: tuple[str, ...]) -> tuple[str, ...]:
    if value is None:
        return default
    return tuple(v.strip() for v in value.split(",") if v.strip())


@dataclass(frozen=True)
class StorageCredentials:
    """One MinIO identity (SPEC 1.2.4 least privilege)."""

    access_key: str | None = None
    secret_key: str | None = None


def _storage_credentials(source: Mapping[str, str]) -> dict[str, StorageCredentials]:
    """Per-role identities; ``MINIO_<ROLE>_ACCESS_KEY`` wins over the shared pair.

    * ``api`` - PutObject on ``petrovault-raw`` (write-only) / ``petrovault-certs``,
      GetObject on curves/models/shap/exports;
    * ``worker`` - GetObject on raw/curves, PutObject on curves/models/shap/exports
      (write-only artifact buckets);
    * ``verifier`` - Put/Get/List on ``petrovault-ledger-anchors`` (WORM checkpoints).
    """
    shared = StorageCredentials(_read(source, "MINIO_ACCESS_KEY"),
                                _read(source, "MINIO_SECRET_KEY"))
    roles: dict[str, StorageCredentials] = {}
    for role in STORAGE_ROLES:
        prefix = f"MINIO_{role.upper()}"
        access = _read(source, f"{prefix}_ACCESS_KEY")
        roles[role] = (StorageCredentials(access, _read(source, f"{prefix}_SECRET_KEY"))
                       if access else shared)
    return roles


@dataclass(frozen=True)
class Settings:
    """Immutable process configuration.

    ``auth_mode`` is the T-13 placeholder for the T-14 OAuth2/JWT authenticator:
    ``development`` resolves every request to the configured development principal
    (local/tests only); ``disabled`` fails closed (every data endpoint returns 401).
    """

    database_url: str = "sqlite://"
    redis_url: str = "memory://"
    celery_result_backend: str = "cache+memory://"
    celery_always_eager: bool = False
    minio_endpoint: str | None = None
    minio_access_key: str | None = None
    minio_secret_key: str | None = None
    minio_region: str = "us-east-1"
    minio_ca_file: str | None = None
    max_upload_bytes: int = DEFAULT_MAX_UPLOAD_BYTES
    lease_seconds: int = DEFAULT_LEASE_SECONDS
    max_attempts: int = DEFAULT_MAX_ATTEMPTS
    auth_mode: AuthMode = "disabled"
    dev_actor_id: str = "dev-local-principal"
    dev_roles: tuple[str, ...] = ("admin",)
    dev_permissions: tuple[str, ...] = ("export:script",)
    wheelhouse_path: Path | None = None
    worker_id: str = field(default_factory=lambda: f"worker-{os.getpid()}")
    process_role: ProcessRole = "api"
    storage_credentials: Mapping[str, StorageCredentials] = field(default_factory=dict)

    def credentials_for(self, role: StorageRole) -> StorageCredentials:
        """The identity for ``role``, falling back to the shared MinIO pair."""
        return self.storage_credentials.get(
            role, StorageCredentials(self.minio_access_key, self.minio_secret_key))

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        source = os.environ if env is None else env
        mode = (source.get("PV_AUTH_MODE") or "disabled").strip().lower()
        if mode not in ("development", "disabled"):
            raise ValueError("PV_AUTH_MODE must be 'development' or 'disabled'")
        auth_mode: AuthMode = "development" if mode == "development" else "disabled"
        role = (source.get("PV_PROCESS_ROLE") or "api").strip().lower()
        if role not in ("api", "worker"):
            raise ValueError("PV_PROCESS_ROLE must be 'api' or 'worker'")
        process_role: ProcessRole = "worker" if role == "worker" else "api"
        wheelhouse = source.get("PV_WHEELHOUSE_PATH")
        redis_url = _read(source, "REDIS_URL", "memory://") or "memory://"
        return cls(
            database_url=_read(source, "DATABASE_URL", "sqlite://") or "sqlite://",
            redis_url=redis_url,
            celery_result_backend=source.get("CELERY_RESULT_BACKEND", redis_url
                                             if redis_url.startswith("redis")
                                             else "cache+memory://"),
            celery_always_eager=_bool(source.get("CELERY_TASK_ALWAYS_EAGER"), False),
            minio_endpoint=source.get("MINIO_ENDPOINT"),
            minio_access_key=_read(source, "MINIO_ACCESS_KEY"),
            minio_secret_key=_read(source, "MINIO_SECRET_KEY"),
            minio_region=source.get("MINIO_REGION", "us-east-1"),
            minio_ca_file=source.get("MINIO_CA_FILE"),
            max_upload_bytes=int(source.get("PV_MAX_UPLOAD_BYTES",
                                            str(DEFAULT_MAX_UPLOAD_BYTES))),
            lease_seconds=int(source.get("PV_LEASE_SECONDS", str(DEFAULT_LEASE_SECONDS))),
            max_attempts=int(source.get("PV_MAX_ATTEMPTS", str(DEFAULT_MAX_ATTEMPTS))),
            auth_mode=auth_mode,
            dev_actor_id=source.get("PV_DEV_ACTOR_ID", "dev-local-principal"),
            dev_roles=_csv(source.get("PV_DEV_ROLES"), ("admin",)),
            dev_permissions=_csv(source.get("PV_DEV_PERMISSIONS"), ("export:script",)),
            wheelhouse_path=Path(wheelhouse) if wheelhouse else None,
            worker_id=source.get("PV_WORKER_ID", f"worker-{os.getpid()}"),
            process_role=process_role,
            storage_credentials=_storage_credentials(source),
        )
