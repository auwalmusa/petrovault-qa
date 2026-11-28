"""Runtime settings loaded from the environment (docs/SPEC.md Section 6.1.3).

Secrets are read from ``*_FILE`` paths (Docker/Kubernetes secrets) in preference to
plain variables, so credentials never need to appear in the process environment. Every
value has a hermetic default suitable for local tests; production deployments supply
all of them through the compose/Helm manifests.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, Literal
from urllib.parse import parse_qs, urlsplit

logger = logging.getLogger(__name__)

AuthMode = Literal["jwt", "development", "disabled"]
AUTH_MODES: Final[tuple[AuthMode, ...]] = ("jwt", "development", "disabled")
ProcessRole = Literal["api", "worker"]
StorageRole = Literal["api", "worker", "verifier"]
STORAGE_ROLES: Final[tuple[StorageRole, ...]] = ("api", "worker", "verifier")

DEFAULT_MAX_UPLOAD_BYTES: Final = 100 * 1024 * 1024  # SPEC 3.4.3: 100 MB
DEFAULT_MAX_BODY_BYTES: Final = 1024 * 1024  # JSON / non-upload request bodies: 1 MiB
# SPEC 6.1.4: ``PETROVAULT_PROFILE=local-dev`` is the only sanctioned way to run with
# plaintext dependency URLs; every other value (and the default) requires TLS.
PROFILE_ENV: Final = "PETROVAULT_PROFILE"
LOCAL_DEV_PROFILE: Final = "local-dev"
DEFAULT_PROFILE: Final = "production"
# libpq modes that verify the server certificate (``require`` encrypts but accepts any
# certificate, so it is not *authenticated* TLS - SPEC 8 transport row).
VERIFIED_PG_SSLMODES: Final = frozenset({"verify-ca", "verify-full"})
_PG_SCHEMES: Final = ("postgresql", "postgres")
_REDIS_UNVERIFIED: Final = frozenset({"none", "cert_none", "optional", "cert_optional"})
DEFAULT_LEASE_SECONDS: Final = 300  # SPEC 3.5: 5 minutes
DEFAULT_MAX_ATTEMPTS: Final = 3  # SPEC 3.5: max_retries = 3
DEFAULT_AUDIENCE: Final = "petrovault-api"  # SPEC 3.2.1
DEFAULT_TOKEN_TYPE: Final = "at+jwt"
DEFAULT_MAX_TOKEN_LIFETIME_S: Final = 3600
DEFAULT_CLOCK_SKEW_LEEWAY_S: Final = 60
# SPEC 3.2.1 hard ceilings: configuration may tighten these, never widen them.
MAX_CLOCK_SKEW_LEEWAY_S: Final = 60
MAX_TOKEN_LIFETIME_S: Final = 3600
# Least-privilege default for the development principal (local/test harnesses only).
DEFAULT_DEV_ROLES: Final[tuple[str, ...]] = ("viewer",)
DEFAULT_DEV_PERMISSIONS: Final[tuple[str, ...]] = ()


def validate_jwt_bounds(audience: str, leeway_s: int, lifetime_s: int) -> None:
    """Reject a SPEC 3.2.1 policy that widens the pinned audience, skew or lifetime."""
    if audience != DEFAULT_AUDIENCE:
        raise ValueError(f"OAUTH_AUDIENCE is pinned to {DEFAULT_AUDIENCE!r}")
    if not 0 <= leeway_s <= MAX_CLOCK_SKEW_LEEWAY_S:
        raise ValueError(f"OAUTH_CLOCK_SKEW_LEEWAY_S must be 0..{MAX_CLOCK_SKEW_LEEWAY_S}")
    if not 0 < lifetime_s <= MAX_TOKEN_LIFETIME_S:
        raise ValueError(f"OAUTH_MAX_TOKEN_LIFETIME_S must be 1..{MAX_TOKEN_LIFETIME_S}")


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

    ``auth_mode`` selects the request authenticator (SPEC 3.2):

    * ``jwt`` (default) - offline OAuth2 access-token verification
      (:mod:`backend.app.core.security`): RS256 only, keys from the read-only trusted
      JWKS/PEM file at ``oauth_trusted_keys_path``. A missing issuer or key file fails
      closed (every data request is 401 and ``/readyz`` reports ``jwks`` unavailable).
    * ``development`` - every request acts as the configured development principal
      (default role ``viewer``). Local/test harnesses only: the production
      ``create_app()`` refuses it unless the harness passes
      ``allow_development_auth=True``; the environment variable alone is not enough.
    * ``disabled`` - fails closed (every data endpoint returns 401).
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
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES
    profile: str = DEFAULT_PROFILE
    lease_seconds: int = DEFAULT_LEASE_SECONDS
    max_attempts: int = DEFAULT_MAX_ATTEMPTS
    auth_mode: AuthMode = "jwt"
    oauth_issuer: str | None = None
    oauth_audience: str = DEFAULT_AUDIENCE
    oauth_trusted_keys_path: Path | None = None
    oauth_trusted_key_id: str | None = None
    oauth_required_token_type: str = DEFAULT_TOKEN_TYPE
    oauth_max_token_lifetime_s: int = DEFAULT_MAX_TOKEN_LIFETIME_S
    oauth_clock_skew_leeway_s: int = DEFAULT_CLOCK_SKEW_LEEWAY_S
    log_level: str = "INFO"
    dev_actor_id: str = "dev-local-principal"
    dev_roles: tuple[str, ...] = DEFAULT_DEV_ROLES
    dev_permissions: tuple[str, ...] = DEFAULT_DEV_PERMISSIONS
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
        mode = (source.get("PV_AUTH_MODE") or "jwt").strip().lower()
        auth_mode = next((m for m in AUTH_MODES if m == mode), None)
        if auth_mode is None:
            raise ValueError("PV_AUTH_MODE must be 'jwt', 'development' or 'disabled'")
        leeway = int(source.get("OAUTH_CLOCK_SKEW_LEEWAY_S",
                                str(DEFAULT_CLOCK_SKEW_LEEWAY_S)))
        lifetime = int(source.get("OAUTH_MAX_TOKEN_LIFETIME_S",
                                  str(DEFAULT_MAX_TOKEN_LIFETIME_S)))
        audience = (source.get("OAUTH_AUDIENCE") or DEFAULT_AUDIENCE).strip()
        validate_jwt_bounds(audience, leeway, lifetime)
        keys_path = source.get("OAUTH_TRUSTED_JWKS_PATH")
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
            max_body_bytes=int(source.get("PV_MAX_BODY_BYTES",
                                          str(DEFAULT_MAX_BODY_BYTES))),
            profile=(source.get(PROFILE_ENV) or DEFAULT_PROFILE).strip().lower(),
            lease_seconds=int(source.get("PV_LEASE_SECONDS", str(DEFAULT_LEASE_SECONDS))),
            max_attempts=int(source.get("PV_MAX_ATTEMPTS", str(DEFAULT_MAX_ATTEMPTS))),
            auth_mode=auth_mode,
            oauth_issuer=source.get("OAUTH_ISSUER") or None,
            oauth_audience=audience,
            oauth_trusted_keys_path=Path(keys_path) if keys_path else None,
            oauth_trusted_key_id=source.get("OAUTH_TRUSTED_KEY_ID") or None,
            oauth_max_token_lifetime_s=lifetime,
            oauth_clock_skew_leeway_s=leeway,
            log_level=(source.get("PV_LOG_LEVEL") or "INFO").strip().upper(),
            dev_actor_id=source.get("PV_DEV_ACTOR_ID", "dev-local-principal"),
            dev_roles=_csv(source.get("PV_DEV_ROLES"), DEFAULT_DEV_ROLES),
            dev_permissions=_csv(source.get("PV_DEV_PERMISSIONS"), DEFAULT_DEV_PERMISSIONS),
            wheelhouse_path=Path(wheelhouse) if wheelhouse else None,
            worker_id=source.get("PV_WORKER_ID", f"worker-{os.getpid()}"),
            process_role=process_role,
            storage_credentials=_storage_credentials(source),
        )


# ============================================================ transport security (SPEC 6.1.4)


class InsecureTransportError(RuntimeError):
    """A dependency URL lacks authenticated TLS outside ``PETROVAULT_PROFILE=local-dev``."""


def _query(url: str) -> dict[str, list[str]]:
    return {k.lower(): v for k, v in parse_qs(urlsplit(url).query,
                                              keep_blank_values=True).items()}


def _postgres_verified(url: str) -> bool:
    parts = urlsplit(url)
    scheme = parts.scheme.lower().split("+", 1)[0]
    modes = _query(url).get("sslmode", [])
    return (scheme in _PG_SCHEMES and bool(parts.hostname) and len(modes) == 1
            and modes[0].strip().lower() in VERIFIED_PG_SSLMODES)


def _redis_verified(url: str) -> bool:
    parts = urlsplit(url)
    reqs = [v.strip().lower() for v in _query(url).get("ssl_cert_reqs", [])]
    return (parts.scheme.lower() == "rediss" and bool(parts.hostname)
            and not any(v in _REDIS_UNVERIFIED for v in reqs))


def _https(url: str | None) -> bool:
    if not url:
        return False
    parts = urlsplit(url)
    return parts.scheme.lower() == "https" and bool(parts.hostname)


def insecure_transports(settings: Settings) -> list[str]:
    """Names (never values: URLs carry credentials) of dependency settings that lack
    authenticated TLS: PostgreSQL ``sslmode=verify-ca|verify-full``, Redis
    ``rediss://`` (certificate verification not disabled) for broker and result
    backend, MinIO/S3 ``https://``."""
    failures: list[str] = []
    if not _postgres_verified(settings.database_url):
        failures.append("DATABASE_URL")
    if not _redis_verified(settings.redis_url):
        failures.append("REDIS_URL")
    if not _redis_verified(settings.celery_result_backend):
        failures.append("CELERY_RESULT_BACKEND")
    if not _https(settings.minio_endpoint):
        failures.append("MINIO_ENDPOINT")
    return failures


def enforce_transport_security(settings: Settings) -> None:
    """Fail closed at API/worker startup (SPEC 6.1.4).

    Outside ``PETROVAULT_PROFILE=local-dev`` every dependency URL must use
    authenticated TLS, otherwise :class:`InsecureTransportError` is raised before
    any connection is attempted. ``local-dev`` logs a startup warning instead. The
    hermetic test harness never reaches this check: it builds its
    :class:`~backend.app.runtime.Runtime` in code and passes it to ``create_app``.
    """
    if settings.profile == LOCAL_DEV_PROFILE:
        logger.warning("%s=%s: plaintext dependency URLs are permitted "
                       "(local development only, never production)",
                       PROFILE_ENV, LOCAL_DEV_PROFILE)
        return
    failures = insecure_transports(settings)
    if failures:
        raise InsecureTransportError(
            "authenticated TLS is required outside "
            f"{PROFILE_ENV}={LOCAL_DEV_PROFILE}: {', '.join(failures)} "
            "(PostgreSQL sslmode=verify-ca|verify-full, Redis rediss://, MinIO https://)")
