"""Fail-closed OAuth2 Bearer access-token verification (docs/SPEC.md Section 3.2.1).

Trust model (offline issuer, air-gapped):

* **RS256 only.** The JOSE ``alg`` must be exactly ``RS256``; ``none``, every ``HS*``
  (including HMAC-with-the-RSA-public-key confusion), ``ES*``, ``PS*`` and ``EdDSA``
  are rejected before any key is touched, and PyJWT is additionally pinned to
  ``algorithms=["RS256"]``.
* **Local keys only.** Verification keys come from a read-only, locally mounted
  trusted JWKS file (or a single PEM public key with a configured ``kid``). There is
  no ``jwks_uri``, no network fetch, and the ``jku`` / ``x5u`` / ``jwk`` / ``x5c``
  / ``crit`` header parameters are refused outright. The file bytes are re-read (under
  the cache lock) on every lookup and the parsed trust set is reused only while their
  SHA-256 is unchanged, so rotation - including an in-place rewrite that keeps the
  same mtime and size - takes effect immediately; an unreadable or invalid file
  yields an *empty* trust set, i.e. every token fails. A PEM file is rejected whole
  if *any* block in it is private key material.
* **Claims.** ``typ`` must be ``at+jwt``; ``iss`` exact match; ``aud`` contains the
  configured audience; ``sub`` non-empty; ``iat``/``exp`` required with
  ``exp - iat <= max_token_lifetime_s``; ``exp`` in the future and ``iat`` / ``nbf``
  not in the future, each within ``clock_skew_leeway_s``; ``tenant_id`` matches the
  partition pattern; ``roles`` a string array (unknown roles ignored, never granted);
  ``permissions`` optional string array (only ``export:script`` /
  ``export:real_data`` are honored).

Every failure raises the same ``401 UNAUTHORIZED`` service error with no reason
detail. The internal reason code is logged (never the token).
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import re
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Protocol

import jwt
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from jwt.algorithms import RSAAlgorithm
from starlette.requests import Request

from backend.app.config import (
    DEFAULT_AUDIENCE,
    DEFAULT_CLOCK_SKEW_LEEWAY_S,
    DEFAULT_MAX_TOKEN_LIFETIME_S,
    DEFAULT_TOKEN_TYPE,
    Settings,
    validate_jwt_bounds,
)
from backend.app.db.session import PARTITION_PATTERN
from backend.app.services.context import Principal
from backend.app.services.errors import ServiceError

logger = logging.getLogger(__name__)

ALGORITHM: Final = "RS256"
KNOWN_ROLES: Final = frozenset({"viewer", "analyst", "admin"})
KNOWN_PERMISSIONS: Final = frozenset({"export:script", "export:real_data"})
MIN_RSA_BITS: Final = 2048
MAX_TOKEN_BYTES: Final = 8192
MAX_KEY_FILE_BYTES: Final = 1024 * 1024
MAX_TRUSTED_KEYS: Final = 64
FORBIDDEN_HEADER_PARAMS: Final = frozenset({"jku", "x5u", "jwk", "x5c", "crit", "b64"})
_PRIVATE_JWK_MEMBERS: Final = frozenset({"d", "p", "q", "dp", "dq", "qi", "oth"})
_BEARER: Final = re.compile(
    r"^(?i:bearer) ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$")
_SUBJECT: Final = re.compile(r"^[^\x00-\x1f\x7f]{1,255}$")
_PEM_BEGIN: Final = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----")
_PEM_PUBLIC_LABELS: Final = frozenset({b"PUBLIC KEY", b"RSA PUBLIC KEY"})


class AuthenticationError(Exception):
    """Internal rejection; ``reason`` is a fixed code for logs, never sent to clients."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class KeyConfigError(ValueError):
    """The trusted key material is unusable (the whole file is rejected)."""


def unauthorized() -> ServiceError:
    return ServiceError("UNAUTHORIZED", "Authentication required")


# ============================================================ trusted keys


def _rsa_public(key: object) -> RSAPublicKey:
    if not isinstance(key, RSAPublicKey):
        raise KeyConfigError("trusted keys must be RSA public keys")
    if key.key_size < MIN_RSA_BITS:
        raise KeyConfigError(f"RSA keys must be at least {MIN_RSA_BITS} bits")
    return key


def parse_jwks(data: bytes | str) -> dict[str, RSAPublicKey]:
    """Parse a trusted JWKS document into ``{kid: RSAPublicKey}`` (strict)."""
    try:
        document = json.loads(data)
    except (ValueError, UnicodeDecodeError) as exc:
        raise KeyConfigError("trusted JWKS is not valid JSON") from exc
    entries = document.get("keys") if isinstance(document, dict) else None
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_TRUSTED_KEYS:
        raise KeyConfigError(f"trusted JWKS must hold 1..{MAX_TRUSTED_KEYS} keys")
    keys: dict[str, RSAPublicKey] = {}
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("kty") != "RSA":
            raise KeyConfigError("trusted JWKS entries must be RSA keys")
        kid = entry.get("kid")
        if not isinstance(kid, str) or not 1 <= len(kid) <= 256 or kid in keys:
            raise KeyConfigError("trusted JWKS entries need a unique non-empty kid")
        if _PRIVATE_JWK_MEMBERS & entry.keys():
            raise KeyConfigError("trusted JWKS must not contain private key material")
        if entry.get("use", "sig") != "sig" or entry.get("alg", ALGORITHM) != ALGORITHM:
            raise KeyConfigError("trusted JWKS keys must be RS256 signature keys")
        ops = entry.get("key_ops")
        if ops is not None and (not isinstance(ops, list) or "verify" not in ops):
            raise KeyConfigError("trusted JWKS key_ops must allow verify")
        try:
            key = RSAAlgorithm.from_jwk(json.dumps(entry))
        except (jwt.PyJWTError, ValueError, TypeError) as exc:
            raise KeyConfigError("trusted JWKS entry is not a valid RSA key") from exc
        keys[kid] = _rsa_public(key)
    return keys


def _reject_private_pem(data: bytes) -> list[bytes]:
    """Labels of every PEM block; any ``... PRIVATE KEY`` block rejects the whole file.

    Covers ``PRIVATE KEY``, ``RSA PRIVATE KEY``, ``EC PRIVATE KEY``, ``ENCRYPTED
    PRIVATE KEY`` and any other private label, wherever it appears in the file (also
    after a valid public block, which ``load_pem_public_key`` alone would accept).
    """
    labels = _PEM_BEGIN.findall(data)
    if b"PRIVATE KEY" in data.upper() or any(b"PRIVATE" in label for label in labels):
        raise KeyConfigError("trusted key file must not contain private key material")
    return labels


def parse_pem(data: bytes, key_id: str | None) -> dict[str, RSAPublicKey]:
    """Exactly one PEM public-key block trusted under the configured ``kid``."""
    if not key_id:
        raise KeyConfigError("a PEM trusted key requires OAUTH_TRUSTED_KEY_ID")
    labels = _reject_private_pem(data)
    if len(labels) != 1 or labels[0] not in _PEM_PUBLIC_LABELS:
        raise KeyConfigError("trusted PEM must hold exactly one public key block")
    try:
        key = load_pem_public_key(data)
    except (ValueError, TypeError) as exc:
        raise KeyConfigError("trusted PEM is not a public key") from exc
    return {key_id: _rsa_public(key)}


def parse_trusted_keys(data: bytes, key_id: str | None = None) -> dict[str, RSAPublicKey]:
    _reject_private_pem(data)  # whichever format, private material poisons the file
    if data.lstrip().startswith(b"-----BEGIN"):
        return parse_pem(data, key_id)
    return parse_jwks(data)


class KeySource(Protocol):
    def get(self, kid: str) -> RSAPublicKey | None: ...

    def ready(self) -> bool: ...


@dataclass(frozen=True)
class StaticKeySource:
    """In-memory trust set (tests / programmatic configuration)."""

    keys: Mapping[str, RSAPublicKey]

    def get(self, kid: str) -> RSAPublicKey | None:
        return self.keys.get(kid)

    def ready(self) -> bool:
        return bool(self.keys)


class FileKeySource:
    """Trusted JWKS/PEM file, cached by the SHA-256 of its bytes.

    Every lookup takes the lock *first*, then reads the file bytes directly; the parsed
    trust set is reused only while the digest is unchanged. There is no ``stat``-based
    shortcut, so an in-place replacement with identical mtime/size, a permission change
    that makes the file unreadable, or deletion all invalidate the previous (possibly
    retired) keys on the very next verification or ``/readyz`` check. Any read/parse
    failure empties the trust set (fail closed) until a valid file appears.
    """

    def __init__(self, path: Path, key_id: str | None = None) -> None:
        self._path = path
        self._key_id = key_id
        self._lock = threading.Lock()
        self._digest: bytes | None = None
        self._keys: dict[str, RSAPublicKey] = {}

    def _read(self) -> bytes:
        with self._path.open("rb") as handle:
            data = handle.read(MAX_KEY_FILE_BYTES + 1)
        if len(data) > MAX_KEY_FILE_BYTES:
            raise KeyConfigError("trusted key file too large")
        return data

    def _current(self) -> dict[str, RSAPublicKey]:
        with self._lock:
            try:
                data = self._read()
            except OSError:
                self._digest, self._keys = None, {}
                logger.warning("trusted JWKS file unavailable")
                return {}
            except KeyConfigError as exc:
                self._digest, self._keys = None, {}
                logger.error("trusted JWKS rejected: %s", exc)
                return {}
            digest = hashlib.sha256(data).digest()
            if digest == self._digest:
                return self._keys
            keys: dict[str, RSAPublicKey] = {}
            try:
                keys = parse_trusted_keys(data, self._key_id)
                logger.info("trusted JWKS loaded", extra={"pv": {"key_count": len(keys)}})
            except KeyConfigError as exc:
                logger.error("trusted JWKS rejected: %s", exc)
            self._digest, self._keys = digest, keys
            return keys

    def get(self, kid: str) -> RSAPublicKey | None:
        return self._current().get(kid)

    def ready(self) -> bool:
        return bool(self._current())


# ============================================================ verification


@dataclass(frozen=True)
class JWTPolicy:
    """SPEC 3.2.1 verification parameters."""

    issuer: str
    audience: str = DEFAULT_AUDIENCE
    token_type: str = DEFAULT_TOKEN_TYPE
    max_token_lifetime_s: int = DEFAULT_MAX_TOKEN_LIFETIME_S
    clock_skew_leeway_s: int = DEFAULT_CLOCK_SKEW_LEEWAY_S

    def __post_init__(self) -> None:
        # Programmatic construction cannot widen SPEC 3.2.1 either.
        validate_jwt_bounds(self.audience, self.clock_skew_leeway_s,
                            self.max_token_lifetime_s)


def bearer_token(request: Request) -> str:
    """Exactly one ``Authorization: Bearer <compact JWS>`` header."""
    values = request.headers.getlist("authorization")
    if len(values) != 1:
        raise AuthenticationError("missing_authorization" if not values
                                  else "duplicate_authorization")
    if len(values[0]) > MAX_TOKEN_BYTES:
        raise AuthenticationError("token_too_large")
    match = _BEARER.fullmatch(values[0])
    if match is None:
        raise AuthenticationError("malformed_authorization")
    return match.group(1)


def _number(claims: Mapping[str, Any], name: str) -> float:
    value = claims.get(name)
    if isinstance(value, bool) or not isinstance(value, int | float) \
            or not math.isfinite(value):
        raise AuthenticationError(f"invalid_{name}")
    return float(value)


def _strings(value: object, name: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise AuthenticationError(f"invalid_{name}")
    return list(value)


class JWTAuthenticator:
    """Production :class:`~backend.app.api.deps.Authenticator` (fail closed)."""

    def __init__(self, policy: JWTPolicy | None, keys: KeySource,
                 *, clock: Callable[[], float] = time.time) -> None:
        self._policy = policy
        self._keys = keys
        self._clock = clock

    @classmethod
    def from_settings(cls, settings: Settings) -> JWTAuthenticator:
        policy = JWTPolicy(
            issuer=settings.oauth_issuer, audience=settings.oauth_audience,
            token_type=settings.oauth_required_token_type,
            max_token_lifetime_s=settings.oauth_max_token_lifetime_s,
            clock_skew_leeway_s=settings.oauth_clock_skew_leeway_s,
        ) if settings.oauth_issuer else None
        path = settings.oauth_trusted_keys_path
        keys: KeySource = (FileKeySource(path, settings.oauth_trusted_key_id) if path
                           else StaticKeySource({}))
        if policy is None or path is None:
            logger.error("JWT authentication unconfigured (OAUTH_ISSUER / "
                         "OAUTH_TRUSTED_JWKS_PATH); all data requests will be rejected")
        return cls(policy, keys)

    def is_ready(self) -> bool:
        return self._policy is not None and self._keys.ready()

    def authenticate(self, request: Request, partition: str) -> Principal:
        try:
            return self.verify(bearer_token(request))
        except AuthenticationError as exc:
            logger.info("authentication rejected", extra={"pv": {"auth_failure": exc.reason}})
            raise unauthorized() from None

    def verify(self, token: str) -> Principal:
        policy = self._policy
        if policy is None:
            raise AuthenticationError("unconfigured")
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError:
            raise AuthenticationError("malformed_token") from None
        if header.get("alg") != ALGORITHM:
            raise AuthenticationError("algorithm_not_allowed")
        if header.get("typ") != policy.token_type:
            raise AuthenticationError("token_type")
        if FORBIDDEN_HEADER_PARAMS & header.keys():
            raise AuthenticationError("forbidden_header_parameter")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise AuthenticationError("missing_kid")
        key = self._keys.get(kid)
        if key is None:
            raise AuthenticationError("unknown_kid")
        try:
            claims = jwt.decode(
                token, key=key, algorithms=[ALGORITHM], audience=policy.audience,
                issuer=policy.issuer,
                # Time claims are checked below against the injected clock.
                options={"verify_signature": True, "verify_aud": True,
                         "verify_iss": True, "verify_exp": False, "verify_nbf": False,
                         "verify_iat": False, "verify_sub": False, "verify_jti": False,
                         "require": ["iss", "aud", "sub", "exp", "iat", "tenant_id",
                                     "roles"]},
            )
        except jwt.InvalidSignatureError:
            raise AuthenticationError("signature") from None
        except jwt.InvalidAudienceError:
            raise AuthenticationError("audience") from None
        except jwt.InvalidIssuerError:
            raise AuthenticationError("issuer") from None
        except jwt.MissingRequiredClaimError:
            raise AuthenticationError("missing_claim") from None
        except jwt.PyJWTError:
            raise AuthenticationError("invalid_token") from None
        return self._principal(policy, claims)

    def _principal(self, policy: JWTPolicy, claims: Mapping[str, Any]) -> Principal:
        if claims.get("iss") != policy.issuer:  # defense in depth (exact str match)
            raise AuthenticationError("issuer")
        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject.strip() \
                or not _SUBJECT.fullmatch(subject):
            raise AuthenticationError("invalid_sub")
        now, leeway = self._clock(), policy.clock_skew_leeway_s
        exp, iat = _number(claims, "exp"), _number(claims, "iat")
        if now >= exp + leeway:
            raise AuthenticationError("expired")
        if iat > now + leeway:
            raise AuthenticationError("iat_in_future")
        if exp <= iat or exp - iat > policy.max_token_lifetime_s:
            raise AuthenticationError("lifetime")
        if "nbf" in claims and _number(claims, "nbf") > now + leeway:
            raise AuthenticationError("not_yet_valid")
        tenant = claims.get("tenant_id")
        if not isinstance(tenant, str) or not PARTITION_PATTERN.fullmatch(tenant):
            raise AuthenticationError("invalid_tenant_id")
        roles = frozenset(_strings(claims.get("roles"), "roles")) & KNOWN_ROLES
        permissions = frozenset(_strings(claims.get("permissions", []), "permissions"))
        return Principal(tenant_id=tenant, actor_id=subject, roles=roles,
                         permissions=permissions & KNOWN_PERMISSIONS)
