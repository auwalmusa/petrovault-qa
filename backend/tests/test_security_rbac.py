"""T-14: OAuth2/JWT verification, RBAC, tenant isolation, JSON telemetry, OpenAPI freeze.

docs/SPEC.md Sections 3.1 (partition binding order), 3.2.1 (offline-issuer RS256 JWT
rules), 3.2.3 (default-deny RBAC matrix), 3.3 (sanitized envelope), 3.4.1 (probes) and
6.4.2 (OpenAPI drift gate). Every HTTP test goes through the production
:class:`JWTAuthenticator` with a real trusted-JWKS file - no development principal.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import logging
import re
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from jwt.algorithms import RSAAlgorithm

from backend.app.api import authorization
from backend.app.api.deps import (
    DevelopmentAuthenticator,
    DisabledAuthenticator,
    authenticator_for,
    principal,
)
from backend.app.api.errors import PUBLIC_PATHS
from backend.app.api.openapi import render_openapi
from backend.app.config import Settings
from backend.app.core import logging as telemetry
from backend.app.core.security import (
    AuthenticationError,
    FileKeySource,
    JWTAuthenticator,
    JWTPolicy,
    KeyConfigError,
    StaticKeySource,
    parse_jwks,
    parse_pem,
    parse_trusted_keys,
)
from backend.app.main import create_app
from backend.app.services.context import Principal
from backend.app.tools import compare_openapi, dump_openapi
from backend.tests.pv_harness import OTHER_TENANT, TENANT, Stack, make_stack

ISSUER: Final = "petrovault-offline-issuer"
AUDIENCE: Final = "petrovault-api"
KID: Final = "pv-issuer-2026"
ROOT: Final = Path(__file__).resolve().parents[2]
FIXED_REQUEST_ID: Final = "8a6f1f8e-2d0c-4a4b-9d5e-7f1b2c3d4e5f"
_TIMESTAMP: Final = re.compile(rb'"timestamp":"[^"]+"')
_ABSENT: Final[Any] = object()


def _rsa(bits: int = 2048) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


TRUSTED_KEY: Final = _rsa()
ROGUE_KEY: Final = _rsa()


def public_jwk(key: rsa.RSAPrivateKey, kid: str, **extra: Any) -> dict[str, Any]:
    jwk: dict[str, Any] = json.loads(RSAAlgorithm.to_jwk(key.public_key()))
    jwk.update({"kid": kid, "use": "sig", "alg": "RS256", **extra})
    return jwk


def public_pem(key: rsa.RSAPrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo)


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def claims(**overrides: Any) -> dict[str, Any]:
    now = int(time.time())
    base: dict[str, Any] = {
        "sub": "user-1", "email": "user@example.com", "tenant_id": TENANT,
        "roles": ["viewer"], "permissions": [], "iss": ISSUER, "aud": AUDIENCE,
        "iat": now, "exp": now + 600,
    }
    base.update(overrides)
    return {k: v for k, v in base.items() if v is not _ABSENT}


def sign(payload: dict[str, Any], key: Any = TRUSTED_KEY, *, alg: str = "RS256",
         kid: str | None = KID, typ: str | None = "at+jwt",
         extra_headers: dict[str, Any] | None = None) -> str:
    headers: dict[str, Any] = {**({"kid": kid} if kid is not None else {}),
                               **(extra_headers or {})}
    if typ is not None:
        headers["typ"] = typ
    token = jwt.encode(payload, key, algorithm=alg, headers=headers)
    if typ is None:  # PyJWT always adds "typ": "JWT"; strip it explicitly
        head, body, sig = token.split(".")
        header = json.loads(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4)))
        header.pop("typ", None)
        token = ".".join((b64(json.dumps(header).encode()), body, sig))
    return token


def token_for(*roles: str, tenant: str = TENANT, permissions: tuple[str, ...] = (),
              sub: str = "user-1") -> str:
    return sign(claims(roles=list(roles), tenant_id=tenant,
                       permissions=list(permissions), sub=sub))


def auth(token: str | None, tenant: str | None = TENANT, **extra: str) -> dict[str, str]:
    headers = {"X-Request-ID": FIXED_REQUEST_ID, **extra}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if tenant is not None:
        headers["X-Data-Partition-ID"] = tenant
    return headers


def unsigned(header: dict[str, Any], payload: dict[str, Any], signature: str = "") -> str:
    return ".".join((b64(json.dumps(header).encode()), b64(json.dumps(payload).encode()),
                     signature))


def normalized(content: bytes) -> bytes:
    return _TIMESTAMP.sub(b'"timestamp":"T"', content)


def assert_error(response: Any, status: int, code: str) -> dict[str, Any]:
    assert response.status_code == status, response.text
    body: dict[str, Any] = response.json()
    assert set(body) == {"error"}
    assert set(body["error"]) == {"code", "message", "request_id", "timestamp", "details"}
    assert body["error"]["code"] == code
    if response.url.path not in PUBLIC_PATHS:  # SPEC 1.2.4: data endpoints only
        assert response.headers["Cache-Control"] == "private, no-store"
    for marker in ("Traceback", ".py", "jwt.", "Signature", "Exception", "kid"):
        assert marker not in response.text, marker
    return body


def write_jwks(path: Path, *jwks: dict[str, Any]) -> Path:
    path.write_text(json.dumps({"keys": list(jwks)}), encoding="utf-8")
    return path


# ============================================================ fixtures


@dataclass
class JwtStack:
    stack: Stack
    jwks_path: Path
    authenticator: JWTAuthenticator

    @property
    def client(self) -> TestClient:
        return self.stack.client


@pytest.fixture(scope="module")
def env(tmp_path_factory: pytest.TempPathFactory) -> Iterator[JwtStack]:
    tmp = tmp_path_factory.mktemp("jwt")
    jwks_path = write_jwks(tmp / "trusted_jwks.json", public_jwk(TRUSTED_KEY, KID))
    authenticator = JWTAuthenticator(JWTPolicy(issuer=ISSUER), FileKeySource(jwks_path))
    stack = make_stack(tmp, eager=False, authenticator=authenticator)
    for tenant, well in ((TENANT, "W1"), (OTHER_TENANT, "W-FOREIGN")):
        response = stack.client.post("/api/v1/wells", headers=auth(
            token_for("admin", tenant=tenant), tenant), json={"well_id": well,
                                                              "well_name": well})
        assert response.status_code == 201, response.text
    yield JwtStack(stack, jwks_path, authenticator)


# ============================================================ valid tokens x RBAC matrix

_RANDOM: Final = str(uuid.uuid4())
# (method, path, json body, roles allowed, required permissions, status when allowed)
ENDPOINTS: Final[list[tuple[str, str, Any, frozenset[str], tuple[str, ...], int]]] = [
    ("GET", "/api/v1/wells/W1", None, frozenset({"viewer", "analyst", "admin"}), (), 200),
    ("POST", "/api/v1/wells", "new-well", frozenset({"analyst", "admin"}), (), 201),
    ("GET", f"/api/v1/ingest/jobs/{_RANDOM}", None,
     frozenset({"viewer", "analyst", "admin"}), (), 404),
    ("GET", f"/api/v1/experiments/{_RANDOM}", None,
     frozenset({"viewer", "analyst", "admin"}), (), 404),
    ("POST", f"/api/v1/experiments/{_RANDOM}/cancel", None,
     frozenset({"analyst", "admin"}), (), 404),
    ("GET", f"/api/v1/experiments/{_RANDOM}/predictions", None,
     frozenset({"viewer", "analyst", "admin"}), (), 404),
    ("GET", f"/api/v1/experiments/{_RANDOM}/shap", None,
     frozenset({"viewer", "analyst", "admin"}), (), 404),
    ("GET", f"/api/v1/experiments/{_RANDOM}/export/certificate", None,
     frozenset({"viewer", "analyst", "admin"}), (), 404),
    ("GET", f"/api/v1/experiments/{_RANDOM}/export/script", None,
     frozenset({"analyst", "admin"}), ("export:script",), 404),
    ("GET", "/api/v1/audit/ledger", None, frozenset({"admin"}), (), 200),
    ("POST", "/api/v1/audit/ledger/verify", None, frozenset({"admin"}), (), 200),
]


def _call(client: TestClient, method: str, path: str, body: Any,
          headers: dict[str, str]) -> Any:
    if body == "new-well":
        body = {"well_id": f"W-{uuid.uuid4().hex[:12]}", "well_name": "rbac"}
    return client.request(method, path, headers=headers, json=body)


@pytest.mark.parametrize("role", ["viewer", "analyst", "admin"])
@pytest.mark.parametrize(("method", "path", "body", "allowed", "perms", "ok"), ENDPOINTS,
                         ids=[f"{m} {p.split('/api/v1')[1]}" for m, p, *_ in ENDPOINTS])
def test_role_matrix_with_real_rs256_tokens(
    env: JwtStack, role: str, method: str, path: str, body: Any,
    allowed: frozenset[str], perms: tuple[str, ...], ok: int,
) -> None:
    token = token_for(role, permissions=("export:script", "export:real_data"))
    response = _call(env.client, method, path, body, auth(token))
    if role in allowed:
        assert response.status_code == ok, response.text
    else:
        assert_error(response, 403, "FORBIDDEN")


def test_fine_grained_permission_required_for_script_export(env: JwtStack) -> None:
    path = f"/api/v1/experiments/{_RANDOM}/export/script"
    for role in ("analyst", "admin"):
        assert_error(env.client.get(path, headers=auth(token_for(role))), 403, "FORBIDDEN")
        assert env.client.get(path, headers=auth(token_for(
            role, permissions=("export:script",)))).status_code == 404


def test_unknown_roles_and_permissions_never_grant(env: JwtStack) -> None:
    token = token_for("superuser", "root", "ADMIN",
                      permissions=("export:*", "admin"))
    assert_error(env.client.get("/api/v1/wells/W1", headers=auth(token)), 403, "FORBIDDEN")
    caller = env.authenticator.verify(token)
    assert caller.roles == frozenset() and caller.permissions == frozenset()
    mixed = env.authenticator.verify(token_for("viewer", "wizard"))
    assert mixed.roles == frozenset({"viewer"})


def test_verified_principal_carries_sub_tenant_roles(env: JwtStack) -> None:
    caller = env.authenticator.verify(token_for(
        "analyst", sub="analyst-42", permissions=("export:script",)))
    assert caller == Principal(TENANT, "analyst-42", frozenset({"analyst"}),
                               frozenset({"export:script"}))
    multi_aud = env.authenticator.verify(sign(claims(aud=["other-api", AUDIENCE])))
    assert multi_aud.tenant_id == TENANT


# ============================================================ rejected tokens -> 401


def _tampered() -> str:
    head, _, sig = sign(claims()).split(".")
    return ".".join((head, b64(json.dumps(claims(roles=["admin"])).encode()), sig))


def _hs256_confusion() -> str:
    """HMAC-SHA256 keyed with the trusted RSA public key (classic alg confusion)."""
    header = b64(json.dumps({"alg": "HS256", "typ": "at+jwt", "kid": KID}).encode())
    payload = b64(json.dumps(claims(roles=["admin"])).encode())
    mac = hmac.new(public_pem(TRUSTED_KEY), f"{header}.{payload}".encode(), hashlib.sha256)
    return f"{header}.{payload}.{b64(mac.digest())}"


def _now() -> int:
    return int(time.time())


BAD_TOKENS: Final[dict[str, Callable[[], str]]] = {
    "expired": lambda: sign(claims(iat=_now() - 900, exp=_now() - 120)),
    "wrong_iss": lambda: sign(claims(iss="https://evil.example")),
    "iss_case": lambda: sign(claims(iss=ISSUER.upper())),
    "wrong_aud": lambda: sign(claims(aud="other-api")),
    "missing_aud": lambda: sign(claims(aud=_ABSENT)),
    "alg_none_empty_sig": lambda: unsigned({"alg": "none", "typ": "at+jwt", "kid": KID},
                                           claims(roles=["admin"])),
    "alg_none_with_sig": lambda: unsigned({"alg": "none", "typ": "at+jwt", "kid": KID},
                                          claims(roles=["admin"]), "c2ln"),
    "alg_None_case": lambda: unsigned({"alg": "None", "typ": "at+jwt", "kid": KID},
                                      claims(), "c2ln"),
    "hs256_public_key_confusion": _hs256_confusion,
    "es256": lambda: sign(claims(), ec.generate_private_key(ec.SECP256R1()), alg="ES256"),
    "eddsa": lambda: sign(claims(), Ed25519PrivateKey.generate(), alg="EdDSA"),
    "ps256": lambda: sign(claims(), TRUSTED_KEY, alg="PS256"),
    "rs512": lambda: sign(claims(), TRUSTED_KEY, alg="RS512"),
    "tampered_payload": _tampered,
    "truncated_signature": lambda: sign(claims())[:-6],
    "untrusted_key_same_kid": lambda: sign(claims(), ROGUE_KEY),
    "unknown_kid": lambda: sign(claims(), ROGUE_KEY, kid="rogue-kid"),
    "missing_kid": lambda: sign(claims(), kid=None),
    "empty_kid": lambda: sign(claims(), kid=""),
    "jku_header": lambda: sign(claims(), extra_headers={"jku": "https://evil/jwks"}),
    "embedded_jwk": lambda: sign(claims(), extra_headers={
        "jwk": public_jwk(TRUSTED_KEY, KID)}),
    "x5u_header": lambda: sign(claims(), extra_headers={"x5u": "https://evil/cert"}),
    "crit_header": lambda: sign(claims(), extra_headers={"crit": ["exp"]}),
    "id_token_typ": lambda: sign(claims(), typ="JWT"),
    "missing_typ": lambda: sign(claims(), typ=None),
    "missing_sub": lambda: sign(claims(sub=_ABSENT)),
    "empty_sub": lambda: sign(claims(sub="")),
    "blank_sub": lambda: sign(claims(sub="   ")),
    "control_char_sub": lambda: sign(claims(sub="user\n1")),
    "numeric_sub": lambda: sign(claims(sub=42)),
    "missing_exp": lambda: sign(claims(exp=_ABSENT)),
    "missing_iat": lambda: sign(claims(iat=_ABSENT)),
    "string_exp": lambda: sign(claims(exp="9999999999")),
    "bool_iat": lambda: sign(claims(iat=True)),
    "iat_in_future": lambda: sign(claims(iat=_now() + 600, exp=_now() + 900)),
    "nbf_in_future": lambda: sign(claims(nbf=_now() + 600)),
    "lifetime_too_long": lambda: sign(claims(exp=_now() + 3601)),
    "exp_before_iat": lambda: sign(claims(iat=_now(), exp=_now() - 1)),
    "missing_tenant": lambda: sign(claims(tenant_id=_ABSENT)),
    "malformed_tenant": lambda: sign(claims(tenant_id="Tenant_ABC")),
    "missing_roles": lambda: sign(claims(roles=_ABSENT)),
    "roles_not_array": lambda: sign(claims(roles="admin")),
    "roles_non_string": lambda: sign(claims(roles=["viewer", 7])),
    "permissions_not_array": lambda: sign(claims(permissions="export:script")),
    "garbage": lambda: "not-a-jwt",
    "two_segments": lambda: "eyJhbGciOiJSUzI1NiJ9.e30",
    "huge": lambda: "a" * 9000 + ".b.c",
}


@pytest.mark.parametrize("name", sorted(BAD_TOKENS))
def test_invalid_tokens_are_rejected_with_identical_sanitized_401(
    env: JwtStack, name: str,
) -> None:
    token = BAD_TOKENS[name]()
    response = env.client.get("/api/v1/wells/W1", headers=auth(token))
    assert_error(response, 401, "UNAUTHORIZED")
    assert response.headers["WWW-Authenticate"] == "Bearer"
    reference = env.client.get("/api/v1/wells/W1", headers=auth(None))
    assert normalized(response.content) == normalized(reference.content)
    assert token[:40] not in response.text


@pytest.mark.parametrize("value", [
    None, "", "Bearer", "Bearer ", "Basic dXNlcjpwYXNz", "Token abc.def.ghi",
    "Bearer  {t}", "Bearer {t} extra", "{t}",
])
def test_malformed_authorization_headers_are_401(env: JwtStack, value: str | None) -> None:
    headers = auth(None)
    if value is not None:
        headers["Authorization"] = value.format(t=token_for("admin"))
    assert_error(env.client.get("/api/v1/wells/W1", headers=headers), 401, "UNAUTHORIZED")


def test_duplicate_authorization_headers_are_401(env: JwtStack) -> None:
    good = f"Bearer {token_for('admin')}"
    headers = [("Authorization", good), ("Authorization", good),
               ("X-Data-Partition-ID", TENANT)]
    assert_error(env.client.get("/api/v1/wells/W1", headers=headers), 401, "UNAUTHORIZED")


def test_bearer_scheme_is_case_insensitive(env: JwtStack) -> None:
    headers = auth(None) | {"Authorization": f"bearer {token_for('viewer')}"}
    assert env.client.get("/api/v1/wells/W1", headers=headers).status_code == 200


def test_rejection_reason_logged_without_token(env: JwtStack) -> None:
    token = sign(claims(), ROGUE_KEY, kid="rogue-kid")
    with capture_json_logs() as lines:
        env.client.get("/api/v1/wells/W1", headers=auth(token))
    records = [json.loads(line) for line in lines]
    assert any(r.get("auth_failure") == "unknown_kid" for r in records)
    assert all(token not in line and token.split(".")[2] not in line for line in lines)


# ============================================================ clock skew (injected clock)


def _clocked(now: float, leeway: int = 60) -> JWTAuthenticator:
    return JWTAuthenticator(JWTPolicy(issuer=ISSUER, clock_skew_leeway_s=leeway),
                            StaticKeySource({KID: TRUSTED_KEY.public_key()}),
                            clock=lambda: now)


def test_clock_skew_leeway_is_bounded() -> None:
    iat, exp = 1_800_000_000, 1_800_000_600
    token = sign(claims(iat=iat, exp=exp))
    assert _clocked(exp + 59).verify(token).actor_id == "user-1"  # within leeway
    for now in (exp + 60, exp + 3600):
        with pytest.raises(AuthenticationError, match="expired"):
            _clocked(now).verify(token)
    assert _clocked(iat - 59).verify(token).tenant_id == TENANT  # issuer clock ahead
    with pytest.raises(AuthenticationError, match="iat_in_future"):
        _clocked(iat - 61).verify(token)
    with pytest.raises(AuthenticationError, match="expired"):
        _clocked(exp + 1, leeway=0).verify(token)
    nbf = sign(claims(iat=iat, exp=exp, nbf=iat + 100))
    assert _clocked(iat + 41).verify(nbf).roles == frozenset({"viewer"})
    with pytest.raises(AuthenticationError, match="not_yet_valid"):
        _clocked(iat + 39).verify(nbf)
    with pytest.raises(AuthenticationError, match="lifetime"):
        _clocked(iat).verify(sign(claims(iat=iat, exp=iat + 3601)))
    assert _clocked(iat).verify(sign(claims(iat=iat, exp=iat + 3600))).actor_id


def test_leeway_configuration_is_bounded() -> None:
    assert Settings.from_env({"OAUTH_CLOCK_SKEW_LEEWAY_S": "30"}).oauth_clock_skew_leeway_s \
        == 30
    for bad in ("-1", "301"):
        with pytest.raises(ValueError):
            Settings.from_env({"OAUTH_CLOCK_SKEW_LEEWAY_S": bad})
    with pytest.raises(ValueError):
        Settings.from_env({"OAUTH_MAX_TOKEN_LIFETIME_S": "0"})


# ============================================================ partition binding


@pytest.mark.parametrize("headers", [
    [],
    [("X-Data-Partition-ID", "")],
    [("X-Data-Partition-ID", "Tenant-ABC")],
    [("X-Data-Partition-ID", "tenant_abc")],
    [("X-Data-Partition-ID", "ab")],
    [("X-Data-Partition-ID", "-tenant")],
    [("X-Data-Partition-ID", "tenant-abc,tenant-xyz")],
    [("X-Data-Partition-ID", TENANT), ("X-Data-Partition-ID", TENANT)],
], ids=["missing", "empty", "uppercase", "underscore", "short", "leading-dash",
        "comma-joined", "repeated"])
def test_invalid_partition_header_is_400_before_token_parsing(
    env: JwtStack, headers: list[tuple[str, str]], monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    def spy(token: str) -> Principal:
        calls.append(token)
        raise AuthenticationError("spy")

    monkeypatch.setattr(env.authenticator, "verify", spy)
    response = env.client.get("/api/v1/wells/W1", headers=[
        ("Authorization", f"Bearer {token_for('admin')}"), *headers])
    body = assert_error(response, 400, "INVALID_PARTITION_HEADER")
    assert body["error"]["details"][0]["field"] == "X-Data-Partition-ID"
    assert calls == []  # header format is checked before any token handling


def test_partition_checked_before_authentication(env: JwtStack) -> None:
    assert_error(env.client.get("/api/v1/wells/W1", headers=auth(None, tenant=None)),
                 400, "INVALID_PARTITION_HEADER")
    assert_error(env.client.get("/api/v1/wells/W1", headers=auth("bad.to.ken",
                                                                  tenant="BAD")),
                 400, "INVALID_PARTITION_HEADER")


def test_header_token_tenant_mismatch_is_403(env: JwtStack) -> None:
    admin_xyz = token_for("admin", tenant=OTHER_TENANT)
    body = assert_error(env.client.get("/api/v1/wells/W1", headers=auth(admin_xyz)),
                        403, "TENANT_MISMATCH")
    assert TENANT not in json.dumps(body) and OTHER_TENANT not in json.dumps(body)
    # Tenant mismatch outranks RBAC: a viewer in the wrong partition is never FORBIDDEN.
    viewer_xyz = token_for("viewer", tenant=OTHER_TENANT)
    assert_error(env.client.get("/api/v1/audit/ledger", headers=auth(viewer_xyz)),
                 403, "TENANT_MISMATCH")


class _Exploding:
    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError("tenant data touched before authorization")

    def __getattr__(self, name: str) -> Any:
        raise AssertionError(f"storage touched before authorization ({name})")


@pytest.mark.parametrize(("make_headers", "status", "code"), [
    (lambda: auth(None, tenant=None), 400, "INVALID_PARTITION_HEADER"),
    (lambda: auth(None), 401, "UNAUTHORIZED"),
    (lambda: auth("x.y.z"), 401, "UNAUTHORIZED"),
    (lambda: auth(token_for("admin", tenant=OTHER_TENANT)), 403, "TENANT_MISMATCH"),
    (lambda: auth(token_for("viewer")), 403, "FORBIDDEN"),
], ids=["partition", "no-token", "bad-token", "mismatch", "rbac"])
def test_rejections_happen_before_db_or_storage_or_body_parsing(
    env: JwtStack, monkeypatch: pytest.MonkeyPatch,
    make_headers: Callable[[], dict[str, str]], status: int, code: str,
) -> None:
    from starlette import formparsers

    headers = make_headers()

    parsed: list[int] = []
    original = formparsers.MultiPartParser.parse

    async def spy(self: Any) -> Any:
        parsed.append(1)
        return await original(self)

    monkeypatch.setattr(formparsers.MultiPartParser, "parse", spy)
    monkeypatch.setattr(env.stack.runtime, "session_factory", _Exploding())
    monkeypatch.setattr(env.stack.runtime, "broker", _Exploding())
    # Malformed JSON body: the auth decision must come first (never 422).
    assert_error(env.client.post("/api/v1/wells", headers=headers | {
        "Content-Type": "application/json"}, content=b"{not json"), status, code)
    # Multipart ingest: rejected without parsing/spooling the upload.
    response = env.client.post(
        "/api/v1/wells/W1/curves/ingest", headers=headers | {"Idempotency-Key": "k-1"},
        files={"file": ("a.las", b"~V\n" * 1000)}, data={"file_format": "LAS"})
    assert_error(response, status, code)
    assert parsed == []


# ============================================================ cross-tenant 404


def test_cross_tenant_lookups_are_byte_identical_404(env: JwtStack) -> None:
    viewer = auth(token_for("viewer"))
    foreign = env.client.get("/api/v1/wells/W-FOREIGN", headers=viewer)
    missing = env.client.get("/api/v1/wells/W-NOPE-404", headers=viewer)
    assert_error(foreign, 404, "NOT_FOUND")
    assert normalized(foreign.content) == normalized(missing.content)
    assert foreign.headers.keys() == missing.headers.keys()
    assert "W-FOREIGN" not in foreign.text
    # The owner sees it; an admin of the other partition does not.
    owner = auth(token_for("viewer", tenant=OTHER_TENANT), OTHER_TENANT)
    assert env.client.get("/api/v1/wells/W-FOREIGN", headers=owner).status_code == 200
    admin = auth(token_for("admin"))
    assert normalized(env.client.get("/api/v1/wells/W-FOREIGN", headers=admin).content) \
        == normalized(missing.content)
    for path in (f"/api/v1/experiments/{uuid.uuid4()}",
                 f"/api/v1/ingest/jobs/{uuid.uuid4()}"):
        assert_error(env.client.get(path, headers=viewer), 404, "NOT_FOUND")


def test_unknown_paths_require_authentication_first(env: JwtStack) -> None:
    assert_error(env.client.get("/api/v1/secret-admin", headers=auth(None)),
                 401, "UNAUTHORIZED")
    assert_error(env.client.get("/api/v1/secret-admin", headers=auth(token_for("admin"))),
                 404, "NOT_FOUND")
    assert_error(env.client.delete("/api/v1/wells/W1", headers=auth(token_for("admin"))),
                 405, "METHOD_NOT_ALLOWED")
    assert_error(env.client.get("/api/v1/openapi.json", headers=auth(token_for("admin"))),
                 404, "NOT_FOUND")


# ============================================================ default-deny coverage


SPEC_MATRIX: Final[dict[tuple[str, str], set[str]]] = {
    ("GET", "/wells"): {"viewer", "analyst", "admin"},
    ("GET", "/wells/{well_id}"): {"viewer", "analyst", "admin"},
    ("POST", "/wells"): {"analyst", "admin"},
    ("PUT", "/wells/{well_id}"): {"analyst", "admin"},
    ("DELETE", "/wells/{well_id}"): {"admin"},
    ("POST", "/wells/{well_id}/curves/ingest"): {"analyst", "admin"},
    ("GET", "/ingest/jobs/{job_id}"): {"viewer", "analyst", "admin"},
    ("GET", "/wells/{well_id}/curves"): {"viewer", "analyst", "admin"},
    ("GET", "/experiments"): {"viewer", "analyst", "admin"},
    ("POST", "/experiments"): {"analyst", "admin"},
    ("GET", "/experiments/{experiment_id}"): {"viewer", "analyst", "admin"},
    ("POST", "/experiments/{experiment_id}/cancel"): {"analyst", "admin"},
    ("GET", "/experiments/{experiment_id}/predictions"): {"viewer", "analyst", "admin"},
    ("GET", "/experiments/{experiment_id}/shap"): {"viewer", "analyst", "admin"},
    ("GET", "/experiments/{experiment_id}/export/script"): {"analyst", "admin"},
    ("GET", "/experiments/{experiment_id}/export/certificate"):
        {"viewer", "analyst", "admin"},
    ("GET", "/audit/ledger"): {"admin"},
    ("POST", "/audit/ledger/verify"): {"admin"},
}


def test_rbac_table_mirrors_spec_matrix() -> None:
    assert {k: set(v) for k, v in authorization.ROUTE_ROLES.items()} == SPEC_MATRIX


def _concrete(template: str) -> str:
    return "/api/v1" + re.sub(r"\{(\w+)\}", lambda m: "W1" if m.group(1) == "well_id"
                              else str(uuid.uuid4()), template)


def _data_routes() -> list[tuple[str, str]]:
    from backend.app.api.v1 import audit, experiments, wells

    return sorted((method, route.path)
                  for router in (wells.router, experiments.router, audit.router)
                  for route in router.routes if isinstance(route, APIRoute)
                  for method in (route.methods or set()))


def test_every_data_route_is_authenticated_and_registered(env: JwtStack) -> None:
    routes = _data_routes()
    assert len(routes) == 13
    no_roles = token_for()
    for method, template in routes:
        assert (method, template) in authorization.ROUTE_ROLES, (method, template)
        assert authorization.match_template(method, f"/api/v1{template}") == template
        path = _concrete(template)
        assert_error(env.client.request(method, path, headers=auth(None)),
                     401, "UNAUTHORIZED")
        assert_error(env.client.request(method, path, headers=auth(no_roles)),
                     403, "FORBIDDEN")
    from backend.app.api.v1 import health

    for route in health.router.routes:
        assert isinstance(route, APIRoute)
        assert all(dep.call is not principal for dep in route.dependant.dependencies)
        assert f"/api/v1{route.path}" in PUBLIC_PATHS


def test_router_dependency_guards_routes_without_the_gate(env: JwtStack) -> None:
    """Defense in depth: with the ASGI gate bypassed, the router-level ``principal``
    dependency still enforces partition -> token -> tenant -> RBAC."""
    app = create_app(env.stack.runtime, env.authenticator)
    app.user_middleware = [m for m in app.user_middleware
                           if getattr(m.cls, "__name__", "") != "AuthGateMiddleware"]
    client = TestClient(app, raise_server_exceptions=False)
    assert_error(client.get("/api/v1/wells/W1", headers=auth(None, tenant=None)),
                 400, "INVALID_PARTITION_HEADER")
    assert_error(client.get("/api/v1/wells/W1", headers=auth(None)), 401, "UNAUTHORIZED")
    assert_error(client.get("/api/v1/wells/W1", headers=auth(
        token_for("admin", tenant=OTHER_TENANT))), 403, "TENANT_MISMATCH")
    assert_error(client.get("/api/v1/audit/ledger", headers=auth(token_for("viewer"))),
                 403, "FORBIDDEN")
    assert client.get("/api/v1/wells/W1", headers=auth(token_for("viewer"))).status_code         == 200


def test_unregistered_route_is_denied_for_every_role(env: JwtStack) -> None:
    caller = Principal(TENANT, "u", frozenset({"viewer", "analyst", "admin"}),
                       frozenset({"export:script", "export:real_data"}))
    for template in ("/wells/{well_id}/secret", "/admin/tenants"):
        with pytest.raises(Exception, match="Insufficient permission"):
            authorization.authorize(caller, "GET", f"/api/v1{template}")
        assert authorization.match_template("GET", f"/api/v1{template}") is None
    assert authorization.match_template("POST", "/api/v1/wells") == "/wells"
    assert authorization.match_template("get", "/api/v1/wells/W-9") == "/wells/{well_id}"
    assert authorization.match_template("GET", "/api/v1/wells/W-9/extra") is None


# ============================================================ trusted keys / JWKS


def test_jwks_parsing_is_strict(tmp_path: Path) -> None:
    good = public_jwk(TRUSTED_KEY, "a")
    assert set(parse_jwks(json.dumps({"keys": [good]}))) == {"a"}
    private: dict[str, Any] = json.loads(RSAAlgorithm.to_jwk(TRUSTED_KEY))
    private.update(kid="p")
    weak = public_jwk(_rsa(1024), "weak")
    ec_key = {"kty": "EC", "kid": "e", "crv": "P-256", "x": "AA", "y": "AA"}
    invalid: list[Any] = [
        "not json", [], {"keys": []}, {"keys": [good, good]}, {"keys": [private]},
        {"keys": [weak]}, {"keys": [ec_key]}, {"keys": [{**good, "alg": "RS512"}]},
        {"keys": [{**good, "use": "enc"}]}, {"keys": [{**good, "key_ops": ["encrypt"]}]},
        {"keys": [{**good, "kid": ""}]}, {"keys": [{**good, "n": "!!"}]},
        {"keys": [good] * 65},
    ]
    for document in invalid:
        with pytest.raises(KeyConfigError):
            parse_jwks(document if isinstance(document, str) else json.dumps(document))


def test_pem_trusted_key_requires_kid() -> None:
    pem = public_pem(TRUSTED_KEY)
    assert set(parse_trusted_keys(pem, "pem-kid")) == {"pem-kid"}
    with pytest.raises(KeyConfigError):
        parse_pem(pem, None)
    with pytest.raises(KeyConfigError):
        parse_pem(b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n", "k")
    ed = Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    with pytest.raises(KeyConfigError):
        parse_pem(ed, "k")


def test_file_key_source_rotation_and_fail_closed(tmp_path: Path) -> None:
    path = write_jwks(tmp_path / "jwks.json", public_jwk(TRUSTED_KEY, "k1"))
    source = FileKeySource(path)
    verifier = JWTAuthenticator(JWTPolicy(issuer=ISSUER), source)
    assert verifier.is_ready() and verifier.verify(sign(claims(), kid="k1"))
    # Rotation: k1 retired, k2 trusted - picked up without restart.
    write_jwks(path, public_jwk(ROGUE_KEY, "k2"))
    future = time.time_ns() + 5_000_000_000
    import os

    os.utime(path, ns=(future, future))
    assert verifier.verify(sign(claims(), ROGUE_KEY, kid="k2")).actor_id == "user-1"
    with pytest.raises(AuthenticationError, match="unknown_kid"):
        verifier.verify(sign(claims(), kid="k1"))
    # Corrupt file -> empty trust set (fail closed), then recovery.
    path.write_text("{corrupt", encoding="utf-8")
    os.utime(path, ns=(future + 1, future + 1))
    assert not verifier.is_ready()
    with pytest.raises(AuthenticationError, match="unknown_kid"):
        verifier.verify(sign(claims(), ROGUE_KEY, kid="k2"))
    path.unlink()
    assert not verifier.is_ready()
    pem = tmp_path / "issuer.pem"
    pem.write_bytes(public_pem(TRUSTED_KEY))
    assert FileKeySource(pem, "pem-kid").ready()
    big = tmp_path / "big.json"
    big.write_bytes(b" " * (1024 * 1024 + 1))
    assert not FileKeySource(big).ready()


def test_unconfigured_jwt_mode_fails_closed_and_is_not_ready(tmp_path: Path) -> None:
    stack = make_stack(tmp_path, eager=False,
                       authenticator=authenticator_for(Settings(auth_mode="jwt")))
    token = token_for("admin")
    assert_error(stack.client.get("/api/v1/wells/W1", headers=auth(token)),
                 401, "UNAUTHORIZED")
    body = assert_error(stack.client.get("/api/v1/readyz"), 503, "SERVICE_UNAVAILABLE")
    assert body["error"]["details"] == [{"field": "jwks", "issue": "unavailable"}]
    assert stack.client.get("/api/v1/healthz").status_code == 200
    with pytest.raises(AuthenticationError, match="unconfigured"):
        JWTAuthenticator(None, StaticKeySource({})).verify(token)


def test_jwt_mode_from_environment(tmp_path: Path) -> None:
    jwks = write_jwks(tmp_path / "jwks.json", public_jwk(TRUSTED_KEY, KID))
    settings = Settings.from_env({"OAUTH_ISSUER": ISSUER,
                                  "OAUTH_TRUSTED_JWKS_PATH": str(jwks)})
    assert settings.auth_mode == "jwt" and settings.oauth_audience == AUDIENCE
    authenticator = authenticator_for(settings)
    assert isinstance(authenticator, JWTAuthenticator) and authenticator.is_ready()
    assert authenticator.verify(token_for("viewer")).tenant_id == TENANT
    stack = make_stack(tmp_path, eager=False, authenticator=authenticator)
    ready = stack.client.get("/api/v1/readyz")
    assert ready.status_code == 200, ready.text
    assert "Cache-Control" not in ready.headers


def test_development_mode_is_strictly_opt_in() -> None:
    assert isinstance(authenticator_for(Settings.from_env({})), JWTAuthenticator)
    assert isinstance(authenticator_for(Settings()), JWTAuthenticator)
    assert isinstance(authenticator_for(Settings.from_env({"PV_AUTH_MODE": "development"})),
                      DevelopmentAuthenticator)
    disabled = authenticator_for(Settings.from_env({"PV_AUTH_MODE": "disabled"}))
    assert isinstance(disabled, DisabledAuthenticator) and not disabled.is_ready()
    for bad in ("anonymous", "none", "off"):
        with pytest.raises(ValueError):
            Settings.from_env({"PV_AUTH_MODE": bad})


def test_authenticator_faults_fail_closed(env: JwtStack) -> None:
    class Broken:
        def authenticate(self, request: Any, partition: str) -> Principal:
            raise RuntimeError("database password=hunter2 leaked")

    class WrongType:
        def authenticate(self, request: Any, partition: str) -> Any:
            return {"tenant_id": partition}

    for authenticator in (Broken(), WrongType()):
        client = TestClient(create_app(env.stack.runtime, authenticator),
                            raise_server_exceptions=False)
        response = client.get("/api/v1/wells/W1", headers=auth(None))
        assert_error(response, 401, "UNAUTHORIZED")
        assert "hunter2" not in response.text


def test_public_probes_ignore_credentials(env: JwtStack) -> None:
    for path in ("/api/v1/healthz", "/api/v1/readyz"):
        for headers in ({}, {"Authorization": "Bearer garbage"},
                        {"X-Data-Partition-ID": "INVALID"}):
            response = env.client.get(path, headers=headers)
            assert response.status_code == 200, (path, response.text)
            assert "Cache-Control" not in response.headers


# ============================================================ JSON logs + OpenTelemetry


class _Collect(logging.Handler):
    def __init__(self, sink: list[str]) -> None:
        super().__init__(logging.DEBUG)
        self.sink = sink
        self.setFormatter(telemetry.JsonFormatter())

    def emit(self, record: logging.LogRecord) -> None:
        self.sink.append(self.format(record))


@contextmanager
def capture_json_logs() -> Iterator[list[str]]:
    lines: list[str] = []
    handler = _Collect(lines)
    root = logging.getLogger()
    previous = root.level
    root.addHandler(handler)
    root.setLevel(logging.INFO)
    try:
        yield lines
    finally:
        root.removeHandler(handler)
        root.setLevel(previous)


def test_access_log_is_json_with_trace_context_and_redaction(env: JwtStack) -> None:
    token = token_for("viewer", sub="viewer-7")
    trace_id, parent_span = "4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7"
    headers = auth(token) | {"traceparent": f"00-{trace_id}-{parent_span}-01"}
    with capture_json_logs() as lines:
        response = env.client.get("/api/v1/wells/W1", headers=headers)
        env.client.get("/api/v1/wells/W1", headers=auth(None))
    assert response.status_code == 200
    records = [json.loads(line) for line in lines]  # every line is valid JSON
    access = [r for r in records if r["logger"] == telemetry.ACCESS_LOGGER]
    ok, denied = access
    assert ok["message"] == "http.request" and ok["level"] == "INFO"
    assert ok["trace_id"] == trace_id  # inbound W3C traceparent continued
    assert re.fullmatch(r"[0-9a-f]{16}", ok["span_id"]) and ok["span_id"] != parent_span
    assert ok["request_id"] == FIXED_REQUEST_ID
    assert ok["tenant_id"] == TENANT
    assert ok["actor_sub"] == telemetry.pseudonymize("viewer-7") != "viewer-7"
    assert "path" not in ok  # concrete paths are never logged, only the template
    assert (ok["method"], ok["route"], ok["status"]) == (
        "GET", "/api/v1/wells/{well_id}", 200)
    assert isinstance(ok["latency_ms"], float) and ok["latency_ms"] >= 0
    assert re.fullmatch(r"[0-9a-f]{32}", denied["trace_id"])
    assert denied["trace_id"] != trace_id and denied["status"] == 401
    assert "tenant_id" not in denied and "actor_sub" not in denied
    assert denied["partition"] == TENANT
    text = "\n".join(lines)
    assert token not in text and "Bearer ey" not in text
    assert "authorization" not in {k.lower() for r in records for k in r}


def test_formatter_redacts_secrets_tokens_and_payloads() -> None:
    token = token_for("admin")
    logger = logging.getLogger("backend.app.t14.redaction")
    with capture_json_logs() as lines:
        logger.warning("auth header Authorization: Bearer %s seen", token)
        logger.warning("dsn postgresql://svc:hunter2@db:5432/pv password=hunter2 ok")
        logger.warning("raw %s", token)
        logger.warning("context", extra={"pv": {
            "authorization": f"Bearer {token}", "access_token": token,
            "minio_secret_key": "s3cr3t", "nested": {"password": "p", "count": 3},
            "curves": [{"GR": 88.1, "RHOB": 2.5}], "body": "~A DEPTH GR\n1000 88.1",
            "well_id": "W1"}, "api_key": "k-123"})
        logger.warning("pem -----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY----- x")
        try:
            raise ValueError(f"bad token {token}")
        except ValueError:
            logger.exception("failure")
    text = "\n".join(lines)
    for secret in (token, "hunter2", "s3cr3t", "k-123", "88.1", "MIIB"):
        assert secret not in text, secret
    context = json.loads(lines[3])
    assert context["authorization"] == telemetry.REDACTED
    assert context["nested"] == {"password": telemetry.REDACTED, "count": 3}
    assert context["curves"] == telemetry.REDACTED and context["body"] == telemetry.REDACTED
    assert context["well_id"] == "W1" and context["api_key"] == telemetry.REDACTED
    failure = json.loads(lines[-1])
    assert failure["exception"]["type"] == "ValueError"
    assert "stack" not in failure["exception"]  # T-15: no formatted traceback at all
    assert all(".py:" in frame for frame in failure["exception"]["frames"])
    assert json.loads(lines[0])["message"].count(telemetry.REDACTED) >= 1
    assert "Bearer [REDACTED]" in json.loads(lines[2])["message"] or         json.loads(lines[2])["message"] == f"raw {telemetry.REDACTED}"
    assert "postgresql://[REDACTED]@db" in json.loads(lines[1])["message"]


def test_redaction_limits_depth_and_size() -> None:
    deep: dict[str, Any] = {"v": 1}
    for _ in range(10):
        deep = {"n": deep}
    flattened = json.dumps(telemetry.redact(deep))
    assert "[...]" in flattened
    assert len(telemetry.redact(list(range(80)))) == 51
    assert telemetry.redact_text("x" * 5000).endswith("[truncated]")
    assert telemetry.trace_ids() == {}  # no active span outside a request


def test_configure_logging_is_idempotent_and_emits_json() -> None:
    root = logging.getLogger()
    before, level = list(root.handlers), root.level
    try:
        telemetry.configure_logging("INFO")
        telemetry.configure_logging("INFO")
        added = [h for h in root.handlers if h not in before]
        assert len(added) == 1
        stream = io.StringIO()
        handler = added[0]
        assert isinstance(handler, logging.StreamHandler)
        handler.setStream(stream)
        logging.getLogger("backend.app.t14").info("hello %s", "world")
        assert json.loads(stream.getvalue())["message"] == "hello world"
    finally:
        root.handlers = before
        root.setLevel(level)


# ============================================================ OpenAPI freeze


def test_docs_openapi_matches_live_schema_byte_for_byte() -> None:
    committed = (ROOT / "docs" / "openapi.json").read_bytes()
    assert dump_openapi.render_live().encode("utf-8") == committed, (
        "docs/openapi.json drifted; run `python -m backend.app.tools.dump_openapi`")


def test_live_app_openapi_documents_security_contract(env: JwtStack) -> None:
    schema = env.client.app.openapi()  # type: ignore[attr-defined]
    assert render_openapi(schema) == dump_openapi.render_live()
    assert schema["components"]["securitySchemes"]["bearerAuth"]["scheme"] == "bearer"
    assert "HTTPValidationError" not in schema["components"]["schemas"]
    for path, item in schema["paths"].items():
        for method, operation in item.items():
            if path in PUBLIC_PATHS:
                assert operation["security"] == []
                continue
            assert operation["security"] == [{"bearerAuth": []}]
            names = {p["name"]: p["required"] for p in operation["parameters"]
                     if p["in"] == "header"}
            assert names["X-Data-Partition-ID"] is True
            key = (method.upper(), path.removeprefix("/api/v1"))
            assert operation["x-required-roles"] == sorted(authorization.ROUTE_ROLES[key])
            for status in ("400", "401", "403", "404", "422"):
                ref = operation["responses"][status]["content"]["application/json"]
                assert ref["schema"] == {"$ref": "#/components/schemas/ErrorEnvelope"}


def test_openapi_tools_detect_drift(tmp_path: Path) -> None:
    out = tmp_path / "openapi.json"
    assert dump_openapi.main(["--out", str(out)]) == 0
    assert out.read_bytes() == (ROOT / "docs" / "openapi.json").read_bytes()
    assert dump_openapi.main(["--out", str(out), "--check"]) == 0
    assert compare_openapi.main([str(ROOT / "docs" / "openapi.json"), str(out)]) == 0
    drifted = json.loads(out.read_text(encoding="utf-8"))
    drifted["paths"]["/api/v1/wells"]["post"]["summary"] = "changed"
    drifted["info"]["version"] = "9.9.9"
    out.write_text(json.dumps(drifted), encoding="utf-8")
    assert compare_openapi.differences(json.loads(
        (ROOT / "docs" / "openapi.json").read_text(encoding="utf-8")), drifted) == [
        "info", "paths./api/v1/wells"]
    assert compare_openapi.main([str(ROOT / "docs" / "openapi.json"), str(out)]) == 1
    assert dump_openapi.main(["--out", str(out), "--check"]) == 1
    assert dump_openapi.main(["--out", str(tmp_path / "absent.json"), "--check"]) == 1
    assert compare_openapi.main([str(out)]) == 2
    assert compare_openapi.main([str(out), str(tmp_path / "missing.json")]) == 2
    assert compare_openapi.differences([], {}) == ["<document>"]


# ============================================================ T-14 audit regressions


def test_production_factory_refuses_development_auth(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from backend.app import main

    monkeypatch.setenv("PV_AUTH_MODE", "development")
    built: list[Settings] = []
    monkeypatch.setattr(main, "production_runtime", lambda s: built.append(s))
    with pytest.raises(main.DevelopmentAuthRefused, match="development"):
        main.create_app()
    assert built == []  # refused before any runtime / external service is touched
    # A runtime whose settings select development mode is refused too, unless a test
    # harness opts in explicitly in code.
    stack = make_stack(tmp_path, eager=False)
    assert stack.runtime.settings.auth_mode == "development"
    with pytest.raises(main.DevelopmentAuthRefused):
        create_app(stack.runtime, register_runtime=False)
    opted_in = create_app(stack.runtime, register_runtime=False,
                          allow_development_auth=True)
    assert isinstance(opted_in.state.authenticator, DevelopmentAuthenticator)
    # Least-privilege development principal by default.
    assert Settings().dev_roles == ("viewer",) and Settings().dev_permissions == ()
    assert Settings.from_env({}).dev_roles == ("viewer",)


def test_module_level_asgi_app_is_lazy(env: JwtStack) -> None:
    from backend.app import main

    assert isinstance(main.app, main.LazyASGIApp)
    calls: list[int] = []

    def factory() -> Any:
        calls.append(1)
        return create_app(env.stack.runtime, env.authenticator, register_runtime=False)

    lazy = main.LazyASGIApp(factory)
    assert calls == []  # nothing is built at import / construction time
    client = TestClient(lazy)
    assert client.get("/healthz").status_code == 200
    assert client.get("/api/v1/healthz").status_code == 200
    assert calls == [1] and lazy.get() is lazy.get()


def test_lifespan_passes_through_the_middleware_stack(env: JwtStack) -> None:
    # The lifespan scope has no path: the auth gate must hand it on untouched, or
    # uvicorn logs "ASGI 'lifespan' protocol appears unsupported" and skips startup and
    # shutdown handlers (found booting deploy/docker-compose.prod.yml).
    from backend.app import main

    events: list[str] = []
    app = create_app(env.stack.runtime, env.authenticator, register_runtime=False)
    app.router.on_startup.append(lambda: events.append("startup"))
    app.router.on_shutdown.append(lambda: events.append("shutdown"))
    with TestClient(main.LazyASGIApp(lambda: app)) as client:
        assert events == ["startup"]
        assert client.get("/healthz").status_code == 200
    assert events == ["startup", "shutdown"]


def test_root_health_probes_are_public(env: JwtStack) -> None:
    for path in ("/healthz", "/readyz"):
        for headers in ({}, {"Authorization": "Bearer garbage"}):
            response = env.client.get(path, headers=headers)
            assert response.status_code == 200, (path, response.text)
            assert "Cache-Control" not in response.headers
    assert env.client.get("/readyz").json()["checks"]["minio"] == "ok"
    paths = env.client.app.openapi()["paths"]  # type: ignore[attr-defined]
    assert paths["/healthz"]["get"]["security"] == []
    assert "503" in paths["/readyz"]["get"]["responses"]


def test_file_key_source_in_place_replacement_invalidates_retired_key(
    tmp_path: Path,
) -> None:
    import os

    path = write_jwks(tmp_path / "jwks.json", public_jwk(TRUSTED_KEY, "k1"))
    verifier = JWTAuthenticator(JWTPolicy(issuer=ISSUER), FileKeySource(path))
    retired = sign(claims(), kid="k1")
    assert verifier.verify(retired).actor_id == "user-1"
    before = path.stat()
    # Same kid, same byte length, mtime restored: a stat cache would miss this.
    write_jwks(path, public_jwk(ROGUE_KEY, "k1"))
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    after = path.stat()
    assert (after.st_size, after.st_mtime_ns) == (before.st_size, before.st_mtime_ns)
    with pytest.raises(AuthenticationError, match="signature"):
        verifier.verify(retired)
    assert verifier.verify(sign(claims(), ROGUE_KEY, kid="k1")).actor_id == "user-1"


def test_unreadable_key_file_fails_closed_for_auth_and_readiness(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = write_jwks(tmp_path / "jwks.json", public_jwk(TRUSTED_KEY, KID))
    source = FileKeySource(path)
    authenticator = JWTAuthenticator(JWTPolicy(issuer=ISSUER), source)
    stack = make_stack(tmp_path, eager=False, authenticator=authenticator)
    token = token_for("viewer")
    assert stack.client.get("/readyz").status_code == 200
    assert authenticator.verify(token).tenant_id == TENANT  # cached trust set

    def denied() -> bytes:
        raise PermissionError("permission denied")

    monkeypatch.setattr(source, "_read", denied)
    with pytest.raises(AuthenticationError, match="unknown_kid"):
        authenticator.verify(token)
    body = assert_error(stack.client.get("/readyz"), 503, "SERVICE_UNAVAILABLE")
    assert body["error"]["details"] == [{"field": "jwks", "issue": "unavailable"}]
    monkeypatch.undo()
    assert source.ready()  # recovers once readable again
    # Replaced by a directory (unreadable as a file): also fail closed.
    path.unlink()
    path.mkdir()
    assert not source.ready()


def _private_pem(fmt: str) -> bytes:
    if fmt == "ec":
        return ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption())
    formats = {"pkcs8": serialization.PrivateFormat.PKCS8,
               "rsa": serialization.PrivateFormat.TraditionalOpenSSL,
               "encrypted": serialization.PrivateFormat.PKCS8}
    encryption: serialization.KeySerializationEncryption = (
        serialization.BestAvailableEncryption(b"pw") if fmt == "encrypted"
        else serialization.NoEncryption())
    return ROGUE_KEY.private_bytes(serialization.Encoding.PEM, formats[fmt], encryption)


@pytest.mark.parametrize("fmt", ["pkcs8", "rsa", "ec", "encrypted"])
def test_pem_with_any_private_block_is_rejected_whole(tmp_path: Path, fmt: str) -> None:
    private = _private_pem(fmt)
    assert b"PRIVATE KEY" in private.splitlines()[0]
    for data in (public_pem(TRUSTED_KEY) + private, private + public_pem(TRUSTED_KEY)):
        with pytest.raises(KeyConfigError, match="private"):
            parse_trusted_keys(data, "pem-kid")
        pem = tmp_path / "issuer.pem"
        pem.write_bytes(data)
        assert not FileKeySource(pem, "pem-kid").ready()
    # Private PEM text smuggled into a JWKS file poisons it too.
    jwks = json.dumps({"keys": [public_jwk(TRUSTED_KEY, "a")],
                       "note": private.decode()}).encode()
    with pytest.raises(KeyConfigError, match="private"):
        parse_trusted_keys(jwks)


def test_pem_must_hold_exactly_one_public_block() -> None:
    with pytest.raises(KeyConfigError, match="exactly one"):
        parse_pem(public_pem(TRUSTED_KEY) + public_pem(ROGUE_KEY), "k")
    with pytest.raises(KeyConfigError, match="exactly one"):
        parse_pem(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", "k")


def test_jwt_policy_bounds_cannot_be_widened() -> None:
    for env_vars in ({"OAUTH_AUDIENCE": "other-api"}, {"OAUTH_CLOCK_SKEW_LEEWAY_S": "61"},
                     {"OAUTH_MAX_TOKEN_LIFETIME_S": "3601"},
                     {"OAUTH_MAX_TOKEN_LIFETIME_S": "-5"}):
        with pytest.raises(ValueError):
            Settings.from_env(env_vars)
    tightened = Settings.from_env({"OAUTH_AUDIENCE": AUDIENCE,
                                   "OAUTH_CLOCK_SKEW_LEEWAY_S": "60",
                                   "OAUTH_MAX_TOKEN_LIFETIME_S": "900"})
    assert (tightened.oauth_clock_skew_leeway_s, tightened.oauth_max_token_lifetime_s) \
        == (60, 900)
    bad_policies: list[dict[str, Any]] = [
        {"audience": "other-api"}, {"clock_skew_leeway_s": 61},
        {"max_token_lifetime_s": 3601}, {"max_token_lifetime_s": 0}]
    for kwargs in bad_policies:
        with pytest.raises(ValueError):
            JWTPolicy(issuer=ISSUER, **kwargs)
    with pytest.raises(ValueError):  # Settings built in code cannot bypass it either
        authenticator_for(Settings(oauth_issuer=ISSUER, oauth_audience="other-api"))


def test_root_path_prefix_cannot_bypass_gate_or_upload_limit(
    env: JwtStack, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from starlette import formparsers

    parsed: list[int] = []
    original = formparsers.MultiPartParser.parse

    async def spy(self: Any) -> Any:
        parsed.append(1)
        return await original(self)

    monkeypatch.setattr(formparsers.MultiPartParser, "parse", spy)
    mounted = TestClient(env.client.app, root_path="/pv", raise_server_exceptions=False)
    ingest = "/pv/api/v1/wells/W1/curves/ingest"
    for headers, status, code in ((auth(None), 401, "UNAUTHORIZED"),
                                  (auth(token_for("viewer")), 403, "FORBIDDEN")):
        response = mounted.post(ingest, headers=headers | {"Idempotency-Key": "k-rp"},
                                files={"file": ("a.las", b"~V\n" * 100)},
                                data={"file_format": "LAS"})
        assert_error(response, status, code)
    assert parsed == []  # rejected by the pre-routing gate, not by the dependency
    assert mounted.get("/pv/healthz").status_code == 200
    assert "Cache-Control" not in mounted.get("/pv/api/v1/readyz").headers
    # Upload limit applies under the mount prefix as well.
    small = make_stack(tmp_path, eager=False, authenticator=env.authenticator,
                       max_upload_bytes=1024)
    prefixed = TestClient(small.client.app, root_path="/pv", raise_server_exceptions=False)
    assert small.client.post("/api/v1/wells", headers=auth(token_for("admin")), json={
        "well_id": "W1", "well_name": "W1"}).status_code == 201
    response = prefixed.post(ingest, headers=auth(token_for("analyst")) | {
        "Idempotency-Key": "k-big"}, files={"file": ("a.las", b"x" * (200 * 1024))},
        data={"file_format": "LAS"})
    assert_error(response, 413, "PAYLOAD_TOO_LARGE")


@pytest.mark.parametrize(("method", "path", "role"), [
    ("POST", "/api/v1/wells/", "viewer"),
    ("GET", "/api/v1/audit/ledger/", "analyst"),
    ("POST", "/api/v1/audit/ledger/verify/", "viewer"),
    ("GET", f"/api/v1/experiments/{_RANDOM}/export/script/", "viewer"),
    ("HEAD", "/api/v1/wells/W1", "admin"),
    ("OPTIONS", "/api/v1/wells/W1", "admin"),
    ("PATCH", "/api/v1/wells/W1", "admin"),
    ("HEAD", "/api/v1/audit/ledger/", "admin"),
    ("OPTIONS", "/api/v1/experiments", "viewer"),
])
def test_trailing_slash_and_unlisted_methods_are_403(
    env: JwtStack, method: str, path: str, role: str,
) -> None:
    response = env.client.request(method, path, headers=auth(token_for(role)),
                                  follow_redirects=False)
    assert response.status_code == 403, response.text
    assert response.headers["Cache-Control"] == "private, no-store"
    if method != "HEAD":
        assert_error(response, 403, "FORBIDDEN")
    # Anonymous callers still get 401 first.
    anonymous = env.client.request(method, path, headers=auth(None),
                                   follow_redirects=False)
    assert anonymous.status_code == 401


def test_logs_and_spans_carry_route_templates_and_pseudonymous_sub(
    env: JwtStack, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import (
        InMemorySpanExporter,
    )

    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    monkeypatch.setattr(telemetry, "tracer", lambda: provider.get_tracer("t14"))
    email = "alice.geologist@example.com"
    with capture_json_logs() as lines:
        env.client.get("/api/v1/wells/W1", headers=auth(token_for("viewer", sub=email)))
        env.client.get("/api/v1/probe-W-SECRET-42", headers=auth(token_for("admin")))
        env.client.get("/api/v1/wells/W-SECRET-43", headers=auth(None))
    records = [json.loads(line) for line in lines]
    access = [r for r in records if r["logger"] == telemetry.ACCESS_LOGGER]
    ok, unmatched, denied = access
    assert ok["actor_sub"] == telemetry.pseudonymize(email)
    assert re.fullmatch(r"sub:[0-9a-f]{16}", ok["actor_sub"])
    assert (ok["route"], unmatched["route"], denied["route"]) == (
        "/api/v1/wells/{well_id}", telemetry.UNMATCHED_ROUTE, "/api/v1/wells/{well_id}")
    assert (unmatched["status"], denied["status"]) == (404, 401)
    # Server-side records only (httpx logs the *test client's* own request line).
    text = "\n".join(json.dumps(r) for r in records if r["logger"] != "httpx")
    for leaked in (email, "W-SECRET-42", "W-SECRET-43"):
        assert leaked not in text, leaked
    spans = exporter.get_finished_spans()
    assert [s.name for s in spans] == ["GET /api/v1/wells/{well_id}", "GET <unmatched>",
                                       "GET /api/v1/wells/{well_id}"]
    for span in spans:
        assert "SECRET" not in str((span.attributes or {}).get("http.route"))


def test_sdk_loggers_clamped_to_warning_under_debug() -> None:
    root = logging.getLogger()
    before, level = list(root.handlers), root.level
    saved = {name: logging.getLogger(name).level for name in telemetry.CLAMPED_LOGGERS}
    try:
        telemetry.configure_logging("DEBUG")
        assert root.level == logging.DEBUG
        for name in ("botocore", "botocore.endpoint", "botocore.auth", "boto3",
                     "urllib3.connectionpool", "s3transfer"):
            assert logging.getLogger(name).getEffectiveLevel() == logging.WARNING, name
        with capture_json_logs() as lines:
            root.setLevel(logging.DEBUG)
            logging.getLogger("botocore.auth").debug(
                "StringToSign AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE")
            logging.getLogger("botocore.endpoint").warning("retrying request")
        assert not any("AKIAEXAMPLE" in line for line in lines)
        assert any("retrying request" in line for line in lines)
        telemetry.configure_logging("ERROR")  # never *raises* their verbosity
        assert logging.getLogger("botocore").level == logging.ERROR
    finally:
        root.handlers = before
        root.setLevel(level)
        for name, saved_level in saved.items():
            logging.getLogger(name).setLevel(saved_level)


def test_readiness_uses_least_privilege_probes(env: JwtStack) -> None:
    from backend.app.db import migrate
    from backend.app.storage.broker import StorageBroker
    from backend.app.storage.keys import ANCHORS_BUCKET
    from backend.app.storage.object_store import InMemoryObjectStore, StorageUnavailable

    assert ("GRANT SELECT ON petrovault.alembic_version TO petrovault_api"
            in migrate.grant_statements())
    runtime = env.stack.runtime
    verifier = InMemoryObjectStore((ANCHORS_BUCKET,))

    def no_list_bucket(operation: str, bucket: str, key: str) -> None:
        if operation == "check":  # pv-api holds no s3:ListBucket (HeadBucket -> 403)
            raise StorageUnavailable("AccessDenied")

    env.stack.store.fault = no_list_bucket
    runtime.verifier_broker = StorageBroker(verifier)
    try:
        assert env.client.get("/readyz").status_code == 200
        verifier.fault = no_list_bucket
        body = assert_error(env.client.get("/readyz"), 503, "SERVICE_UNAVAILABLE")
        assert body["error"]["details"] == [{"field": "minio", "issue": "unavailable"}]
    finally:
        env.stack.store.fault = None
        runtime.verifier_broker = None


@pytest.mark.parametrize(("content", "label"), [
    (b'{"openapi": "3.1.0", "paths": {}, "paths": {"/x": {}}}', "duplicate-top"),
    (b'{"info": {"title": "a", "title": "b"}}', "duplicate-nested"),
    (b'{"x": NaN}', "nan"),
    (b'{"x": 9007199254740993}', "unsafe-int"),
    (b"\xff\xfe{}", "bad-utf8"),
    (b'{"x": ', "truncated"),
    (b"[" * 100_000, "deep"),
], ids=["duplicate-top", "duplicate-nested", "nan", "unsafe-int", "bad-utf8",
        "truncated", "deep"])
def test_compare_openapi_rejects_invalid_documents_with_exit_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], content: bytes, label: str,
) -> None:
    bad = tmp_path / f"{label}.json"
    bad.write_bytes(content)
    committed = str(ROOT / "docs" / "openapi.json")
    assert compare_openapi.main([committed, str(bad)]) == 2
    assert compare_openapi.main([str(bad), committed]) == 2
    err = capsys.readouterr().err
    assert "Traceback" not in err and "cannot compare OpenAPI documents" in err
    if label.startswith("duplicate"):
        assert "duplicate JSON object key" in err


def test_compare_openapi_unreadable_path_exits_2(tmp_path: Path) -> None:
    committed = str(ROOT / "docs" / "openapi.json")
    assert compare_openapi.main([committed, str(tmp_path)]) == 2  # a directory


def test_openapi_documents_conflict_and_unavailable_on_data_routes() -> None:
    schema = json.loads((ROOT / "docs" / "openapi.json").read_text(encoding="utf-8"))
    for path, item in schema["paths"].items():
        if path in PUBLIC_PATHS:
            continue
        for operation in item.values():
            for status in ("409", "503"):
                content = operation["responses"][status]["content"]["application/json"]
                assert content["schema"] == {"$ref": "#/components/schemas/ErrorEnvelope"}


def test_openapi_ci_workflow_runs_blocking_drift_gate() -> None:
    workflow = (ROOT / ".github" / "workflows" / "openapi-check.yml").read_text(
        encoding="utf-8")
    assert "python -m backend.app.tools.dump_openapi --out" in workflow
    assert "python -m backend.app.tools.compare_openapi docs/openapi.json" in workflow
    assert "continue-on-error" not in workflow


# ============================================================ T-15 red-team regressions

_BOUNDARY: Final = "pv-t15-boundary"
_SMALL_UPLOAD: Final = 1024  # max_upload_bytes of the size-limited stack
_CHUNK: Final = 16 * 1024


@dataclass
class AsgiResult:
    status: int
    body: bytes
    delivered: int  # request-body bytes the application pulled from the client

    def json(self) -> dict[str, Any]:
        data: dict[str, Any] = json.loads(self.body)
        return data


def asgi_request(app: Any, method: str, path: str, *, headers: dict[str, str],
                 chunks: list[bytes], raw_path: bytes | None = None) -> AsgiResult:
    """Drive the ASGI app directly: exact ``path`` / ``raw_path`` (no client-side URL
    normalization) and an explicit body stream (no ``Content-Length`` unless given)."""

    async def run() -> AsgiResult:
        import anyio

        pending = list(chunks)
        delivered = 0
        done = anyio.Event()
        status = 0
        body = bytearray()

        async def receive() -> dict[str, Any]:
            nonlocal delivered
            if pending:
                chunk = pending.pop(0)
                delivered += len(chunk)
                return {"type": "http.request", "body": chunk, "more_body": bool(pending)}
            await done.wait()
            return {"type": "http.disconnect"}

        async def send(message: dict[str, Any]) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = int(message["status"])
            elif message["type"] == "http.response.body":
                body.extend(message.get("body", b""))
                if not message.get("more_body", False):
                    done.set()

        scope = {
            "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
            "method": method, "scheme": "http", "path": path,
            "raw_path": raw_path if raw_path is not None else path.encode(),
            "root_path": "", "query_string": b"", "client": ("testclient", 5000),
            "server": ("testserver", 80),
            "headers": [(k.lower().encode("latin-1"), v.encode("latin-1"))
                        for k, v in headers.items()],
        }
        await app(scope, receive, send)
        return AsgiResult(status, bytes(body), delivered)

    import anyio

    return anyio.run(run)


def multipart_body(size: int) -> bytes:
    head = (f"--{_BOUNDARY}\r\nContent-Disposition: form-data; name=\"file_format\"\r\n\r\n"
            f"LAS\r\n--{_BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; "
            "filename=\"a.las\"\r\nContent-Type: application/octet-stream\r\n\r\n")
    return head.encode() + b"x" * size + f"\r\n--{_BOUNDARY}--\r\n".encode()


def split(data: bytes, size: int = _CHUNK) -> list[bytes]:
    return [data[i:i + size] for i in range(0, len(data), size)]


@pytest.fixture(scope="module")
def small(env: JwtStack, tmp_path_factory: pytest.TempPathFactory) -> Stack:
    """Size-limited stack (1 KiB uploads, default 1 MiB JSON cap) with real JWTs."""
    stack = make_stack(tmp_path_factory.mktemp("t15"), eager=False,
                       authenticator=env.authenticator, max_upload_bytes=_SMALL_UPLOAD)
    response = stack.client.post("/api/v1/wells", headers=auth(token_for("admin")),
                                 json={"well_id": "W1", "well_name": "W1"})
    assert response.status_code == 201, response.text
    return stack


@pytest.fixture
def parse_spy(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    from starlette import formparsers

    parsed: list[int] = []
    original = formparsers.MultiPartParser.parse

    async def spy(self: Any) -> Any:
        parsed.append(1)
        return await original(self)

    monkeypatch.setattr(formparsers.MultiPartParser, "parse", spy)
    return parsed


_INGEST: Final = "/api/v1/wells/W1/curves/ingest"
# (ASGI path, raw_path or None, status for an *authorized* oversized upload)
# 413: forms the router dispatches or redirects (the size guard rejects them);
# 404: non-canonical forms the gate refuses after RBAC, before any body byte is read.
_PATH_VARIANTS: Final[list[tuple[str, bytes | None, int]]] = [
    (_INGEST, None, 413),
    (f"{_INGEST}/", None, 413),
    (f"{_INGEST}//", None, 413),
    (f"{_INGEST}\n", b"/api/v1/wells/W1/curves/ingest%0A", 404),  # Starlette `$` quirk
    ("/api/v1//wells/W1/curves/ingest", None, 404),
    ("/api/v1/wells//W1/curves/ingest", None, 404),
    ("/api/v1/wells/W1/./curves/ingest", None, 404),
    ("/api/v1/wells/W1/x/../curves/ingest", None, 404),
    ("/api/v1/wells/W1/curves/ingest", b"/api/v1/wells/W1%2Fcurves/ingest", 404),
    ("//api/v1/wells/W1/curves/ingest", None, 404),
]
_VARIANT_IDS: Final = ["canonical", "slash", "double-slash", "newline", "root-dslash",
                       "inner-dslash", "dot", "dotdot", "encoded-slash", "leading-dslash"]


@pytest.mark.parametrize(("path", "raw_path", "authorized_status"), _PATH_VARIANTS,
                         ids=_VARIANT_IDS)
def test_t15_path_variants_hit_rbac_and_upload_cap_before_spooling(
    small: Stack, parse_spy: list[int], path: str, raw_path: bytes | None,
    authorized_status: int,
) -> None:
    body = multipart_body(200 * 1024)
    content_type = {"Content-Type": f"multipart/form-data; boundary={_BOUNDARY}",
                    "Idempotency-Key": "k-t15"}
    declared = {"Content-Length": str(len(body))}
    # Viewer: 403 FORBIDDEN from the pre-routing gate for every variant.
    viewer = asgi_request(small.client.app, "POST", path, raw_path=raw_path,
                          headers=auth(token_for("viewer")) | content_type | declared,
                          chunks=split(body))
    assert viewer.status == 403 and viewer.json()["error"]["code"] == "FORBIDDEN"
    assert viewer.delivered == 0
    # Analyst, oversized upload with a declared Content-Length: no byte is read.
    analyst = asgi_request(small.client.app, "POST", path, raw_path=raw_path,
                           headers=auth(token_for("analyst")) | content_type | declared,
                           chunks=split(body))
    assert analyst.status == authorized_status, analyst.body
    assert analyst.delivered == 0
    assert parse_spy == []  # neither request reached the multipart parser
    # Analyst, chunked (no Content-Length): the size is unknown up front, so a routable
    # form may start parsing - but the stream is cut at the limit, never spooled whole.
    # Non-canonical forms are refused by the gate before a single body byte.
    chunked = asgi_request(small.client.app, "POST", path, raw_path=raw_path,
                           headers=auth(token_for("analyst")) | content_type,
                           chunks=split(body))
    if path.endswith("/"):  # router answers 307 without reading a single body byte
        assert (chunked.status, chunked.delivered) == (307, 0)
        chunked = analyst
    assert chunked.status == authorized_status, chunked.body
    assert chunked.delivered <= _SMALL_UPLOAD + 64 * 1024 + _CHUNK
    if authorized_status == 404:
        assert chunked.delivered == 0 and parse_spy == []
    for result in (viewer, analyst, chunked):
        error = result.json()["error"]
        assert set(error) == {"code", "message", "request_id", "timestamp", "details"}
        for marker in (b"Traceback", b".py", b"ingest%0A"):
            assert marker not in result.body
    if authorized_status == 413:
        assert analyst.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"
        assert analyst.json()["error"]["details"] == [
            {"field": "file", "issue": f"maximum size is {_SMALL_UPLOAD} bytes"}]


def test_t15_route_matcher_parity_with_starlette(small: Stack) -> None:
    from starlette.routing import Match

    from backend.app.api.errors import canonical_path, is_canonical_request_path

    def scope(path: str, raw: bytes | None = None, method: str = "POST") -> dict[str, Any]:
        return {"type": "http", "method": method, "path": path, "root_path": "",
                "raw_path": raw if raw is not None else path.encode(), "headers": []}

    # FastAPI's effective (included-router) route contexts: what the router dispatches on.
    app = small.client.app
    assert isinstance(app, FastAPI)
    contexts = [c for r in app.routes
                if hasattr(r, "effective_route_contexts")
                for c in r.effective_route_contexts()]
    assert contexts
    # Every path the *router* fully matches is seen by the guards as the same template.
    for method, candidate in (("POST", _INGEST), ("POST", f"{_INGEST}\n"),
                              ("GET", "/api/v1/wells/W1\n"), ("POST", "/api/v1/wells\n")):
        request = scope(candidate, method=method)
        routed = [str(c.path_format) for c in contexts
                  if c.matches(request)[0] is Match.FULL]
        assert routed, candidate
        template = authorization.match_template(method, canonical_path(request))
        assert template is not None and routed[0] == f"/api/v1{template}", candidate
    assert authorization.is_upload_route("POST", f"{_INGEST}\n")
    assert not authorization.is_upload_route("PUT", _INGEST)
    assert not authorization.is_upload_route("POST", "/api/v1/wells")
    assert canonical_path(scope("/api/v1//wells/./W1/x/../")) == "/api/v1/wells/W1"
    assert canonical_path(scope("/../..")) == "/"
    assert is_canonical_request_path(scope("/api/v1/wells/"))
    for bad, raw in (("/api/v1/wells\\W1", None), ("/api/v1/wells/W1", b"/api%2fv1"),
                     ("/api/v1/x/\x00", None), ("/api/v1/wells/..", None)):
        assert not is_canonical_request_path(scope(bad, raw)), bad


def test_t15_public_probe_variants_cannot_skip_the_gate(small: Stack) -> None:
    # A probe path that is only "public" after canonicalization is still gated.
    sneaky = asgi_request(small.client.app, "GET", "/api/v1/wells/../healthz",
                          headers=auth(None), chunks=[])
    assert sneaky.status == 401
    assert small.client.get("/api/v1/healthz/", follow_redirects=False).status_code in (
        200, 307)


_BIG_JSON: Final = json.dumps({"well_id": "W-BIG", "well_name": "x" * (2 * 1024 * 1024)})


def test_t15_oversized_json_body_is_413_on_content_length(
    small: Stack, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from starlette.requests import Request as StarletteRequest

    buffered: list[int] = []
    original = StarletteRequest.body

    async def spy(self: StarletteRequest) -> bytes:
        data = await original(self)
        buffered.append(len(data))
        return data

    monkeypatch.setattr(StarletteRequest, "body", spy)
    response = small.client.post("/api/v1/wells", headers=auth(token_for("admin")) | {
        "Content-Type": "application/json"}, content=_BIG_JSON.encode())
    body = assert_error(response, 413, "PAYLOAD_TOO_LARGE")
    assert body["error"]["details"] == [
        {"field": "body", "issue": f"maximum size is {1024 * 1024} bytes"}]
    assert buffered == []  # FastAPI never buffered the body
    assert response.headers["Connection"] == "close"
    assert small.client.get("/api/v1/wells/W-BIG",
                            headers=auth(token_for("admin"))).status_code == 404
    # A body under the cap still reaches validation (422 for the over-long name).
    near = json.dumps({"well_id": "W-NEAR", "well_name": "x" * (900 * 1024)})
    assert small.client.post("/api/v1/wells", headers=auth(token_for("admin")) | {
        "Content-Type": "application/json"}, content=near.encode()).status_code != 413


@pytest.mark.parametrize(("method", "path"), [
    ("POST", "/api/v1/wells"), ("POST", "/api/v1/experiments"),
    ("POST", "/api/v1/audit/ledger/verify"),
])
def test_t15_oversized_chunked_json_body_is_413_while_streaming(
    small: Stack, method: str, path: str,
) -> None:
    result = asgi_request(small.client.app, method, path,
                          headers=auth(token_for("admin")) | {
                              "Content-Type": "application/json"},
                          chunks=split(_BIG_JSON.encode(), 64 * 1024))
    assert result.status == 413, result.body
    assert result.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"
    # Streaming stopped one chunk past the cap - the 2 MiB body was never buffered.
    assert result.delivered <= 1024 * 1024 + 64 * 1024
    assert small.client.get("/api/v1/wells/W1",
                            headers=auth(token_for("admin"))).status_code == 200


def test_t15_body_cap_is_configurable_and_validated() -> None:
    from backend.app.api.upload_limit import RequestSizeLimitMiddleware

    assert Settings().max_body_bytes == 1024 * 1024
    assert Settings.from_env({"PV_MAX_BODY_BYTES": "4096"}).max_body_bytes == 4096
    reached: list[bytes] = []

    async def echo(scope: Any, receive: Any, send: Any) -> None:
        data = b""
        while True:
            message = await receive()
            data += message.get("body", b"")
            if message["type"] != "http.request" or not message.get("more_body"):
                break
        reached.append(data)
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    capped = RequestSizeLimitMiddleware(echo, max_upload_bytes=10**6, max_body_bytes=8)
    assert asgi_request(capped, "PATCH", "/anything", headers={}, chunks=[b"12345678"]
                        ).status == 204
    for method in ("POST", "PUT", "PATCH", "DELETE", "GET"):
        over = asgi_request(capped, method, "/anything",
                            headers={"Content-Length": "9"}, chunks=[b"123456789"])
        assert over.status == 413 and over.delivered == 0, method
        streamed = asgi_request(capped, method, "/anything", headers={},
                                chunks=[b"1234", b"56789"])
        assert streamed.status == 413, method
        body = json.loads(streamed.body)["error"]
        assert body["code"] == "PAYLOAD_TOO_LARGE"
        assert body["details"] == [{"field": "body", "issue": "maximum size is 8 bytes"}]
    # The app saw the in-limit body, then only a truncated prefix (never > 8 bytes).
    assert reached[0] == b"12345678" and all(len(b) <= 8 for b in reached)
    # Multipart upload routes - in any path form - get the upload limit instead.
    upload = asgi_request(capped, "POST", "/api/v1//wells/W1/curves/ingest/",
                          headers={"Content-Length": "9"}, chunks=[b"123456789"])
    assert upload.status == 204
    for bad in (0, -1):
        with pytest.raises(ValueError):
            RequestSizeLimitMiddleware(echo, max_upload_bytes=10, max_body_bytes=bad)


_TLS_DB: Final = ("postgresql+psycopg://petrovault_api:pg-s3cret@postgres:5432/petrovault"
                  "?sslmode=verify-full&sslrootcert=/run/pki/ca.crt")
_TLS_REDIS: Final = "rediss://pv-api:redis-s3cret@redis:6379/0?ssl_cert_reqs=required"
_TLS_MINIO: Final = "https://minio:9000"


def _prod_env(**overrides: str) -> dict[str, str]:
    base = {"DATABASE_URL": _TLS_DB, "REDIS_URL": _TLS_REDIS, "MINIO_ENDPOINT": _TLS_MINIO,
            "OAUTH_ISSUER": ISSUER}
    return {k: v for k, v in (base | overrides).items() if v}


@pytest.mark.parametrize(("overrides", "failing"), [
    ({"DATABASE_URL": "postgresql://petrovault_api:pg-s3cret@postgres:5432/petrovault"},
     "DATABASE_URL"),
    ({"DATABASE_URL": "postgresql://u:pg-s3cret@postgres/pv?sslmode=require"},
     "DATABASE_URL"),
    ({"DATABASE_URL": "postgresql://u:pg-s3cret@postgres/pv?sslmode=disable"},
     "DATABASE_URL"),
    ({"DATABASE_URL": "postgresql://u@db/pv?sslmode=verify-full&sslmode=disable"},
     "DATABASE_URL"),
    ({"DATABASE_URL": "sqlite:///pv.db"}, "DATABASE_URL"),
    ({"REDIS_URL": "redis://pv-api:redis-s3cret@redis:6379/0"}, "REDIS_URL"),
    ({"REDIS_URL": "rediss://pv-api:redis-s3cret@redis:6379/0?ssl_cert_reqs=none"},
     "REDIS_URL"),
    ({"REDIS_URL": "memory://"}, "REDIS_URL"),
    ({"CELERY_RESULT_BACKEND": "redis://redis:6379/1"}, "CELERY_RESULT_BACKEND"),
    ({"MINIO_ENDPOINT": "http://minio:9000"}, "MINIO_ENDPOINT"),
    ({"MINIO_ENDPOINT": ""}, "MINIO_ENDPOINT"),
    ({"PETROVAULT_PROFILE": "production", "MINIO_ENDPOINT": "http://minio:9000"},
     "MINIO_ENDPOINT"),
    ({"PETROVAULT_PROFILE": "local_dev", "REDIS_URL": "redis://redis:6379/0"},
     "REDIS_URL"),  # a typo of the profile name fails closed
], ids=["pg-plain", "pg-require", "pg-disable", "pg-duplicate", "sqlite", "redis-plain",
        "rediss-noverify", "redis-memory", "result-backend", "minio-http", "minio-missing",
        "explicit-production", "profile-typo"])
def test_t15_production_config_with_plaintext_urls_fails_closed_at_startup(
    monkeypatch: pytest.MonkeyPatch, overrides: dict[str, str], failing: str,
) -> None:
    from backend.app import main, runtime
    from backend.app.config import InsecureTransportError, enforce_transport_security

    env = _prod_env(**overrides)
    settings = Settings.from_env(env)
    with pytest.raises(InsecureTransportError, match=failing) as caught:
        enforce_transport_security(settings)
    for secret in ("pg-s3cret", "redis-s3cret", "postgres:5432", "minio:9000"):
        assert secret not in str(caught.value)
    # API startup: the production factory refuses before building any runtime.
    for name in (*_prod_env(), "CELERY_RESULT_BACKEND", "PETROVAULT_PROFILE",
                 "PV_AUTH_MODE"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    built: list[Settings] = []
    monkeypatch.setattr(main, "production_runtime", lambda s: built.append(s))
    with pytest.raises(InsecureTransportError, match=failing):
        main.create_app()
    assert built == []
    # Worker startup shares production_runtime, which checks before any connection.
    with pytest.raises(InsecureTransportError, match=failing):
        runtime.production_runtime(settings)


def test_t15_authenticated_tls_config_passes_and_local_dev_is_explicit() -> None:
    from backend.app.config import enforce_transport_security, insecure_transports

    secure = Settings.from_env(_prod_env())
    assert secure.profile == "production"
    assert secure.celery_result_backend == _TLS_REDIS  # inherits the TLS broker URL
    assert insecure_transports(secure) == []
    enforce_transport_security(secure)
    verify_ca = Settings.from_env(_prod_env(
        DATABASE_URL="postgres://u@db/pv?SSLMODE=verify-ca",
        REDIS_URL="rediss://u@redis:6379/0"))
    assert insecure_transports(verify_ca) == []
    plaintext = {"DATABASE_URL": "postgresql://u:p@postgres/pv",
                 "REDIS_URL": "redis://redis:6379/0", "MINIO_ENDPOINT": "http://minio:9000"}
    local = Settings.from_env(plaintext | {"PETROVAULT_PROFILE": " Local-Dev "})
    assert local.profile == "local-dev"
    with capture_json_logs() as lines:
        enforce_transport_security(local)  # permitted, with a startup warning
    warning = json.loads(lines[-1])
    assert warning["level"] == "WARNING" and "local-dev" in warning["message"]
    # In-code (test-harness) Settings default to the strict production profile.
    assert Settings().profile == "production" and insecure_transports(Settings())


def test_t15_unhandled_500_log_is_sanitized_without_traceback_or_paths(
    env: JwtStack, monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_path = str(ROOT / "backend" / "app" / "secret_module.py")

    class Boom:
        def __call__(self, *args: Any, **kwargs: Any) -> Any:
            raise RuntimeError(f"db exploded at {secret_path} SELECT * FROM wells")

    monkeypatch.setattr(env.stack.runtime, "session_factory", Boom())
    with capture_json_logs() as lines:
        response = env.client.get("/api/v1/wells/W1", headers=auth(token_for("viewer")))
    body = assert_error(response, 500, "INTERNAL_ERROR")
    text = "\n".join(lines)
    for leaked in ("Traceback", 'File "', secret_path, str(ROOT), ROOT.as_posix(),
                   "SELECT", "db exploded", "secret_module"):
        assert leaked not in text, leaked
    assert not re.search(r"(?<![A-Za-z])[A-Za-z]:[\\/]|/home/|/usr/|site-packages", text)
    records = [json.loads(line) for line in lines]
    failure = next(r for r in records if r["message"] == "unhandled API error")
    assert failure["level"] == "ERROR"
    assert failure["error_code"] == "INTERNAL_ERROR"
    assert failure["exception_type"] == "RuntimeError"
    assert failure["route"] == "/api/v1/wells/{well_id}"
    assert failure["request_id"] == FIXED_REQUEST_ID == body["error"]["request_id"]
    assert "exception" not in failure  # no exc_info at all
    assert all("\n" not in line for line in lines)  # one single-line JSON record each


def test_t15_formatter_never_emits_tracebacks_or_absolute_paths() -> None:
    logger = logging.getLogger("backend.app.t15.paths")
    windows = "C:\\Users\\svc\\petrovault\\backend\\app\\x.py"
    with capture_json_logs() as lines:
        try:
            raise OSError(f"cannot open {windows} or /home/svc/pv/keys.pem")
        except OSError:
            logger.exception("failure reading %s and /opt/pv/cfg.yaml", windows)
        logger.warning("UNC \\\\fileserver\\share\\pv.db; route /api/v1/wells kept; "
                       "url https://minio:9000/var/bucket kept")
    failure, other = (json.loads(line) for line in lines)
    assert failure["exception"]["type"] == "OSError"
    assert "stack" not in failure["exception"]
    frames = failure["exception"]["frames"]
    assert frames == [f for f in frames if not re.match(r"^([A-Za-z]:|/|\\\\)", f)]
    assert any(f.startswith("backend/tests/test_security_rbac.py:") for f in frames)
    text = "\n".join(lines)
    for leaked in (windows, "/home/svc", "/opt/pv", "fileserver", "Traceback",
                   "cannot open"):
        assert leaked not in text, leaked
    assert failure["message"].count(telemetry.REDACTED_PATH) == 2
    assert "/api/v1/wells" in other["message"]
    assert "https://minio:9000/var/bucket" in other["message"]
    assert telemetry.relative_source("<frozen runpy>") == "<frozen runpy>"
    assert telemetry.relative_source(
        "/usr/lib/python3/site-packages/starlette/routing.py") == "starlette/routing.py"
    assert telemetry.relative_source("/somewhere/else/mod.py") == "mod.py"
