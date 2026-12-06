"""Generate the offline PKI, credentials and keys for a PetroVault-QA deployment.

docs/SPEC.md 6.0 (Identity & PKI, Transport): a local CA issues every TLS certificate,
JWT validation uses a locally mounted trusted JWKS, and every service identity has its
own credential. Nothing here talks to the network.

Writes (relative to ``--out``, default ``deploy/``; all of it is git-ignored)::

    pki/ca.crt                      trust anchor mounted into every client
    pki/ca/ca.key                   CA private key (keep offline; never mounted)
    pki/postgres/{postgres.crt,postgres.key,ca.crt}
    pki/redis/{redis.crt,redis.key,ca.crt}
    pki/minio/{public.crt,private.key,CAs/ca.crt}
    jwks/trusted_jwks.json          RS256 public key of the offline token issuer
    secrets/*                       passwords, DSNs, Redis ACL/URLs, MinIO identities,
                                    Ed25519 checkpoint/export keys, issuer private key
    secrets/k8s-secrets.yaml        the same material as Kubernetes Secrets (Helm chart)

Existing files are kept (re-running only fills gaps), so credentials are never rotated
by accident; delete a file to regenerate it. Run with any Python that has
``cryptography`` - including the API image itself, on an air-gapped host::

    docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" -w /work \\
      --entrypoint python petrovault/api@sha256:<digest> scripts/init_secrets.py --out /work
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import ipaddress
import json
import os
import secrets
import stat
from collections.abc import Callable, Iterable
from pathlib import Path
from urllib.parse import quote

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

DEFAULT_OUT = Path(__file__).resolve().parents[1]
CERT_DAYS = 825
CA_DAYS = 3650
JWKS_KID = "pv-offline-issuer-1"
PrivateKey = ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey | ed25519.Ed25519PrivateKey


# ----------------------------------------------------------------------------- files


def _write(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "wb") as handle:
        handle.write(data)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def _ensure(path: Path, make: Callable[[], bytes], mode: int = 0o600) -> bytes:
    """Return the file's bytes, creating it with ``make()`` only if it is missing."""
    if path.exists():
        return path.read_bytes()
    data = make()
    _write(path, data, mode)
    print(f"  created {path}")
    return data


def _const(value: bytes) -> Callable[[], bytes]:
    return lambda: value


def _password() -> bytes:
    return secrets.token_urlsafe(32).encode("ascii")  # URL/DSN-safe alphabet


def _pem_private(key: PrivateKey) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def _load_ec(pem: bytes) -> ec.EllipticCurvePrivateKey:
    key = serialization.load_pem_private_key(pem, password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise TypeError("expected an EC private key")
    return key


# ------------------------------------------------------------------------------- PKI


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PetroVault-QA"),
                      x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _key_usage(*, ca: bool) -> x509.KeyUsage:
    return x509.KeyUsage(digital_signature=True, content_commitment=False,
                         key_encipherment=False, data_encipherment=False,
                         key_agreement=not ca, key_cert_sign=ca, crl_sign=ca,
                         encipher_only=False, decipher_only=False)


def _ca(out: Path) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key = _load_ec(_ensure(out / "pki" / "ca" / "ca.key",
                           lambda: _pem_private(ec.generate_private_key(ec.SECP384R1()))))

    def make_cert() -> bytes:
        now = dt.datetime.now(dt.UTC)
        name = _name("PetroVault-QA Local CA")
        cert = (x509.CertificateBuilder()
                .subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(minutes=5))
                .not_valid_after(now + dt.timedelta(days=CA_DAYS))
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                .add_extension(_key_usage(ca=True), critical=True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                               critical=False)
                .sign(key, hashes.SHA384()))
        return cert.public_bytes(serialization.Encoding.PEM)

    cert_pem = _ensure(out / "pki" / "ca.crt", make_cert, 0o644)
    return key, x509.load_pem_x509_certificate(cert_pem)


def _sans(names: Iterable[str]) -> list[x509.GeneralName]:
    out: list[x509.GeneralName] = []
    for name in dict.fromkeys(names):
        try:
            out.append(x509.IPAddress(ipaddress.ip_address(name)))
        except ValueError:
            out.append(x509.DNSName(name))
    return out


def _leaf(ca_key: ec.EllipticCurvePrivateKey, ca_cert: x509.Certificate,
          names: list[str], cert_path: Path, key_path: Path) -> None:
    key = _load_ec(_ensure(key_path,
                           lambda: _pem_private(ec.generate_private_key(ec.SECP256R1()))))

    def make_cert() -> bytes:
        now = dt.datetime.now(dt.UTC)
        cert = (x509.CertificateBuilder()
                .subject_name(_name(names[0])).issuer_name(ca_cert.subject)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(minutes=5))
                .not_valid_after(now + dt.timedelta(days=CERT_DAYS))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.SubjectAlternativeName(_sans(names)), critical=False)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH,
                                                      ExtendedKeyUsageOID.CLIENT_AUTH]),
                               critical=False)
                .add_extension(_key_usage(ca=False), critical=True)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    ca_key.public_key()), critical=False)
                .sign(ca_key, hashes.SHA384()))
        return cert.public_bytes(serialization.Encoding.PEM)

    _ensure(cert_path, make_cert, 0o644)


def _service_names(service: str, prefix: str, namespace: str) -> list[str]:
    k8s = f"{prefix}-{service}"
    return [service, k8s, f"{k8s}.{namespace}", f"{k8s}.{namespace}.svc",
            f"{k8s}.{namespace}.svc.cluster.local", "localhost", "127.0.0.1"]


# --------------------------------------------------------------------------- secrets


def _redis_acl(passwords: dict[str, bytes]) -> bytes:
    """Redis 7 ACL: default user off; SHA-256-hashed passwords; no admin/dangerous."""
    def digest(pw: bytes) -> str:
        return hashlib.sha256(pw).hexdigest()

    lines = [
        "user default off resetkeys resetchannels -@all",
        (f"user healthcheck on #{digest(passwords['healthcheck'])} resetkeys resetchannels "
         "-@all +ping"),
    ]
    for user in ("pv-api", "pv-worker"):
        lines.append(f"user {user} on #{digest(passwords[user])} ~* &* +@all -@admin "
                     "-@dangerous +info")
    return ("\n".join(lines) + "\n").encode("ascii")


def _dsn(user: str, password: bytes, host: str) -> bytes:
    return (f"postgresql://{user}:{quote(password.decode(), safe='')}@{host}:5432/petrovault"
            "?sslmode=verify-full&sslrootcert=/run/pki/ca.crt").encode("ascii")


def _redis_url(user: str, password: bytes, host: str) -> bytes:
    return (f"rediss://{user}:{quote(password.decode(), safe='')}@{host}:6379/0"
            "?ssl_cert_reqs=required&ssl_ca_certs=/run/pki/ca.crt").encode("ascii")


def _jwks(out: Path) -> bytes:
    key = serialization.load_pem_private_key(
        _ensure(out / "secrets" / "jwt_issuer_rsa.key",
                lambda: _pem_private(rsa.generate_private_key(65537, 3072))), password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise TypeError("expected an RSA issuer key")
    numbers = key.public_key().public_numbers()

    def b64(value: int) -> str:
        raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    def make() -> bytes:
        doc = {"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": JWKS_KID,
                         "n": b64(numbers.n), "e": b64(numbers.e)}]}
        return (json.dumps(doc, indent=2) + "\n").encode("ascii")

    return _ensure(out / "jwks" / "trusted_jwks.json", make, 0o644)


def _k8s_secrets(prefix: str, namespace: str, s: dict[str, bytes],
                 pki: dict[str, bytes]) -> bytes:
    """Kubernetes Secrets matching deploy/helm/petrovault-qa/values.yaml names/keys."""
    pg, redis = f"{prefix}-postgres", f"{prefix}-redis"
    data: dict[str, dict[str, bytes]] = {
        "petrovault-local-ca": {"ca.crt": pki["ca"]},
        "petrovault-trusted-jwks": {"trusted_jwks.json": pki["jwks"]},
        "petrovault-db-bootstrap": {
            "password": s["db_bootstrap_password"],
            "dsn": _dsn("postgres_bootstrap", s["db_bootstrap_password"], pg)},
        "petrovault-db-roles": {"db_owner_password": s["db_owner_password"],
                                "db_api_password": s["db_api_password"],
                                "db_worker_password": s["db_worker_password"]},
        "petrovault-db-owner": {"dsn": _dsn("petrovault_owner", s["db_owner_password"], pg)},
        "petrovault-db-api": {"dsn": _dsn("petrovault_api", s["db_api_password"], pg)},
        "petrovault-db-worker": {
            "dsn": _dsn("petrovault_worker", s["db_worker_password"], pg)},
        "petrovault-redis-acl": {"users.acl": s["redis_users.acl"],
                                 "healthcheck_password": s["redis_healthcheck_password"]},
        "petrovault-redis-pv-api": {
            "url": _redis_url("pv-api", s["redis_api_password"], redis)},
        "petrovault-redis-pv-worker": {
            "url": _redis_url("pv-worker", s["redis_worker_password"], redis)},
        "petrovault-minio-root": {"root_user": s["minio_root_user"],
                                  "root_password": s["minio_root_password"]},
        "petrovault-minio-pv-api": {"access_key": s["minio_api_access_key"],
                                    "secret_key": s["minio_api_secret_key"]},
        "petrovault-minio-pv-worker": {"access_key": s["minio_worker_access_key"],
                                       "secret_key": s["minio_worker_secret_key"]},
        "petrovault-minio-ledger-verifier": {"access_key": s["minio_verifier_access_key"],
                                             "secret_key": s["minio_verifier_secret_key"]},
        "petrovault-checkpoint-ed25519": {"private.pem": s["checkpoint_ed25519.key"]},
        "petrovault-export-ed25519": {"private.pem": s["export_ed25519.key"]},
        "petrovault-postgres-tls": {"tls.crt": pki["postgres.crt"],
                                    "tls.key": pki["postgres.key"], "ca.crt": pki["ca"]},
        "petrovault-redis-tls": {"tls.crt": pki["redis.crt"], "tls.key": pki["redis.key"],
                                 "ca.crt": pki["ca"]},
        "petrovault-minio-tls": {"public.crt": pki["minio.crt"],
                                 "private.key": pki["minio.key"], "ca.crt": pki["ca"]},
    }
    docs = []
    for name, entries in data.items():
        lines = ["apiVersion: v1", "kind: Secret", "metadata:", f"  name: {name}",
                 f"  namespace: {namespace}", "  labels:",
                 "    app.kubernetes.io/part-of: petrovault-qa", "type: Opaque", "data:"]
        lines += [f"  {key}: {base64.b64encode(value).decode('ascii')}"
                  for key, value in entries.items()]
        docs.append("\n".join(lines) + "\n")
    return "---\n".join(docs).encode("ascii")


def generate(out: Path, prefix: str, namespace: str) -> None:
    print(f"PetroVault-QA secrets -> {out}")
    ca_key, ca_cert = _ca(out)
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    pki_dir = out / "pki"
    layout = {
        "postgres": (pki_dir / "postgres" / "postgres.crt",
                     pki_dir / "postgres" / "postgres.key", pki_dir / "postgres" / "ca.crt"),
        "redis": (pki_dir / "redis" / "redis.crt", pki_dir / "redis" / "redis.key",
                  pki_dir / "redis" / "ca.crt"),
        "minio": (pki_dir / "minio" / "public.crt", pki_dir / "minio" / "private.key",
                  pki_dir / "minio" / "CAs" / "ca.crt"),
    }
    pki: dict[str, bytes] = {"ca": ca_pem}
    for service, (cert, key, ca_copy) in layout.items():
        _leaf(ca_key, ca_cert, _service_names(service, prefix, namespace), cert, key)
        _write(ca_copy, ca_pem, 0o644)
        # Mounted read-only into non-root containers whose UID differs from the host
        # user; postgres re-copies its key to a 0600 tmpfs file (entrypoint-tls.sh).
        os.chmod(key, 0o644)
        pki[f"{service}.crt"] = cert.read_bytes()
        pki[f"{service}.key"] = key.read_bytes()

    sec = out / "secrets"
    s: dict[str, bytes] = {}
    for name in ("db_bootstrap_password", "db_owner_password", "db_api_password",
                 "db_worker_password", "redis_api_password", "redis_worker_password",
                 "redis_healthcheck_password", "minio_root_password",
                 "minio_api_secret_key", "minio_worker_secret_key",
                 "minio_verifier_secret_key"):
        s[name] = _ensure(sec / name, _password, 0o644)
    fixed = {"minio_root_user": b"pv-root-admin", "minio_api_access_key": b"pv-api",
             "minio_worker_access_key": b"pv-worker",
             "minio_verifier_access_key": b"pv-ledger-verifier"}
    for name, value in fixed.items():
        s[name] = _ensure(sec / name, _const(value), 0o644)
    for name in ("checkpoint_ed25519.key", "export_ed25519.key"):
        s[name] = _ensure(sec / name,
                          lambda: _pem_private(ed25519.Ed25519PrivateKey.generate()), 0o644)

    # Derived files: always rewritten from the persisted passwords (compose hostnames).
    derived = {
        "db_bootstrap_dsn": _dsn("postgres_bootstrap", s["db_bootstrap_password"], "postgres"),
        "db_owner_dsn": _dsn("petrovault_owner", s["db_owner_password"], "postgres"),
        "db_api_dsn": _dsn("petrovault_api", s["db_api_password"], "postgres"),
        "db_worker_dsn": _dsn("petrovault_worker", s["db_worker_password"], "postgres"),
        "redis_api_url": _redis_url("pv-api", s["redis_api_password"], "redis"),
        "redis_worker_url": _redis_url("pv-worker", s["redis_worker_password"], "redis"),
        "redis_users.acl": _redis_acl({"healthcheck": s["redis_healthcheck_password"],
                                       "pv-api": s["redis_api_password"],
                                       "pv-worker": s["redis_worker_password"]}),
    }
    for name, value in derived.items():
        _write(sec / name, value, 0o644)
        s[name] = value

    pki["jwks"] = _jwks(out)
    _write(sec / "k8s-secrets.yaml", _k8s_secrets(prefix, namespace, s, pki), 0o600)
    # Owner-only: the CA key and the token-issuer key are never mounted anywhere.
    for private in (out / "pki" / "ca" / "ca.key", sec / "jwt_issuer_rsa.key"):
        os.chmod(private, stat.S_IRUSR | stat.S_IWUSR)
    # Files must stay readable by the (different) container UIDs they are bind-mounted
    # into; other host users are kept out by owner-only parent directories instead.
    for directory in (sec, pki_dir, pki_dir / "ca", out / "jwks"):
        os.chmod(directory, stat.S_IRWXU)
    print("done. Never mount pki/ca/; keep secrets/jwt_issuer_rsa.key offline.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT,
                        help="deployment directory (default: deploy/)")
    parser.add_argument("--k8s-prefix", default="petrovault",
                        help="Helm fullname prefix used for service DNS names/SANs")
    parser.add_argument("--k8s-namespace", default="petrovault",
                        help="Kubernetes namespace for SANs and k8s-secrets.yaml")
    args = parser.parse_args(argv)
    generate(args.out.resolve(), args.k8s_prefix, args.k8s_namespace)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
