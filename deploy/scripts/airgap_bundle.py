"""Air-gap release helpers (docs/SPEC.md 6.0 / 6.3), used by export_airgap.ps1 and the
install scripts. Standard library + ``cryptography`` only; no network access.

Subcommands::

    sign       --key ed25519.pem --in release-manifest.json --out release-manifest.json.sig
    verify     --pub ed25519.pub.pem --in release-manifest.json --sig release-manifest.json.sig
    pubkey     --key ed25519.pem --out release-signing.pub.pem
    check      --bundle DIR [--pub release-signing.pub.pem]
               signature (when --pub is given), then the SHA-256 of every listed file,
               and rejection of any file present but not listed
    wheelhouse --dir WHEELHOUSE --lock requirements.lock
               every wheel's SHA-256 must appear in the hash-locked requirements file
    chart      --src deploy/helm/petrovault-qa --out DIR
               deterministic ``<name>-<version>.tgz`` (the layout ``helm package`` emits)
    tar        --src DIR --out BUNDLE.tar
               deterministic uncompressed tar: sorted entries, mtime=SOURCE_DATE_EPOCH
               (default 0), uid/gid 0, normalized modes

Signatures are raw 64-byte Ed25519 over the exact manifest bytes, so they verify with
OpenSSL 3 as well:
``openssl pkeyutl -verify -pubin -inkey pub.pem -rawin -in m.json -sigfile m.json.sig``.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import stat
import sys
import tarfile
from collections.abc import Iterator
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

MANIFEST = "release-manifest.json"
SIGNATURE = MANIFEST + ".sig"
_CHART_IGNORE = re.compile(r"(^|/)(ci/|\.helmignore$|.*\.(swp|bak|tmp)$|\.DS_Store$)")
_EXECUTABLE = (".sh", ".ps1", ".py")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _private_key(path: Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit(f"{path} is not an Ed25519 private key")
    return key


def _public_key(path: Path) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise SystemExit(f"{path} is not an Ed25519 public key")
    return key


def fingerprint(key: Ed25519PublicKey) -> str:
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return "SHA256:" + hashlib.sha256(raw).hexdigest()


def cmd_sign(args: argparse.Namespace) -> int:
    key = _private_key(args.key)
    signature = key.sign(args.input.read_bytes())
    args.out.write_bytes(signature)
    print(f"signed {args.input.name} with {fingerprint(key.public_key())}")
    return 0


def cmd_pubkey(args: argparse.Namespace) -> int:
    public = _private_key(args.key).public_key()
    args.out.write_bytes(public.public_bytes(serialization.Encoding.PEM,
                                             serialization.PublicFormat.SubjectPublicKeyInfo))
    print(fingerprint(public))
    return 0


def _verify(pub: Path, data: bytes, signature: bytes) -> str:
    key = _public_key(pub)
    try:
        key.verify(signature, data)
    except InvalidSignature:
        raise SystemExit("release manifest signature is INVALID - do not import") from None
    return fingerprint(key)


def cmd_verify(args: argparse.Namespace) -> int:
    print("signature OK: " + _verify(args.pub, args.input.read_bytes(), args.sig.read_bytes()))
    return 0


def _bundle_files(root: Path) -> Iterator[str]:
    for path in sorted(root.rglob("*")):
        if path.is_file() or path.is_symlink():
            yield path.relative_to(root).as_posix()


def cmd_check(args: argparse.Namespace) -> int:
    root: Path = args.bundle
    manifest_path = root / MANIFEST
    data = manifest_path.read_bytes()
    if args.pub is not None:
        print("signature OK: " + _verify(args.pub, data, (root / SIGNATURE).read_bytes()))
    manifest = json.loads(data.decode("utf-8-sig"))
    listed = {entry["path"]: entry["sha256"] for entry in manifest["files"]}
    problems: list[str] = []
    for rel in _bundle_files(root):
        if rel in (MANIFEST, SIGNATURE):
            continue
        path = root / rel
        if path.is_symlink():
            problems.append(f"symlink not allowed: {rel}")
        elif rel not in listed:
            problems.append(f"unlisted file: {rel}")
        elif sha256_file(path) != listed[rel]:
            problems.append(f"hash mismatch: {rel}")
    present = set(_bundle_files(root))
    problems += [f"missing file: {rel}" for rel in listed if rel not in present]
    if problems:
        print("\n".join(problems), file=sys.stderr)
        raise SystemExit(f"bundle verification FAILED ({len(problems)} problem(s))")
    print(f"bundle OK: {len(listed)} files verified (version {manifest.get('version')})")
    return 0


def cmd_wheelhouse(args: argparse.Namespace) -> int:
    allowed = set(re.findall(r"--hash=sha256:([0-9a-f]{64})", args.lock.read_text("utf-8")))
    wheels = sorted(args.dir.glob("*.whl"))
    if not wheels:
        raise SystemExit(f"no wheels in {args.dir}")
    bad = [w.name for w in wheels if sha256_file(w) not in allowed]
    if bad:
        raise SystemExit("wheels not in the hash lock: " + ", ".join(bad))
    print(f"wheelhouse OK: {len(wheels)} wheels hash-locked by {args.lock.name}")
    return 0


def _epoch() -> int:
    return int(os.environ.get("SOURCE_DATE_EPOCH", "0"))


def _tarinfo(name: str, size: int, *, directory: bool, executable: bool) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.mtime = _epoch()
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    if directory:
        info.type = tarfile.DIRTYPE
        info.mode = 0o755
    else:
        info.size = size
        info.mode = 0o755 if executable else 0o644
    return info


def _write_tree(tar: tarfile.TarFile, src: Path, prefix: str,
                include: re.Pattern[str] | None = None, consume: bool = False) -> None:
    entries = sorted(src.rglob("*"), key=lambda p: p.relative_to(src).as_posix())
    for path in entries:
        rel = path.relative_to(src).as_posix()
        if include is not None and include.search(rel):
            continue
        if path.is_symlink():
            raise SystemExit(f"refusing to archive symlink {path}")
        name = f"{prefix}/{rel}" if prefix else rel
        if path.is_dir():
            tar.addfile(_tarinfo(name, 0, directory=True, executable=False))
        else:  # streamed: image archives are multi-GB
            info = _tarinfo(name, path.stat().st_size, directory=False,
                            executable=path.suffix in _EXECUTABLE)
            with open(path, "rb") as handle:
                tar.addfile(info, handle)
            if consume:  # bounded peak disk: staging shrinks as the archive grows
                # `docker cp` leaves image files read-only; Windows refuses to unlink those.
                os.chmod(path, stat.S_IREAD | stat.S_IWRITE)
                path.unlink()


def cmd_tar(args: argparse.Namespace) -> int:
    src: Path = args.src
    if args.out.exists():
        raise SystemExit(f"archive already exists: {args.out}")
    with tarfile.open(args.out, "w", format=tarfile.PAX_FORMAT) as tar:
        tar.addfile(_tarinfo(src.name, 0, directory=True, executable=False))
        _write_tree(tar, src, src.name, consume=args.consume)
    print(f"wrote {args.out} ({args.out.stat().st_size} bytes)")
    return 0


def cmd_chart(args: argparse.Namespace) -> int:
    chart_yaml = (args.src / "Chart.yaml").read_text("utf-8")
    name = re.search(r"(?m)^name:\s*(\S+)", chart_yaml)
    version = re.search(r"(?m)^version:\s*(\S+)", chart_yaml)
    if not name or not version:
        raise SystemExit("Chart.yaml lacks name/version")
    args.out.mkdir(parents=True, exist_ok=True)
    out = args.out / f"{name.group(1)}-{version.group(1)}.tgz"
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        _write_tree(tar, args.src, name.group(1), include=_CHART_IGNORE)
    with open(out, "wb") as handle, gzip.GzipFile(filename="", mode="wb", fileobj=handle,
                                                  mtime=_epoch()) as gz:
        gz.write(raw.getvalue())
    print(f"wrote {out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("sign")
    p.add_argument("--key", type=Path, required=True)
    p.add_argument("--in", dest="input", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.set_defaults(func=cmd_sign)
    p = sub.add_parser("verify")
    p.add_argument("--pub", type=Path, required=True)
    p.add_argument("--in", dest="input", type=Path, required=True)
    p.add_argument("--sig", type=Path, required=True)
    p.set_defaults(func=cmd_verify)
    p = sub.add_parser("pubkey")
    p.add_argument("--key", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.set_defaults(func=cmd_pubkey)
    p = sub.add_parser("check")
    p.add_argument("--bundle", type=Path, required=True)
    p.add_argument("--pub", type=Path)
    p.set_defaults(func=cmd_check)
    p = sub.add_parser("wheelhouse")
    p.add_argument("--dir", type=Path, required=True)
    p.add_argument("--lock", type=Path, required=True)
    p.set_defaults(func=cmd_wheelhouse)
    p = sub.add_parser("chart")
    p.add_argument("--src", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.set_defaults(func=cmd_chart)
    p = sub.add_parser("tar")
    p.add_argument("--src", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--consume", action="store_true",
                   help="delete each staged file once archived (staging is discarded)")
    p.set_defaults(func=cmd_tar)
    args = parser.parse_args(argv)
    result: int = args.func(args)
    return result


if __name__ == "__main__":
    raise SystemExit(main())
