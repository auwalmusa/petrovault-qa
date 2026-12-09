"""Air-gap release helpers (docs/SPEC.md 6.0 / 6.3), used by export_airgap.ps1 and the
install scripts. Standard library + ``cryptography`` only; no network access.

Subcommands::

    seal       --bundle DIR --key ed25519.pem --version V --sbom-tool NAME
               write release-manifest.json over every bundle file (canonical layout),
               refuse unless every required CycloneDX SBOM is present and valid, sign it
               and self-check the result
    sign       --key ed25519.pem --in release-manifest.json --out release-manifest.json.sig
               (refuses a manifest that fails the release policy, e.g. missing SBOMs)
    verify     --pub ed25519.pub.pem --in release-manifest.json --sig release-manifest.json.sig
    pubkey     --key ed25519.pem --out release-signing.pub.pem
    check      --bundle DIR [--pub release-signing.pub.pem]
               signature (when --pub is given), the release policy, the SHA-256 of every
               listed file, CycloneDX validity of the required SBOMs, and rejection of
               any file present but not listed

Build-host tooling only. The offline installers never run this file (it arrives inside
the untrusted archive): they embed their own verifier and check the signature and
every hash with the operator's trusted public key before anything is extracted or run.

Release policy (mirrored by the installers): product ``petrovault-qa``; every image is
``repository@sha256:<64 hex>``; every path is relative and made of ``[A-Za-z0-9._-]``
segments (never ``.``/``..``); and ``sbom/sbom_<image>.json`` for every image plus
``sbom/sbom_wheelhouse.json`` are listed (hence hash-verified) CycloneDX JSON documents.
    wheelhouse --dir WHEELHOUSE --lock requirements.lock
               every wheel's SHA-256 must appear in the hash-locked requirements file
    wheel-metadata --dir WHEELHOUSE --out SCAN_DIR
               extract each wheel's dist-info/METADATA for syft (which ignores .whl files)
    wheel-sbom-check --dir WHEELHOUSE --sbom sbom_wheelhouse.json
               every wheel is a `library` component (name + version) of the SBOM
    sbom-check --sbom FILE [FILE ...] [--allow-empty]
               the CycloneDX release gate on standalone SBOMs (CI), non-empty by default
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
import zipfile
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
# Bundle text files sealed only as LF (the installers also tolerate CRLF copies).
LF_ONLY = ("images.lock.json", "release.env", ".env.example")
PRODUCT = "petrovault-qa"
WHEELHOUSE_SBOM = "sbom/sbom_wheelhouse.json"
DIGEST_REF = re.compile(
    r"^[a-z0-9][a-z0-9._/-]*(:[0-9]+)?[a-z0-9._/-]*(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$")
VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SEGMENT = re.compile(r"^[A-Za-z0-9._-]+$")
_CHART_IGNORE = re.compile(r"(^|/)(ci/|\.helmignore$|.*\.(swp|bak|tmp)$|\.DS_Store$)")
_EXECUTABLE = (".sh", ".ps1", ".py")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


# ------------------------------------------------------------------ release policy


def safe_name(image: str) -> str:
    """File-name form of an image reference (``images/<name>.tar``, ``sbom/sbom_<name>.json``)."""
    return re.sub(r"[:/@]", "_", image)


def required_sboms(images: list[str]) -> list[str]:
    return sorted([f"sbom/sbom_{safe_name(image)}.json" for image in images] + [WHEELHOUSE_SBOM])


def is_safe_path(rel: str) -> bool:
    parts = rel.split("/")
    return all(_SEGMENT.match(p) and p not in (".", "..") for p in parts)


def validate_manifest(manifest: object) -> list[str]:
    """Structural release policy over a parsed manifest (no file access)."""
    if not isinstance(manifest, dict):
        return ["manifest is not a JSON object"]
    problems: list[str] = []
    if manifest.get("product") != PRODUCT:
        problems.append("manifest product is not petrovault-qa")
    version = manifest.get("version")
    if not isinstance(version, str) or not VERSION_RE.match(version):
        problems.append("manifest version is invalid")
    images = manifest.get("images")
    if not isinstance(images, list) or not images or \
            not all(isinstance(i, str) and DIGEST_REF.match(i) for i in images):
        problems.append("manifest images must be a non-empty list of repository@sha256 refs")
        images = []
    files = manifest.get("files")
    listed: dict[str, str] = {}
    if not isinstance(files, list) or not files:
        problems.append("manifest files must be a non-empty list")
        files = []
    for entry in files:
        if not isinstance(entry, dict) or set(entry) != {"path", "sha256", "bytes"}:
            problems.append("malformed file entry")
            continue
        rel, digest = entry["path"], entry["sha256"]
        if not isinstance(rel, str) or not is_safe_path(rel) or rel in (MANIFEST, SIGNATURE):
            problems.append(f"unsafe or reserved path: {rel!r}")
        elif not isinstance(digest, str) or not SHA256_RE.match(digest):
            problems.append(f"bad sha256 for {rel}")
        elif not isinstance(entry["bytes"], int) or entry["bytes"] < 0:
            problems.append(f"bad size for {rel}")
        elif rel in listed:
            problems.append(f"duplicate path: {rel}")
        else:
            listed[rel] = digest
    required = required_sboms(images)
    sbom = manifest.get("sbom")
    if not isinstance(sbom, dict) or sbom.get("format") != "CycloneDX" \
            or sbom.get("required") != required:
        problems.append("manifest sbom must declare the CycloneDX SBOM of every image "
                        "and of the wheelhouse")
    problems += [f"required SBOM missing: {rel}" for rel in required if rel not in listed]
    return problems


# Structural CycloneDX JSON gate, mirrored verbatim by both installers (embedded Python in
# install_airgap.sh, System.Text.Json in install_airgap.ps1).
# Component types are allowed per specVersion: a type a version does not define (e.g.
# 1.6's "cryptographic-asset" in a 1.4 BOM) is rejected.
_CDX_TYPES_14 = ("application", "framework", "library", "container", "operating-system",
                 "device", "firmware", "file")
_CDX_TYPES_15 = _CDX_TYPES_14 + ("platform", "device-driver", "machine-learning-model", "data")
_CDX_TYPES_16 = _CDX_TYPES_15 + ("cryptographic-asset",)
CYCLONEDX_COMPONENT_TYPES: dict[str, tuple[str, ...]] = {
    "1.4": _CDX_TYPES_14, "1.5": _CDX_TYPES_15, "1.6": _CDX_TYPES_16, "1.7": _CDX_TYPES_16}
CYCLONEDX_SPEC_VERSIONS = tuple(CYCLONEDX_COMPONENT_TYPES)
INT64_MAX = 9223372036854775807   # System.Text.Json TryGetInt64 bound (install_airgap.ps1)
# RFC 8259 JSON text is UTF-8 without a byte order mark; json.loads(bytes) would otherwise
# auto-detect UTF-16/32 and strip a UTF-8 BOM, unlike the installers.
_BOMS = (b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")


def cyclonedx_doc_problem(doc: object) -> str | None:
    """None if ``doc`` (parsed JSON) is structurally a CycloneDX BOM, else the reason."""
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
        return "bomFormat is not CycloneDX"
    spec = doc.get("specVersion")
    if not isinstance(spec, str) or spec not in CYCLONEDX_COMPONENT_TYPES:
        return "specVersion is not one of " + ", ".join(CYCLONEDX_SPEC_VERSIONS)
    allowed = CYCLONEDX_COMPONENT_TYPES[spec]
    version = doc.get("version")
    # bool is an int subclass: excluded; floats excluded; bounds as Int64 in .NET
    if type(version) is not int or not 1 <= version <= INT64_MAX:
        return "version is not an integer >= 1"
    if not isinstance(doc.get("metadata"), dict):
        return "metadata is not an object"
    components = doc.get("components")
    if not isinstance(components, list):
        return "components is not an array"
    for component in components:
        if not isinstance(component, dict):
            return "a component is not an object"
        name = component.get("name")
        if not isinstance(name, str) or not name:
            return "a component has no name"
        if component.get("type") not in allowed:
            return "a component has an invalid type for specVersion " + spec
    return None


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def _no_constant(name: str) -> object:
    raise ValueError(f"non-standard JSON constant {name}")


def strict_json_bytes(raw: bytes) -> object:
    """Exactly one RFC 8259 document: UTF-8 without a BOM, no duplicate keys, no trailing
    data, no NaN/Infinity (the same rules as both installers)."""
    if raw.startswith(_BOMS):
        raise ValueError("byte order mark")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_keys,
                      parse_constant=_no_constant)


def cyclonedx_problem(path: Path) -> str | None:
    """None if ``path`` is ONE strict CycloneDX JSON document (as the installers require:
    UTF-8 without BOM, no duplicate keys, no NaN/Infinity, no trailing data), else the
    reason it is not."""
    try:
        doc = strict_json_bytes(path.read_bytes())
    except (OSError, ValueError):
        return f"SBOM is not readable JSON: {path.name}"
    problem = cyclonedx_doc_problem(doc)
    return f"SBOM is not CycloneDX JSON ({problem}): {path.name}" if problem else None


def render_manifest(version: str, images: list[str], sbom_tool: str,
                    entries: list[dict[str, object]]) -> bytes:
    """Canonical, line-oriented manifest (one file entry per line, ASCII).

    The installers parse it as JSON; the fixed layout keeps signed bytes reproducible.
    """
    sbom = {"format": "CycloneDX", "tool": sbom_tool, "required": required_sboms(images)}
    lines = ["{",
             f'  "product": {json.dumps(PRODUCT)},',
             f'  "version": {json.dumps(version)},',
             f'  "images": {json.dumps(images)},',
             f'  "sbom": {json.dumps(sbom)},',
             '  "files": [']
    rows = [json.dumps({"path": e["path"], "sha256": e["sha256"], "bytes": e["bytes"]})
            for e in entries]
    lines += [f"    {row}," for row in rows[:-1]] + [f"    {row}" for row in rows[-1:]]
    lines += ["  ]", "}", ""]
    return "\n".join(lines).encode("ascii")


def _load_manifest(data: bytes) -> dict[str, object]:
    try:
        manifest = json.loads(data.decode("ascii"))
    except ValueError:
        raise SystemExit("release manifest is not ASCII JSON") from None
    problems = validate_manifest(manifest)
    if problems:
        print("\n".join(problems), file=sys.stderr)
        raise SystemExit(f"release policy FAILED ({len(problems)} problem(s))")
    assert isinstance(manifest, dict)  # nosec B101 - narrowed by validate_manifest
    return manifest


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
    data = args.input.read_bytes()
    _load_manifest(data)  # never sign a manifest that breaks the release policy
    signature = key.sign(data)
    args.out.write_bytes(signature)
    print(f"signed {args.input.name} with {fingerprint(key.public_key())}")
    return 0


def cmd_pubkey(args: argparse.Namespace) -> int:
    public = _private_key(args.key).public_key()
    args.out.write_bytes(public.public_bytes(serialization.Encoding.PEM,
                                             serialization.PublicFormat.SubjectPublicKeyInfo))
    print(fingerprint(public))
    return 0


def _verify(pub: Path | Ed25519PublicKey, data: bytes, signature: bytes) -> str:
    key = pub if isinstance(pub, Ed25519PublicKey) else _public_key(pub)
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


def check_bundle(root: Path, pub: Path | Ed25519PublicKey | None) -> int:
    data = (root / MANIFEST).read_bytes()
    if pub is not None:
        print("signature OK: " + _verify(pub, data, (root / SIGNATURE).read_bytes()))
    manifest = _load_manifest(data)
    files = manifest["files"]
    assert isinstance(files, list)  # nosec B101 - narrowed by validate_manifest
    listed = {entry["path"]: entry["sha256"] for entry in files}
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
    images = manifest["images"]
    assert isinstance(images, list)  # nosec B101 - narrowed by validate_manifest
    for rel in required_sboms(images):
        if rel in present and not problems:
            problem = cyclonedx_problem(root / rel)
            if problem:
                problems.append(problem)
    if problems:
        print("\n".join(problems), file=sys.stderr)
        raise SystemExit(f"bundle verification FAILED ({len(problems)} problem(s))")
    print(f"bundle OK: {len(listed)} files verified (version {manifest.get('version')})")
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    return check_bundle(args.bundle, args.pub)


def cmd_seal(args: argparse.Namespace) -> int:
    root: Path = args.bundle
    for rel in LF_ONLY:  # read line-wise by install_airgap.sh: a CR would empty its fields
        path = root / rel
        if path.is_file() and b"\r" in path.read_bytes():
            raise SystemExit(f"{rel} has CR line endings (LF required) - refusing to sign")
    # Same strict RFC 8259 rules as the installers' phase-3 lock check (no BOM, no
    # duplicate keys, no NaN/Infinity, one document): never sign a lock they would refuse.
    try:
        lock = strict_json_bytes((root / "images.lock.json").read_bytes())
    except (OSError, ValueError) as exc:
        raise SystemExit(f"images.lock.json is not strict JSON ({exc}) - refusing to sign") \
            from None
    raw_images = lock.get("images") if isinstance(lock, dict) else None
    if not isinstance(raw_images, list) or not all(isinstance(i, str) for i in raw_images):
        raise SystemExit("images.lock.json has no list of image strings - refusing to sign")
    images: list[str] = raw_images
    for rel in required_sboms(images):  # fail closed before anything is signed
        if not (root / rel).is_file():
            raise SystemExit(f"required SBOM missing: {rel} - refusing to sign")
        problem = cyclonedx_problem(root / rel)
        if problem:
            raise SystemExit(problem + " - refusing to sign")
    entries: list[dict[str, object]] = []
    for rel in _bundle_files(root):
        if rel in (MANIFEST, SIGNATURE):
            raise SystemExit(f"bundle already sealed: {rel}")
        path = root / rel
        if path.is_symlink() or not is_safe_path(rel):
            raise SystemExit(f"refusing to seal unsafe entry: {rel}")
        entries.append({"path": rel, "sha256": sha256_file(path), "bytes": path.stat().st_size})
    data = render_manifest(args.version, images, args.sbom_tool, entries)
    _load_manifest(data)
    key = _private_key(args.key)
    (root / MANIFEST).write_bytes(data)
    (root / SIGNATURE).write_bytes(key.sign(data))
    print(f"sealed {len(entries)} files with {fingerprint(key.public_key())}")
    return check_bundle(root, key.public_key())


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


_DIST_INFO_METADATA = re.compile(r"^([A-Za-z0-9._+-]+)\.dist-info/METADATA$")
_WHEEL_NAME = re.compile(r"^([A-Za-z0-9._]+)-([A-Za-z0-9.!+_]+)-")


def _pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def cmd_wheel_metadata(args: argparse.Namespace) -> int:
    """Extract only each wheel's top-level ``*.dist-info/METADATA`` into ``--out``.

    syft does not catalog ``.whl`` archives in a directory scan (the wheelhouse SBOM came
    out with no components); it catalogs installed ``*.dist-info`` metadata. The scan
    directory is build-host scratch and is never shipped.
    """
    wheels = sorted(args.dir.glob("*.whl"))
    if not wheels:
        raise SystemExit(f"no wheels in {args.dir}")
    args.out.mkdir(parents=True, exist_ok=False)
    for wheel in wheels:
        with zipfile.ZipFile(wheel) as archive:
            metadata = [n for n in archive.namelist() if _DIST_INFO_METADATA.match(n)]
            if len(metadata) != 1:
                raise SystemExit(f"{wheel.name}: expected exactly one dist-info/METADATA")
            dist_info = args.out / metadata[0].split("/")[0]
            dist_info.mkdir()  # a duplicate distribution fails here
            (dist_info / "METADATA").write_bytes(archive.read(metadata[0]))
    print(f"extracted METADATA of {len(wheels)} wheels to {args.out}")
    return 0


def cmd_wheel_sbom_check(args: argparse.Namespace) -> int:
    """Every wheel must be a ``library`` component (name + version) of the SBOM."""
    try:  # the same strict parser as seal/check and both installers
        doc = strict_json_bytes(args.sbom.read_bytes())
    except (OSError, ValueError) as exc:
        raise SystemExit(f"wheelhouse SBOM is not strict JSON ({exc})") from None
    problem = cyclonedx_doc_problem(doc)
    if problem:
        raise SystemExit(f"wheelhouse SBOM is not CycloneDX JSON ({problem})")
    assert isinstance(doc, dict)  # nosec B101 - narrowed by cyclonedx_doc_problem
    listed = {(_pep503(str(c["name"])), str(c.get("version", "")))
              for c in doc["components"] if c["type"] == "library"}
    missing = []
    for wheel in sorted(args.dir.glob("*.whl")):
        match = _WHEEL_NAME.match(wheel.name)
        if not match or (_pep503(match.group(1)), match.group(2)) not in listed:
            missing.append(wheel.name)
    if missing:
        raise SystemExit("wheelhouse SBOM lacks: " + ", ".join(missing))
    print(f"wheelhouse SBOM covers all {len(list(args.dir.glob('*.whl')))} wheels")
    return 0


def cmd_sbom_check(args: argparse.Namespace) -> int:
    """Each ``--sbom`` file must pass the exact release gate of ``seal``/``check`` and the
    installers (one strict RFC 8259 document, CycloneDX 1.4-1.7 structure) and, unless
    ``--allow-empty``, list at least one component: an empty SBOM means the scanner saw
    nothing (CI, docs/SPEC.md 6.4.2 "SBOM Generation")."""
    problems: list[str] = []
    for path in args.sbom:
        problem = cyclonedx_problem(path)
        if problem is None and not args.allow_empty:
            doc = strict_json_bytes(path.read_bytes())
            assert isinstance(doc, dict)  # nosec B101 - narrowed by cyclonedx_problem
            if not doc["components"]:
                problem = f"SBOM lists no components: {path.name}"
        if problem:
            problems.append(problem)
        else:
            print(f"SBOM OK: {path.name}")
    if problems:
        print("\n".join(problems), file=sys.stderr)
        raise SystemExit(f"SBOM gate FAILED ({len(problems)} problem(s))")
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
    p = sub.add_parser("seal")
    p.add_argument("--bundle", type=Path, required=True)
    p.add_argument("--key", type=Path, required=True)
    p.add_argument("--version", required=True)
    p.add_argument("--sbom-tool", required=True)
    p.set_defaults(func=cmd_seal)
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
    p = sub.add_parser("wheel-metadata")
    p.add_argument("--dir", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.set_defaults(func=cmd_wheel_metadata)
    p = sub.add_parser("wheel-sbom-check")
    p.add_argument("--dir", type=Path, required=True)
    p.add_argument("--sbom", type=Path, required=True)
    p.set_defaults(func=cmd_wheel_sbom_check)
    p = sub.add_parser("sbom-check")
    p.add_argument("--sbom", type=Path, required=True, nargs="+")
    p.add_argument("--allow-empty", action="store_true",
                   help="accept an SBOM whose components array is empty")
    p.set_defaults(func=cmd_sbom_check)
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
