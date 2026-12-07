#!/bin/sh
# Verifies and installs a PetroVault-QA air-gap bundle on an offline Linux host
# (docs/SPEC.md 6.3 install-side contract, amendment A-T20 / SPEC 6.5).
#
#   ./install_airgap.sh petrovault-airgap-<v>.tar release-signing.pub.pem /opt/petrovault [--no-start]
#
# TRUST BOUNDARY: the archive is untrusted until verified. This script and the release
# public key reach the operator out-of-band (next to the archive, fingerprint compared with
# the exporter's); the copies inside the bundle are never executed.
#
# ONE VERIFIER, ONE PROCESS, ONE CLEANUP OWNER: this file is only a shim. It checks that
# python3 exists and execs the verifier embedded below (Python 3 standard library), which
# owns the whole lifecycle - verification, staging, promotion, Docker steps and cleanup.
# There is no shell trap, no second verifier and no shell/jq/awk/sed JSON parsing.
# The Ed25519 signature is checked with `cryptography` when it is installed, otherwise with
# exactly one `openssl pkeyutl -verify -rawin` subprocess (OpenSSL >= 3.0) over the bounded
# manifest and its 64-byte signature. PV_AIRGAP_VERIFIER=auto|cryptography|openssl forces one.
#
#   Phase 0  open ARCHIVE once (one file object); the path is never reopened.
#   Phase 1  stream the optional ARCHIVE.sha256 check; scan the tar stream (one top
#            directory, regular files and directories only, safe paths, no links), hashing
#            every member while buffering ONLY release-manifest.json (<= 16 MiB) and its
#            64-byte signature; verify the signature, the release policy (digest-pinned
#            images, required SBOMs) and the exact member set, sizes and SHA-256.
#   Phase 2  INSTALL_DIR must be absent or empty (created if absent). A private 0700
#            staging directory INSTALL_DIR/.pv-stage-<random> is created on the same
#            filesystem; the same file object is rewound and only allowlisted members are
#            extracted into it, each SHA-256-checked as it is written.
#   Phase 3  inside staging only: exact file/directory set, no links or special files,
#            every file re-hashed, every required SBOM through the strict per-specVersion
#            CycloneDX gate (json.loads; duplicate keys and trailing data rejected),
#            images.lock.json `images` equal to the signed set and `services.api` signed.
#   Phase 4  atomic promotion: renameat2(RENAME_NOREPLACE) of staging/<top> onto
#            INSTALL_DIR/<top>. EEXIST (somebody else created it) fails without touching
#            it; EINVAL/ENOSYS (e.g. a Windows drive under /mnt/<x>, 9p/drvfs, or a
#            non-Linux kernel) fails closed. The empty staging directory is then removed.
#   Phase 5  docker load -> every pinned digest resolves -> .env + local secrets (API image,
#            --network none) -> no ambient *_IMAGE/_REPO/_DIGEST override differs from the
#            signed release.env -> `docker compose config --images` equals the signed set
#            -> docker compose up -d --no-build --pull never (unless --no-start).
#
# CLEANUP (one `finally`): before promotion only the private staging directory is
# deleted (INSTALL_DIR/<top> is never touched); after promotion a failure deletes only
# INSTALL_DIR/<top>; an INSTALL_DIR this run created is removed again if it is empty.
# SIGHUP/SIGINT/SIGTERM run the same cleanup and exit 129/130/143. Exit 1 on any failure.
set -eu
command -v python3 >/dev/null 2>&1 || {
    printf "install_airgap: python3 is required (standard library only)\n" >&2
    exit 1
}
# The verifier below is a single-quoted shell word: it never contains a single quote.
exec python3 -I -c '
import base64, contextlib, ctypes, ctypes.util, errno, hashlib, json, os, re, secrets, shutil, signal
import stat, subprocess, sys, tarfile, tempfile

MANIFEST, SIG, PRODUCT = "release-manifest.json", "release-manifest.json.sig", "petrovault-qa"
MANIFEST_MAX = 16 << 20
SIG_BYTES = 64
SIDECAR_MAX = 4096            # optional ARCHIVE.sha256
EXT_HEADER_MAX = 64 << 10     # one PAX/GNU extended header block
MAX_ARCHIVE_MEMBERS = 10000   # tar headers (members and extended headers) per archive
DIGEST = re.compile(r"[a-z0-9][a-z0-9._/-]*(:[0-9]+)?[a-z0-9._/-]*(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}")
VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z._-]{0,63}")
HEX = re.compile(r"[0-9a-f]{64}")
SEG = re.compile(r"[A-Za-z0-9._-]+")
ENV_LINE = re.compile(r"([A-Z_]+)=(.*)")
IMAGE_ENV = re.compile(r"[A-Za-z_][A-Za-z0-9_]*_IMAGE(_REPO|_DIGEST)?")
_TYPES_14 = ("application", "framework", "library", "container", "operating-system",
             "device", "firmware", "file")
_TYPES_15 = _TYPES_14 + ("platform", "device-driver", "machine-learning-model", "data")
_TYPES_16 = _TYPES_15 + ("cryptographic-asset",)
COMPONENT_TYPES = {"1.4": _TYPES_14, "1.5": _TYPES_15, "1.6": _TYPES_16, "1.7": _TYPES_16}
SPEC_VERSIONS = tuple(COMPONENT_TYPES)
INT64_MAX = 9223372036854775807   # System.Text.Json TryGetInt64 bound (install_airgap.ps1)
BOMS = (b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")   # UTF-8, UTF-16 LE/BE
# SubjectPublicKeyInfo DER prefix of an Ed25519 key (RFC 8410): 12 bytes + 32-byte key.
ED25519_SPKI = bytes.fromhex("302a300506032b6570032100")
AT_FDCWD, RENAME_NOREPLACE = -100, 1
USAGE = "usage: install_airgap.sh ARCHIVE RELEASE_PUBLIC_KEY INSTALL_DIR [--no-start]"


class InstallError(Exception):
    pass


def fail(msg):
    raise InstallError(msg)


def say(msg):
    print(msg, flush=True)


SIGNALS = tuple(getattr(signal, n) for n in ("SIGHUP", "SIGINT", "SIGTERM") if hasattr(signal, n))


@contextlib.contextmanager
def block_signals():
    """Defer SIGHUP/SIGINT/SIGTERM for one filesystem state transition: a rename, mkdir or
    rmdir and the state flag that records it happen together, or not at all, as far as
    cleanup can tell. The prior mask is restored on exit; a pending signal is delivered
    then (its handler raises SystemExit after the state is consistent)."""
    if not hasattr(signal, "pthread_sigmask"):
        yield
        return
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS)
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous)


def safe(rel):
    return all(SEG.fullmatch(p) and p not in (".", "..") for p in rel.split("/"))


def sboms(images):
    return sorted(["sbom/sbom_" + re.sub(r"[:/@]", "_", i) + ".json" for i in images]
                  + ["sbom/sbom_wheelhouse.json"])


def _no_duplicate_keys(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key " + repr(key))
        out[key] = value
    return out


def _no_constant(name):
    raise ValueError("non-standard JSON constant " + name)


def strict_json(raw, encoding="utf-8"):
    """Exactly one RFC 8259 document: no BOM, strict decoding, no trailing data, no
    duplicate keys, no NaN/Infinity."""
    if raw.startswith(BOMS):
        raise ValueError("byte order mark")
    return json.loads(raw.decode(encoding), object_pairs_hook=_no_duplicate_keys,
                      parse_constant=_no_constant)


def cyclonedx_problem(raw):
    """Strict structural CycloneDX JSON gate (same rules as the build-host exporter)."""
    try:
        doc = strict_json(raw.encode("utf-8") if isinstance(raw, str) else raw)
    except ValueError:
        return "not JSON"
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
        return "bomFormat is not CycloneDX"
    if not isinstance(doc.get("specVersion"), str) or doc["specVersion"] not in COMPONENT_TYPES:
        return "specVersion is not one of " + ", ".join(SPEC_VERSIONS)
    if type(doc.get("version")) is not int or not 1 <= doc["version"] <= INT64_MAX:
        return "version is not an integer >= 1"
    if not isinstance(doc.get("metadata"), dict):
        return "metadata is not an object"
    components = doc.get("components")
    if not isinstance(components, list):
        return "components is not an array"
    for c in components:
        if not isinstance(c, dict):
            return "a component is not an object"
        if not isinstance(c.get("name"), str) or not c["name"]:
            return "a component has no name"
        if c.get("type") not in COMPONENT_TYPES[doc["specVersion"]]:
            return "a component has an invalid type for specVersion " + doc["specVersion"]
    return None


def lock_problem(raw, signed_images):
    """images.lock.json: one JSON object whose top-level `images` is exactly the signed set
    and whose `services.api` is a non-empty string in that set. Returns (problem, api)."""
    try:
        lock = strict_json(raw)
    except ValueError:
        return "images.lock.json is not strict JSON", None
    if not isinstance(lock, dict):
        return "images.lock.json is not a JSON object", None
    images = lock.get("images")
    if not isinstance(images, list) or not images or \
            not all(isinstance(i, str) and DIGEST.fullmatch(i) for i in images) or \
            len(set(images)) != len(images) or set(images) != set(signed_images):
        return "images.lock.json does not pin exactly the signed images", None
    services = lock.get("services")
    api = services.get("api") if isinstance(services, dict) else None
    if not isinstance(api, str) or not api.strip():
        return "api image not found in images.lock.json", None
    if api not in set(signed_images):
        return "api image is not a signed release image: " + api, None
    return None, api


def digest_stream(handle, sink=None):
    h, n = hashlib.sha256(), 0
    for block in iter(lambda: handle.read(1 << 20), b""):
        h.update(block)
        n += len(block)
        if sink is not None:
            sink(block)
    return h.hexdigest(), n


# ----------------------------------------------------------------- Ed25519 signature
def read_ed25519_public_key(path):
    """The raw 32-byte key of a PEM SubjectPublicKeyInfo, standard library only."""
    try:
        with open(path, "rb") as h:
            pem = h.read(64 << 10).decode("ascii")
    except (OSError, UnicodeDecodeError):
        fail("trusted public key is unreadable")
    match = re.search(r"-----BEGIN PUBLIC KEY-----([A-Za-z0-9+/=\s]+)-----END PUBLIC KEY-----", pem)
    if not match:
        fail("trusted public key is not a PEM public key")
    try:
        der = base64.b64decode("".join(match.group(1).split()), validate=True)
    except ValueError:
        fail("trusted public key is not a PEM public key")
    if len(der) != 44 or not der.startswith(ED25519_SPKI):
        fail("trusted public key is not Ed25519")
    return der


def signature_mode():
    mode = os.environ.get("PV_AIRGAP_VERIFIER", "auto")
    if mode not in ("auto", "cryptography", "openssl"):
        fail("PV_AIRGAP_VERIFIER must be auto, cryptography or openssl")
    if mode in ("auto", "cryptography"):
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey  # noqa
            return "cryptography"
        except ImportError:
            if mode == "cryptography":
                fail("PV_AIRGAP_VERIFIER=cryptography but python3 cannot import cryptography")
    if not shutil.which("openssl"):
        fail("Ed25519 verification needs python3 cryptography or OpenSSL >= 3.0 (openssl)")
    return "openssl"


def verify_signature(mode, der, data, sig):
    if mode == "cryptography":
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        try:
            Ed25519PublicKey.from_public_bytes(der[12:]).verify(sig, data)
        except InvalidSignature:
            fail("release manifest signature INVALID - do not import")
        return
    # OpenSSL fallback: ONE pkeyutl subprocess over private copies of the validated key,
    # the bounded manifest and the 64-byte signature.
    with tempfile.TemporaryDirectory(prefix="pv-airgap-sig-") as tmp:
        files = {}
        for name, content in (("key.pem", b"-----BEGIN PUBLIC KEY-----\n"
                               + base64.encodebytes(der) + b"-----END PUBLIC KEY-----\n"),
                              ("manifest", data), ("sig", sig)):
            files[name] = os.path.join(tmp, name)
            with open(files[name], "xb") as out:
                out.write(content)
        result = subprocess.run(  # nosec B603 - fixed argv, no shell
            [shutil.which("openssl") or "openssl", "pkeyutl", "-verify", "-pubin",
             "-inkey", files["key.pem"], "-rawin", "-in", files["manifest"],
             "-sigfile", files["sig"]],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            check=False)
    if result.returncode != 0:
        fail("release manifest signature INVALID - do not import")


def verified_manifest(data):
    try:
        m = strict_json(data, "ascii")
    except ValueError:
        fail("release manifest is not strict ASCII JSON")
    if not isinstance(m, dict) or m.get("product") != PRODUCT:
        fail("release manifest is not a petrovault-qa manifest")
    if not isinstance(m.get("version"), str) or not VERSION.fullmatch(m["version"]):
        fail("release manifest version is invalid")
    images = m.get("images")
    if not isinstance(images, list) or not images or len(set(images)) != len(images) or \
            not all(isinstance(i, str) and DIGEST.fullmatch(i) for i in images):
        fail("release manifest images are not all distinct repository@sha256 references")
    listed = {}
    files = m.get("files")
    if not isinstance(files, list) or not files:
        fail("release manifest lists no files")
    for e in files:
        if not isinstance(e, dict) or set(e) != {"path", "sha256", "bytes"}:
            fail("malformed file entry in release manifest")
        rel = e["path"]
        if not isinstance(rel, str) or not safe(rel) or rel in (MANIFEST, SIG) or rel in listed:
            fail("unsafe, reserved or duplicate path in release manifest: %r" % (rel,))
        if not isinstance(e["sha256"], str) or not HEX.fullmatch(e["sha256"]) \
                or type(e["bytes"]) is not int or e["bytes"] < 0:
            fail("bad hash/size for " + rel)
        listed[rel] = (e["sha256"], e["bytes"])
    sb = m.get("sbom")
    if not isinstance(sb, dict) or sb.get("format") != "CycloneDX" or sb.get("required") != sboms(images):
        fail("release manifest does not declare the required CycloneDX SBOMs")
    for rel in sboms(images):
        if rel not in listed:
            fail("required SBOM missing from release manifest: " + rel)
    if "images.lock.json" not in listed:
        fail("images.lock.json missing from release manifest")
    return m, listed


class BoundedTarInfo(tarfile.TarInfo):
    """Bounds what tarfile reads BEFORE it yields a member (and before any signature is
    checked): every PAX/GNU extended header block <= EXT_HEADER_MAX bytes, at most
    MAX_ARCHIVE_MEMBERS headers in all, no global PAX header (it would accumulate across
    members) and no GNU sparse map (its extension blocks are read without a limit)."""

    def _proc_member(self, tar):
        tar.pv_headers = getattr(tar, "pv_headers", 0) + 1
        if tar.pv_headers > MAX_ARCHIVE_MEMBERS:
            fail("archive has more than %d members" % MAX_ARCHIVE_MEMBERS)
        if self.type == tarfile.XGLTYPE:
            fail("archive has a global PAX header")
        if self.type == tarfile.GNUTYPE_SPARSE:
            fail("archive has a GNU sparse member")
        if self.type in (tarfile.XHDTYPE, tarfile.SOLARIS_XHDTYPE, tarfile.GNUTYPE_LONGNAME,
                         tarfile.GNUTYPE_LONGLINK) and self.size > EXT_HEADER_MAX:
            fail("archive has a PAX/GNU extended header larger than 64 KiB")
        return super()._proc_member(tar)

    def _no_sparse(self, *_args):
        fail("archive has a GNU sparse member")

    _proc_sparse = _proc_gnusparse_00 = _proc_gnusparse_01 = _proc_gnusparse_10 = _no_sparse


def open_tar_stream(fh):
    return tarfile.open(fileobj=fh, mode="r|", tarinfo=BoundedTarInfo)


def expected_dirs(listed_paths):
    dirs = set()
    for rel in listed_paths:
        parts = rel.split("/")[:-1]
        for i in range(1, len(parts) + 1):
            dirs.add("/".join(parts[:i]))
    return dirs


# ---------------------------------------------------------------------- the phases
def phase1(fh, pub_der, sig_mode, shafile):
    """Verify the open archive as data; nothing is written to the install directory."""
    if shafile is not None:
        try:
            with open(shafile, "rb") as h:
                raw = h.read(SIDECAR_MAX + 1)
        except OSError:
            fail("archive checksum file is unreadable")
        if len(raw) > SIDECAR_MAX:
            fail("archive checksum file is larger than 4 KiB")
        expected = (raw.decode("ascii", "replace").split() or [""])[0].lower()
        if digest_stream(fh)[0] != expected:
            fail("archive checksum mismatch")
        say("archive checksum OK")
        fh.seek(0)
    top, seen, dirs, hashed = None, set(), set(), {}
    data = sig = None
    try:
        tar = open_tar_stream(fh)
        with tar:
            for mem in tar:
                name = mem.name[:-1] if mem.name.endswith("/") else mem.name
                if top is None:
                    if not mem.isdir() or "/" in name or not safe(name):
                        fail("unexpected archive layout")
                    top = name
                if name in seen:
                    fail("duplicate archive member: " + name)
                seen.add(name)
                if len(seen) > MAX_ARCHIVE_MEMBERS:
                    fail("archive has more than %d members" % MAX_ARCHIVE_MEMBERS)
                if name == top:
                    if not mem.isdir():
                        fail("unexpected archive layout")
                    continue
                rel = name[len(top) + 1:]
                if not name.startswith(top + "/") or not safe(rel):
                    fail("unsafe archive member: %r" % (mem.name,))
                if mem.type == tarfile.DIRTYPE:
                    dirs.add(rel)
                    continue
                if mem.type not in (tarfile.REGTYPE, tarfile.AREGTYPE):
                    fail("archive member is not a regular file or directory: " + name)
                handle = tar.extractfile(mem)
                if rel in (MANIFEST, SIG):
                    cap = MANIFEST_MAX if rel == MANIFEST else SIG_BYTES
                    if mem.size > cap or (rel == SIG and mem.size != SIG_BYTES):
                        fail("release manifest or signature has an unexpected size")
                    buffered = handle.read(cap + 1)
                    if rel == MANIFEST:
                        data = buffered
                    else:
                        sig = buffered
                else:
                    hashed[rel] = digest_stream(handle)   # constant memory per member
    except tarfile.TarError:
        fail("archive is not a readable uncompressed tar")
    if top is None:
        fail("archive is empty")
    if data is None or sig is None or len(sig) != SIG_BYTES:
        fail("release manifest or signature missing from archive")
    verify_signature(sig_mode, pub_der, data, sig)
    say("signature OK (%s)" % ("cryptography" if sig_mode == "cryptography" else "openssl pkeyutl"))
    m, listed = verified_manifest(data)
    if top != "petrovault-airgap-" + m["version"]:
        fail("archive top directory does not match the signed version")
    if set(hashed) != set(listed):
        extra, missing = sorted(set(hashed) - set(listed)), sorted(set(listed) - set(hashed))
        fail("archive members differ from the signed manifest (unlisted: %s; missing: %s)"
             % (", ".join(extra) or "-", ", ".join(missing) or "-"))
    for rel in sorted(listed):
        if hashed[rel] != listed[rel]:
            fail("hash mismatch (in archive): " + rel)
    allowed_dirs = expected_dirs(listed)
    if not dirs <= allowed_dirs:
        fail("archive contains unlisted directories: " + ", ".join(sorted(dirs - allowed_dirs)))
    say("archive OK before extraction: %d files hash-verified" % len(listed))
    return top, data, sig, m, listed


def open_private_dir(path, what):
    """O_NOFOLLOW directory fd of PATH, which must be a real directory (not a symlink)
    owned by this effective user and not group- or world-writable."""
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            fail("%s is not a directory (or is a symlink): %s" % (what, path))
        raise
    st = os.fstat(fd)
    problem = None
    if not stat.S_ISDIR(st.st_mode):
        problem = "is not a directory (or is a symlink)"
    elif st.st_uid != os.geteuid():
        problem = "is not owned by the installing user (uid %d)" % os.geteuid()
    elif st.st_mode & 0o022:
        problem = "is group- or world-writable (mode %s)" % oct(st.st_mode & 0o777)
    if problem:
        os.close(fd)
        fail("%s %s: %s" % (what, problem, path))
    return fd


def phase2_prepare(state):
    """INSTALL_DIR absent or empty, owned by us, not group/world-writable; a private
    staging directory inside it. Each mkdir and its state flag form one signal-free step."""
    target = state["target"]
    if not os.path.lexists(target):
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with block_signals():
            try:
                os.mkdir(target, 0o755)
            except FileExistsError:
                fail("install directory changed during verification: " + target)
            state["created_target"] = True
    fd = open_private_dir(target, "install directory")
    try:
        if os.listdir(fd):
            fail("install directory is not empty: " + target)
        name = ".pv-stage-" + secrets.token_hex(8)
        with block_signals():
            os.mkdir(name, 0o700, dir_fd=fd)
            state["stage"] = os.path.join(target, name)
        st = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
            fail("staging directory was replaced: " + state["stage"])
        os.chmod(name, 0o700, dir_fd=fd)   # exactly 0700 whatever the umask
    finally:
        os.close(fd)


def phase2_extract(fh, state, top, data, sig, listed):
    """Rewind the SAME file object; write only allowlisted members into staging."""
    expected = dict(listed)
    expected[MANIFEST] = (hashlib.sha256(data).hexdigest(), len(data))
    expected[SIG] = (hashlib.sha256(sig).hexdigest(), len(sig))
    allowed_dirs = expected_dirs(listed)
    root = os.path.join(state["stage"], top)
    os.mkdir(root, 0o755)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) \
        | getattr(os, "O_BINARY", 0)
    written = set()
    fh.seek(0)
    try:
        tar = open_tar_stream(fh)
        with tar:
            for mem in tar:
                name = mem.name[:-1] if mem.name.endswith("/") else mem.name
                if name == top and mem.type == tarfile.DIRTYPE:
                    continue
                rel = name[len(top) + 1:]
                if not name.startswith(top + "/") or not safe(rel):
                    fail("archive changed after verification: unsafe member %r" % (mem.name,))
                path = os.path.join(root, *rel.split("/"))
                if mem.type == tarfile.DIRTYPE:
                    if rel not in allowed_dirs:
                        fail("archive changed after verification: " + rel)
                    os.makedirs(path, 0o755, exist_ok=True)
                    continue
                if mem.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or rel in written \
                        or rel not in expected:
                    fail("archive changed after verification: " + rel)
                os.makedirs(os.path.dirname(path), 0o755, exist_ok=True)
                fd = os.open(path, flags, 0o755 if mem.mode & 0o111 else 0o644)
                with os.fdopen(fd, "wb") as out:
                    got = digest_stream(tar.extractfile(mem), out.write)
                if got != expected[rel]:
                    fail("hash mismatch (while extracting): " + rel)
                written.add(rel)
    except tarfile.TarError:
        fail("archive changed after verification")
    if written != set(expected):
        fail("archive changed after verification: members missing")
    return root


def phase3(state, top, data, sig, m, listed):
    """Inside staging only: the tree is exactly what was signed, byte for byte."""
    stage = state["stage"]
    files = set(listed) | {MANIFEST, SIG}
    want = {top} | {top + "/" + d for d in expected_dirs(listed)} | {top + "/" + f for f in files}
    present = set()
    for root, dirnames, filenames in os.walk(stage, followlinks=False):
        for name in dirnames + filenames:
            path = os.path.join(root, name)
            mode = os.lstat(path).st_mode
            if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
                fail("symlink or special file in staging: " + name)
            present.add(os.path.relpath(path, stage).replace(os.sep, "/"))
    if present != want:
        fail("staged paths differ from the signed manifest (unexpected: %s; missing: %s)"
             % (", ".join(sorted(present - want)) or "-", ", ".join(sorted(want - present)) or "-"))
    bundle = os.path.join(stage, top)
    for rel, blob in ((MANIFEST, data), (SIG, sig)):
        with open(os.path.join(bundle, rel), "rb") as h:
            if h.read(len(blob) + 1) != blob:
                fail("staged %s differs from the verified one" % rel)
    parsed = set(sboms(m["images"])) | {"images.lock.json"}
    blobs = {}
    for rel in sorted(listed):
        with open(os.path.join(bundle, *rel.split("/")), "rb") as h:
            if rel in parsed:   # read once; the bytes that are hashed are the bytes parsed
                blobs[rel] = h.read(listed[rel][1] + 1)
                got = (hashlib.sha256(blobs[rel]).hexdigest(), len(blobs[rel]))
            else:
                got = digest_stream(h)
        if got != listed[rel]:
            fail("hash mismatch (on disk): " + rel)
    for rel in sboms(m["images"]):
        problem = cyclonedx_problem(blobs[rel])
        if problem:
            fail("SBOM is not CycloneDX JSON (%s): %s" % (problem, rel))
    problem, api = lock_problem(blobs["images.lock.json"], m["images"])
    if problem:
        fail(problem)
    say("bundle OK after extraction: %d files hash-verified, %d SBOMs CycloneDX-valid"
        % (len(listed), len(sboms(m["images"]))))
    return api


def renameat2_noreplace(src, dst):
    """Atomic rename that fails with EEXIST instead of replacing (Linux renameat2)."""
    if not sys.platform.startswith("linux"):
        return errno.ENOSYS
    try:
        libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
        fn = libc.renameat2
    except (OSError, AttributeError, TypeError):
        return errno.ENOSYS
    fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    fn.restype = ctypes.c_int
    ctypes.set_errno(0)
    if fn(AT_FDCWD, os.fsencode(src), AT_FDCWD, os.fsencode(dst), RENAME_NOREPLACE) == 0:
        return 0
    return ctypes.get_errno() or errno.EIO


def phase4(state, top):
    src = os.path.join(state["stage"], top)
    dst = os.path.join(state["target"], top)
    with block_signals():
        err = renameat2_noreplace(src, dst)
        if err == 0:
            state["final"] = dst
            state["promoted"] = True
            os.rmdir(state["stage"])
            state["stage"] = None   # cleanup can never revisit a deleted staging path
    if err in (errno.EEXIST, errno.ENOTEMPTY):
        fail("%s already exists (created by another process?) - it was left untouched" % dst)
    if err in (errno.EINVAL, errno.ENOSYS, errno.EOPNOTSUPP):
        fail("this filesystem/kernel does not support an atomic no-replace rename "
             "(renameat2 RENAME_NOREPLACE: %s). Install to a local POSIX filesystem "
             "(ext4/xfs); for a Windows drive use install_airgap.ps1 on Windows"
             % errno.errorcode.get(err, err))
    if err:
        fail("could not promote the verified bundle into %s: %s" % (dst, os.strerror(err)))
    say("promoted the verified bundle to " + dst)
    return dst


def run(cmd, what, **kwargs):
    kwargs.setdefault("stdin", subprocess.DEVNULL)
    result = subprocess.run(cmd, check=False, **kwargs)  # nosec B603 - argv list, no shell
    if result.returncode != 0:
        fail("%s failed (exit code %d)" % (what, result.returncode))
    return result


def read_text_lf(path):
    with open(path, "rb") as h:
        return h.read().decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")


def phase5(bundle, m, listed, api, start):
    signed = sorted(set(m["images"]))
    for rel in sorted(r for r in listed if r.startswith("images/") and r.endswith(".tar")):
        run(["docker", "load", "-i", os.path.join(bundle, *rel.split("/"))], "docker load " + rel)
    for image in signed:
        if subprocess.run(["docker", "image", "inspect", image], stdin=subprocess.DEVNULL,  # nosec B603 B607
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          check=False).returncode != 0:
            fail("pinned digest not loaded: " + image)
    say("all %d pinned images present" % len(signed))

    signed_env = {}
    for line in read_text_lf(os.path.join(bundle, "release.env")).split("\n"):
        match = ENV_LINE.fullmatch(line)
        if match:
            signed_env[match.group(1)] = match.group(2)
    env_lines = read_text_lf(os.path.join(bundle, ".env.example")).split("\n")
    for var, value in signed_env.items():
        hits = [i for i, line in enumerate(env_lines) if re.fullmatch("#?" + var + "=.*", line)]
        for i in hits:
            env_lines[i] = var + "=" + value
        if not hits:
            while env_lines and env_lines[-1] == "":
                env_lines.pop()
            env_lines += [var + "=" + value, ""]
    env_file = os.path.join(bundle, ".env")
    with open(env_file, "x", encoding="utf-8", newline="\n") as out:
        out.write("\n".join(env_lines))

    if not os.path.isfile(os.path.join(bundle, "secrets", "db_api_dsn")):
        run(["docker", "run", "--rm", "--network", "none",
             "--user", "%d:%d" % (os.getuid(), os.getgid()), "-v", bundle + ":/work",
             "-w", "/work", "--entrypoint", "python", api, "scripts/init_secrets.py",
             "--out", "/work"], "local PKI/secrets generation")

    # Shell variables take precedence over --env-file in Compose: an ambient
    # *_IMAGE/_REPO/_DIGEST that differs from the signed release.env is refused; the rest
    # are cleared so Compose sees only the signed values.
    compose_env = dict(os.environ)
    for var in sorted(v for v in os.environ if IMAGE_ENV.fullmatch(v)):
        if os.environ[var] != signed_env.get(var):
            fail("environment variable %s overrides the signed release image "
                 "(unset it and retry)" % var)
        del compose_env[var]
    compose = ["docker", "compose", "-f", os.path.join(bundle, "docker-compose.prod.yml"),
               "--env-file", env_file]
    out = run(compose + ["config", "--images"],
              "docker compose config (image digest variables unset?)",
              env=compose_env, stdout=subprocess.PIPE).stdout.decode("utf-8", "replace")
    resolved = sorted({line.strip() for line in out.splitlines() if line.strip()})
    if not resolved:
        fail("docker compose reported no images")
    for image in resolved:
        if not DIGEST.fullmatch(image):
            fail("a Compose image is not digest-pinned: " + image)
    unsigned = [i for i in resolved if i not in signed]
    if unsigned:
        fail("Compose resolves images outside the signed release: " + ", ".join(unsigned))
    if resolved != signed:
        fail("Compose images differ from the signed release image set")
    say("compose images match the signed release")
    if start:
        run(compose + ["up", "-d", "--no-build", "--pull", "never"], "docker compose up",
            env=compose_env)
        say("PetroVault-QA started from " + bundle)
    else:
        say("prepared %s (not started)" % bundle)


def cleanup(state):
    """The ONLY cleanup: staging before promotion, the promoted tree after it."""
    if state["completed"]:
        return
    if state["promoted"]:
        shutil.rmtree(state["final"], ignore_errors=True)
        if os.path.isdir(state["final"]):
            print("install_airgap: could not fully remove " + state["final"], file=sys.stderr)
        else:
            print("install_airgap: removed incomplete install " + state["final"], file=sys.stderr)
        if state["stage"] is not None:   # set only if the post-rename rmdir failed
            try:
                os.rmdir(state["stage"])
            except OSError:
                pass
    elif state["stage"] is not None:
        shutil.rmtree(state["stage"], ignore_errors=True)
    if state["created_target"]:
        try:
            os.rmdir(state["target"])   # non-recursive: only if this run left it empty
        except OSError:
            pass


def _on_signal(signum, _frame):
    raise SystemExit(128 + signum)


def main(argv):
    for sig_name in ("SIGHUP", "SIGINT", "SIGTERM"):
        if hasattr(signal, sig_name):
            signal.signal(getattr(signal, sig_name), _on_signal)
    if len(argv) not in (3, 4) or (len(argv) == 4 and argv[3] != "--no-start"):
        print("install_airgap: " + USAGE, file=sys.stderr)
        return 1
    archive, pub, target = argv[0], argv[1], os.path.abspath(argv[2])
    state = {"target": target, "created_target": False, "stage": None, "final": None,
             "promoted": False, "completed": False}
    try:
        sig_mode = signature_mode()
        pub_der = read_ed25519_public_key(pub)
        say("verifier: python3 standard library; signature: %s (trusted key: %s)"
            % (sig_mode, pub))
        shafile = archive + ".sha256"
        try:
            fh = open(archive, "rb")   # Phase 0: the ONLY open of the archive
        except OSError:
            fail("archive is unreadable: " + archive)
        with fh:
            top, data, sig, m, listed = phase1(fh, pub_der, sig_mode,
                                               shafile if os.path.isfile(shafile) else None)
            phase2_prepare(state)
            phase2_extract(fh, state, top, data, sig, listed)
        api = phase3(state, top, data, sig, m, listed)
        bundle = phase4(state, top)
        phase5(bundle, m, listed, api, len(argv) == 3)
        state["completed"] = True
        return 0
    except InstallError as exc:
        print("install_airgap: " + str(exc), file=sys.stderr)
    except Exception as exc:  # noqa: BLE001 - reported without a traceback, then cleaned up
        print("install_airgap: %s: %s" % (type(exc).__name__, exc), file=sys.stderr)
    finally:
        with block_signals():   # a signal can never interrupt the rollback itself
            cleanup(state)
            if not state["completed"]:
                print("install_airgap: FAILED (%s)" % ("nothing installed" if not state["promoted"]
                                                       else "promoted tree removed"),
                      file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
' "$@"
