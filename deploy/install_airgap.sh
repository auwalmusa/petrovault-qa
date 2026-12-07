#!/bin/sh
# Verifies and installs a PetroVault-QA air-gap bundle on an offline Linux host
# (docs/SPEC.md 6.3 install-side contract, amendment A-T20 / SPEC 6.5).
#
#   ./install_airgap.sh petrovault-airgap-<v>.tar release-signing.pub.pem /opt/petrovault [--no-start]
#
# TRUST BOUNDARY: the archive is untrusted until verified. This script, and the release
# public key, reach the operator out-of-band (next to the archive, fingerprint compared
# with the exporter's); the copies inside the bundle are never executed. Nothing from the
# archive is extracted, loaded or run before it has been verified here, with the
# verifier embedded below and the operator's key only.
#
# SINGLE HANDLE (no TOCTOU): the archive is opened exactly once - by the embedded Python
# verifier (one file object), or by this shell on file descriptor 3 for the OpenSSL
# verifier (every later read goes through /dev/fd/3, never through the pathname). The
# same open file is checksummed, verified and then extracted, and every extracted byte is
# hash-checked against the signed manifest again, so swapping or rewriting the archive
# path between verification and extraction cannot change what is installed.
#
#   1. archive checksum (<archive>.sha256, when present)
#   2. PRE-EXTRACTION, reading the archive as data: the release manifest's Ed25519
#      signature; the release policy (product, version, digest-pinned images, safe
#      paths, the CycloneDX SBOM of every image and of the wheelhouse listed); the
#      member list (one top directory petrovault-airgap-<version>, regular files and
#      directories only, no duplicates, exactly the listed files); the SHA-256 and size
#      of every member, streamed out of the archive
#   3. extraction from the same open handle into an empty directory (OpenSSL verifier:
#      a private staging directory $WORK/stage, moved into INSTALL_DIR only after step 4)
#   4. POST-EXTRACTION, before any use: the SHA-256 of every file on disk again, no
#      unlisted/missing files, no symlinks or special files, SBOMs pass the strict
#      CycloneDX schema gate, images.lock.json pins exactly the signed images. The
#      OpenSSL path also requires every path under staging (files and directories) to
#      be a signed member or one of its parent directories. Staging lives under $TMPDIR
#      (default /tmp), which therefore needs room for the whole bundle.
#   5. docker load -> every pinned digest resolves -> .env + local secrets -> no
#      ambient *_IMAGE/_REPO/_DIGEST override differs from the signed release.env ->
#      `docker compose config --images` equals the signed image set exactly ->
#      docker compose up -d --no-build --pull never
#
# CLEANUP (SPEC 6.5): an EXIT trap deletes the extracted tree on ANY failure - before or
# after verification, including docker load / Compose errors or an interrupt - and the
# private work/staging directory on every exit. The tree is kept only when the install
# completes.
#
# Verifier: python3 with `cryptography` (embedded script) or, without it, OpenSSL >= 3.0
# + GNU tar + sha256sum + (jq or python3) for the SBOM schema gate. Force one with
# PV_AIRGAP_VERIFIER=python|openssl and the JSON tool with PV_AIRGAP_JSON=jq|python.
set -eu

# EXTRACTED is removed on failure only when TARGET_CREATED=1, i.e. this run itself
# created that directory (an atomic mkdir that succeeded): a tree some other process put
# there is never deleted. Every rm is `|| true`, so under `set -e` a failed removal of
# the tree can never skip the removal of $WORK.
EXTRACTED= TARGET_CREATED= WORK= DONE=no
cleanup() {
    status=$?
    if [ "$DONE" != yes ] && [ "$TARGET_CREATED" = 1 ] && [ -n "$EXTRACTED" ] && [ -d "$EXTRACTED" ]; then
        rm -rf "$EXTRACTED" || true
        printf 'install_airgap: removed incomplete install %s\n' "$EXTRACTED" >&2 || true
    fi
    if [ -n "$WORK" ]; then rm -rf "$WORK" || true; fi
    [ "$status" -eq 0 ] || [ "$DONE" = yes ] || printf 'install_airgap: FAILED (nothing installed)\n' >&2
    exit "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

die() {
    printf 'install_airgap: %s\n' "$*" >&2
    exit 1
}
# Bundle JSON/env files are parsed line-wise; a CRLF copy (written on Windows) must never
# leave a sed/grep field empty, so every such reader goes through lf().
lf() { tr -d '\r' < "$1"; }
[ "$#" -ge 3 ] || die "usage: $0 ARCHIVE RELEASE_PUBLIC_KEY INSTALL_DIR [--no-start]"
ARCHIVE=$1 PUBKEY=$2 TARGET=$3 START=yes
[ "${4:-}" = "--no-start" ] && START=no
[ -f "$ARCHIVE" ] || die "archive not found: $ARCHIVE"
[ -f "$PUBKEY" ] || die "public key not found: $PUBKEY"
SHAFILE=$ARCHIVE.sha256

WORK=$(mktemp -d)
SAFE_PATH='[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*'
DIGEST_REF='[a-z0-9][a-z0-9._/-]*(:[0-9]+)?[a-z0-9._/-]*(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}'

# ------------------------------------------------------------- choose the verifier
have_python() {
    command -v python3 >/dev/null 2>&1 &&
        python3 -I -c 'import cryptography.hazmat.primitives.asymmetric.ed25519' >/dev/null 2>&1
}
VERIFIER=${PV_AIRGAP_VERIFIER:-auto}
case $VERIFIER in
    auto) if have_python; then VERIFIER=python; else VERIFIER=openssl; fi ;;
    python) have_python || die "PV_AIRGAP_VERIFIER=python needs python3 with cryptography" ;;
    openssl) ;;
    *) die "PV_AIRGAP_VERIFIER must be auto, python or openssl" ;;
esac
if [ "$VERIFIER" = openssl ]; then
    command -v openssl >/dev/null 2>&1 || die "need python3+cryptography or OpenSSL >= 3.0"
    command -v sha256sum >/dev/null 2>&1 || die "sha256sum not found"
    tar --version 2>/dev/null | grep -q 'GNU tar' || die "the OpenSSL verifier needs GNU tar"
    # The SBOM schema gate needs a real JSON parser: jq, else python3 (no cryptography
    # needed). Neither -> fail closed rather than fall back to a substring match.
    JSON_TOOL=${PV_AIRGAP_JSON:-auto}
    case $JSON_TOOL in
        auto) if command -v jq >/dev/null 2>&1; then JSON_TOOL=jq
              elif command -v python3 >/dev/null 2>&1; then JSON_TOOL=python
              else die "the OpenSSL verifier needs jq or python3 to validate the CycloneDX SBOMs"; fi ;;
        jq) command -v jq >/dev/null 2>&1 || die "PV_AIRGAP_JSON=jq but jq is not installed" ;;
        python) command -v python3 >/dev/null 2>&1 || die "PV_AIRGAP_JSON=python but python3 is not installed" ;;
        *) die "PV_AIRGAP_JSON must be auto, jq or python" ;;
    esac
fi
echo "verifier: $VERIFIER (trusted key: $PUBKEY)"

# Embedded verifier (part of this trusted script, written to a private temp dir).
# `cryptography` is imported only by the signature step, so `sbom` runs on any python3.
cat > "$WORK/verify.py" <<'PY'
import hashlib, json, os, re, shutil, stat, sys, tarfile

MANIFEST, SIG, PRODUCT = "release-manifest.json", "release-manifest.json.sig", "petrovault-qa"
DIGEST = re.compile(r"^[a-z0-9][a-z0-9._/-]*(:[0-9]+)?[a-z0-9._/-]*(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$")
VERSION = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$")
HEX = re.compile(r"^[0-9a-f]{64}$")
SEG = re.compile(r"^[A-Za-z0-9._-]+$")
_TYPES_14 = ("application", "framework", "library", "container", "operating-system",
             "device", "firmware", "file")
_TYPES_15 = _TYPES_14 + ("platform", "device-driver", "machine-learning-model", "data")
_TYPES_16 = _TYPES_15 + ("cryptographic-asset",)
COMPONENT_TYPES = {"1.4": _TYPES_14, "1.5": _TYPES_15, "1.6": _TYPES_16, "1.7": _TYPES_16}
SPEC_VERSIONS = tuple(COMPONENT_TYPES)
EXTRACTED = []   # the tree this process created; removed by fail()


def fail(msg):
    print("install_airgap: " + msg, file=sys.stderr)
    for path in EXTRACTED:
        shutil.rmtree(path, ignore_errors=True)
    sys.exit(1)


def safe(rel):
    return all(SEG.match(p) and p not in (".", "..") for p in rel.split("/"))


def sboms(images):
    return sorted(["sbom/sbom_" + re.sub(r"[:/@]", "_", i) + ".json" for i in images]
                  + ["sbom/sbom_wheelhouse.json"])


def cyclonedx_problem(raw):
    """Strict structural CycloneDX JSON gate (same rules as the build-host exporter)."""
    try:
        doc = json.loads(raw)
    except ValueError:
        return "not JSON"
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
        return "bomFormat is not CycloneDX"
    if doc.get("specVersion") not in SPEC_VERSIONS:
        return "specVersion is not one of " + ", ".join(SPEC_VERSIONS)
    if type(doc.get("version")) is not int or doc["version"] < 1:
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


def verified_manifest(data, sig, pub):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        with open(pub, "rb") as h:
            key = load_pem_public_key(h.read())
    except (OSError, ValueError):
        fail("trusted public key is unreadable")
    if not isinstance(key, Ed25519PublicKey):
        fail("trusted public key is not Ed25519")
    try:
        key.verify(sig, data)
    except InvalidSignature:
        fail("release manifest signature INVALID - do not import")
    try:
        m = json.loads(data.decode("ascii"))
    except ValueError:
        fail("release manifest is not ASCII JSON")
    if not isinstance(m, dict) or m.get("product") != PRODUCT:
        fail("release manifest is not a petrovault-qa manifest")
    if not isinstance(m.get("version"), str) or not VERSION.match(m["version"]):
        fail("release manifest version is invalid")
    images = m.get("images")
    if not isinstance(images, list) or not images or \
            not all(isinstance(i, str) and DIGEST.match(i) for i in images):
        fail("release manifest images are not all repository@sha256 references")
    listed = {}
    for e in m.get("files") or []:
        if not isinstance(e, dict) or set(e) != {"path", "sha256", "bytes"}:
            fail("malformed file entry in release manifest")
        rel = e["path"]
        if not isinstance(rel, str) or not safe(rel) or rel in (MANIFEST, SIG) or rel in listed:
            fail("unsafe, reserved or duplicate path in release manifest: %r" % (rel,))
        if not isinstance(e["sha256"], str) or not HEX.match(e["sha256"]) \
                or type(e["bytes"]) is not int or e["bytes"] < 0:
            fail("bad hash/size for " + rel)
        listed[rel] = (e["sha256"], e["bytes"])
    if not listed:
        fail("release manifest lists no files")
    sb = m.get("sbom")
    if not isinstance(sb, dict) or sb.get("format") != "CycloneDX" or sb.get("required") != sboms(images):
        fail("release manifest does not declare the required CycloneDX SBOMs")
    for rel in sboms(images):
        if rel not in listed:
            fail("required SBOM missing from release manifest: " + rel)
    return m, listed


def digest_stream(handle, sink=None):
    h, n = hashlib.sha256(), 0
    for block in iter(lambda: handle.read(1 << 20), b""):
        h.update(block)
        n += len(block)
        if sink is not None:
            sink(block)
    return h.hexdigest(), n


def pre(fh, pub):
    """Pass 1 over the open archive: everything is checked; nothing is written."""
    try:
        tar = tarfile.open(fileobj=fh, mode="r:")
    except tarfile.TarError:
        fail("archive is not an uncompressed tar")
    with tar:
        members = tar.getmembers()
        if not members:
            fail("archive is empty")
        top = members[0].name.rstrip("/")
        if not top or "/" in top or not safe(top):
            fail("unexpected archive layout")
        regular, seen = {}, set()
        for mem in members:
            name = mem.name.rstrip("/")
            if name in seen:
                fail("duplicate archive member: " + name)
            seen.add(name)
            if name != top and not (name.startswith(top + "/") and safe(name[len(top) + 1:])):
                fail("unsafe archive member: %r" % (mem.name,))
            if mem.isdir():
                continue
            if not mem.isreg():
                fail("archive member is not a regular file or directory: " + name)
            if name == top:
                fail("unexpected archive layout")
            regular[name[len(top) + 1:]] = mem
        if MANIFEST not in regular or SIG not in regular:
            fail("release manifest or signature missing from archive")
        if regular[MANIFEST].size > (64 << 20) or regular[SIG].size != 64:
            fail("release manifest or signature has an unexpected size")
        data = tar.extractfile(regular[MANIFEST]).read()
        sig = tar.extractfile(regular[SIG]).read()
        m, listed = verified_manifest(data, sig, pub)
        print("signature OK")
        if top != "petrovault-airgap-" + m["version"]:
            fail("archive top directory does not match the signed version")
        files = set(regular) - {MANIFEST, SIG}
        if files != set(listed):
            extra, missing = sorted(files - set(listed)), sorted(set(listed) - files)
            fail("archive members differ from the signed manifest (unlisted: %s; missing: %s)"
                 % (", ".join(extra) or "-", ", ".join(missing) or "-"))
        required = set(sboms(m["images"]))
        for rel in sorted(files):
            chunks = []
            got = digest_stream(tar.extractfile(regular[rel]),
                                chunks.append if rel in required else None)
            if got != listed[rel]:
                fail("hash mismatch (in archive): " + rel)
            if rel in required:
                problem = cyclonedx_problem(b"".join(chunks))
                if problem:
                    fail("SBOM is not CycloneDX JSON (%s): %s" % (problem, rel))
    print("archive OK before extraction: %d files hash-verified, %d SBOMs CycloneDX-valid"
          % (len(listed), len(required)))
    return top, data, sig, m, listed


def extract(fh, top, data, sig, listed, target, work):
    """Pass 2 over the SAME open file object: write every member exclusively, hashing the
    bytes as they are written; anything that differs from the signed manifest aborts."""
    expected = dict(listed)
    expected[MANIFEST] = (hashlib.sha256(data).hexdigest(), len(data))
    expected[SIG] = (hashlib.sha256(sig).hexdigest(), len(sig))
    dest = os.path.join(target, top)
    os.mkdir(dest, 0o755)           # fails if it already exists
    EXTRACTED.append(dest)
    with open(os.path.join(work, "created"), "w") as out:   # this run owns dest
        out.write(dest)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) \
        | getattr(os, "O_NOFOLLOW", 0)
    written = set()
    fh.seek(0)
    try:
        tar = tarfile.open(fileobj=fh, mode="r:")
    except tarfile.TarError:
        fail("archive changed after verification")
    with tar:
        for mem in tar:
            name = mem.name.rstrip("/")
            if name == top and mem.isdir():
                continue
            rel = name[len(top) + 1:]
            if not name.startswith(top + "/") or not safe(rel):
                fail("archive changed after verification: unsafe member %r" % (mem.name,))
            path = os.path.join(dest, *rel.split("/"))
            if mem.isdir():
                os.makedirs(path, 0o755, exist_ok=True)
                continue
            if not mem.isreg() or rel in written or rel not in expected:
                fail("archive changed after verification: " + rel)
            os.makedirs(os.path.dirname(path), 0o755, exist_ok=True)
            fd = os.open(path, flags, 0o755 if mem.mode & 0o111 else 0o644)
            with os.fdopen(fd, "wb") as out:
                got = digest_stream(tar.extractfile(mem), out.write)
            if got != expected[rel]:
                fail("hash mismatch (while extracting): " + rel)
            written.add(rel)
    if written != set(expected):
        fail("archive changed after verification: members missing")
    return dest


def post(bundle, data, sig, m, listed):
    """The extracted tree must be exactly what was verified, byte for byte."""
    for rel, want in ((MANIFEST, data), (SIG, sig)):
        with open(os.path.join(bundle, rel), "rb") as h:
            if h.read() != want:
                fail("extracted %s differs from the verified one" % rel)
    present = set()
    for root, dirs, files in os.walk(bundle, followlinks=False):
        for name in dirs + files:
            mode = os.lstat(os.path.join(root, name)).st_mode
            if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
                fail("symlink or special file in extracted bundle: " + name)
        for name in files:
            present.add(os.path.relpath(os.path.join(root, name), bundle).replace(os.sep, "/"))
    present -= {MANIFEST, SIG}
    if present != set(listed):
        fail("extracted files differ from the signed manifest")
    for rel in sorted(present):
        with open(os.path.join(bundle, rel), "rb") as h:
            if digest_stream(h) != listed[rel]:
                fail("hash mismatch (on disk): " + rel)
    for rel in sboms(m["images"]):
        with open(os.path.join(bundle, rel), "rb") as h:
            problem = cyclonedx_problem(h.read())
        if problem:
            fail("SBOM is not CycloneDX JSON (%s): %s" % (problem, rel))
    with open(os.path.join(bundle, "images.lock.json"), "rb") as h:
        lock = json.load(h)
    if not isinstance(lock, dict) or sorted(set(lock.get("images", []))) != sorted(set(m["images"])):
        fail("images.lock.json does not pin exactly the signed images")
    print("bundle OK after extraction: %d files hash-verified, %d SBOMs"
          % (len(listed), len(sboms(m["images"]))))


def install(archive, pub, target, shafile, work):
    # The ONLY open of the archive: checksum, verification and extraction all read this
    # one file object; the pathname is never used again.
    try:
        fh = open(archive, "rb")
    except OSError:
        fail("archive is unreadable")
    with fh:
        if shafile != "-":
            with open(shafile, "r", encoding="ascii", errors="replace") as h:
                expected = (h.read().split() or [""])[0].lower()
            if digest_stream(fh)[0] != expected:
                fail("archive checksum mismatch")
            print("archive checksum OK")
            fh.seek(0)
        top, data, sig, m, listed = pre(fh, pub)
        with open(os.path.join(work, "top"), "w") as out:
            out.write(top)
        bundle = extract(fh, top, data, sig, listed, target, work)
    post(bundle, data, sig, m, listed)


if sys.argv[1] == "install":
    install(*sys.argv[2:7])
elif sys.argv[1] == "sbom":   # OpenSSL path: strict schema gate over extracted files
    bundle, bad = sys.argv[2], 0
    with open(sys.argv[3], "r", encoding="ascii") as h:
        rels = [line.strip() for line in h if line.strip()]
    for rel in rels:
        if not safe(rel):
            fail("unsafe SBOM path: " + rel)
        with open(os.path.join(bundle, *rel.split("/")), "rb") as h:
            problem = cyclonedx_problem(h.read())
        if problem:
            print("install_airgap: SBOM is not CycloneDX JSON (%s): %s" % (problem, rel), file=sys.stderr)
            bad = 1
    sys.exit(bad)
else:
    fail("unknown verifier command")
PY

# The same strict gate for jq (OpenSSL path): exit 0 only for a valid CycloneDX BOM.
# Component types are allowed per specVersion (1.4 < 1.5 < 1.6 = 1.7).
JQ_CYCLONEDX='{"1.4": ["application","framework","library","container","operating-system",
           "device","firmware","file"],
   "1.5": ["application","framework","library","container","operating-system",
           "device","firmware","file","platform","device-driver","machine-learning-model","data"],
   "1.6": ["application","framework","library","container","operating-system",
           "device","firmware","file","platform","device-driver","machine-learning-model","data",
           "cryptographic-asset"],
   "1.7": ["application","framework","library","container","operating-system",
           "device","firmware","file","platform","device-driver","machine-learning-model","data",
           "cryptographic-asset"]} as $types
  | type == "object"
  and .bomFormat == "CycloneDX"
  and (.specVersion | type == "string" and (. as $v | $types | has($v)))
  and (.version | type == "number" and . >= 1 and (tostring | test("^[0-9]+$")))
  and (.metadata | type == "object")
  and ($types[.specVersion] as $allowed | .components | type == "array" and all(.[];
        type == "object"
        and (.name | type == "string" and length > 0)
        and (.type | type == "string" and (. as $t | $allowed | index($t)) != null)))'

check_sboms() {   # $1 = bundle; files listed in $WORK/sboms (already hash-verified)
    if [ "$JSON_TOOL" = jq ]; then
        # Slurp (-s): the file must be exactly ONE JSON document; trailing malformed JSON
        # makes jq exit non-zero, and a second document makes `length == 1` false. Both
        # jq's exit status AND its output must say true (a first valid document's "true"
        # printed before a later parse error is not enough).
        printf '%s\n' "length == 1 and (.[0] | ($JQ_CYCLONEDX))" > "$WORK/cdx.jq"
        while IFS= read -r rel; do
            jq_out=$(jq -e -s -f "$WORK/cdx.jq" "$1/$rel" 2>/dev/null) && [ "$jq_out" = true ] \
                || die "SBOM is not CycloneDX JSON: $rel"
        done < "$WORK/sboms"
    else
        python3 -I "$WORK/verify.py" sbom "$1" "$WORK/sboms" || die "SBOM schema validation failed"
    fi
}

# The "images" array of images.lock.json, one entry per line - and nothing else: digest
# strings elsewhere in the file (e.g. "services") can never satisfy the lock checks.
# jq when present; otherwise a bounded parser over the CR-stripped file that requires
# exactly one "images" key and reads only from its "[" to the first "]" (a digest
# reference never contains "]", ",", '"' or "\"), each element a plain JSON string.
# Fails (non-zero) on any other shape; callers still match every entry to DIGEST_REF.
lock_images() {   # $1 = images.lock.json
    if command -v jq >/dev/null 2>&1; then
        jq -e -r -s 'if length == 1 and (.[0] | type) == "object" and (.[0].images | type) == "array"
                     then .[0].images[] else error("no images array") end' "$1" 2>/dev/null
    else
        lf "$1" | awk 'BEGIN { RS = "\001" }      # one record: the whole file
            { if (gsub(/"images"[ \t\n]*:/, "&") != 1) exit 1
              if (!match($0, /"images"[ \t\n]*:[ \t\n]*\[[^]]*\]/)) exit 1
              body = substr($0, RSTART, RLENGTH)
              sub(/^[^[]*\[/, "", body); sub(/\]$/, "", body)
              if (body ~ /^[ \t\n]*$/) exit 1
              k = split(body, item, ",")
              for (i = 1; i <= k; i++) {
                  v = item[i]; gsub(/^[ \t\n]+|[ \t\n]+$/, "", v)
                  if (v !~ /^"[^"\\]+"$/) exit 1
                  print substr(v, 2, length(v) - 2)
              } }'
    fi
}

# ------------------------------------------- install directory (must be empty)
mkdir -p "$TARGET"
[ -z "$(ls -A "$TARGET")" ] || die "install directory is not empty: $TARGET"

if [ "$VERIFIER" = python ]; then
    # ------- 1-4 in ONE process over ONE open file object (checksum, verify, extract)
    sha_arg=-
    [ -f "$SHAFILE" ] && sha_arg=$SHAFILE
    python3 -I "$WORK/verify.py" install "$ARCHIVE" "$PUBKEY" "$TARGET" "$sha_arg" "$WORK" \
        || { [ -f "$WORK/created" ] && TARGET_CREATED=1 EXTRACTED="$TARGET/$(cat "$WORK/top")"; die "verification failed"; }
    TOP=$(cat "$WORK/top")
    TARGET_CREATED=1 EXTRACTED="$TARGET/$TOP"   # created by the verifier's atomic os.mkdir
    BUNDLE=$(cd "$EXTRACTED" && pwd)
else
    # ------- the archive is opened ONCE, on fd 3; from here on only /dev/fd/3 is read
    exec 3< "$ARCHIVE" || die "archive is unreadable"
    A=/dev/fd/3

    # 1. archive checksum (when shipped)
    if [ -f "$SHAFILE" ]; then
        expected=$(lf "$SHAFILE" | cut -d' ' -f1)
        actual=$(sha256sum < "$A" | cut -d' ' -f1)
        [ "$expected" = "$actual" ] || die "archive checksum mismatch"
        echo "archive checksum OK"
    fi

    # 2. pre-extraction verification (archive read as data only)
    tar -tf "$A" > "$WORK/names" || die "archive is not a readable tar"
    tar -tvf "$A" | cut -c1 > "$WORK/types"
    [ -s "$WORK/names" ] || die "archive is empty"
    [ "$(wc -l < "$WORK/names")" -eq "$(wc -l < "$WORK/types")" ] || die "unexpected archive layout"
    grep -qv '^[-d]$' "$WORK/types" && die "archive contains links or special files"
    TOP=$(head -n 1 "$WORK/names" | sed 's|/$||')
    printf '%s\n' "$TOP" | grep -Eqx '[A-Za-z0-9._-]+' || die "unexpected archive layout"
    sed 's|/$||' "$WORK/names" | grep -Evx "$TOP(/$SAFE_PATH)?" | grep -q . \
        && die "unsafe archive member"
    sed 's|/$||' "$WORK/names" | grep -Eq '(^|/)\.\.?(/|$)' && die "unsafe archive member"
    [ -z "$(sed 's|/$||' "$WORK/names" | sort | uniq -d)" ] || die "duplicate archive member"
    paste -d' ' "$WORK/types" "$WORK/names" | sed -n "s|^- $TOP/||p" | sort > "$WORK/members"

    tar -xOf "$A" "$TOP/release-manifest.json" > "$WORK/manifest" 2>/dev/null \
        || die "release manifest missing from archive"
    tar -xOf "$A" "$TOP/release-manifest.json.sig" > "$WORK/sig" 2>/dev/null \
        || die "release manifest signature missing from archive"
    openssl pkey -pubin -in "$PUBKEY" -noout -text 2>/dev/null | grep -q 'ED25519' \
        || die "trusted public key is not Ed25519"
    openssl pkeyutl -verify -pubin -inkey "$PUBKEY" -rawin -in "$WORK/manifest" \
        -sigfile "$WORK/sig" >/dev/null 2>&1 || die "release manifest signature INVALID - do not import"
    echo "signature OK"

    # The signed manifest has a fixed, line-oriented layout (airgap_bundle.py render_manifest).
    # Parsed from a CR-stripped copy; the signed bytes in $WORK/manifest stay untouched.
    lf "$WORK/manifest" > "$WORK/manifest.lf"
    M=$WORK/manifest.lf
    [ "$(sed -n 2p "$M")" = '  "product": "petrovault-qa",' ] || die "not a petrovault-qa manifest"
    version=$(sed -n 's/^  "version": "\([0-9A-Za-z][0-9A-Za-z._-]*\)",$/\1/p' "$M")
    [ -n "$version" ] || die "release manifest version is invalid"
    [ "$TOP" = "petrovault-airgap-$version" ] || die "archive top directory does not match the signed version"
    sed -n 's/^  "images": \[\(.*\)\],$/\1/p' "$M" | sed 's/", "/\n/g; s/^"//; s/"$//' > "$WORK/images"
    [ -s "$WORK/images" ] || die "release manifest lists no images"
    grep -Evx "$DIGEST_REF" "$WORK/images" | grep -q . && die "release manifest image not digest-pinned"
    sed -n 's/^    {"path": "\([^"]*\)", "sha256": "\([0-9a-f]\{64\}\)", "bytes": \([0-9]\{1,\}\)},\{0,1\}$/\2  \1/p' \
        "$M" > "$WORK/listed"
    [ "$(grep -c '^    {' "$M")" -eq "$(wc -l < "$WORK/listed")" ] || die "malformed file entry in release manifest"
    [ -s "$WORK/listed" ] || die "release manifest lists no files"
    cut -c67- "$WORK/listed" | sort > "$WORK/paths"
    grep -Evx "$SAFE_PATH" "$WORK/paths" | grep -q . && die "unsafe path in release manifest"
    grep -Eq '(^|/)\.\.?(/|$)' "$WORK/paths" && die "unsafe path in release manifest"
    grep -Eqx 'release-manifest\.json(\.sig)?' "$WORK/paths" && die "reserved path in release manifest"
    [ -z "$(uniq -d "$WORK/paths")" ] || die "duplicate path in release manifest"
    { sed 's|[:/@]|_|g; s|^|sbom/sbom_|; s|$|.json|' "$WORK/images"; echo sbom/sbom_wheelhouse.json; } \
        | sort > "$WORK/sboms"
    sbom_line=$(sed -n 's/^  "sbom": {"format": "CycloneDX", "tool": "[A-Za-z0-9._-]*", "required": \[\(.*\)\]},$/\1/p' "$M")
    [ "$sbom_line" = "$(sed 's/.*/"&"/' "$WORK/sboms" | paste -sd, - | sed 's/,/, /g')" ] \
        || die "release manifest does not declare the required CycloneDX SBOMs"
    while IFS= read -r rel; do
        grep -qxF "$rel" "$WORK/paths" || die "required SBOM missing from release manifest: $rel"
    done < "$WORK/sboms"
    { cat "$WORK/paths"; printf '%s\n' release-manifest.json release-manifest.json.sig; } \
        | sort > "$WORK/expected"
    cmp -s "$WORK/expected" "$WORK/members" || die "archive members differ from the signed manifest"

    # Stream every member's SHA-256 out of the archive (nothing is written to disk).
    # shellcheck disable=SC2016  # expanded by the shell GNU tar spawns per member
    tar -xf "$A" --to-command='printf "%s  %s\n" "$(sha256sum | cut -d" " -f1)" "$TAR_FILENAME"' \
        > "$WORK/streamed" || die "archive could not be read"
    sed -n "s|^\([0-9a-f]\{64\}\)  $TOP/|\1  |p" "$WORK/streamed" \
        | grep -Ev '  release-manifest\.json(\.sig)?$' | sort -k2 > "$WORK/streamed.sorted"
    sort -k2 "$WORK/listed" | cmp -s - "$WORK/streamed.sorted" || die "hash mismatch (in archive)"
    echo "archive OK before extraction: $(wc -l < "$WORK/listed") files hash-verified"

    # 3. extract from the SAME open file (fd 3) into a clean, private staging directory
    #    ($WORK is mode 0700 and removed by cleanup on every exit); $TARGET is untouched
    #    until the staged tree has passed every check below.
    STAGE=$WORK/stage
    mkdir "$STAGE" || die "could not create the staging directory"
    tar -xf "$A" -C "$STAGE" --no-same-owner || die "extraction failed"
    exec 3<&-
    STAGED=$STAGE/$TOP

    # 4. post-extraction, IN STAGING: the tree on disk must be exactly the signed member
    #    list - every path anywhere under $STAGE (files AND directories) is allowlisted
    #    from the manifest's file paths and their parent directories; nothing else.
    [ -z "$(find "$STAGE" -mindepth 1 ! -type f ! -type d)" ] || die "symlink or special file in extracted bundle"
    awk -v top="$TOP" -F/ '{ p = top; print p; for (i = 1; i <= NF; i++) { p = p "/" $i; print p } }' \
        "$WORK/expected" | LC_ALL=C sort -u > "$WORK/expected-tree"
    (cd "$STAGE" && find . -mindepth 1 | sed 's|^\./||') | LC_ALL=C sort > "$WORK/staged-tree"
    cmp -s "$WORK/expected-tree" "$WORK/staged-tree" \
        || die "extracted paths differ from the signed manifest (unexpected or missing paths in staging)"
    (cd "$STAGED" && find . -type f | sed 's|^\./||' | sort) > "$WORK/present"
    cmp -s "$WORK/expected" "$WORK/present" || die "extracted files differ from the signed manifest"
    # re-hash every staged file, byte for byte
    cmp -s "$WORK/manifest" "$STAGED/release-manifest.json" || die "extracted manifest differs from the verified one"
    cmp -s "$WORK/sig" "$STAGED/release-manifest.json.sig" || die "extracted signature differs from the verified one"
    (cd "$STAGED" && sha256sum --quiet --strict -c "$WORK/listed") >/dev/null 2>&1 || die "hash mismatch (on disk)"
    check_sboms "$STAGED"
    lock_images "$STAGED/images.lock.json" > "$WORK/lock.raw" \
        || die "images.lock.json has no well-formed \"images\" array"
    grep -Evx "$DIGEST_REF" "$WORK/lock.raw" | grep -q . && die "images.lock.json pins an image that is not digest-pinned"
    sort -u "$WORK/lock.raw" > "$WORK/lock"
    sort -u "$WORK/images" | cmp -s - "$WORK/lock" || die "images.lock.json does not pin exactly the signed images"
    echo "bundle OK after extraction: $(wc -l < "$WORK/listed") files hash-verified, SBOMs CycloneDX-valid"

    # 5. only the verified tree moves into the (empty) install directory. mkdir is the
    #    atomic claim: it fails if anything - including a concurrent creation after the
    #    emptiness check - already holds $TARGET/$TOP, so nothing is ever nested inside
    #    (or deleted from) a directory this run does not own. mv -T then renames the
    #    staged tree ONTO the claimed (empty) directory, never into it.
    DEST=$TARGET/$TOP
    mkdir "$DEST" 2>/dev/null || die "install directory changed during verification: $DEST"
    TARGET_CREATED=1 EXTRACTED=$DEST   # this run owns $DEST: cleanup removes a failed move
    mv -T "$STAGED" "$DEST" || die "could not move the verified bundle into $TARGET"
    BUNDLE=$(cd "$EXTRACTED" && pwd)
fi

# ------------------------- 5. load images, confirm every pinned digest resolves
# (any failure from here on still removes the extracted tree: see cleanup)
lock_images "$BUNDLE/images.lock.json" > "$WORK/signed-images.raw" \
    || die "images.lock.json has no well-formed \"images\" array"
grep -Evx "$DIGEST_REF" "$WORK/signed-images.raw" | grep -q . && die "images.lock.json pins an image that is not digest-pinned"
sort -u "$WORK/signed-images.raw" > "$WORK/signed-images"
[ -s "$WORK/signed-images" ] || die "images.lock.json pins no images"
for image_tar in "$BUNDLE"/images/*.tar; do
    docker load -i "$image_tar" || die "docker load failed: $image_tar"
done
while IFS= read -r image; do
    docker image inspect "$image" >/dev/null 2>&1 || die "pinned digest not loaded: $image"
done < "$WORK/signed-images"
echo "all pinned images present"

# ----- .env with the pinned digests + local PKI/secrets (generated by the API image itself)
lf "$BUNDLE/.env.example" > "$BUNDLE/.env"
lf "$BUNDLE/release.env" | grep -E '^[A-Z_]+=' | while IFS= read -r line; do
    var=${line%%=*}
    if grep -qE "^#?$var=" "$BUNDLE/.env"; then
        sed -i "s|^#\{0,1\}$var=.*|$line|" "$BUNDLE/.env"
    else
        printf '%s\n' "$line" >> "$BUNDLE/.env"
    fi
done
if [ ! -f "$BUNDLE/secrets/db_api_dsn" ]; then
    # Layout-independent ("api" is only a key in "services"; pretty or single-line JSON).
    api_image=$(lf "$BUNDLE/images.lock.json" | grep -oE '"api"[[:space:]]*:[[:space:]]*"[^"]*"' \
        | head -n 1 | sed 's/^"api"[[:space:]]*:[[:space:]]*"\(.*\)"$/\1/')
    # Fail closed: never hand docker an empty or unsigned reference.
    [ -n "$api_image" ] || die "api image not found in images.lock.json"
    grep -qxF "$api_image" "$WORK/signed-images" || die "api image is not a signed release image: $api_image"
    docker run --rm --network none --user "$(id -u):$(id -g)" -v "$BUNDLE:/work" -w /work \
        --entrypoint python "$api_image" scripts/init_secrets.py --out /work \
        || die "local PKI/secrets generation failed"
fi

# Shell variables take precedence over --env-file in Compose, so an ambient
# *_IMAGE / *_IMAGE_REPO / *_IMAGE_DIGEST could swap a signed image for another,
# validly formatted one. Any that differs from the signed release.env is rejected; the
# rest are cleared so Compose sees only the signed values.
env | grep -E '^[A-Za-z_][A-Za-z0-9_]*_IMAGE(_REPO|_DIGEST)?=' | cut -d= -f1 | sort -u > "$WORK/ambient"
while IFS= read -r var; do
    value=$(printenv "$var" || true)
    signed=$(lf "$BUNDLE/release.env" | sed -n "s/^$var=//p" | tail -n 1)
    [ "$value" = "$signed" ] \
        || die "environment variable $var overrides the signed release image (unset it and retry)"
    unset "$var"
done < "$WORK/ambient"

# Every image Compose will run must be EXACTLY one of the signed repository@sha256 refs,
# and together they must be exactly the signed set.
docker compose -f "$BUNDLE/docker-compose.prod.yml" --env-file "$BUNDLE/.env" config --images \
    > "$WORK/compose-images" || die "docker-compose.prod.yml does not resolve (image digest variables unset?)"
tr -d '\r' < "$WORK/compose-images" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' | grep -v '^$' \
    | sort -u > "$WORK/compose-images.sorted" || true
[ -s "$WORK/compose-images.sorted" ] || die "docker compose reported no images"
grep -Evx "$DIGEST_REF" "$WORK/compose-images.sorted" | grep -q . && die "a Compose image is not digest-pinned"
unsigned=$(comm -23 "$WORK/compose-images.sorted" "$WORK/signed-images")
[ -z "$unsigned" ] || die "Compose resolves images outside the signed release: $unsigned"
cmp -s "$WORK/compose-images.sorted" "$WORK/signed-images" \
    || die "Compose images differ from the signed release image set"
echo "compose images match the signed release"

# ------------------------------------------------------ 6. start (no build, no pull)
if [ "$START" = yes ]; then
    docker compose -f "$BUNDLE/docker-compose.prod.yml" --env-file "$BUNDLE/.env" \
        up -d --no-build --pull never || die "docker compose up failed"
    echo "PetroVault-QA started from $BUNDLE"
else
    echo "prepared $BUNDLE (not started)"
fi
DONE=yes
