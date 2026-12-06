#!/bin/sh
# Verifies and installs a PetroVault-QA air-gap bundle on an offline Linux host
# (docs/SPEC.md 6.3 install-side contract, amendment A-T20).
#
#   ./install_airgap.sh petrovault-airgap-<v>.tar release-signing.pub.pem /opt/petrovault [--no-start]
#
# TRUST BOUNDARY: the archive is untrusted until verified. This script, and the release
# public key, reach the operator out-of-band (next to the archive, fingerprint compared
# with the exporter's); the copies inside the bundle are never executed. Nothing from the
# archive is extracted, loaded or run before it has been verified here, with the
# verifier embedded below and the operator's key only:
#
#   1. archive checksum (<archive>.sha256, when present)
#   2. PRE-EXTRACTION, reading the archive as data: the release manifest's Ed25519
#      signature; the release policy (product, version, digest-pinned images, safe
#      paths, the CycloneDX SBOM of every image and of the wheelhouse listed); the
#      member list (one top directory petrovault-airgap-<version>, regular files and
#      directories only, no duplicates, exactly the listed files); the SHA-256 and size
#      of every member, streamed out of the archive
#   3. extraction into an empty directory
#   4. POST-EXTRACTION, before any use: the SHA-256 of every file on disk again, no
#      unlisted/missing files, no symlinks or special files, SBOMs are CycloneDX JSON,
#      images.lock.json pins exactly the signed images. On any failure the extracted
#      tree is deleted.
#   5. docker load -> every pinned digest resolves -> .env + local secrets -> every
#      Compose image resolves to repository@sha256:<64 hex> -> docker compose up -d
#      --no-build --pull never
#
# Verifier: python3 with `cryptography` (embedded script) or, without it, OpenSSL >= 3.0
# + GNU tar + sha256sum. Force one with PV_AIRGAP_VERIFIER=python|openssl.
set -eu

die() {
    printf 'install_airgap: %s\n' "$*" >&2
    if [ -n "${EXTRACTED:-}" ] && [ -d "$EXTRACTED" ]; then
        rm -rf "$EXTRACTED"
        printf 'install_airgap: removed unverified tree %s\n' "$EXTRACTED" >&2
    fi
    exit 1
}
[ "$#" -ge 3 ] || die "usage: $0 ARCHIVE RELEASE_PUBLIC_KEY INSTALL_DIR [--no-start]"
ARCHIVE=$1 PUBKEY=$2 TARGET=$3 START=yes EXTRACTED=
[ "${4:-}" = "--no-start" ] && START=no
[ -f "$ARCHIVE" ] || die "archive not found: $ARCHIVE"
[ -f "$PUBKEY" ] || die "public key not found: $PUBKEY"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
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
fi
echo "verifier: $VERIFIER (trusted key: $PUBKEY)"

# Embedded verifier (part of this trusted script, written to a private temp dir).
cat > "$WORK/verify.py" <<'PY'
import hashlib, json, os, re, stat, sys, tarfile
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

MANIFEST, SIG, PRODUCT = "release-manifest.json", "release-manifest.json.sig", "petrovault-qa"
DIGEST = re.compile(r"^[a-z0-9][a-z0-9._/-]*(:[0-9]+)?[a-z0-9._/-]*(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$")
VERSION = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$")
HEX = re.compile(r"^[0-9a-f]{64}$")
SEG = re.compile(r"^[A-Za-z0-9._-]+$")


def fail(msg):
    print("install_airgap: " + msg, file=sys.stderr)
    sys.exit(1)


def safe(rel):
    return all(SEG.match(p) and p not in (".", "..") for p in rel.split("/"))


def sboms(images):
    return sorted(["sbom/sbom_" + re.sub(r"[:/@]", "_", i) + ".json" for i in images]
                  + ["sbom/sbom_wheelhouse.json"])


def verified_manifest(data, sig, pub):
    try:
        key = load_pem_public_key(open(pub, "rb").read())
    except (OSError, ValueError):
        fail("trusted public key is unreadable")
    if not isinstance(key, Ed25519PublicKey):
        fail("trusted public key is not Ed25519")
    try:
        key.verify(sig, data)
    except InvalidSignature:
        fail("release manifest signature INVALID - do not import")
    print("signature OK")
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
                or not isinstance(e["bytes"], int) or e["bytes"] < 0:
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


def digest_stream(handle):
    h, n = hashlib.sha256(), 0
    for block in iter(lambda: handle.read(1 << 20), b""):
        h.update(block)
        n += len(block)
    return h.hexdigest(), n


def pre(archive, pub):
    """Everything is checked while reading the archive as data; nothing is written."""
    try:
        tar = tarfile.open(archive, "r:")
    except (OSError, tarfile.TarError):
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
        if top != "petrovault-airgap-" + m["version"]:
            fail("archive top directory does not match the signed version")
        files = set(regular) - {MANIFEST, SIG}
        if files != set(listed):
            extra, missing = sorted(files - set(listed)), sorted(set(listed) - files)
            fail("archive members differ from the signed manifest (unlisted: %s; missing: %s)"
                 % (", ".join(extra) or "-", ", ".join(missing) or "-"))
        for rel in sorted(files):
            got = digest_stream(tar.extractfile(regular[rel]))
            if got != listed[rel]:
                fail("hash mismatch (in archive): " + rel)
    print("archive OK before extraction: %d files hash-verified" % len(listed))
    work = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(work, "top"), "w") as out:
        out.write(top)
    with open(os.path.join(work, "manifest"), "wb") as out:
        out.write(data)


def post(bundle, pub, verified_dir):
    """The extracted tree must be exactly what was verified, byte for byte."""
    with open(os.path.join(verified_dir, "manifest"), "rb") as h:
        verified = h.read()
    data = open(os.path.join(bundle, MANIFEST), "rb").read()
    sig = open(os.path.join(bundle, SIG), "rb").read()
    if data != verified:
        fail("extracted manifest differs from the verified one")
    m, listed = verified_manifest(data, sig, pub)
    present = set()
    for root, dirs, files in os.walk(bundle, followlinks=False):
        for name in dirs + files:
            path = os.path.join(root, name)
            mode = os.lstat(path).st_mode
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
        try:
            doc = json.load(open(os.path.join(bundle, rel), "rb"))
        except ValueError:
            doc = None
        if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX" \
                or not isinstance(doc.get("specVersion"), str):
            fail("SBOM is not CycloneDX JSON: " + rel)
    lock = json.load(open(os.path.join(bundle, "images.lock.json"), "rb"))
    if sorted(set(lock.get("images", []))) != sorted(set(m["images"])):
        fail("images.lock.json does not pin exactly the signed images")
    print("bundle OK after extraction: %d files hash-verified, %d SBOMs"
          % (len(listed), len(sboms(m["images"]))))


if sys.argv[1] == "pre":
    pre(sys.argv[2], sys.argv[3])
else:
    post(sys.argv[2], sys.argv[3], sys.argv[4])
PY

# --------------------------------------------- 1. archive checksum (when shipped)
if [ -f "$ARCHIVE.sha256" ]; then
    expected=$(cut -d' ' -f1 < "$ARCHIVE.sha256")
    actual=$(sha256sum "$ARCHIVE" | cut -d' ' -f1)
    [ "$expected" = "$actual" ] || die "archive checksum mismatch"
    echo "archive checksum OK"
fi

# --------------------- 2. pre-extraction verification (archive read as data only)
openssl_pre() {
    tar -tf "$ARCHIVE" > "$WORK/names" || die "archive is not a readable tar"
    tar -tvf "$ARCHIVE" | cut -c1 > "$WORK/types"
    [ -s "$WORK/names" ] || die "archive is empty"
    [ "$(wc -l < "$WORK/names")" -eq "$(wc -l < "$WORK/types")" ] || die "unexpected archive layout"
    grep -qv '^[-d]$' "$WORK/types" && die "archive contains links or special files"
    top=$(head -n 1 "$WORK/names" | sed 's|/$||')
    printf '%s\n' "$top" | grep -Eqx '[A-Za-z0-9._-]+' || die "unexpected archive layout"
    sed 's|/$||' "$WORK/names" | grep -Evx "$top(/$SAFE_PATH)?" | grep -q . \
        && die "unsafe archive member"
    sed 's|/$||' "$WORK/names" | grep -Eq '(^|/)\.\.?(/|$)' && die "unsafe archive member"
    [ -z "$(sed 's|/$||' "$WORK/names" | sort | uniq -d)" ] || die "duplicate archive member"
    paste -d' ' "$WORK/types" "$WORK/names" | sed -n "s|^- $top/||p" | sort > "$WORK/members"

    tar -xOf "$ARCHIVE" "$top/release-manifest.json" > "$WORK/manifest" 2>/dev/null \
        || die "release manifest missing from archive"
    tar -xOf "$ARCHIVE" "$top/release-manifest.json.sig" > "$WORK/sig" 2>/dev/null \
        || die "release manifest signature missing from archive"
    openssl pkey -pubin -in "$PUBKEY" -noout -text 2>/dev/null | grep -q 'ED25519' \
        || die "trusted public key is not Ed25519"
    openssl pkeyutl -verify -pubin -inkey "$PUBKEY" -rawin -in "$WORK/manifest" \
        -sigfile "$WORK/sig" >/dev/null 2>&1 || die "release manifest signature INVALID - do not import"
    echo "signature OK"

    # The signed manifest has a fixed, line-oriented layout (airgap_bundle.py render_manifest).
    M=$WORK/manifest
    [ "$(sed -n 2p "$M")" = '  "product": "petrovault-qa",' ] || die "not a petrovault-qa manifest"
    version=$(sed -n 's/^  "version": "\([0-9A-Za-z][0-9A-Za-z._-]*\)",$/\1/p' "$M")
    [ -n "$version" ] || die "release manifest version is invalid"
    [ "$top" = "petrovault-airgap-$version" ] || die "archive top directory does not match the signed version"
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
    tar -xf "$ARCHIVE" --to-command='printf "%s  %s\n" "$(sha256sum | cut -d" " -f1)" "$TAR_FILENAME"' \
        > "$WORK/streamed" || die "archive could not be read"
    sed -n "s|^\([0-9a-f]\{64\}\)  $top/|\1  |p" "$WORK/streamed" \
        | grep -Ev '  release-manifest\.json(\.sig)?$' | sort -k2 > "$WORK/streamed.sorted"
    sort -k2 "$WORK/listed" | cmp -s - "$WORK/streamed.sorted" || die "hash mismatch (in archive)"
    printf '%s' "$top" > "$WORK/top"
    echo "archive OK before extraction: $(wc -l < "$WORK/listed") files hash-verified"
}

if [ "$VERIFIER" = python ]; then
    python3 -I "$WORK/verify.py" pre "$ARCHIVE" "$PUBKEY" || die "pre-extraction verification failed"
else
    openssl_pre
fi
TOP=$(cat "$WORK/top")

# ------------------------------------------------- 3. extract into a clean directory
mkdir -p "$TARGET"
[ -z "$(ls -A "$TARGET")" ] || die "install directory is not empty: $TARGET"
EXTRACTED="$TARGET/$TOP"
tar -xf "$ARCHIVE" -C "$TARGET" --no-same-owner || die "extraction failed"
BUNDLE=$(cd "$EXTRACTED" && pwd)

# ------------------------- 4. post-extraction verification (before anything is used)
if [ "$VERIFIER" = python ]; then
    python3 -I "$WORK/verify.py" post "$BUNDLE" "$PUBKEY" "$WORK" || die "post-extraction verification failed"
else
    cmp -s "$WORK/manifest" "$BUNDLE/release-manifest.json" || die "extracted manifest differs from the verified one"
    openssl pkeyutl -verify -pubin -inkey "$PUBKEY" -rawin -in "$BUNDLE/release-manifest.json" \
        -sigfile "$BUNDLE/release-manifest.json.sig" >/dev/null 2>&1 \
        || die "release manifest signature INVALID - do not import"
    [ -z "$(find "$BUNDLE" ! -type f ! -type d)" ] || die "symlink or special file in extracted bundle"
    (cd "$BUNDLE" && find . -type f | sed 's|^\./||' | sort) > "$WORK/present"
    cmp -s "$WORK/expected" "$WORK/present" || die "extracted files differ from the signed manifest"
    (cd "$BUNDLE" && sha256sum --quiet --strict -c "$WORK/listed") >/dev/null 2>&1 || die "hash mismatch (on disk)"
    while IFS= read -r rel; do
        grep -Eq '"bomFormat"[[:space:]]*:[[:space:]]*"CycloneDX"' "$BUNDLE/$rel" \
            || die "SBOM is not CycloneDX JSON: $rel"
    done < "$WORK/sboms"
    grep -oE "\"[^\"]*@sha256:[0-9a-f]{64}\"" "$BUNDLE/images.lock.json" | tr -d '"' | sort -u > "$WORK/lock"
    sort -u "$WORK/images" | cmp -s - "$WORK/lock" || die "images.lock.json does not pin exactly the signed images"
    echo "bundle OK after extraction: $(wc -l < "$WORK/listed") files hash-verified"
fi
EXTRACTED=   # verified: keep it from here on

# ------------------------- 5. load images, confirm every pinned digest resolves
for image_tar in "$BUNDLE"/images/*.tar; do
    docker load -i "$image_tar" || die "docker load failed: $image_tar"
done
images=$(grep -oE "\"[^\"]*@sha256:[0-9a-f]{64}\"" "$BUNDLE/images.lock.json" | tr -d '"' | sort -u)
for image in $images; do
    docker image inspect "$image" >/dev/null 2>&1 || die "pinned digest not loaded: $image"
done
echo "all pinned images present"

# ----- .env with the pinned digests + local PKI/secrets (generated by the API image itself)
cp "$BUNDLE/.env.example" "$BUNDLE/.env"
grep -E '^[A-Z_]+=' "$BUNDLE/release.env" | while IFS= read -r line; do
    var=${line%%=*}
    if grep -qE "^#?$var=" "$BUNDLE/.env"; then
        sed -i "s|^#\{0,1\}$var=.*|$line|" "$BUNDLE/.env"
    else
        printf '%s\n' "$line" >> "$BUNDLE/.env"
    fi
done
if [ ! -f "$BUNDLE/secrets/db_api_dsn" ]; then
    api_image=$(sed -n 's/^ *"api": "\(.*\)",\{0,1\}$/\1/p' "$BUNDLE/images.lock.json")
    docker run --rm --network none --user "$(id -u):$(id -g)" -v "$BUNDLE:/work" -w /work \
        --entrypoint python "$api_image" scripts/init_secrets.py --out /work \
        || die "local PKI/secrets generation failed"
fi

# Every image Compose will run must resolve to repository@sha256:<64 hex>.
docker compose -f "$BUNDLE/docker-compose.prod.yml" --env-file "$BUNDLE/.env" config --images \
    > "$WORK/compose-images" || die "docker-compose.prod.yml does not resolve (image digest variables unset?)"
[ -s "$WORK/compose-images" ] || die "docker compose reported no images"
grep -Evx "$DIGEST_REF" "$WORK/compose-images" | grep -q . && die "a Compose image is not digest-pinned"
echo "compose images digest-pinned"

# ------------------------------------------------------ 6. start (no build, no pull)
if [ "$START" = yes ]; then
    docker compose -f "$BUNDLE/docker-compose.prod.yml" --env-file "$BUNDLE/.env" \
        up -d --no-build --pull never || die "docker compose up failed"
    echo "PetroVault-QA started from $BUNDLE"
else
    echo "prepared $BUNDLE (not started)"
fi
