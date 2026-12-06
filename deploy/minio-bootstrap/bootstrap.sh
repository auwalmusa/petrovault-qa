#!/bin/sh
# PetroVault-QA MinIO bootstrap (one-shot, idempotent). docs/SPEC.md 1.2.1 / 1.2.4 / 6.0.
#
# Environment (secrets are *_FILE paths; values never appear in argv or logs):
#   MINIO_ENDPOINT                    https://minio:9000
#   MINIO_CA_FILE                     local-PKI CA certificate
#   MINIO_ROOT_USER_FILE / MINIO_ROOT_PASSWORD_FILE
#   MINIO_<ID>_ACCESS_KEY_FILE / MINIO_<ID>_SECRET_KEY_FILE for ID in API WORKER VERIFIER
#   PV_ANCHOR_RETENTION               default COMPLIANCE retention (default 36500d)
#   PV_EXPORT_EXPIRY_DAYS             petrovault-exports expiry (default 30)
set -eu
umask 077

POLICY_DIR=/opt/petrovault/policies
ALIAS=pv
export MC_CONFIG_DIR="${MC_CONFIG_DIR:-/tmp/.mc}"

log() { printf '[minio-bootstrap] %s\n' "$*"; }
fail() { printf '[minio-bootstrap] ERROR: %s\n' "$*" >&2; exit 1; }

secret() {  # secret <ENV_NAME_OF_FILE_PATH>
    eval "path=\${$1:-}"
    [ -n "$path" ] || fail "$1 is not set"
    [ -r "$path" ] || fail "$1 is not readable"
    tr -d '\r\n' < "$path"
}

: "${MINIO_ENDPOINT:?MINIO_ENDPOINT is required}"
case "$MINIO_ENDPOINT" in
    https://*) ;;
    *) [ "${PETROVAULT_PROFILE:-production}" = "local-dev" ] \
           || fail "MINIO_ENDPOINT must be https:// outside PETROVAULT_PROFILE=local-dev" ;;
esac

mkdir -p "$MC_CONFIG_DIR/certs/CAs"
if [ -n "${MINIO_CA_FILE:-}" ]; then
    cp "$MINIO_CA_FILE" "$MC_CONFIG_DIR/certs/CAs/petrovault-ca.crt"
fi

log "connecting to $MINIO_ENDPOINT"
printf '%s\n%s\n' "$(secret MINIO_ROOT_USER_FILE)" "$(secret MINIO_ROOT_PASSWORD_FILE)" \
    | mc alias set "$ALIAS" "$MINIO_ENDPOINT" >/dev/null

tries=0
until mc ready "$ALIAS" >/dev/null 2>&1; do
    tries=$((tries + 1))
    [ "$tries" -lt 60 ] || fail "MinIO not ready after 120s"
    sleep 2
done

# --- buckets (SPEC 1.2.1) -----------------------------------------------------------
for bucket in petrovault-raw petrovault-curves petrovault-models petrovault-shap \
              petrovault-certs petrovault-exports; do
    mc mb --ignore-existing --with-versioning "$ALIAS/$bucket" >/dev/null
    mc version enable "$ALIAS/$bucket" >/dev/null
    mc anonymous set none "$ALIAS/$bucket" >/dev/null
    log "bucket $bucket: versioned, private"
done

# WORM ledger anchors: Object Lock can only be enabled at creation time.
ANCHORS=petrovault-ledger-anchors
if mc stat "$ALIAS/$ANCHORS" >/dev/null 2>&1; then
    # case, not grep: the minimal base image ships no text-processing tools.
    case "$(mc retention info --default "$ALIAS/$ANCHORS" 2>/dev/null || true)" in
        *COMPLIANCE*) ;;
        *) fail "$ANCHORS exists without COMPLIANCE Object Lock; refusing to continue" ;;
    esac
else
    mc mb --with-lock "$ALIAS/$ANCHORS" >/dev/null
fi
mc retention set --default COMPLIANCE "${PV_ANCHOR_RETENTION:-36500d}" "$ALIAS/$ANCHORS" >/dev/null
mc anonymous set none "$ALIAS/$ANCHORS" >/dev/null
log "bucket $ANCHORS: Object Lock COMPLIANCE ${PV_ANCHOR_RETENTION:-36500d}"

# Exports auto-expire (current and noncurrent versions).
expiry="${PV_EXPORT_EXPIRY_DAYS:-30}"
case "$expiry" in ''|*[!0-9]*) fail "PV_EXPORT_EXPIRY_DAYS must be an integer" ;; esac
# printf, not sed: the minimal base image ships no text-processing tools.
printf '{"Rules":[{"ID":"petrovault-exports-expiry","Status":"Enabled","Filter":{"Prefix":""},"Expiration":{"Days":%s},"NoncurrentVersionExpiration":{"NoncurrentDays":%s}}]}\n' \
    "$expiry" "$expiry" > /tmp/exports-lifecycle.json
mc ilm import "$ALIAS/petrovault-exports" < /tmp/exports-lifecycle.json >/dev/null
log "bucket petrovault-exports: ${expiry}-day expiry"

# --- least-privilege identities (SPEC 1.2.4) -----------------------------------------
provision() {  # provision <ENV_PREFIX> <policy-name>
    access=$(secret "MINIO_$1_ACCESS_KEY_FILE")
    [ -n "$access" ] || fail "empty access key for $2"
    mc admin policy create "$ALIAS" "$2" "$POLICY_DIR/$2.json" >/dev/null
    secret "MINIO_$1_SECRET_KEY_FILE" | mc admin user add "$ALIAS" "$access" >/dev/null
    if ! mc admin policy attach "$ALIAS" "$2" --user "$access" >/dev/null 2>&1; then
        case "$(mc admin user info "$ALIAS" "$access" --json 2>/dev/null || true)" in
            *"\"$2\""*) ;;  # already attached
            *) fail "could not attach policy $2" ;;
        esac
    fi
    log "identity $access -> policy $2"
}
provision API pv-api
provision WORKER pv-worker
provision VERIFIER pv-ledger-verifier

rm -rf "$MC_CONFIG_DIR" /tmp/exports-lifecycle.json
log "bootstrap complete"
