#!/bin/sh
# PostgreSQL refuses a private key that is group/world readable, and bind-mounted /
# secret-volume files rarely carry the required 0600 owner-only mode. Copy the key to a
# tmpfs owned by the postgres UID with mode 0600, then hand over to the stock entrypoint.
set -eu
KEY_SRC="${PV_PG_TLS_KEY_SOURCE:-/run/pki/postgres.key}"
KEY_DST="/var/run/postgresql/tls/server.key"
[ -r "$KEY_SRC" ] || { echo "TLS key $KEY_SRC not readable" >&2; exit 1; }
umask 077
mkdir -p "$(dirname "$KEY_DST")"
cp "$KEY_SRC" "$KEY_DST"
chmod 0600 "$KEY_DST"
exec docker-entrypoint.sh "$@"
