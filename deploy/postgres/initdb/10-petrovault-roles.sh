#!/bin/sh
# First-boot role provisioning (runs once, as the bootstrap superuser, from the stock
# postgres entrypoint). docs/SPEC.md 1.1.7 / 6.1.3.
#
#   petrovault_owner     LOGIN  - owns the database/schema; used only by the migrate job
#   petrovault_api       LOGIN  - API runtime (RLS-bound, grants applied by migrate --grants)
#   petrovault_worker    LOGIN  - Celery worker runtime (RLS-bound)
#   petrovault_readiness NOLOGIN - referenced by the SPEC 1.1.7 grant set
#   petrovault_resolver  NOLOGIN BYPASSRLS - owner of the SECURITY DEFINER routing functions
#
# Passwords are read inside psql (\set ... `cat file`) so they never appear in argv.
set -eu
for name in db_owner_password db_api_password db_worker_password; do
    [ -s "/run/secrets/$name" ] || { echo "missing secret /run/secrets/$name" >&2; exit 1; }
done

psql -v ON_ERROR_STOP=1 --no-psqlrc --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\set owner_pw `tr -d '\r\n' < /run/secrets/db_owner_password`
\set api_pw `tr -d '\r\n' < /run/secrets/db_api_password`
\set worker_pw `tr -d '\r\n' < /run/secrets/db_worker_password`
SET password_encryption = 'scram-sha-256';
CREATE ROLE petrovault_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'owner_pw';
CREATE ROLE petrovault_api LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'api_pw';
CREATE ROLE petrovault_worker LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'worker_pw';
CREATE ROLE petrovault_readiness NOLOGIN;
CREATE ROLE petrovault_resolver NOLOGIN BYPASSRLS;
ALTER DATABASE petrovault OWNER TO petrovault_owner;
REVOKE ALL ON DATABASE petrovault FROM PUBLIC;
GRANT CONNECT, TEMPORARY ON DATABASE petrovault TO petrovault_api, petrovault_worker;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO petrovault_owner;
SQL
echo "petrovault roles provisioned"
