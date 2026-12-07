"""One-shot migration job: ``python -m backend.app.db.migrate --to head`` (SPEC 6.1.3).

Runs Alembic programmatically (no ``alembic.ini``), optionally applies the SPEC 1.1.7
least-privilege grants (PostgreSQL) and bootstraps ledger partitions (the only code path
that inserts ``audit_ledger_heads`` rows).
"""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Final

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import Connection, Engine, text

from backend.app.db.base import SCHEMA
from backend.app.db.ledger_store import bootstrap_partition
from backend.app.db.models import APPEND_ONLY_TABLES, TENANT_TABLES
from backend.app.db.session import (
    create_db_engine,
    create_session_factory,
    require_partition,
    tenant_transaction,
)

MIGRATIONS_DIR: Final = Path(__file__).resolve().parent / "migrations"


def alembic_config(connection: Connection) -> Config:
    config = Config()
    config.set_main_option("script_location", str(MIGRATIONS_DIR))
    config.attributes["connection"] = connection
    return config


def upgrade(engine: Engine, revision: str = "head") -> None:
    with engine.begin() as connection:
        command.upgrade(alembic_config(connection), revision)


def downgrade(engine: Engine, revision: str) -> None:
    with engine.begin() as connection:
        command.downgrade(alembic_config(connection), revision)


def current_revision(engine: Engine) -> str | None:
    with engine.connect() as connection:
        opts = {"version_table_schema": SCHEMA} if connection.dialect.name == "postgresql" else {}
        return MigrationContext.configure(connection, opts=opts).get_current_revision()


def head_revision() -> str | None:
    with create_db_engine("sqlite://").connect() as connection:
        return ScriptDirectory.from_config(alembic_config(connection)).get_current_head()


def is_at_head(engine: Engine) -> bool:
    """Readiness: the database schema is at the latest revision."""
    return current_revision(engine) == head_revision()


class RollbackRefused(RuntimeError):
    """The schema cannot be safely brought down to the requested revision."""


_REVISION_ID: Final = re.compile(r"^[0-9A-Za-z_]{1,64}$")


def downgrade_to_target(engine: Engine, target: str) -> str:
    """Bring the schema DOWN to ``target`` (Helm ``pre-rollback`` hook, SPEC 6.5).

    ``target`` is the Alembic head of the image being rolled back to. This image must
    contain the database's current revision (its downgrade scripts). Returns
    ``"at-target"`` (nothing to do), ``"behind"`` (the database is older than the target:
    nothing is changed, and :func:`main` exits non-zero so the rollback aborts) or
    ``"downgraded"``. Raises :class:`RollbackRefused` when either revision is unknown to
    this image, so an unsafe rollback fails closed before Helm changes anything.
    """
    with engine.connect() as connection:
        script = ScriptDirectory.from_config(alembic_config(connection))
    known = {rev.revision for rev in script.walk_revisions()}
    if target != "base" and target not in known:
        raise RollbackRefused("target revision is unknown to this image")
    current = current_revision(engine)
    if current == target or (current is None and target == "base"):
        return "at-target"
    if current is None:
        return "behind"
    if current not in known:
        raise RollbackRefused("database revision is unknown to this image; run the "
                              "rollback hook with an image that contains it")
    lineage = {rev.revision for rev in script.iterate_revisions(current, "base")}
    if target != "base" and target not in lineage:
        return "behind"
    downgrade(engine, target)
    return "downgraded"


def read_target_head(path: Path) -> str:
    """Target revision written by the hook's ``target-head`` initContainer (never base)."""
    target = path.read_text(encoding="ascii").strip()
    if not _REVISION_ID.match(target) or target == "base":
        raise RollbackRefused("target head file does not name an Alembic revision")
    return target


def bootstrap_partitions(engine: Engine, tenant_ids: Sequence[str]) -> list[str]:
    """Create ledger heads for ``tenant_ids``; returns the ids that were newly created."""
    factory = create_session_factory(engine)
    created = []
    for tenant_id in tenant_ids:
        with tenant_transaction(factory, require_partition(tenant_id)) as session:
            if bootstrap_partition(session, tenant_id):
                created.append(tenant_id)
    return created


_ROLE_GRANTS: Final = {
    "petrovault_api": ("SELECT, INSERT, UPDATE", "SELECT, INSERT"),
    "petrovault_worker": ("SELECT, INSERT, UPDATE", "SELECT, INSERT"),
}
# Frozen experiment inputs (SPEC 1.1.3): written once at acceptance, never updated.
IMMUTABLE_TABLES: Final = ("experiment_input_manifests", "experiment_input_curves")
RESOLVER_ROLE: Final = "petrovault_resolver"
WORKER_ROLE: Final = "petrovault_worker"
# SECURITY DEFINER functions created by revision 0001 (static signatures).
DEFINER_FUNCTIONS: Final = (
    "resolve_job_tenant(text, uuid)",
    "find_stalled_jobs(text, timestamptz, timestamptz, integer)",
)
# The only columns the definer functions read (routing tuple + scan predicates).
_RESOLVER_COLUMNS: Final = "id, tenant_id, status, attempt, lease_token, lease_expires_at, " \
                           "created_at"
# Static literal (no interpolation): idempotent creation of the definer role.
_CREATE_RESOLVER_ROLE: Final = (
    "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = "
    "'petrovault_resolver') THEN CREATE ROLE petrovault_resolver NOLOGIN BYPASSRLS; "
    "END IF; END $$"
)


def table_privileges(role: str, table: str) -> str:
    """Privileges ``role`` receives on ``table`` (pure; unit-tested on every backend)."""
    mutable, ledger = _ROLE_GRANTS[role]
    if table in APPEND_ONLY_TABLES:
        return ledger
    if table in IMMUTABLE_TABLES:
        return "SELECT, INSERT" if role == "petrovault_api" else "SELECT"
    if table == "audit_ledger_heads":
        return "SELECT, UPDATE"
    if table == "idempotency_keys" and role == WORKER_ROLE:
        return "SELECT"
    return mutable


def grant_statements() -> list[str]:
    """Static SPEC 1.1.7 grant DDL (identifiers are module constants, never input)."""
    statements: list[str] = []
    for role in _ROLE_GRANTS:
        statements.append(f"GRANT USAGE ON SCHEMA {SCHEMA} TO {role}")
        for table in TENANT_TABLES:
            statements.append(
                f"GRANT {table_privileges(role, table)} ON {SCHEMA}.{table} TO {role}")
        for table in (*APPEND_ONLY_TABLES, *IMMUTABLE_TABLES):
            statements.append(f"REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER "
                              f"ON {SCHEMA}.{table} FROM {role}")
    # Dedicated definer role: cannot log in, bypasses RLS, reads only routing columns.
    statements += [
        _CREATE_RESOLVER_ROLE,
        f"ALTER ROLE {RESOLVER_ROLE} NOLOGIN BYPASSRLS",
        f"GRANT USAGE ON SCHEMA {SCHEMA} TO {RESOLVER_ROLE}",
    ]
    for table in ("experiments", "ingest_jobs"):
        statements.append(f"GRANT SELECT ({_RESOLVER_COLUMNS}) ON {SCHEMA}.{table} "
                          f"TO {RESOLVER_ROLE}")
    for signature in DEFINER_FUNCTIONS:
        qualified = f"{SCHEMA}.{signature}"
        statements += [
            f"ALTER FUNCTION {qualified} OWNER TO {RESOLVER_ROLE}",
            f"REVOKE ALL ON FUNCTION {qualified} FROM PUBLIC",
            f"REVOKE ALL ON FUNCTION {qualified} FROM petrovault_api",
            f"GRANT EXECUTE ON FUNCTION {qualified} TO {WORKER_ROLE}",
        ]
    # /readyz (API) and the Helm start-up gate (api + worker pods, bootstrap_gate) check
    # the schema head under the runtime identities: this one read each.
    for role in _ROLE_GRANTS:
        statements.append(f"GRANT SELECT ON {SCHEMA}.alembic_version TO {role}")
    statements.append("GRANT CONNECT ON DATABASE petrovault TO petrovault_readiness")
    return statements


def apply_grants(engine: Engine) -> None:  # pragma: no cover - PostgreSQL only
    """SPEC 1.1.7 least-privilege grants (login roles are created by the bootstrap job)."""
    if engine.dialect.name != "postgresql":
        raise RuntimeError("grants apply to PostgreSQL only")
    with engine.begin() as connection:
        for statement in grant_statements():
            connection.execute(text(statement))


def main(argv: Sequence[str] | None = None) -> int:
    from backend.app.config import Settings

    parser = argparse.ArgumentParser(prog="backend.app.db.migrate")
    parser.add_argument("--to", default="head", help="target revision (default: head)")
    parser.add_argument("--bootstrap-tenant", action="append", default=[],
                        help="create the ledger head row for a partition (repeatable)")
    parser.add_argument("--grants", action="store_true", help="apply PostgreSQL grants")
    parser.add_argument("--downgrade-to-head-of", type=Path, metavar="FILE",
                        help="pre-rollback: downgrade to the revision named in FILE (the "
                             "rollback target image's Alembic head); never upgrades")
    args = parser.parse_args(argv)
    engine = create_db_engine(Settings.from_env().database_url)
    if args.downgrade_to_head_of is not None:
        try:
            target = read_target_head(args.downgrade_to_head_of)
            outcome = downgrade_to_target(engine, target)
        except (OSError, UnicodeDecodeError, RollbackRefused) as exc:
            message = str(exc) if isinstance(exc, RollbackRefused) else "target head unreadable"
            print(f"rollback hook: REFUSED - {message}", file=sys.stderr)
            return 2
        if outcome == "behind":
            # Never upgrades, and the rolled-back pods could never pass the start-up gate:
            # fail the hook so Helm aborts the rollback before any workload changes.
            print(f"rollback hook: REFUSED - database is behind the target revision "
                  f"(target {target}); nothing was changed", file=sys.stderr)
            return 2
        print(f"rollback hook: {outcome} (target {target})")
        return 0
    upgrade(engine, args.to)
    if args.grants:  # pragma: no cover - PostgreSQL only
        apply_grants(engine)
    bootstrap_partitions(engine, args.bootstrap_tenant)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
