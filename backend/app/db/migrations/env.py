"""Alembic environment (programmatic; see ``backend.app.db.migrate``).

The caller passes an open connection through ``config.attributes["connection"]``;
offline (SQL script) mode is not supported - migrations always run against a live
database inside the one-shot ``migrate`` job.
"""

from __future__ import annotations

from alembic import context
from sqlalchemy import text

from backend.app.db.base import SCHEMA, Base

config = context.config
connection = config.attributes.get("connection")
if connection is None:  # pragma: no cover - guarded by backend.app.db.migrate
    raise RuntimeError("run migrations through backend.app.db.migrate")

is_pg = connection.dialect.name == "postgresql"
if is_pg:
    # Critical: on a fresh database the ``petrovault`` schema must exist before Alembic
    # creates ``petrovault.alembic_version`` (which happens before any revision runs).
    # Static DDL - the schema name is a module constant, never caller input.
    connection.execute(text(f"CREATE SCHEMA IF NOT EXISTS {SCHEMA}"))
context.configure(
    connection=connection,
    target_metadata=Base.metadata,
    version_table_schema=SCHEMA if is_pg else None,
    include_schemas=is_pg,
    render_as_batch=not is_pg,
)
with context.begin_transaction():
    context.run_migrations()
