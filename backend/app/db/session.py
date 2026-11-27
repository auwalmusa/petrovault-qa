"""Engine / session factory and the transaction-scoped tenant context (SPEC 1.1.7).

Every request or job transaction begins with
``SELECT set_config('app.current_tenant_id', :tenant_id, true)`` - transaction-local,
bound parameter, never interpolated - so pooled connections can never leak tenant
context. Queries additionally filter on ``tenant_id`` explicitly (defense in depth,
and the only isolation on the SQLite test backend, which has no RLS).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any, Final

from sqlalchemy import Engine, create_engine, event, func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.db.base import SCHEMA

PARTITION_PATTERN: Final = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$")
SessionFactory = sessionmaker[Session]


def _sqlite_connect(dbapi_connection: Any, _record: Any) -> None:
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


def create_db_engine(url: str, **kwargs: Any) -> Engine:
    """Create an engine; SQLite (tests) drops the ``petrovault`` schema and enforces FKs.

    A bare ``sqlite://`` URL is an in-memory database shared by every thread through a
    single static connection (the FastAPI test client runs handlers on a thread pool).
    """
    parsed = make_url(url)
    if parsed.get_backend_name() == "sqlite":
        options: dict[str, Any] = {"connect_args": {"check_same_thread": False}}
        if not parsed.database or parsed.database == ":memory:":
            options["poolclass"] = StaticPool
        engine = create_engine(url, **options, **kwargs)
        event.listen(engine, "connect", _sqlite_connect)
        return engine.execution_options(schema_translate_map={SCHEMA: None})
    if parsed.get_backend_name() == "postgresql" and parsed.drivername == "postgresql":
        parsed = parsed.set(drivername="postgresql+psycopg")
    return create_engine(parsed, pool_pre_ping=True, **kwargs)


def create_session_factory(engine: Engine) -> SessionFactory:
    return sessionmaker(bind=engine, expire_on_commit=False, autoflush=False)


def require_partition(tenant_id: str) -> str:
    if not PARTITION_PATTERN.fullmatch(tenant_id):
        raise ValueError("invalid partition id")
    return tenant_id


def set_tenant_context(session: Session, tenant_id: str) -> None:
    """Bind the RLS tenant for the current transaction (no-op on SQLite)."""
    require_partition(tenant_id)
    if session.get_bind().dialect.name == "postgresql":
        session.execute(select(func.set_config("app.current_tenant_id", tenant_id, True)))


@contextmanager
def tenant_transaction(
    factory: SessionFactory, tenant_id: str, *, repeatable_read: bool = False,
    before_commit: Callable[[], None] | None = None,
) -> Iterator[Session]:
    """One transaction under ``tenant_id``: committed on success, rolled back on error.

    ``repeatable_read`` (PostgreSQL) pins the whole transaction to one snapshot. The
    isolation level is set on the connection the *already begun* session transaction
    procures (``session.begin()`` is lazy), so there is exactly one ``BEGIN`` - calling
    ``session.connection()`` before ``session.begin()`` autobegins a transaction and
    the explicit begin then raises ``InvalidRequestError``.

    ``before_commit`` runs after the final flush succeeded and immediately before
    ``COMMIT`` is sent. Anything raised before it is a confirmed rollback; a failure
    after it (e.g. the connection dropping during ``COMMIT``) is *ambiguous* - the
    commit may have been durable - which the storage broker uses to decide whether
    tracked object versions may be deleted.
    """
    with factory() as session:
        transaction = session.begin()
        try:
            if repeatable_read and session.get_bind().dialect.name == "postgresql":
                session.connection(execution_options={"isolation_level": "REPEATABLE READ"})
            set_tenant_context(session, tenant_id)
            yield session
            session.flush()
        except BaseException:
            transaction.rollback()
            raise
        if before_commit is not None:
            before_commit()
        transaction.commit()


def ping(factory: SessionFactory) -> None:
    """Readiness probe: ``SELECT 1`` (raises on failure)."""
    with factory() as session:
        session.execute(text("SELECT 1"))
