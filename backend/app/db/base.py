"""Declarative base and portable column types (docs/SPEC.md Section 1.1).

Production runs on PostgreSQL 16 (schema ``petrovault``, ``UUID``, ``JSONB``,
``VARCHAR[]``, ``TIMESTAMPTZ``). The hermetic test suite runs the same models on SQLite:
the schema is removed with ``schema_translate_map`` and the PostgreSQL-only types fall
back to portable variants (JSON text, ISO timestamps re-tagged as UTC).
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Final

from sqlalchemy import JSON, DateTime, Dialect, MetaData, String
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import DeclarativeBase
from sqlalchemy.types import TypeDecorator, TypeEngine

SCHEMA: Final = "petrovault"


class Base(DeclarativeBase):
    metadata = MetaData(schema=SCHEMA)


JSONDocument: TypeEngine[Any] = JSON().with_variant(JSONB(), "postgresql")


class StringArray(TypeDecorator[list[str]]):
    """``VARCHAR[]`` on PostgreSQL, a JSON list elsewhere."""

    impl = JSON
    cache_ok = True

    def load_dialect_impl(self, dialect: Dialect) -> TypeEngine[Any]:
        if dialect.name == "postgresql":
            return dialect.type_descriptor(ARRAY(String()))
        return dialect.type_descriptor(JSON())

    def process_bind_param(self, value: list[str] | None, dialect: Dialect) -> Any:
        return None if value is None else [str(v) for v in value]

    def process_result_value(self, value: Any, dialect: Dialect) -> list[str] | None:
        return None if value is None else [str(v) for v in value]


class UTCDateTime(TypeDecorator[datetime]):
    """``TIMESTAMPTZ``; values are always timezone-aware UTC on the way in and out.

    SQLite has no timezone support, so naive values read back are re-tagged as UTC
    (they were written as UTC). Microsecond precision is preserved on both backends,
    which the audit ledger relies on (``created_at`` is hashed exactly as stored).
    """

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Dialect) -> Any:
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("timestamps must be timezone-aware")
        utc = value.astimezone(UTC)
        return utc if dialect.name == "postgresql" else utc.replace(tzinfo=None)

    def process_result_value(self, value: Any, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        if not isinstance(value, datetime):  # pragma: no cover - driver contract
            raise TypeError("expected a datetime")
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def utcnow() -> datetime:
    """Application-supplied UTC timestamp truncated to microseconds."""
    return datetime.now(UTC)
