"""SQLAlchemy 2.0 typed models for the SPEC 1.1 PostgreSQL schema.

Every tenant table carries ``tenant_id VARCHAR(64) NOT NULL CHECK (tenant_id <> '')``
and is protected by row-level security (applied by the Alembic migration on
PostgreSQL). Cross-table references are tenant-inclusive composite foreign keys, so a
row can never reference a row of another partition.

Additive (non-SPEC) storage, flagged for SPEC confirmation:

* ``ingest_jobs.request_json`` / ``ingest_jobs.error_json`` - the sanitized ingest form
  fields (incl. the sanitized client filename the SPEC mentions) and the sanitized
  failure envelope returned by ``GET /ingest/jobs/{job_id}``;
* ``experiments.error_code`` - the SPEC 3.3 code behind ``error_message``;
* ``experiment_artifacts`` - one row per stored object of an experiment attempt
  (bucket, key, version id, SHA-256), the manifest the storage broker resolves reads
  from (SPEC 1.2.4: clients never supply keys or version ids).
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    ForeignKeyConstraint,
    Identity,
    Index,
    Integer,
    Numeric,
    PrimaryKeyConstraint,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.db.base import Base, JSONDocument, StringArray, UTCDateTime, utcnow

_TENANT_CHECK = "tenant_id <> ''"


def _tenant_check(table: str) -> CheckConstraint:
    return CheckConstraint(_TENANT_CHECK, name=f"ck_{table}_tenant_id")


def _uuid_pk() -> Mapped[uuid.UUID]:
    return mapped_column(Uuid(), primary_key=True, default=uuid.uuid4)


def _tenant() -> Mapped[str]:
    return mapped_column(String(64), nullable=False)


def _created_at() -> Mapped[datetime]:
    return mapped_column(UTCDateTime(), nullable=False, default=utcnow)


# --------------------------------------------------------------------- 1.1.1 wells


class Well(Base):
    __tablename__ = "wells"
    __table_args__ = (
        UniqueConstraint("tenant_id", "well_id", name="uq_wells_tenant_well_id"),
        UniqueConstraint("tenant_id", "id", name="uq_wells_tenant_id_pk"),
        UniqueConstraint("tenant_id", "physical_well_key", "well_id",
                         name="uq_wells_tenant_physical_key"),
        Index("idx_wells_tenant_id", "tenant_id"),
        CheckConstraint("latitude >= -90 AND latitude <= 90", name="ck_wells_latitude"),
        CheckConstraint("longitude >= -180 AND longitude <= 180", name="ck_wells_longitude"),
        CheckConstraint("total_depth_m > 0", name="ck_wells_total_depth_m"),
        _tenant_check("wells"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    well_id: Mapped[str] = mapped_column(String(64), nullable=False)
    tenant_id: Mapped[str] = _tenant()
    physical_well_key: Mapped[str] = mapped_column(String(64), nullable=False)
    well_name: Mapped[str] = mapped_column(String(255), nullable=False)
    field_name: Mapped[str | None] = mapped_column(String(255))
    operator: Mapped[str | None] = mapped_column(String(255))
    spud_date: Mapped[date | None] = mapped_column(Date)
    latitude: Mapped[float | None] = mapped_column(Numeric(10, 7, asdecimal=False))
    longitude: Mapped[float | None] = mapped_column(Numeric(11, 7, asdecimal=False))
    kb_elevation_m: Mapped[float | None] = mapped_column(Numeric(10, 2, asdecimal=False))
    total_depth_m: Mapped[float | None] = mapped_column(Numeric(10, 2, asdecimal=False))
    osdu_well_id: Mapped[str | None] = mapped_column(String(255))
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSONDocument, nullable=False,
                                                          default=dict)
    created_at: Mapped[datetime] = _created_at()
    updated_at: Mapped[datetime] = _created_at()


# --------------------------------------------------------------------- 1.1.2 well_curves


class WellCurves(Base):
    __tablename__ = "well_curves"
    __table_args__ = (
        UniqueConstraint("tenant_id", "well_fk", "curve_version", name="uq_well_curves_version"),
        UniqueConstraint("tenant_id", "id", name="uq_well_curves_tenant_id_pk"),
        ForeignKeyConstraint(["tenant_id", "well_fk"],
                             ["petrovault.wells.tenant_id", "petrovault.wells.id"],
                             name="fk_well_curves_well", ondelete="RESTRICT"),
        Index("idx_well_curves_well_fk", "well_fk"),
        Index("idx_well_curves_tenant_id", "tenant_id"),
        Index("idx_well_curves_has_toc", "tenant_id", "has_measured_toc",
              postgresql_where=text("has_measured_toc = TRUE")),
        CheckConstraint("row_count > 0", name="ck_well_curves_row_count"),
        CheckConstraint("depth_max_m > depth_min_m", name="ck_well_curves_depth_range"),
        _tenant_check("well_curves"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    well_fk: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    tenant_id: Mapped[str] = _tenant()
    curve_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    minio_bucket: Mapped[str] = mapped_column(String(255), nullable=False)
    minio_key: Mapped[str] = mapped_column(String(1024), nullable=False)
    minio_version_id: Mapped[str] = mapped_column(String(255), nullable=False)
    raw_las_key: Mapped[str | None] = mapped_column(String(1024))
    raw_version_id: Mapped[str | None] = mapped_column(String(255))
    raw_sha256: Mapped[str | None] = mapped_column(String(64))
    curve_provenance_json: Mapped[dict[str, Any]] = mapped_column(
        JSONDocument, nullable=False, default=dict
    )
    row_count: Mapped[int] = mapped_column(Integer, nullable=False)
    depth_min_m: Mapped[float] = mapped_column(Numeric(10, 2, asdecimal=False),
                                               nullable=False)
    depth_max_m: Mapped[float] = mapped_column(Numeric(10, 2, asdecimal=False),
                                               nullable=False)
    depth_step_m: Mapped[float | None] = mapped_column(Numeric(8, 4, asdecimal=False))
    available_mnemonics: Mapped[list[str]] = mapped_column(StringArray(), nullable=False)
    has_measured_toc: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    osdu_welllog_id: Mapped[str | None] = mapped_column(String(255))
    created_at: Mapped[datetime] = _created_at()


# --------------------------------------------------------------------- 1.1.3a manifests


class ExperimentInputManifest(Base):
    __tablename__ = "experiment_input_manifests"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_eim_tenant_id_pk"),
        _tenant_check("experiment_input_manifests"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[str] = _tenant()
    curve_inputs_json: Mapped[list[dict[str, Any]]] = mapped_column(JSONDocument,
                                                                    nullable=False)
    feature_schema_json: Mapped[dict[str, Any]] = mapped_column(JSONDocument, nullable=False)
    split_definition_json: Mapped[dict[str, Any]] = mapped_column(JSONDocument,
                                                                  nullable=False)
    manifest_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = _created_at()


class ExperimentInputCurve(Base):
    __tablename__ = "experiment_input_curves"
    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "manifest_fk", "well_curves_fk",
                             name="pk_experiment_input_curves"),
        ForeignKeyConstraint(["tenant_id", "manifest_fk"],
                             ["petrovault.experiment_input_manifests.tenant_id",
                              "petrovault.experiment_input_manifests.id"],
                             name="fk_eic_manifest", ondelete="RESTRICT"),
        ForeignKeyConstraint(["tenant_id", "well_curves_fk"],
                             ["petrovault.well_curves.tenant_id",
                              "petrovault.well_curves.id"],
                             name="fk_eic_well_curves", ondelete="RESTRICT"),
        _tenant_check("experiment_input_curves"),
    )

    tenant_id: Mapped[str] = _tenant()
    manifest_fk: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    well_curves_fk: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)


# --------------------------------------------------------------------- 1.1.3 experiments

EXPERIMENT_STATUSES = ("pending", "running", "completed", "failed", "cancelled")
TERMINAL_EXPERIMENT_STATUSES = frozenset({"completed", "failed", "cancelled"})


class Experiment(Base):
    __tablename__ = "experiments"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_experiments_tenant_id_pk"),
        ForeignKeyConstraint(["tenant_id", "input_manifest_fk"],
                             ["petrovault.experiment_input_manifests.tenant_id",
                              "petrovault.experiment_input_manifests.id"],
                             name="fk_experiments_manifest", ondelete="RESTRICT"),
        Index("idx_experiments_tenant_id", "tenant_id"),
        Index("idx_experiments_status", "tenant_id", "status"),
        Index("idx_experiments_protocol", "tenant_id", "protocol"),
        Index("idx_experiments_lease_scan", "status", "lease_expires_at",
              postgresql_where=text("status = 'running'")),
        CheckConstraint("protocol IN ('A', 'B')", name="ck_experiments_protocol"),
        CheckConstraint(
            "model_type IN ('RandomForest', 'GradientBoosting', 'LightGBM', 'XGBoost')",
            name="ck_experiments_model_type",
        ),
        CheckConstraint(
            "status IN ('pending', 'running', 'completed', 'failed', 'cancelled')",
            name="ck_experiments_status",
        ),
        CheckConstraint("target_column = 'MEASURED_TOC'", name="ck_experiments_target"),
        CheckConstraint("conformal_alpha = 0.10", name="ck_experiments_alpha"),
        CheckConstraint("attempt >= 0", name="ck_experiments_attempt"),
        _tenant_check("experiments"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[str] = _tenant()
    experiment_name: Mapped[str] = mapped_column(String(255), nullable=False)
    protocol: Mapped[str] = mapped_column(String(1), nullable=False)
    model_type: Mapped[str] = mapped_column(String(32), nullable=False)
    random_seed: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    well_ids_included: Mapped[list[str]] = mapped_column(StringArray(), nullable=False)
    holdout_well_id: Mapped[str | None] = mapped_column(String(64))
    predictor_columns: Mapped[list[str]] = mapped_column(StringArray(), nullable=False)
    target_column: Mapped[str] = mapped_column(String(32), nullable=False,
                                               default="MEASURED_TOC")
    hyperparameters_json: Mapped[dict[str, Any]] = mapped_column(JSONDocument,
                                                                 nullable=False, default=dict)
    metrics_json: Mapped[dict[str, Any] | None] = mapped_column(JSONDocument)
    minio_model_key: Mapped[str | None] = mapped_column(String(1024))
    minio_shap_key: Mapped[str | None] = mapped_column(String(1024))
    conformal_alpha: Mapped[float] = mapped_column(Numeric(4, 2, asdecimal=False),
                                                   nullable=False, default=0.10)
    input_manifest_fk: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    lease_token: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    lease_owner: Mapped[str | None] = mapped_column(String(255))
    lease_expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    attempt: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error_code: Mapped[str | None] = mapped_column(String(64))
    error_message: Mapped[str | None] = mapped_column(Text)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    completed_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    created_at: Mapped[datetime] = _created_at()
    created_by: Mapped[str] = mapped_column(String(255), nullable=False)


class ExperimentArtifact(Base):
    """Additive: storage-broker manifest of every object an experiment attempt wrote."""

    __tablename__ = "experiment_artifacts"
    __table_args__ = (
        UniqueConstraint("tenant_id", "experiment_fk", "kind", name="uq_experiment_artifacts_kind"),
        ForeignKeyConstraint(["tenant_id", "experiment_fk"],
                             ["petrovault.experiments.tenant_id", "petrovault.experiments.id"],
                             name="fk_experiment_artifacts_experiment", ondelete="RESTRICT"),
        _tenant_check("experiment_artifacts"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[str] = _tenant()
    experiment_fk: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    lease_token: Mapped[int] = mapped_column(BigInteger, nullable=False)
    kind: Mapped[str] = mapped_column(String(64), nullable=False)
    bucket: Mapped[str] = mapped_column(String(255), nullable=False)
    key: Mapped[str] = mapped_column(String(1024), nullable=False)
    version_id: Mapped[str] = mapped_column(String(255), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    created_at: Mapped[datetime] = _created_at()


# --------------------------------------------------------------------- 1.1.3b ingest_jobs

INGEST_STATUSES = ("pending", "running", "succeeded", "failed")


class IngestJob(Base):
    __tablename__ = "ingest_jobs"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_ingest_jobs_tenant_id_pk"),
        ForeignKeyConstraint(["tenant_id", "well_fk"],
                             ["petrovault.wells.tenant_id", "petrovault.wells.id"],
                             name="fk_ingest_jobs_well", ondelete="RESTRICT"),
        ForeignKeyConstraint(["tenant_id", "well_curves_fk"],
                             ["petrovault.well_curves.tenant_id", "petrovault.well_curves.id"],
                             name="fk_ingest_jobs_well_curves", ondelete="RESTRICT"),
        Index("idx_ingest_jobs_lease_scan", "status", "lease_expires_at",
              postgresql_where=text("status = 'running'")),
        CheckConstraint("status IN ('pending', 'running', 'succeeded', 'failed')",
                        name="ck_ingest_jobs_status"),
        CheckConstraint("attempt >= 0", name="ck_ingest_jobs_attempt"),
        _tenant_check("ingest_jobs"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[str] = _tenant()
    well_fk: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    raw_minio_key: Mapped[str] = mapped_column(String(1024), nullable=False)
    raw_version_id: Mapped[str] = mapped_column(String(255), nullable=False)
    raw_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    request_json: Mapped[dict[str, Any]] = mapped_column(JSONDocument, nullable=False,
                                                         default=dict)
    validation_result_json: Mapped[dict[str, Any] | None] = mapped_column(JSONDocument)
    error_json: Mapped[dict[str, Any] | None] = mapped_column(JSONDocument)
    well_curves_fk: Mapped[uuid.UUID | None] = mapped_column(Uuid())
    lease_token: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    lease_owner: Mapped[str | None] = mapped_column(String(255))
    lease_expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    attempt: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_by: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = _created_at()
    completed_at: Mapped[datetime | None] = mapped_column(UTCDateTime())


# --------------------------------------------------------------------- 1.1.3c idempotency


class IdempotencyKey(Base):
    __tablename__ = "idempotency_keys"
    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "principal_sub", "operation", "idempotency_key",
                             name="pk_idempotency_keys"),
        _tenant_check("idempotency_keys"),
    )

    tenant_id: Mapped[str] = _tenant()
    principal_sub: Mapped[str] = mapped_column(String(255), nullable=False)
    operation: Mapped[str] = mapped_column(String(64), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(255), nullable=False)
    request_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    job_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    created_at: Mapped[datetime] = _created_at()


# --------------------------------------------------------------------- 1.1.4-1.1.6 ledger


class AuditLedgerRow(Base):
    __tablename__ = "audit_ledger"
    __table_args__ = (
        UniqueConstraint("tenant_id", "sequence", name="uq_audit_ledger_tenant_sequence"),
        UniqueConstraint("tenant_id", "prev_hash", name="uq_audit_ledger_tenant_prev_hash"),
        UniqueConstraint("tenant_id", "event_id", name="uq_audit_ledger_tenant_event"),
        Index("idx_audit_ledger_resource", "tenant_id", "resource_type", "resource_id"),
        Index("idx_audit_ledger_created_at", "tenant_id", text("created_at DESC")),
        CheckConstraint("sequence >= 1", name="ck_audit_ledger_sequence"),
        _tenant_check("audit_ledger"),
    )

    id: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer(), "sqlite"), Identity(always=True), primary_key=True
    )
    tenant_id: Mapped[str] = _tenant()
    sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    event_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(255), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    payload_json: Mapped[dict[str, Any]] = mapped_column(JSONDocument, nullable=False)
    payload_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    record_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)


class AuditLedgerHead(Base):
    __tablename__ = "audit_ledger_heads"
    __table_args__ = (
        CheckConstraint("last_sequence >= 0", name="ck_audit_ledger_heads_sequence"),
        _tenant_check("audit_ledger_heads"),
    )

    tenant_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    last_sequence: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    last_record_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="0" * 64)
    updated_at: Mapped[datetime] = _created_at()


class LedgerCheckpointRow(Base):
    __tablename__ = "ledger_checkpoints"
    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "sequence", name="pk_ledger_checkpoints"),
        ForeignKeyConstraint(["tenant_id", "sequence"],
                             ["petrovault.audit_ledger.tenant_id",
                              "petrovault.audit_ledger.sequence"],
                             name="fk_ledger_checkpoints_ledger", ondelete="RESTRICT"),
        _tenant_check("ledger_checkpoints"),
    )

    tenant_id: Mapped[str] = _tenant()
    sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    record_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    anchor_minio_key: Mapped[str] = mapped_column(String(1024), nullable=False)
    anchor_version_id: Mapped[str] = mapped_column(String(255), nullable=False)
    signing_key_id: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = _created_at()


TENANT_TABLES: tuple[str, ...] = (
    "wells", "well_curves", "experiments", "experiment_input_manifests",
    "experiment_input_curves", "experiment_artifacts", "ingest_jobs", "idempotency_keys",
    "audit_ledger", "audit_ledger_heads", "ledger_checkpoints",
)
APPEND_ONLY_TABLES: tuple[str, ...] = ("audit_ledger", "ledger_checkpoints")
