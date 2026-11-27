"""Initial PetroVault-QA schema (docs/SPEC.md Section 1.1).

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-11-27

Frozen DDL (explicit operations, never ``metadata.create_all``). On PostgreSQL it
additionally creates the ``petrovault`` schema, enables + forces row-level security
with the ``tenant_isolation`` policy on every tenant table, and installs the
append-only triggers on ``audit_ledger`` / ``ledger_checkpoints`` (SPEC 1.1.4,
1.1.7). Database roles and grants are provisioned by the bootstrap job
(``backend.app.db.migrate --grants``), not by this revision.
"""

from __future__ import annotations

from typing import Any

import sqlalchemy as sa
from alembic import op

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None

_SCHEMA = "petrovault"

TENANT_TABLES = (
    "wells", "well_curves", "experiments", "experiment_input_manifests",
    "experiment_input_curves", "experiment_artifacts", "ingest_jobs", "idempotency_keys",
    "audit_ledger", "audit_ledger_heads", "ledger_checkpoints",
)
APPEND_ONLY_TABLES = ("audit_ledger", "ledger_checkpoints")

# Static DDL (no interpolation). Both functions are SECURITY DEFINER so a worker that
# holds only an opaque job id can route it before any tenant context exists. Under
# FORCE ROW LEVEL SECURITY a definer that is subject to RLS would see no rows, so
# ``backend.app.db.migrate --grants`` transfers ownership to the dedicated NOLOGIN
# BYPASSRLS role ``petrovault_resolver`` (column-scoped SELECT only) and grants
# EXECUTE to ``petrovault_worker`` alone. EXECUTE is revoked from PUBLIC here, so the
# functions are never callable by an arbitrary role even before grants are applied.
_RESOLVE_JOB_TENANT = """
CREATE OR REPLACE FUNCTION petrovault.resolve_job_tenant(kind text, job uuid)
RETURNS varchar LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = petrovault, pg_temp AS $$
    SELECT tenant_id FROM petrovault.experiments
     WHERE kind = 'experiment' AND id = job
    UNION ALL
    SELECT tenant_id FROM petrovault.ingest_jobs
     WHERE kind = 'ingest_job' AND id = job
$$
"""
# Recovery scan (SPEC 3.5): returns only the routing tuple of stalled jobs - expired
# ``running`` leases and ``pending`` jobs older than ``pending_cutoff`` whose recovery
# dispatch marker (``lease_expires_at`` on a pending row) has lapsed - oldest first,
# bounded by ``max_rows``. No payload, manifest or tenant data is exposed.
_FIND_STALLED_JOBS = """
CREATE OR REPLACE FUNCTION petrovault.find_stalled_jobs(
    kind text, now_ts timestamptz, pending_cutoff timestamptz, max_rows integer)
RETURNS TABLE (tenant_id varchar, job_id uuid, status varchar, attempt integer,
               lease_token bigint)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = petrovault, pg_temp AS $$
    SELECT s.tenant_id, s.id, s.status, s.attempt, s.lease_token FROM (
        SELECT e.tenant_id, e.id, e.status, e.attempt, e.lease_token, e.lease_expires_at,
               e.created_at
          FROM petrovault.experiments e WHERE kind = 'experiment'
        UNION ALL
        SELECT i.tenant_id, i.id, i.status, i.attempt, i.lease_token, i.lease_expires_at,
               i.created_at
          FROM petrovault.ingest_jobs i WHERE kind = 'ingest_job'
    ) s
     WHERE (s.status = 'running' AND s.lease_expires_at < now_ts)
        OR (s.status = 'pending' AND s.created_at < pending_cutoff
            AND (s.lease_expires_at IS NULL OR s.lease_expires_at < now_ts))
     ORDER BY s.created_at
     LIMIT GREATEST(1, LEAST(max_rows, 1000))
$$
"""
DEFINER_FUNCTIONS = (
    "resolve_job_tenant(text, uuid)",
    "find_stalled_jobs(text, timestamptz, timestamptz, integer)",
)


def _pg() -> bool:
    return op.get_bind().dialect.name == "postgresql"


def _schema() -> str | None:
    return _SCHEMA if _pg() else None


def _ref(table: str, column: str) -> str:
    schema = _schema()
    return f"{schema}.{table}.{column}" if schema else f"{table}.{column}"


def _json() -> sa.types.TypeEngine[Any]:
    return sa.JSON().with_variant(sa.dialects.postgresql.JSONB(), "postgresql")


def _array() -> sa.types.TypeEngine[Any]:
    return sa.JSON().with_variant(sa.dialects.postgresql.ARRAY(sa.String()), "postgresql")


def _tenant(table: str) -> list[Any]:
    return [
        sa.Column("tenant_id", sa.String(64), nullable=False),
        sa.CheckConstraint("tenant_id <> ''", name=f"ck_{table}_tenant_id"),
    ]


def _timestamp(name: str, nullable: bool = False) -> sa.Column[Any]:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=nullable)


def upgrade() -> None:
    schema = _schema()
    if _pg():
        op.execute(f"CREATE SCHEMA IF NOT EXISTS {_SCHEMA}")

    op.create_table(
        "wells",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("well_id", sa.String(64), nullable=False),
        *_tenant("wells"),
        sa.Column("physical_well_key", sa.String(64), nullable=False),
        sa.Column("well_name", sa.String(255), nullable=False),
        sa.Column("field_name", sa.String(255)),
        sa.Column("operator", sa.String(255)),
        sa.Column("spud_date", sa.Date()),
        sa.Column("latitude", sa.Numeric(10, 7)),
        sa.Column("longitude", sa.Numeric(11, 7)),
        sa.Column("kb_elevation_m", sa.Numeric(10, 2)),
        sa.Column("total_depth_m", sa.Numeric(10, 2)),
        sa.Column("osdu_well_id", sa.String(255)),
        sa.Column("metadata_json", _json(), nullable=False),
        _timestamp("created_at"),
        _timestamp("updated_at"),
        sa.UniqueConstraint("tenant_id", "well_id", name="uq_wells_tenant_well_id"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_wells_tenant_id_pk"),
        sa.UniqueConstraint("tenant_id", "physical_well_key", "well_id",
                            name="uq_wells_tenant_physical_key"),
        sa.CheckConstraint("latitude >= -90 AND latitude <= 90", name="ck_wells_latitude"),
        sa.CheckConstraint("longitude >= -180 AND longitude <= 180",
                           name="ck_wells_longitude"),
        sa.CheckConstraint("total_depth_m > 0", name="ck_wells_total_depth_m"),
        schema=schema,
    )
    op.create_index("idx_wells_tenant_id", "wells", ["tenant_id"], schema=schema)

    op.create_table(
        "well_curves",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("well_fk", sa.Uuid(), nullable=False),
        *_tenant("well_curves"),
        sa.Column("curve_version", sa.Integer(), nullable=False),
        sa.Column("minio_bucket", sa.String(255), nullable=False),
        sa.Column("minio_key", sa.String(1024), nullable=False),
        sa.Column("minio_version_id", sa.String(255), nullable=False),
        sa.Column("raw_las_key", sa.String(1024)),
        sa.Column("raw_version_id", sa.String(255)),
        sa.Column("raw_sha256", sa.String(64)),
        sa.Column("curve_provenance_json", _json(), nullable=False),
        sa.Column("row_count", sa.Integer(), nullable=False),
        sa.Column("depth_min_m", sa.Numeric(10, 2), nullable=False),
        sa.Column("depth_max_m", sa.Numeric(10, 2), nullable=False),
        sa.Column("depth_step_m", sa.Numeric(8, 4)),
        sa.Column("available_mnemonics", _array(), nullable=False),
        sa.Column("has_measured_toc", sa.Boolean(), nullable=False),
        sa.Column("sha256_hash", sa.String(64), nullable=False),
        sa.Column("osdu_welllog_id", sa.String(255)),
        _timestamp("created_at"),
        sa.UniqueConstraint("tenant_id", "well_fk", "curve_version",
                            name="uq_well_curves_version"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_well_curves_tenant_id_pk"),
        sa.ForeignKeyConstraint(["tenant_id", "well_fk"],
                                [_ref("wells", "tenant_id"), _ref("wells", "id")],
                                name="fk_well_curves_well", ondelete="RESTRICT"),
        sa.CheckConstraint("row_count > 0", name="ck_well_curves_row_count"),
        sa.CheckConstraint("depth_max_m > depth_min_m", name="ck_well_curves_depth_range"),
        schema=schema,
    )
    op.create_index("idx_well_curves_well_fk", "well_curves", ["well_fk"], schema=schema)
    op.create_index("idx_well_curves_tenant_id", "well_curves", ["tenant_id"], schema=schema)
    op.create_index("idx_well_curves_has_toc", "well_curves",
                    ["tenant_id", "has_measured_toc"], schema=schema,
                    postgresql_where=sa.text("has_measured_toc = TRUE"))

    op.create_table(
        "experiment_input_manifests",
        sa.Column("id", sa.Uuid(), primary_key=True),
        *_tenant("experiment_input_manifests"),
        sa.Column("curve_inputs_json", _json(), nullable=False),
        sa.Column("feature_schema_json", _json(), nullable=False),
        sa.Column("split_definition_json", _json(), nullable=False),
        sa.Column("manifest_sha256", sa.String(64), nullable=False),
        _timestamp("created_at"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_eim_tenant_id_pk"),
        schema=schema,
    )

    op.create_table(
        "experiment_input_curves",
        *_tenant("experiment_input_curves"),
        sa.Column("manifest_fk", sa.Uuid(), nullable=False),
        sa.Column("well_curves_fk", sa.Uuid(), nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", "manifest_fk", "well_curves_fk",
                                name="pk_experiment_input_curves"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "manifest_fk"],
            [_ref("experiment_input_manifests", "tenant_id"),
             _ref("experiment_input_manifests", "id")],
            name="fk_eic_manifest", ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "well_curves_fk"],
            [_ref("well_curves", "tenant_id"), _ref("well_curves", "id")],
            name="fk_eic_well_curves", ondelete="RESTRICT"),
        schema=schema,
    )

    op.create_table(
        "experiments",
        sa.Column("id", sa.Uuid(), primary_key=True),
        *_tenant("experiments"),
        sa.Column("experiment_name", sa.String(255), nullable=False),
        sa.Column("protocol", sa.String(1), nullable=False),
        sa.Column("model_type", sa.String(32), nullable=False),
        sa.Column("random_seed", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("well_ids_included", _array(), nullable=False),
        sa.Column("holdout_well_id", sa.String(64)),
        sa.Column("predictor_columns", _array(), nullable=False),
        sa.Column("target_column", sa.String(32), nullable=False),
        sa.Column("hyperparameters_json", _json(), nullable=False),
        sa.Column("metrics_json", _json()),
        sa.Column("minio_model_key", sa.String(1024)),
        sa.Column("minio_shap_key", sa.String(1024)),
        sa.Column("conformal_alpha", sa.Numeric(4, 2), nullable=False),
        sa.Column("input_manifest_fk", sa.Uuid(), nullable=False),
        sa.Column("lease_token", sa.BigInteger(), nullable=False),
        sa.Column("lease_owner", sa.String(255)),
        _timestamp("lease_expires_at", nullable=True),
        sa.Column("attempt", sa.Integer(), nullable=False),
        sa.Column("error_code", sa.String(64)),
        sa.Column("error_message", sa.Text()),
        _timestamp("started_at", nullable=True),
        _timestamp("completed_at", nullable=True),
        _timestamp("created_at"),
        sa.Column("created_by", sa.String(255), nullable=False),
        sa.UniqueConstraint("tenant_id", "id", name="uq_experiments_tenant_id_pk"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "input_manifest_fk"],
            [_ref("experiment_input_manifests", "tenant_id"),
             _ref("experiment_input_manifests", "id")],
            name="fk_experiments_manifest", ondelete="RESTRICT"),
        sa.CheckConstraint("protocol IN ('A', 'B')", name="ck_experiments_protocol"),
        sa.CheckConstraint(
            "model_type IN ('RandomForest', 'GradientBoosting', 'LightGBM', 'XGBoost')",
            name="ck_experiments_model_type"),
        sa.CheckConstraint(
            "status IN ('pending', 'running', 'completed', 'failed', 'cancelled')",
            name="ck_experiments_status"),
        sa.CheckConstraint("target_column = 'MEASURED_TOC'", name="ck_experiments_target"),
        sa.CheckConstraint("conformal_alpha = 0.10", name="ck_experiments_alpha"),
        sa.CheckConstraint("attempt >= 0", name="ck_experiments_attempt"),
        schema=schema,
    )
    op.create_index("idx_experiments_tenant_id", "experiments", ["tenant_id"], schema=schema)
    op.create_index("idx_experiments_status", "experiments", ["tenant_id", "status"],
                    schema=schema)
    op.create_index("idx_experiments_protocol", "experiments", ["tenant_id", "protocol"],
                    schema=schema)
    op.create_index("idx_experiments_lease_scan", "experiments",
                    ["status", "lease_expires_at"], schema=schema,
                    postgresql_where=sa.text("status = 'running'"))

    op.create_table(
        "experiment_artifacts",
        sa.Column("id", sa.Uuid(), primary_key=True),
        *_tenant("experiment_artifacts"),
        sa.Column("experiment_fk", sa.Uuid(), nullable=False),
        sa.Column("lease_token", sa.BigInteger(), nullable=False),
        sa.Column("kind", sa.String(64), nullable=False),
        sa.Column("bucket", sa.String(255), nullable=False),
        sa.Column("key", sa.String(1024), nullable=False),
        sa.Column("version_id", sa.String(255), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        _timestamp("created_at"),
        sa.UniqueConstraint("tenant_id", "experiment_fk", "kind",
                            name="uq_experiment_artifacts_kind"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "experiment_fk"],
            [_ref("experiments", "tenant_id"), _ref("experiments", "id")],
            name="fk_experiment_artifacts_experiment", ondelete="RESTRICT"),
        schema=schema,
    )

    op.create_table(
        "ingest_jobs",
        sa.Column("id", sa.Uuid(), primary_key=True),
        *_tenant("ingest_jobs"),
        sa.Column("well_fk", sa.Uuid(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("raw_minio_key", sa.String(1024), nullable=False),
        sa.Column("raw_version_id", sa.String(255), nullable=False),
        sa.Column("raw_sha256", sa.String(64), nullable=False),
        sa.Column("request_json", _json(), nullable=False),
        sa.Column("validation_result_json", _json()),
        sa.Column("error_json", _json()),
        sa.Column("well_curves_fk", sa.Uuid()),
        sa.Column("lease_token", sa.BigInteger(), nullable=False),
        sa.Column("lease_owner", sa.String(255)),
        _timestamp("lease_expires_at", nullable=True),
        sa.Column("attempt", sa.Integer(), nullable=False),
        sa.Column("created_by", sa.String(255), nullable=False),
        _timestamp("created_at"),
        _timestamp("completed_at", nullable=True),
        sa.UniqueConstraint("tenant_id", "id", name="uq_ingest_jobs_tenant_id_pk"),
        sa.ForeignKeyConstraint(["tenant_id", "well_fk"],
                                [_ref("wells", "tenant_id"), _ref("wells", "id")],
                                name="fk_ingest_jobs_well", ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "well_curves_fk"],
            [_ref("well_curves", "tenant_id"), _ref("well_curves", "id")],
            name="fk_ingest_jobs_well_curves", ondelete="RESTRICT"),
        sa.CheckConstraint("status IN ('pending', 'running', 'succeeded', 'failed')",
                           name="ck_ingest_jobs_status"),
        sa.CheckConstraint("attempt >= 0", name="ck_ingest_jobs_attempt"),
        schema=schema,
    )
    op.create_index("idx_ingest_jobs_lease_scan", "ingest_jobs",
                    ["status", "lease_expires_at"], schema=schema,
                    postgresql_where=sa.text("status = 'running'"))

    op.create_table(
        "idempotency_keys",
        *_tenant("idempotency_keys"),
        sa.Column("principal_sub", sa.String(255), nullable=False),
        sa.Column("operation", sa.String(64), nullable=False),
        sa.Column("idempotency_key", sa.String(255), nullable=False),
        sa.Column("request_digest", sa.String(64), nullable=False),
        sa.Column("job_id", sa.Uuid(), nullable=False),
        _timestamp("created_at"),
        sa.PrimaryKeyConstraint("tenant_id", "principal_sub", "operation", "idempotency_key",
                                name="pk_idempotency_keys"),
        schema=schema,
    )

    op.create_table(
        "audit_ledger",
        sa.Column("id", sa.BigInteger().with_variant(sa.Integer(), "sqlite"),
                  sa.Identity(always=True), primary_key=True),
        *_tenant("audit_ledger"),
        sa.Column("sequence", sa.BigInteger(), nullable=False),
        sa.Column("event_id", sa.Uuid(), nullable=False),
        sa.Column("actor_id", sa.String(255), nullable=False),
        sa.Column("action", sa.String(64), nullable=False),
        sa.Column("resource_type", sa.String(64), nullable=False),
        sa.Column("resource_id", sa.Uuid(), nullable=False),
        sa.Column("payload_json", _json(), nullable=False),
        sa.Column("payload_hash", sa.String(64), nullable=False),
        sa.Column("prev_hash", sa.String(64), nullable=False),
        sa.Column("record_hash", sa.String(64), nullable=False),
        _timestamp("created_at"),
        sa.UniqueConstraint("tenant_id", "sequence", name="uq_audit_ledger_tenant_sequence"),
        sa.UniqueConstraint("tenant_id", "prev_hash", name="uq_audit_ledger_tenant_prev_hash"),
        sa.UniqueConstraint("tenant_id", "event_id", name="uq_audit_ledger_tenant_event"),
        sa.CheckConstraint("sequence >= 1", name="ck_audit_ledger_sequence"),
        schema=schema,
    )
    op.create_index("idx_audit_ledger_resource", "audit_ledger",
                    ["tenant_id", "resource_type", "resource_id"], schema=schema)
    op.create_index("idx_audit_ledger_created_at", "audit_ledger",
                    ["tenant_id", sa.text("created_at DESC")], schema=schema)

    op.create_table(
        "audit_ledger_heads",
        sa.Column("tenant_id", sa.String(64), primary_key=True),
        sa.Column("last_sequence", sa.BigInteger(), nullable=False),
        sa.Column("last_record_hash", sa.String(64), nullable=False),
        _timestamp("updated_at"),
        sa.CheckConstraint("last_sequence >= 0", name="ck_audit_ledger_heads_sequence"),
        sa.CheckConstraint("tenant_id <> ''", name="ck_audit_ledger_heads_tenant_id"),
        schema=schema,
    )

    op.create_table(
        "ledger_checkpoints",
        *_tenant("ledger_checkpoints"),
        sa.Column("sequence", sa.BigInteger(), nullable=False),
        sa.Column("record_hash", sa.String(64), nullable=False),
        sa.Column("anchor_minio_key", sa.String(1024), nullable=False),
        sa.Column("anchor_version_id", sa.String(255), nullable=False),
        sa.Column("signing_key_id", sa.String(128), nullable=False),
        _timestamp("created_at"),
        sa.PrimaryKeyConstraint("tenant_id", "sequence", name="pk_ledger_checkpoints"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "sequence"],
            [_ref("audit_ledger", "tenant_id"), _ref("audit_ledger", "sequence")],
            name="fk_ledger_checkpoints_ledger", ondelete="RESTRICT"),
        schema=schema,
    )

    if _pg():
        _postgres_security()


def _postgres_security() -> None:  # pragma: no cover - exercised against PostgreSQL only
    for table in TENANT_TABLES:
        qualified = f"{_SCHEMA}.{table}"
        op.execute(f"ALTER TABLE {qualified} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {qualified} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY tenant_isolation ON {qualified} "
            "USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')) "
            "WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))"
        )
    op.execute(
        f"CREATE OR REPLACE FUNCTION {_SCHEMA}.forbid_ledger_mutation() RETURNS trigger "
        "LANGUAGE plpgsql AS $$ BEGIN "
        "RAISE EXCEPTION 'append-only table: % is forbidden', TG_OP; END $$"
    )
    # Workers receive only an opaque job id; this definer function reveals nothing but
    # the partition id of that one job, so the worker can then set the RLS context.
    op.execute(_RESOLVE_JOB_TENANT)
    op.execute(_FIND_STALLED_JOBS)
    for signature in DEFINER_FUNCTIONS:
        op.execute(f"REVOKE ALL ON FUNCTION {_SCHEMA}.{signature} FROM PUBLIC")
    for table in APPEND_ONLY_TABLES:
        qualified = f"{_SCHEMA}.{table}"
        op.execute(
            f"CREATE TRIGGER {table}_no_update_delete BEFORE UPDATE OR DELETE ON {qualified} "
            f"FOR EACH ROW EXECUTE FUNCTION {_SCHEMA}.forbid_ledger_mutation()"
        )
        op.execute(
            f"CREATE TRIGGER {table}_no_truncate BEFORE TRUNCATE ON {qualified} "
            f"FOR EACH STATEMENT EXECUTE FUNCTION {_SCHEMA}.forbid_ledger_mutation()"
        )


def downgrade() -> None:
    schema = _schema()
    for table in (
        "ledger_checkpoints", "audit_ledger_heads", "audit_ledger", "idempotency_keys",
        "ingest_jobs", "experiment_artifacts", "experiments", "experiment_input_curves",
        "experiment_input_manifests", "well_curves", "wells",
    ):
        op.drop_table(table, schema=schema)
    if _pg():  # pragma: no cover - PostgreSQL only
        for signature in DEFINER_FUNCTIONS:
            op.execute(f"DROP FUNCTION IF EXISTS {_SCHEMA}.{signature}")
        op.execute(f"DROP FUNCTION IF EXISTS {_SCHEMA}.forbid_ledger_mutation()")
