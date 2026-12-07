# PetroVault-QA Engineering Specification

**Version:** 1.0.0
**Status:** v1.0.0 - Audited (Ready for Sprint 1)
**Last Updated:** 2026-11-25

---

## Table of Contents

1. [Data Architecture & Storage Contracts](#1-data-architecture--storage-contracts)
2. [Petrophysics & Validation Contracts](#2-petrophysics--validation-contracts)
3. [Versioned API & Security Contract](#3-versioned-api--security-contract)
4. [Red-Team Assurance Gate JSON Contract](#4-red-team-assurance-gate-json-contract)
5. [Dual-Protocol ML, Conformal UQ, Explainability & Prediction-Parity Contract](#5-dual-protocol-ml-conformal-uq-explainability--prediction-parity-contract)
6. [Air-Gapped Deployment & DevSecOps Contract](#6-air-gapped-deployment--devsecops-contract)

---

## 1. Data Architecture & Storage Contracts

### 1.1 PostgreSQL 16 Schema (SQLAlchemy 2.0)

#### 1.1.1 Table: `wells`

| Column | Type | Constraints | Description |
|--------|------|-------------|-------------|
| `id` | `UUID` | `PRIMARY KEY DEFAULT gen_random_uuid()` | Internal surrogate key |
| `well_id` | `VARCHAR(64)` | `NOT NULL` | Business identifier (UWI/API number); unique **per partition** only |
| `tenant_id` | `VARCHAR(64)` | `NOT NULL` | Multi-tenant partition key |
| `physical_well_key` | `VARCHAR(64)` | `NOT NULL` | Canonical physical-well identity used as the CV group key (all UWI/API/name aliases of one physical well resolve to the same key; see Section 5.1.2) |
| `well_name` | `VARCHAR(255)` | `NOT NULL` | Display name |
| `field_name` | `VARCHAR(255)` | `NULL` | Field/basin name |
| `operator` | `VARCHAR(255)` | `NULL` | Operating company |
| `spud_date` | `DATE` | `NULL` | Spud date |
| `latitude` | `NUMERIC(10, 7)` | `CHECK (latitude >= -90 AND latitude <= 90)` | WGS84 latitude |
| `longitude` | `NUMERIC(11, 7)` | `CHECK (longitude >= -180 AND longitude <= 180)` | WGS84 longitude |
| `kb_elevation_m` | `NUMERIC(10, 2)` | `NULL` | Kelly bushing elevation (meters) |
| `total_depth_m` | `NUMERIC(10, 2)` | `CHECK (total_depth_m > 0)` | Total measured depth (meters) |
| `osdu_well_id` | `VARCHAR(255)` | `NULL` | OSDU Well identifier |
| `metadata_json` | `JSONB` | `DEFAULT '{}'::jsonb` | Extensible metadata |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Creation timestamp |
| `updated_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Last update timestamp |

**Indexes:**
- `idx_wells_tenant_id` on `(tenant_id)`

**Unique Constraints (tenant-scoped; there is NO global `UNIQUE(well_id)`):**
- `uq_wells_tenant_well_id` on `(tenant_id, well_id)`
- `uq_wells_tenant_id_pk` on `(tenant_id, id)` (target for tenant-inclusive composite foreign keys)
- `uq_wells_tenant_physical_key` on `(tenant_id, physical_well_key, well_id)`

**SQLAlchemy Model Constraints:**
```python
__table_args__ = (
    UniqueConstraint('tenant_id', 'well_id', name='uq_wells_tenant_well_id'),
    UniqueConstraint('tenant_id', 'id', name='uq_wells_tenant_id_pk'),
    UniqueConstraint('tenant_id', 'physical_well_key', 'well_id',
                     name='uq_wells_tenant_physical_key'),
    Index('idx_wells_tenant_id', 'tenant_id'),
    {'schema': 'petrovault'}
)
```

---

#### 1.1.2 Table: `well_curves`

| Column | Type | Constraints | Description |
|--------|------|-------------|-------------|
| `id` | `UUID` | `PRIMARY KEY DEFAULT gen_random_uuid()` | Internal surrogate key |
| `well_fk` | `UUID` | `NOT NULL` (composite FK, see below) | Parent well reference |
| `tenant_id` | `VARCHAR(64)` | `NOT NULL` | Multi-tenant partition key |
| `curve_version` | `INTEGER` | `NOT NULL DEFAULT 1` | Monotonically increasing version |
| `minio_bucket` | `VARCHAR(255)` | `NOT NULL` | MinIO bucket name |
| `minio_key` | `VARCHAR(1024)` | `NOT NULL` | MinIO object key (Parquet path) |
| `minio_version_id` | `VARCHAR(255)` | `NOT NULL` | MinIO object version ID of the Parquet object |
| `raw_las_key` | `VARCHAR(1024)` | `NULL` | Original LAS/CSV file key |
| `raw_version_id` | `VARCHAR(255)` | `NULL` | MinIO object version ID of the staged raw upload |
| `raw_sha256` | `CHAR(64)` | `NULL` | SHA-256 of the staged raw upload bytes |
| `curve_provenance_json` | `JSONB` | `NOT NULL DEFAULT '{}'::jsonb` | Map of canonical mnemonic -> `{source_name, source_unit, conversion}` resolved at ingest |
| `row_count` | `INTEGER` | `NOT NULL CHECK (row_count > 0)` | Number of depth samples |
| `depth_min_m` | `NUMERIC(10, 2)` | `NOT NULL` | Minimum depth (meters) |
| `depth_max_m` | `NUMERIC(10, 2)` | `NOT NULL CHECK (depth_max_m > depth_min_m)` | Maximum depth (meters) |
| `depth_step_m` | `NUMERIC(8, 4)` | `NULL` | Depth step (NULL if irregular) |
| `available_mnemonics` | `VARCHAR[]` | `NOT NULL` | Array of available curve mnemonics |
| `has_measured_toc` | `BOOLEAN` | `NOT NULL DEFAULT FALSE` | Whether MEASURED_TOC is present |
| `sha256_hash` | `CHAR(64)` | `NOT NULL` | SHA-256 of the final Parquet object bytes, computed after the file is fully written and stored externally here and in `audit_ledger` (never self-embedded in Parquet metadata) |
| `osdu_welllog_id` | `VARCHAR(255)` | `NULL` | OSDU WellLog identifier |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Creation timestamp |

**Indexes:**
- `idx_well_curves_well_fk` on `(well_fk)`
- `idx_well_curves_tenant_id` on `(tenant_id)`
- `idx_well_curves_has_toc` on `(tenant_id, has_measured_toc)` WHERE `has_measured_toc = TRUE`

**Unique Constraints:**
- `uq_well_curves_version` on `(tenant_id, well_fk, curve_version)`
- `uq_well_curves_tenant_id_pk` on `(tenant_id, id)` (target for manifest foreign keys)

**Tenant-Inclusive Foreign Key:**
- `fk_well_curves_well` : `FOREIGN KEY (tenant_id, well_fk) REFERENCES wells(tenant_id, id) ON DELETE RESTRICT`
  (a curve row can never reference a well in another partition)

---

#### 1.1.3 Table: `experiments`

| Column | Type | Constraints | Description |
|--------|------|-------------|-------------|
| `id` | `UUID` | `PRIMARY KEY DEFAULT gen_random_uuid()` | Experiment identifier |
| `tenant_id` | `VARCHAR(64)` | `NOT NULL` | Multi-tenant partition key |
| `experiment_name` | `VARCHAR(255)` | `NOT NULL` | Human-readable name |
| `protocol` | `VARCHAR(1)` | `NOT NULL CHECK (protocol IN ('A', 'B'))` | 'A' = Row CV, 'B' = Blind-Well CV |
| `model_type` | `VARCHAR(32)` | `NOT NULL CHECK (model_type IN ('RandomForest', 'GradientBoosting', 'LightGBM', 'XGBoost'))` | ML algorithm |
| `random_seed` | `INTEGER` | `NOT NULL` | Deterministic seed |
| `status` | `VARCHAR(16)` | `NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'completed', 'failed', 'cancelled'))` | Job status |
| `well_ids_included` | `VARCHAR[]` | `NOT NULL` | Development wells (CV set; excludes the reserved holdout) |
| `holdout_well_id` | `VARCHAR(64)` | `NULL` | Designated external holdout well (optional; reserved before any data-dependent step) |
| `predictor_columns` | `VARCHAR[]` | `NOT NULL` | Effective canonical predictors (allowlisted, post-leakage-filter) |
| `target_column` | `VARCHAR(32)` | `NOT NULL DEFAULT 'MEASURED_TOC' CHECK (target_column = 'MEASURED_TOC')` | Target variable |
| `hyperparameters_json` | `JSONB` | `NOT NULL DEFAULT '{}'::jsonb` | Model hyperparameters |
| `metrics_json` | `JSONB` | `NULL` | Computed metrics (populated on completion) |
| `minio_model_key` | `VARCHAR(1024)` | `NULL` | Serialized model artifact path (attempt-specific, see Section 1.2.2) |
| `minio_shap_key` | `VARCHAR(1024)` | `NULL` | SHAP values artifact path (attempt-specific) |
| `conformal_alpha` | `NUMERIC(4, 2)` | `NOT NULL DEFAULT 0.10 CHECK (conformal_alpha = 0.10)` | Conformal prediction alpha |
| `input_manifest_fk` | `UUID` | `NOT NULL` (composite FK, see below) | Frozen input manifest captured at acceptance |
| `lease_token` | `BIGINT` | `NOT NULL DEFAULT 0` | Monotonic fencing token; incremented on every lease acquisition |
| `lease_owner` | `VARCHAR(255)` | `NULL` | Worker identity holding the active lease |
| `lease_expires_at` | `TIMESTAMPTZ` | `NULL` | Lease expiry used by the stalled-job recovery scan |
| `attempt` | `INTEGER` | `NOT NULL DEFAULT 0 CHECK (attempt >= 0)` | Execution attempt counter (bounded by max retries) |
| `error_message` | `TEXT` | `NULL` | Error details (sanitized, no stack traces) |
| `started_at` | `TIMESTAMPTZ` | `NULL` | Job start timestamp |
| `completed_at` | `TIMESTAMPTZ` | `NULL` | Terminal-state commit timestamp |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Creation timestamp |
| `created_by` | `VARCHAR(255)` | `NOT NULL` | JWT `sub` of the submitting analyst (used for cancel authorization) |

**Indexes:**
- `idx_experiments_tenant_id` on `(tenant_id)`
- `idx_experiments_status` on `(tenant_id, status)`
- `idx_experiments_protocol` on `(tenant_id, protocol)`
- `idx_experiments_lease_scan` on `(status, lease_expires_at)` WHERE `status = 'running'`

**Unique Constraints / Tenant-Inclusive Foreign Keys:**
- `uq_experiments_tenant_id_pk` on `(tenant_id, id)`
- `fk_experiments_manifest` : `FOREIGN KEY (tenant_id, input_manifest_fk) REFERENCES experiment_input_manifests(tenant_id, id) ON DELETE RESTRICT`

**Terminal State Transitions (first terminal commit wins):**
Every transition into `completed`, `failed`, or `cancelled` is a single conditional update; the loser of a cancel-vs-complete race observes zero affected rows and MUST NOT publish outputs or audit records.
```sql
UPDATE petrovault.experiments
   SET status = :terminal_status, completed_at = NOW()
 WHERE tenant_id = :tenant_id AND id = :experiment_id
   AND status IN ('pending', 'running')
   AND (:terminal_status = 'cancelled' OR lease_token = :fencing_token)
RETURNING id;
```

---

#### 1.1.3a Table: `experiment_input_manifests` (Frozen at Acceptance)

Captured in the same transaction that accepts `POST /experiments`. Workers read inputs **only** through this manifest; later curve versions never affect an accepted experiment.

| Column | Type | Constraints | Description |
|--------|------|-------------|-------------|
| `id` | `UUID` | `PRIMARY KEY DEFAULT gen_random_uuid()` | Manifest identifier |
| `tenant_id` | `VARCHAR(64)` | `NOT NULL` | Multi-tenant partition key |
| `curve_inputs_json` | `JSONB` | `NOT NULL` | Array of `{well_id, physical_well_key, well_curves_id, curve_version, minio_key, minio_version_id, sha256}` |
| `feature_schema_json` | `JSONB` | `NOT NULL` | Effective predictor list, target, canonical units, and per-curve provenance (raw source name -> canonical name) |
| `split_definition_json` | `JSONB` | `NOT NULL` | Protocol, CV strategy, seed, group key, development wells, reserved holdout well |
| `manifest_sha256` | `CHAR(64)` | `NOT NULL` | SHA-256 over RFC 8785 canonical JSON of the three fields above |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Creation timestamp |

**Constraints:** `uq_eim_tenant_id_pk` on `(tenant_id, id)`; each `curve_inputs_json[*].well_curves_id` is additionally recorded in `experiment_input_curves(tenant_id, manifest_fk, well_curves_fk)` with `FOREIGN KEY (tenant_id, well_curves_fk) REFERENCES well_curves(tenant_id, id)` and `FOREIGN KEY (tenant_id, manifest_fk) REFERENCES experiment_input_manifests(tenant_id, id)`.

---

#### 1.1.3b Table: `ingest_jobs`

| Column | Type | Constraints | Description |
|--------|------|-------------|-------------|
| `id` | `UUID` | `PRIMARY KEY DEFAULT gen_random_uuid()` | Job identifier (returned in 202) |
| `tenant_id` | `VARCHAR(64)` | `NOT NULL` | Multi-tenant partition key |
| `well_fk` | `UUID` | `NOT NULL` | `FOREIGN KEY (tenant_id, well_fk) REFERENCES wells(tenant_id, id)` |
| `status` | `VARCHAR(16)` | `NOT NULL CHECK (status IN ('pending', 'running', 'succeeded', 'failed'))` | Job status |
| `raw_minio_key` | `VARCHAR(1024)` | `NOT NULL` | Staged raw object key |
| `raw_version_id` | `VARCHAR(255)` | `NOT NULL` | Verified MinIO version ID of the staged raw object |
| `raw_sha256` | `CHAR(64)` | `NOT NULL` | Verified SHA-256 of the staged raw object |
| `validation_result_json` | `JSONB` | `NULL` | Sanitized `CurveValidationResult` (Section 2.6) |
| `well_curves_fk` | `UUID` | `NULL` | Resulting curve version on success (`FOREIGN KEY (tenant_id, well_curves_fk) REFERENCES well_curves(tenant_id, id)`) |
| `lease_token` | `BIGINT` | `NOT NULL DEFAULT 0` | Fencing token (same semantics as `experiments.lease_token`) |
| `lease_owner` | `VARCHAR(255)` | `NULL` | Worker identity holding the active lease |
| `lease_expires_at` | `TIMESTAMPTZ` | `NULL` | Lease expiry for stalled-job recovery |
| `attempt` | `INTEGER` | `NOT NULL DEFAULT 0` | Execution attempt counter |
| `created_by` | `VARCHAR(255)` | `NOT NULL` | Submitting principal (`sub`) |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Creation timestamp |
| `completed_at` | `TIMESTAMPTZ` | `NULL` | Terminal-state timestamp |

---

#### 1.1.3c Table: `idempotency_keys`

| Column | Type | Constraints | Description |
|--------|------|-------------|-------------|
| `tenant_id` | `VARCHAR(64)` | `NOT NULL` | Partition scope |
| `principal_sub` | `VARCHAR(255)` | `NOT NULL` | JWT `sub` scope |
| `operation` | `VARCHAR(64)` | `NOT NULL` | e.g. `curves.ingest`, `experiment.create` |
| `idempotency_key` | `VARCHAR(255)` | `NOT NULL` | Client-supplied `Idempotency-Key` header |
| `request_digest` | `CHAR(64)` | `NOT NULL` | SHA-256 over method, route, canonical body/form fields, and uploaded file SHA-256 |
| `job_id` | `UUID` | `NOT NULL` | Original job/experiment created for this key |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Creation timestamp |

**Primary Key:** `(tenant_id, principal_sub, operation, idempotency_key)`. Same key + same digest replays the original 202 response for `job_id`; same key + different digest returns 409 `IDEMPOTENCY_CONFLICT`.

---

#### 1.1.4 Table: `audit_ledger` (Append-Only Hash Chain)

| Column | Type | Constraints | Description |
|--------|------|-------------|-------------|
| `id` | `BIGINT` | `PRIMARY KEY GENERATED ALWAYS AS IDENTITY` | Global surrogate key (NOT part of the hash chain) |
| `tenant_id` | `VARCHAR(64)` | `NOT NULL` | Multi-tenant partition key |
| `sequence` | `BIGINT` | `NOT NULL CHECK (sequence >= 1)` | Tenant-local sequence; starts at 1 per partition, gapless |
| `event_id` | `UUID` | `NOT NULL` | Event idempotency key (retries of the same audited event reuse it) |
| `actor_id` | `VARCHAR(255)` | `NOT NULL` | User or service principal ID (JWT `sub`) |
| `action` | `VARCHAR(64)` | `NOT NULL` | Action type (see enum below) |
| `resource_type` | `VARCHAR(64)` | `NOT NULL` | 'well', 'well_curves', 'ingest_job', 'experiment', 'ledger' |
| `resource_id` | `UUID` | `NOT NULL` | Referenced resource ID |
| `payload_json` | `JSONB` | `NOT NULL` | Action payload (redacted secrets; finite numbers only) |
| `payload_hash` | `CHAR(64)` | `NOT NULL` | SHA-256 of the RFC 8785 (JCS) canonical JSON serialization of the payload |
| `prev_hash` | `CHAR(64)` | `NOT NULL` | `record_hash` of `sequence - 1` in the same partition (sequence 1 = 64 zeros) |
| `record_hash` | `CHAR(64)` | `NOT NULL` | SHA-256 of the versioned canonical record string (below) |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL` | Application-supplied UTC timestamp truncated to microseconds (hashed exactly as stored) |

**Action Enum Values:**
- `well.create`, `well.update`, `well.delete`
- `curves.ingest`, `curves.ingest_failed`, `curves.version`
- `experiment.create`, `experiment.start`, `experiment.complete`, `experiment.fail`, `experiment.cancel`
- `export.script`, `export.certificate`
- `ledger.verify`, `ledger.checkpoint`

**Constraints:**
- `uq_audit_ledger_tenant_sequence` UNIQUE `(tenant_id, sequence)`
- `uq_audit_ledger_tenant_prev_hash` UNIQUE `(tenant_id, prev_hash)` (forbids forks)
- `uq_audit_ledger_tenant_event` UNIQUE `(tenant_id, event_id)` (event idempotency)
- Append-only: runtime roles are granted only `SELECT, INSERT`. `UPDATE`, `DELETE`, `TRUNCATE`, `REFERENCES`, `TRIGGER`, and all DDL are **revoked** from every runtime role; the table is owned by a separate migration-only role. A `BEFORE UPDATE OR DELETE` row trigger and a `BEFORE TRUNCATE` statement trigger raise an exception as defense in depth.

**Concurrency-Safe Append (same transaction as the audited state change):**
```sql
-- 1. Serialize appends per partition (head row is created at partition bootstrap with last_sequence = 0)
SELECT last_sequence, last_record_hash
  FROM petrovault.audit_ledger_heads
 WHERE tenant_id = :tenant_id
   FOR UPDATE;
-- 2. Compute sequence = last_sequence + 1, prev_hash = last_record_hash, record_hash (below)
-- 3. INSERT INTO petrovault.audit_ledger (...) VALUES (...);
-- 4. UPDATE petrovault.audit_ledger_heads
--       SET last_sequence = :sequence, last_record_hash = :record_hash, updated_at = NOW()
--     WHERE tenant_id = :tenant_id;
-- 5. Commit together with the audited state change (well/curve/job/experiment row).
```
A duplicate `event_id` (retry) is detected before step 2 and returns the existing record without appending.

**Hash Chain Computation (record format `pvqa-ledger-v1`):**
```python
import hashlib

import rfc8785  # RFC 8785 JSON Canonicalization Scheme

RECORD_VERSION = "pvqa-ledger-v1"

def compute_payload_hash(payload: dict) -> str:
    # rfc8785.dumps rejects NaN/Infinity, so non-finite values can never be hashed
    return hashlib.sha256(rfc8785.dumps(payload)).hexdigest()

def _field(value: str) -> str:
    # Length-prefixed (UTF-8 byte length) to make the encoding unambiguous
    return f"{len(value.encode('utf-8'))}:{value}"

def compute_record_hash(
    tenant_id: str,
    sequence: int,
    event_id: str,        # lowercase hyphenated UUID
    actor_id: str,
    action: str,
    resource_type: str,
    resource_id: str,     # lowercase hyphenated UUID
    payload_hash: str,
    prev_hash: str,
    created_at_utc: str,  # "YYYY-MM-DDTHH:MM:SS.ffffffZ" (exactly 6 fractional digits)
) -> str:
    fields = [
        RECORD_VERSION, tenant_id, str(sequence), event_id, actor_id, action,
        resource_type, resource_id, payload_hash, prev_hash, created_at_utc,
    ]
    canonical = "|".join(_field(f) for f in fields)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
```

**Indexes:**
- `idx_audit_ledger_resource` on `(tenant_id, resource_type, resource_id)`
- `idx_audit_ledger_created_at` on `(tenant_id, created_at DESC)`

---

#### 1.1.5 Table: `audit_ledger_heads`

| Column | Type | Constraints | Description |
|--------|------|-------------|-------------|
| `tenant_id` | `VARCHAR(64)` | `PRIMARY KEY` | Partition |
| `last_sequence` | `BIGINT` | `NOT NULL DEFAULT 0 CHECK (last_sequence >= 0)` | Sequence of the current chain head |
| `last_record_hash` | `CHAR(64)` | `NOT NULL DEFAULT repeat('0', 64)` | `record_hash` of the current head |
| `updated_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Last append |

Runtime roles hold `SELECT, UPDATE` (no `INSERT`, `DELETE`, `TRUNCATE`); head rows are created only by the partition bootstrap migration/job.

---

#### 1.1.6 Table: `ledger_checkpoints`

Mirror of signed checkpoint anchors written to the WORM prefix (Section 1.2.4).

| Column | Type | Constraints | Description |
|--------|------|-------------|-------------|
| `tenant_id` | `VARCHAR(64)` | `NOT NULL` | Partition |
| `sequence` | `BIGINT` | `NOT NULL` | Anchored ledger sequence |
| `record_hash` | `CHAR(64)` | `NOT NULL` | Anchored `record_hash` |
| `anchor_minio_key` | `VARCHAR(1024)` | `NOT NULL` | Object-Lock key of the anchor |
| `anchor_version_id` | `VARCHAR(255)` | `NOT NULL` | MinIO version ID of the anchor |
| `signing_key_id` | `VARCHAR(128)` | `NOT NULL` | Ed25519 checkpoint key identifier |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Creation timestamp |

**Primary Key:** `(tenant_id, sequence)`; `FOREIGN KEY (tenant_id, sequence) REFERENCES audit_ledger(tenant_id, sequence)`. Same append-only grants as `audit_ledger`.

---

#### 1.1.7 Partition Isolation: Row-Level Security & Database Roles

**Tenant tables:** `wells`, `well_curves`, `experiments`, `experiment_input_manifests`, `experiment_input_curves`, `ingest_jobs`, `idempotency_keys`, `audit_ledger`, `audit_ledger_heads`, `ledger_checkpoints`. Every tenant table carries `tenant_id VARCHAR(64) NOT NULL CHECK (tenant_id <> '')`.

```sql
-- Applied by migration to EVERY tenant table
ALTER TABLE petrovault.<table> ENABLE ROW LEVEL SECURITY;
ALTER TABLE petrovault.<table> FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON petrovault.<table>
  USING      (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))
  WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));
```

**Tenant context rules:**
- Every request/job transaction begins with `SELECT set_config('app.current_tenant_id', :tenant_id, true)` (equivalent to `SET LOCAL`; transaction-scoped, bound parameter, never string-interpolated).
- If the setting is missing or empty the policy predicate evaluates to `NULL` and **all rows are denied** (fail-closed). Session-level `SET` is forbidden so pooled connections cannot leak context.
- Workers set the tenant context from the DB-resolved job row, never from message payloads.

**Database roles (least privilege; never `POSTGRES_USER`):**

| Role | Used By | Privileges |
|------|---------|------------|
| `petrovault_owner` | Migrations only (`NOLOGIN` outside migration job) | Owns schema and tables; DDL |
| `petrovault_api` | API runtime | `SELECT/INSERT/UPDATE` on mutable tenant tables; `SELECT/INSERT` on ledger tables; `NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE` |
| `petrovault_worker` | Celery worker runtime | Same as `petrovault_api` minus `idempotency_keys` writes |
| `petrovault_readiness` | `/readyz` probe | `CONNECT` + `SELECT 1` only |

The `POSTGRES_USER` superuser is used only by the bootstrap/migration job and is never injected into `api` or `worker` containers.

---

### 1.2 MinIO Object Storage Layout

#### 1.2.1 Bucket Structure

All object keys are prefixed by the verified partition (`tenant_id` from the JWT, matched against `X-Data-Partition-ID`). Clients never supply object keys or version IDs.

| Bucket | Purpose | Retention Policy |
|--------|---------|------------------|
| `petrovault-raw` | Immutable raw LAS/CSV uploads (staged before 202) | Indefinite, versioning enabled |
| `petrovault-curves` | Versioned Apache Parquet normalized curves | Indefinite, versioning enabled |
| `petrovault-models` | Fitted pipeline artifacts (attempt-specific keys) | Indefinite, versioning enabled |
| `petrovault-shap` | SHAP explanation artifacts (Parquet) | Indefinite, versioning enabled |
| `petrovault-certs` | Signed PDF/JSON assurance certificates | Indefinite, versioning enabled |
| `petrovault-exports` | Signed prediction-parity export bundles | 30-day auto-expiry |
| `petrovault-ledger-anchors` | Signed audit checkpoint anchors | Object Lock enabled at bucket creation, **COMPLIANCE** mode default retention (WORM); never expires |

#### 1.2.2 Object Key Layouts

**Raw LAS/CSV Files (Immutable):**
```
petrovault-raw/{tenant_id}/wells/{well_id}/raw/{ingest_job_id}/{sha256}.{las|csv}
```
(The original client filename is stored only as sanitized metadata in `ingest_jobs`; it never forms part of the key.)

**Normalized Parquet Curves (Versioned):**
```
petrovault-curves/{tenant_id}/wells/{well_id}/v{version}/curves.parquet
```

**Model Artifacts (attempt-specific; only the holder of the current fencing token may write):**
```
petrovault-models/{tenant_id}/experiments/{experiment_id}/attempts/{lease_token}/pipeline.joblib
petrovault-models/{tenant_id}/experiments/{experiment_id}/attempts/{lease_token}/conformal_predictor.joblib
petrovault-models/{tenant_id}/experiments/{experiment_id}/attempts/{lease_token}/predictions.parquet
```

**SHAP Artifacts:**
```
petrovault-shap/{tenant_id}/experiments/{experiment_id}/attempts/{lease_token}/shap_values.parquet
petrovault-shap/{tenant_id}/experiments/{experiment_id}/attempts/{lease_token}/shap_summary.json
```

**Assurance Certificates:**
```
petrovault-certs/{tenant_id}/experiments/{experiment_id}/certificate.pdf
petrovault-certs/{tenant_id}/experiments/{experiment_id}/certificate.json
```

**Prediction-Parity Export Bundles (Section 5.7):**
```
petrovault-exports/{tenant_id}/experiments/{experiment_id}/predictor_template.py
petrovault-exports/{tenant_id}/experiments/{experiment_id}/predictor_config.json
petrovault-exports/{tenant_id}/experiments/{experiment_id}/fitted_pipeline.joblib
petrovault-exports/{tenant_id}/experiments/{experiment_id}/requirements.lock
petrovault-exports/{tenant_id}/experiments/{experiment_id}/parity_fixture.parquet
petrovault-exports/{tenant_id}/experiments/{experiment_id}/parity_expected.json
petrovault-exports/{tenant_id}/experiments/{experiment_id}/bundle_manifest.json
petrovault-exports/{tenant_id}/experiments/{experiment_id}/bundle_manifest.sig
```

**Ledger Checkpoint Anchors (WORM):**
```
petrovault-ledger-anchors/{tenant_id}/checkpoints/{sequence:020d}.json
```

#### 1.2.3 OSDU WellLog Metadata Alignment

Parquet files include the following OSDU-aligned metadata in the file footer. The Parquet SHA-256 is **not** embedded (a file cannot contain its own hash); it is computed over the final object bytes and stored externally in `well_curves.sha256_hash` and the `curves.version` audit payload.

```json
{
  "osdu:welllog:id": "string",
  "osdu:welllog:wellId": "string",
  "osdu:welllog:curveMnemonics": ["GR", "RHOB", "..."],
  "osdu:welllog:depthUnit": "m",
  "osdu:welllog:nullValue": -999.25,
  "petrovault:version": 1,
  "petrovault:createdAt": "ISO8601_timestamp"
}
```

#### 1.2.4 Storage Broker, Service Identities & Data-Endpoint Caching

- **Storage broker:** All object reads/writes go through a single storage-broker module. The broker accepts only a DB manifest row ID (e.g. `well_curves.id`, `ingest_jobs.id`, `experiments.id` + `lease_token`) that has already been loaded under the request's RLS tenant context, and resolves `{bucket, key, version_id}` from that row. Reads always pass the recorded `version_id` and verify SHA-256 against the manifest before returning bytes. No endpoint accepts a bucket, key, or version ID from the client.
- **Least-privilege MinIO identities (never `MINIO_ROOT_USER`):**

  | Identity | Policy |
  |----------|--------|
  | `pv-api` | `s3:PutObject` on `petrovault-raw/*`; `s3:GetObject`/`s3:GetObjectVersion` on `petrovault-curves/*`, `petrovault-shap/*`, `petrovault-certs/*`, `petrovault-exports/*` |
  | `pv-worker` | `s3:GetObject`/`s3:GetObjectVersion` on `petrovault-raw/*`, `petrovault-curves/*`; `s3:PutObject` on `petrovault-curves/*`, `petrovault-models/*`, `petrovault-shap/*`, `petrovault-certs/*`, `petrovault-exports/*`, `petrovault-ledger-anchors/*` |
  | `pv-ledger-verifier` | `s3:GetObject`/`s3:GetObjectVersion`/`s3:ListBucket` on `petrovault-ledger-anchors` only |

  No runtime identity holds `s3:DeleteObject*`, `s3:PutBucketPolicy`, `s3:PutObjectRetention`, `s3:BypassGovernanceRetention`, or admin actions. `MINIO_ROOT_USER` is used only by the bootstrap job that creates buckets, Object Lock, policies, and service accounts.
- **Caching:** Every response from a data endpoint (anything under `/api/v1` except `/healthz` and `/readyz`), including error responses, carries `Cache-Control: private, no-store`.

---

## 2. Petrophysics & Validation Contracts

### 2.1 Canonical Mnemonic Alias Map

| Canonical Mnemonic | Canonical Unit | Accepted Aliases | Unit Conversions |
|-------------------|----------------|------------------|------------------|
| `WELL_ID` | - | `UWI`, `API`, `WELLID`, `WELL_NAME` | None |
| `DEPTH_M` | m | `DEPT`, `DEPTH`, `MD`, `MEASURED_DEPTH`, `DEPTH_FT` | ft \u2192 m: \u00d7 0.3048 |
| `GR` | gAPI | `GAMMA`, `GR_CORR`, `CGR`, `SGR` | None |
| `RHOB` | g/cm\u00b3 | `RHOZ`, `DEN`, `DENSITY`, `ZDEN` | None |
| `NPHI` | v/v | `NPOR`, `NEUTRON`, `TNPH`, `NPHI_LS` | % \u2192 v/v: \u00d7 0.01 |
| `DT` | \u00b5s/ft | `SONIC`, `AC`, `DTC`, `DT_COMP` | \u00b5s/m \u2192 \u00b5s/ft: \u00d7 0.3048 |
| `LOG10_RES` | log\u2081\u2080(\u03a9\u00b7m) | `ILD`, `RESD`, `RT`, `LLD`, `RES_DEEP` | \u03a9\u00b7m \u2192 log\u2081\u2080: np.log10() |
| `CALI` | in | `CALIPER`, `CAL`, `HCAL` | cm \u2192 in: \u00d7 0.3937 |
| `MEASURED_TOC` | wt% | `TOC`, `TOC_MEAS`, `PYRO_TOC`, `LECO_TOC` | None |

**Alias Resolution Rules:**
1. **Normalize** every raw source name before lookup: Unicode NFKC, strip whitespace, uppercase, collapse runs of non-alphanumeric characters to a single `_`, strip leading/trailing `_`, and drop a trailing LAS unit suffix after `.`/`:` (e.g. `ILD.OHMM` -> `ILD`).
2. **Resolve** the normalized name against canonical names and aliases above. Every canonical mnemonic may be produced by **at most one** source column; two source columns resolving to the same canonical name (e.g. `ILD` and `RT`) is an **ambiguous/duplicate mapping** and the file is rejected with `422 AMBIGUOUS_MAPPING`. Two source columns that normalize to the same string are likewise rejected.
3. **Project** only after resolution: the stored Parquet contains `WELL_ID`, `DEPTH_M`, the resolved allowlisted acquisition logs, and (optionally) `MEASURED_TOC`. Unmapped columns are dropped and listed in `CurveValidationResult.dropped_columns`.
4. **Record provenance:** for each stored canonical column, persist `{source_name, normalized_name, source_unit, conversion}` in `well_curves.curve_provenance_json`.

### 2.1a Predictor Allowlist & Leakage Firewall

**Predictor allowlist (acquisition logs only):**

| Canonical Predictor | Source |
|---------------------|--------|
| `GR` | Gamma ray log |
| `RHOB` | Bulk density log |
| `NPHI` | Neutron porosity log |
| `DT` | Compressional sonic log |
| `LOG10_RES` | Deep resistivity (log10-transformed) |
| `CALI` | Caliper log |

No other column may enter the predictor matrix `X`. The only derived feature is `DELTA_LOG_R`, produced **internally** by the fold-fitted `PasseyDeltaLogRTransformer` (Section 2.7).

**Leakage regex (substring-search semantics):**
```python
LEAKAGE_PATTERN = re.compile(r"(?i)(toc|passey|lom|rx_eval|stdev|pyrolysis|s1|s2)")

def is_leaky(name: str) -> bool:
    return LEAKAGE_PATTERN.search(name) is not None   # search(), never match()/fullmatch()
```
The pattern is applied to **both** the raw source name (as uploaded, before normalization) **and** the resolved canonical name. A hit on either rejects the column.

**Reserved / forbidden predictor names** (rejected whether uploaded as a predictor-bearing column or requested in `predictor_columns`, with `400 LEAKAGE_DETECTED` or `400 FORBIDDEN_PREDICTOR`):
- `WELL_ID`, `DEPTH_M`, and every alias of either (Section 2.1)
- `DELTA_LOG_R` (and any column normalizing to it) - reserved strictly for the internal fold-fitted transformer output
- Any name not in the allowlist above

**Target exemption:** `MEASURED_TOC` (and its aliases) is accepted **only** as the target label column `y`. It is never projected into `X`, never returned by the feature schema as a predictor, and the leakage firewall reports it under `target_column`, not `blocked_columns`.

**Run manifest:** The effective predictor list (post-allowlist, post-firewall, in final column order) and the per-curve provenance (raw source name -> canonical name per well/curve version) are recorded in `experiment_input_manifests.feature_schema_json` and in the assurance gate `leakage_firewall` check.

### 2.2 Physical Bounds Validation (Pandera Schema)

```python
import pandera as pa
from pandera import Column, Check, Index

PHYSICAL_BOUNDS = {
    "GR": (0.0, 500.0),           # gAPI
    "RHOB": (1.0, 3.5),           # g/cm\u00b3
    "NPHI": (-0.15, 1.0),         # v/v (negative for gas effect)
    "DT": (40.0, 200.0),          # \u00b5s/ft
    "LOG10_RES": (-2.0, 6.0),     # log\u2081\u2080(\u03a9\u00b7m)
    "CALI": (4.0, 24.0),          # inches
    "MEASURED_TOC": (0.0, 30.0),  # wt%
}

NULL_VALUE = -999.25  # LAS null sentinel

well_curves_schema = pa.DataFrameSchema(
    columns={
        "WELL_ID": Column(str, nullable=False),
        "DEPTH_M": Column(
            float,
            checks=[
                Check.greater_than(0),
                Check.less_than(15000),  # Max drilling depth
            ],
            nullable=False,
        ),
        "GR": Column(
            float,
            checks=[
                Check.in_range(*PHYSICAL_BOUNDS["GR"]),
            ],
            nullable=True,
        ),
        "RHOB": Column(
            float,
            checks=[
                Check.in_range(*PHYSICAL_BOUNDS["RHOB"]),
            ],
            nullable=True,
        ),
        "NPHI": Column(
            float,
            checks=[
                Check.in_range(*PHYSICAL_BOUNDS["NPHI"]),
            ],
            nullable=True,
        ),
        "DT": Column(
            float,
            checks=[
                Check.in_range(*PHYSICAL_BOUNDS["DT"]),
            ],
            nullable=True,
        ),
        "LOG10_RES": Column(
            float,
            checks=[
                Check.in_range(*PHYSICAL_BOUNDS["LOG10_RES"]),
            ],
            nullable=True,
        ),
        "CALI": Column(
            float,
            checks=[
                Check.in_range(*PHYSICAL_BOUNDS["CALI"]),
            ],
            nullable=True,
        ),
        "MEASURED_TOC": Column(
            float,
            checks=[
                Check.in_range(*PHYSICAL_BOUNDS["MEASURED_TOC"]),
            ],
            nullable=True,
        ),
    },
    index=pa.Index(int, name="index"),
    strict="filter",  # Drop unknown columns
    coerce=True,
)
```

### 2.3 Null Handling Rules

| Scenario | Action |
|----------|--------|
| Value equals `-999.25` | Replace with `np.nan` |
| Value is empty string | Replace with `np.nan` |
| Value outside physical bounds | Replace with `np.nan`, log warning |
| `DEPTH_M` is null | **Reject entire row** |
| `WELL_ID` is null | **Reject entire file** |

### 2.4 Monotone Depth Index Validation

```python
def validate_monotone_depth(df: pd.DataFrame) -> bool:
    """
    Validates that DEPTH_M is strictly monotonically increasing.

    Returns:
        True if valid, raises ValidationError otherwise.

    Raises:
        ValidationError: If depth is not strictly monotonic.
    """
    depth = df["DEPTH_M"].values
    if not np.all(np.diff(depth) > 0):
        non_monotonic_indices = np.where(np.diff(depth) <= 0)[0]
        raise ValidationError(
            f"Non-monotonic depth at indices: {non_monotonic_indices.tolist()}"
        )
    return True
```

### 2.5 Caliper Washout Detection Criteria

**Washout Definition:** A borehole interval where caliper exceeds bit size by a threshold, indicating potential log quality degradation.

```python
@dataclass
class WashoutInterval:
    start_depth_m: float
    end_depth_m: float
    max_caliper_in: float
    bit_size_in: float
    severity: Literal["minor", "moderate", "severe"]

def detect_washouts(
    df: pd.DataFrame,
    bit_size_in: float = 8.5,
    minor_threshold: float = 1.1,    # 10% over bit size
    moderate_threshold: float = 1.25, # 25% over bit size
    severe_threshold: float = 1.5,    # 50% over bit size
    min_interval_m: float = 0.5,      # Minimum interval thickness
) -> list[WashoutInterval]:
    """
    Detects washout intervals based on caliper/bit-size ratio.

    Severity Levels:
    - minor: 1.1 <= ratio < 1.25
    - moderate: 1.25 <= ratio < 1.5
    - severe: ratio >= 1.5
    """
    # Implementation: Run-length encoding of washout flags
    # Returns list of WashoutInterval objects
```

### 2.6 Pydantic v2 Ingest Payload Schema

```python
from pydantic import BaseModel, Field, field_validator
from typing import Literal
import re

LEAKAGE_PATTERN = re.compile(
    r"(?i)(toc|passey|lom|rx_eval|stdev|pyrolysis|s1|s2)"
)  # applied with .search() to raw AND canonical names (Section 2.1a)

PREDICTOR_ALLOWLIST: frozenset[str] = frozenset(
    {"GR", "RHOB", "NPHI", "DT", "LOG10_RES", "CALI"}
)
RESERVED_NON_PREDICTORS: frozenset[str] = frozenset(
    {"WELL_ID", "DEPTH_M", "DELTA_LOG_R"}  # plus all aliases of WELL_ID / DEPTH_M
)
TARGET_COLUMN = "MEASURED_TOC"

class CurveIngestPayload(BaseModel):
    """Validated payload for LAS/CSV curve ingest."""

    well_id: str = Field(..., min_length=1, max_length=64)
    file_format: Literal["LAS", "CSV"] = Field(...)
    depth_unit: Literal["m", "ft"] = Field(default="m")
    null_value: float = Field(default=-999.25)
    bit_size_in: float = Field(default=8.5, ge=4.0, le=24.0)

    @field_validator("well_id")
    @classmethod
    def validate_well_id(cls, v: str) -> str:
        # Sanitize well ID: alphanumeric, dashes, underscores only
        if not re.match(r"^[A-Za-z0-9_-]+$", v):
            raise ValueError("well_id must be alphanumeric with dashes/underscores")
        return v

class CurveValidationResult(BaseModel):
    """Result of curve validation."""

    is_valid: bool
    row_count: int
    depth_range: tuple[float, float]
    available_mnemonics: list[str]
    has_measured_toc: bool
    null_counts: dict[str, int]
    out_of_bounds_counts: dict[str, int]
    washout_intervals: list[WashoutInterval]
    blocked_columns: list[str]  # Raw/canonical names hit by leakage regex or reserved list
    dropped_columns: list[str]  # Unmapped source columns not projected
    curve_provenance: dict[str, dict[str, str]]  # canonical -> {source_name, source_unit, conversion}
    warnings: list[str]
    errors: list[str]
```

### 2.7 Fold-Isolated Passey DeltaLogR Transformer

**Critical Invariant:** This transformer MUST be fit strictly within cross-validation training folds. It must NOT see test/holdout data during fitting.

```python
from sklearn.base import BaseEstimator, TransformerMixin
import numpy as np
import pandas as pd

class PasseyDeltaLogRTransformer(BaseEstimator, TransformerMixin):
    """
    Computes Passey DeltaLogR for TOC estimation.

    DeltaLogR = log10(R/R_baseline) + 0.02 * (DT - DT_baseline)

    CRITICAL: Must be used inside sklearn Pipeline with cross-validation.
    The baseline parameters are fit ONLY on training fold data.

    Attributes:
        baseline_percentile (int): Percentile for baseline computation (default: 10)
        r_baseline_ (float): Fitted resistivity baseline (log10 scale)
        dt_baseline_ (float): Fitted sonic baseline (\u00b5s/ft)
    """

    def __init__(self, baseline_percentile: int = 10):
        self.baseline_percentile = baseline_percentile

    def fit(self, X: pd.DataFrame, y=None) -> "PasseyDeltaLogRTransformer":
        """
        Fit baseline parameters on training data only.

        Args:
            X: DataFrame with columns ['LOG10_RES', 'DT']
            y: Ignored (for sklearn compatibility)

        Returns:
            self
        """
        if "LOG10_RES" not in X.columns or "DT" not in X.columns:
            raise PasseyFitError("X must contain 'LOG10_RES' and 'DT' columns")
        if "DELTA_LOG_R" in X.columns:
            raise PasseyFitError("DELTA_LOG_R is reserved and must not be an input column")

        # Baselines use ONLY rows where BOTH logs are finite (paired sample)
        res = X["LOG10_RES"].to_numpy(dtype=float)
        dt = X["DT"].to_numpy(dtype=float)
        paired = np.isfinite(res) & np.isfinite(dt)
        if not paired.any():
            # Clean, sanitized failure -> experiment.fail (no stack trace exposed)
            raise PasseyFitError("No paired finite LOG10_RES/DT samples in training fold")

        # 10th percentile with linear interpolation, training fold only
        self.r_baseline_ = float(np.percentile(
            res[paired], self.baseline_percentile, method="linear"
        ))
        self.dt_baseline_ = float(np.percentile(
            dt[paired], self.baseline_percentile, method="linear"
        ))
        self.n_paired_ = int(paired.sum())
        self.feature_names_in_ = np.asarray(X.columns, dtype=object)

        return self

    def transform(self, X: pd.DataFrame) -> pd.DataFrame:
        """
        Compute DeltaLogR using fitted baselines.

        Args:
            X: DataFrame with columns ['LOG10_RES', 'DT']

        Returns:
            DataFrame with added 'DELTA_LOG_R' column
        """
        if not hasattr(self, "r_baseline_"):
            raise RuntimeError("Transformer must be fit before transform")

        X = X.copy()
        X["DELTA_LOG_R"] = (
            (X["LOG10_RES"] - self.r_baseline_) +
            0.02 * (X["DT"] - self.dt_baseline_)
        )

        return X

    def get_feature_names_out(self, input_features=None):
        """Return output feature names for sklearn pipeline compatibility."""
        return np.asarray([*self.feature_names_in_, "DELTA_LOG_R"], dtype=object)
```

**Fold-Isolation Rules:**
- The **entire** `Pipeline` (Passey transformer, median imputer, scaler/selector, model) is `sklearn.base.clone()`d for every fit: every CV fold, every MAPIE resampling fit, the final full-development fit, and any holdout evaluation fit. No fitted state is reused across fits.
- `SimpleImputer(strategy="median")` fails cleanly (sanitized `experiment.fail`, code `ALL_NAN_FEATURE`) if any predictor is all-NaN within a training fold; `keep_empty_features=False` silently dropping a column is **not** permitted.
- `WELL_ID` and `DEPTH_M` are never columns of `X` (nor of the SHAP input matrix). Groups are passed separately via `groups=`; depth is carried only in side-car arrays for reporting.

**Usage in Cross-Validation Pipeline:**
```python
from sklearn.base import clone
from sklearn.pipeline import Pipeline
from sklearn.model_selection import cross_val_predict, LeaveOneGroupOut

template = Pipeline([
    ("passey", PasseyDeltaLogRTransformer(baseline_percentile=10)),
    ("imputer", SimpleImputer(strategy="median")),
    ("scaler", StandardScaler()),
    ("model", RandomForestRegressor(random_state=42)),
])

# X contains ONLY allowlisted predictors; groups = canonical physical_well_key
logo = LeaveOneGroupOut()
predictions = cross_val_predict(
    clone(template), X, y, groups=groups, cv=logo   # cross_val_predict clones per fold
)
```

---

## 3. Versioned API & Security Contract (/api/v1/)

### 3.1 Base URL and Headers

**Base URL:** `/api/v1`

**Required Headers (all data endpoints):**

| Header | Type | Required | Description |
|--------|------|----------|-------------|
| `Authorization` | `Bearer <JWT>` | Yes | OAuth2 JWT access token |
| `X-Data-Partition-ID` | `string` | Yes | Tenant isolation key; must equal JWT `tenant_id` |
| `Idempotency-Key` | `string` (1-255 chars, `^[A-Za-z0-9_.:-]+$`) | Yes on `POST /wells/{well_id}/curves/ingest` and `POST /experiments` | Scoped to partition + principal + operation (Section 1.1.3c) |
| `X-Request-ID` | `UUID` | No | Client-provided request correlation ID |

**Partition header binding (evaluated in this order, before any DB lookup):**

| Condition | Status | Code |
|-----------|--------|------|
| `X-Data-Partition-ID` absent, present more than once (repeated header or comma-joined values), empty, or not matching `^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$` | 400 | `INVALID_PARTITION_HEADER` |
| `Authorization` absent/malformed, or JWT fails any check in Section 3.2.1 | 401 | `UNAUTHORIZED` |
| Header value != JWT `tenant_id` (exact byte comparison, no case folding) | 403 | `TENANT_MISMATCH` |
| Role lacks permission for `(method, route)` (Section 3.2.3) | 403 | `FORBIDDEN` |
| Resource does not exist **or** belongs to another partition | 404 | `NOT_FOUND` (byte-identical body shape and message for both cases; no timing-dependent branching on foreign existence) |

Header-format (400) is checked first so malformed requests are rejected without token parsing side effects; 401/403 are returned before any tenant data is queried. Lookups are always executed under RLS (Section 1.1.7), so foreign rows are indistinguishable from nonexistent ones.

### 3.2 Authentication & Authorization

#### 3.2.1 OAuth2/JWT Configuration (Offline Issuer)

```json
{
  "issuer": "${OAUTH_ISSUER}",
  "audience": "petrovault-api",
  "algorithms": ["RS256"],
  "trusted_keys_path": "/etc/petrovault/jwks/trusted_jwks.json",
  "required_token_type": "at+jwt",
  "max_token_lifetime_s": 3600,
  "clock_skew_leeway_s": 60
}
```

**Validation rules (all mandatory; any failure -> 401 `UNAUTHORIZED` with no reason detail):**
- Signature: **RS256 only**, verified against a locally trusted, offline JWKS/public-key file mounted read-only from the local PKI. There is **no** `jwks_uri`, no remote key fetching, and no `jku`/`x5u`/embedded `jwk` header honoring. `kid` must match a trusted key; `alg` must be exactly `RS256` (`none`, `HS*` rejected).
- `iss`: exact string match to configured offline issuer.
- `aud`: must contain `petrovault-api`.
- Token type: JOSE header `typ` must equal `at+jwt` (access tokens only; ID/refresh tokens rejected).
- `sub`: required, non-empty string.
- `iat`: required, not in the future beyond leeway; `exp - iat <= max_token_lifetime_s`.
- `exp`: required, strictly in the future (with leeway).
- `tenant_id`: required, matches the partition regex above.
- `roles`: required array; unknown roles are ignored (never grant).

#### 3.2.2 JWT Claims Structure

```json
{
  "sub": "user-uuid",
  "email": "user@example.com",
  "tenant_id": "tenant-abc",
  "roles": ["viewer", "analyst"],
  "permissions": ["export:script"],
  "exp": 1700000000,
  "iat": 1699996400,
  "iss": "petrovault-offline-issuer",
  "aud": "petrovault-api"
}
```

`permissions` carries explicit fine-grained grants that roles alone never imply: `export:script` and `export:real_data`.

#### 3.2.3 RBAC Permission Matrix (Default-Deny)

Authorization is keyed by `(HTTP method, route template)`. Any `(method, route)` pair not listed below is **denied** (403 for authenticated callers), including newly added routes until explicitly registered. All roles - including `admin` - are scoped to the verified partition only; there is no cross-partition or global admin.

| Method + Route | viewer | analyst | admin | Additional condition |
|----------------|--------|---------|-------|----------------------|
| `GET /wells` | \u2713 | \u2713 | \u2713 | |
| `GET /wells/{well_id}` | \u2713 | \u2713 | \u2713 | |
| `POST /wells` | \u2717 | \u2713 | \u2713 | |
| `PUT /wells/{well_id}` | \u2717 | \u2713 | \u2713 | |
| `DELETE /wells/{well_id}` | \u2717 | \u2717 | \u2713 | |
| `POST /wells/{well_id}/curves/ingest` | \u2717 | \u2713 | \u2713 | `Idempotency-Key` required |
| `GET /ingest/jobs/{job_id}` | \u2713 | \u2713 | \u2713 | |
| `GET /wells/{well_id}/curves` | \u2713 | \u2713 | \u2713 | |
| `GET /experiments` | \u2713 | \u2713 | \u2713 | |
| `POST /experiments` | \u2717 | \u2713 | \u2713 | `Idempotency-Key` required |
| `GET /experiments/{id}` | \u2713 | \u2713 | \u2713 | |
| `POST /experiments/{id}/cancel` | \u2717 | \u2713\* | \u2713 | \*analyst only if `created_by == sub`; otherwise partition admin |
| `GET /experiments/{id}/predictions` | \u2713 | \u2713 | \u2713 | |
| `GET /experiments/{id}/shap` | \u2713 | \u2713 | \u2713 | |
| `GET /experiments/{id}/export/script` | \u2717 | \u2713\* | \u2713\* | \*requires `export:script` permission; non-synthetic verification rows additionally require `export:real_data` |
| `GET /experiments/{id}/export/certificate` | \u2713 | \u2713 | \u2713 | |
| `GET /audit/ledger` | \u2717 | \u2717 | \u2713 | |
| `POST /audit/ledger/verify` | \u2717 | \u2717 | \u2713 | |
| `GET /healthz`, `GET /readyz` | public | public | public | No tenant data |

### 3.3 Sanitized Error Response Envelope

**All 4xx/5xx responses - including framework-generated 404/405, 413 (body size), 422 (request validation), 429, 500, and readiness 503 - use exactly this envelope (zero stack traces, no exception class names, no SQL, no object keys, no file paths). Framework default handlers (`RequestValidationError`, `HTTPException`, Starlette size limits) are overridden to emit it:**

```json
{
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "Human-readable error description",
    "request_id": "uuid-from-header-or-generated",
    "timestamp": "2024-01-15T10:30:00Z",
    "details": [
      {
        "field": "well_id",
        "issue": "must match pattern ^[A-Za-z0-9_-]+$"
      }
    ]
  }
}
```

**Error Codes:**

| HTTP Status | Error Code | Description |
|-------------|------------|-------------|
| 400 | `VALIDATION_ERROR` | Request validation failed |
| 400 | `INVALID_PARTITION_HEADER` | `X-Data-Partition-ID` missing, duplicated, or malformed |
| 400 | `MISSING_IDEMPOTENCY_KEY` | Required `Idempotency-Key` absent or malformed |
| 400 | `LEAKAGE_DETECTED` | Blocked predictor column detected |
| 400 | `FORBIDDEN_PREDICTOR` | Reserved or non-allowlisted predictor requested |
| 401 | `UNAUTHORIZED` | Missing or invalid JWT |
| 403 | `FORBIDDEN` | Insufficient role/permission for method + route |
| 403 | `TENANT_MISMATCH` | X-Data-Partition-ID != JWT `tenant_id` |
| 404 | `NOT_FOUND` | Resource not found or not in caller's partition (indistinguishable) |
| 405 | `METHOD_NOT_ALLOWED` | Method not supported on route |
| 409 | `CONFLICT` | Resource conflict (e.g., duplicate well_id within partition; terminal-state race lost) |
| 409 | `IDEMPOTENCY_CONFLICT` | `Idempotency-Key` reused with a different request digest |
| 413 | `PAYLOAD_TOO_LARGE` | File exceeds size limit |
| 422 | `UNPROCESSABLE_ENTITY` | Semantic/request-schema validation failed |
| 422 | `AMBIGUOUS_MAPPING` | Two source columns resolve to the same canonical mnemonic |
| 422 | `DATA_GRADE_BLOCKED` | Preflight data grade D; training refused (Section 4.2) |
| 422 | `INSUFFICIENT_WELLS` | Protocol B with fewer than 3 development wells |
| 429 | `RATE_LIMITED` | Rate limit exceeded |
| 500 | `INTERNAL_ERROR` | Server error (details logged, not exposed) |
| 503 | `SERVICE_UNAVAILABLE` | Dependency unavailable (including `/readyz` not-ready) |

**Envelope rules:** `details[].issue` strings are drawn from a fixed message catalog with interpolated values limited to column names, counts, and bounds. Response headers on every error include `Cache-Control: private, no-store` (for data endpoints) and `Content-Type: application/json`. Request IDs are echoed only if they parse as UUIDs; otherwise a server UUID is generated.

### 3.4 Endpoint Specifications

---

#### 3.4.1 Health Check Endpoints

**GET /healthz** (Liveness Probe)

No authentication required.

**Response 200:**
```json
{
  "status": "ok",
  "timestamp": "2024-01-15T10:30:00Z"
}
```

---

**GET /readyz** (Readiness Probe)

No authentication required.

**Response 200:**
```json
{
  "status": "ready",
  "checks": {
    "database": "ok",
    "redis": "ok",
    "minio": "ok"
  },
  "timestamp": "2024-01-15T10:30:00Z"
}
```

Readiness returns 200 only after DB migrations are at head, MinIO buckets/Object Lock/policies are bootstrapped, and the trusted JWKS file is loaded.

**Response 503 (sanitized envelope; dependency names only, no hosts/ports/errors):**
```json
{
  "error": {
    "code": "SERVICE_UNAVAILABLE",
    "message": "Service not ready",
    "request_id": "uuid",
    "timestamp": "2024-01-15T10:30:00Z",
    "details": [
      {"field": "redis", "issue": "unavailable"}
    ]
  }
}
```

---

#### 3.4.2 Well Management Endpoints

**POST /wells**

Creates a new well record.

**Request Body:**
```json
{
  "well_id": "WELL-001",
  "well_name": "Discovery Well 1",
  "field_name": "Permian Basin",
  "operator": "PetroCo",
  "latitude": 31.9505,
  "longitude": -102.0778,
  "kb_elevation_m": 1050.5,
  "total_depth_m": 4500.0,
  "metadata": {}
}
```

**Response 201:**
```json
{
  "id": "uuid",
  "well_id": "WELL-001",
  "well_name": "Discovery Well 1",
  "tenant_id": "tenant-abc",
  "created_at": "2024-01-15T10:30:00Z"
}
```

**Response 409 (Duplicate):**
```json
{
  "error": {
    "code": "CONFLICT",
    "message": "Well with well_id 'WELL-001' already exists",
    "request_id": "uuid"
  }
}
```

---

#### 3.4.3 Curve Ingest Endpoints

**POST /wells/{well_id}/curves/ingest**

Uploads and validates LAS or CSV curve data.

**Request:** `multipart/form-data`

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `file` | `file` | Yes | LAS or CSV file (max 100MB) |
| `file_format` | `string` | Yes | "LAS" or "CSV" |
| `depth_unit` | `string` | No | "m" (default) or "ft" |
| `null_value` | `number` | No | Null sentinel (default: -999.25) |
| `bit_size_in` | `number` | No | Bit size for washout detection (default: 8.5) |

**Required headers:** standard headers plus `Idempotency-Key`.

**Synchronous acceptance sequence (all steps complete before 202 is returned):**
1. Partition/JWT/RBAC checks (Section 3.1); well resolved under RLS (foreign/nonexistent -> 404).
2. Stream the upload to `petrovault-raw` via the storage broker while computing SHA-256; enforce 100 MB limit (413).
3. Re-read the stored object's `version_id` and verify the stored bytes' SHA-256 equals the streamed digest; on mismatch -> 503 and no job is created.
4. Compute the request digest (method, route, canonical form fields, file SHA-256) and apply idempotency (Section 1.1.3c): same key + same digest -> replay the original 202 with the original `job_id`; same key + different digest -> 409 `IDEMPOTENCY_CONFLICT`.
5. In one DB transaction: insert `ingest_jobs` row (with `raw_minio_key`, `raw_version_id`, `raw_sha256`), insert `idempotency_keys`, append `curves.ingest` audit record (Section 1.1.4).
6. After commit, enqueue the Celery task with **only** the opaque `job_id` (Section 3.5).

**Response 202 (Accepted for async processing):**
```json
{
  "job_id": "uuid",
  "status": "pending",
  "well_id": "WELL-001",
  "raw_sha256": "hex",
  "message": "Curve ingest job queued"
}
```

Content validation (physical bounds, monotone depth, alias resolution, leakage firewall) runs asynchronously; its failures are reported through `GET /ingest/jobs/{job_id}`, never through the 202 response.

---

**GET /ingest/jobs/{job_id}**

Returns the status and sanitized validation outcome of an ingest job. Foreign or nonexistent `job_id` -> identical 404.

**Response 200 (Succeeded):**
```json
{
  "job_id": "uuid",
  "status": "succeeded",
  "well_id": "WELL-001",
  "curve_version": 3,
  "sha256": "hex-of-final-parquet",
  "validation": {
    "row_count": 15000,
    "available_mnemonics": ["GR", "RHOB", "NPHI", "DT", "LOG10_RES", "CALI", "MEASURED_TOC"],
    "dropped_columns": ["SP"],
    "warnings": []
  },
  "created_at": "2024-01-15T10:30:00Z",
  "completed_at": "2024-01-15T10:30:42Z"
}
```

**Response 200 (Failed - validation):**
```json
{
  "job_id": "uuid",
  "status": "failed",
  "well_id": "WELL-001",
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "Curve validation failed",
    "details": [
      {"field": "RHOB", "issue": "152 values outside physical bounds [1.0, 3.5]"},
      {"field": "DEPTH_M", "issue": "Non-monotonic depth at indices [1523, 1524]"}
    ]
  }
}
```

**Response 200 (Failed - leakage):**
```json
{
  "job_id": "uuid",
  "status": "failed",
  "well_id": "WELL-001",
  "error": {
    "code": "LEAKAGE_DETECTED",
    "message": "Blocked columns detected in input",
    "details": [
      {"field": "columns", "issue": "Columns ['PASSEY_DLOR', 'TOC_CALC'] match leakage pattern"}
    ]
  }
}
```

The embedded `error` object follows the same sanitized catalog as Section 3.3.

---

**GET /wells/{well_id}/curves**

Retrieves curve metadata and data.

**Query Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `version` | `integer` | No | Specific version (default: latest) |
| `format` | `string` | No | "json" (default) or "parquet" |
| `columns` | `string[]` | No | Filter specific columns |
| `depth_min` | `number` | No | Minimum depth filter |
| `depth_max` | `number` | No | Maximum depth filter |

**Response 200 (JSON format):**
```json
{
  "well_id": "WELL-001",
  "version": 3,
  "row_count": 15000,
  "depth_range": [1000.0, 4500.0],
  "depth_step_m": 0.1524,
  "available_mnemonics": ["GR", "RHOB", "NPHI", "DT", "LOG10_RES", "CALI", "MEASURED_TOC"],
  "has_measured_toc": true,
  "data": [
    {"DEPTH_M": 1000.0, "GR": 75.2, "RHOB": 2.45, ...},
    {"DEPTH_M": 1000.1524, "GR": 76.1, "RHOB": 2.44, ...}
  ]
}
```

**Response 200 (Parquet format):** Binary Parquet file download, served by the storage broker from the manifest-recorded `minio_key` + `minio_version_id` after SHA-256 verification. Response includes `Cache-Control: private, no-store` and `X-Content-SHA256`.

---

#### 3.4.4 Experiment Endpoints

**POST /experiments**

Creates and queues an ML experiment.

**Request Body:**
```json
{
  "experiment_name": "Protocol B - XGBoost - Run 1",
  "protocol": "B",
  "model_type": "XGBoost",
  "random_seed": 42,
  "well_ids": ["WELL-001", "WELL-002", "WELL-003", "WELL-004", "WELL-005"],
  "holdout_well_id": "WELL-003",
  "predictor_columns": ["GR", "RHOB", "NPHI", "DT", "LOG10_RES"],
  "hyperparameters": {
    "n_estimators": 500,
    "max_depth": 6,
    "learning_rate": 0.1
  },
  "conformal_alpha": 0.10
}
```

**Required headers:** standard headers plus `Idempotency-Key`.

**Validation Rules:**
- `protocol` must be "A" or "B"
- `model_type` must be one of: "RandomForest", "GradientBoosting", "LightGBM", "XGBoost"
- `conformal_alpha` must equal `0.10`
- `holdout_well_id` is optional for both protocols; if present it must be in `well_ids` and is **reserved before any data-dependent step** (never used for CV, imputation, scaling, Passey baselines, drift reference, or calibration)
- `well_ids` are canonicalized to `physical_well_key` before any check; two entries aliasing the same physical well are de-duplicated, and a holdout aliasing a development well is rejected (422)
- Protocol B requires **>= 3 distinct development wells** (`well_ids` minus holdout, after canonicalization); otherwise 422 `INSUFFICIENT_WELLS`
- `predictor_columns` must be a non-empty, duplicate-free subset of the allowlist `GR, RHOB, NPHI, DT, LOG10_RES, CALI` (Section 2.1a). Requests are rejected if any entry:
  - is `WELL_ID`, `DEPTH_M`, an alias of either, or `DELTA_LOG_R` (400 `FORBIDDEN_PREDICTOR`)
  - matches regex `(?i)(toc|passey|lom|rx_eval|stdev|pyrolysis|s1|s2)` via substring search on the requested name or its resolved canonical name (400 `LEAKAGE_DETECTED`)
  - is not in the allowlist after alias normalization (400 `FORBIDDEN_PREDICTOR`)
- `MEASURED_TOC` is accepted only as the (implicit, fixed) target, never in `predictor_columns`
- All specified `well_ids` must have a current curve version with `MEASURED_TOC`
- Preflight data grade (Section 4.2) computed on the frozen inputs must not be **D**; otherwise 422 `DATA_GRADE_BLOCKED` and no experiment is queued

**Acceptance (single transaction):** resolve each well's current curve version under RLS; create `experiment_input_manifests` freezing curve versions, MinIO version IDs, SHA-256 digests, the effective feature schema, and the split definition (protocol, CV strategy, seed, groups, development wells, reserved holdout); insert the `experiments` row; record the idempotency key; append `experiment.create` to the audit ledger. After commit, enqueue only the opaque experiment `id` (Section 3.5).

**Response 202:**
```json
{
  "id": "uuid",
  "experiment_name": "Protocol B - XGBoost - Run 1",
  "status": "pending",
  "input_manifest_sha256": "hex",
  "created_at": "2024-01-15T10:30:00Z",
  "message": "Experiment queued for execution"
}
```

**Response 422 (Preflight Grade D):**
```json
{
  "error": {
    "code": "DATA_GRADE_BLOCKED",
    "message": "Preflight data grade D: training blocked",
    "request_id": "uuid",
    "timestamp": "2024-01-15T10:30:00Z",
    "details": [
      {"field": "physical_bounds", "issue": "check failed"}
    ]
  }
}
```

**Response 400 (Leakage Detected):**
```json
{
  "error": {
    "code": "LEAKAGE_DETECTED",
    "message": "Predictor columns contain blocked patterns",
    "details": [
      {
        "field": "predictor_columns",
        "issue": "Column 'TOC_ESTIMATE' matches leakage pattern (?i)(toc|passey|lom|rx_eval|stdev|pyrolysis|s1|s2)"
      }
    ]
  }
}
```

---

**GET /experiments/{id}**

Retrieves experiment status and results.

**Response 200 (Completed):**
```json
{
  "id": "uuid",
  "experiment_name": "Protocol B - XGBoost - Run 1",
  "protocol": "B",
  "model_type": "XGBoost",
  "status": "completed",
  "holdout_well_id": "WELL-003",
  "evaluation_label": "blind_well",
  "metrics": {
    "pooled_oof": {
      "n_samples": 12000, "n_wells": 4,
      "rmse": 0.823, "mae": 0.612,
      "r2": {"value": 0.891, "reason": null, "n_samples": 12000},
      "coverage_90": 0.912, "mpiw_90": 1.45
    },
    "per_well": [
      {
        "well_id": "WELL-001", "n_samples": 3000,
        "rmse": 0.81, "mae": 0.60,
        "r2": {"value": 0.88, "reason": null, "n_samples": 3000},
        "coverage_90": 0.90, "mpiw_90": 1.41
      }
    ],
    "holdout": {
      "well_id": "WELL-003", "n_samples": 1500,
      "rmse": 0.91, "mae": 0.70,
      "r2": {"value": null, "reason": "constant_target", "n_samples": 1500},
      "coverage_90": 0.89, "mpiw_90": 1.50
    },
    "coverage_note": "90% is nominal marginal coverage; depth samples within a well are correlated, so empirical coverage is not an independent-sample guarantee."
  },
  "predictor_columns": ["GR", "RHOB", "NPHI", "DT", "LOG10_RES"],
  "started_at": "2024-01-15T10:31:00Z",
  "completed_at": "2024-01-15T10:35:00Z"
}
```

**Response 200 (Running):**
```json
{
  "id": "uuid",
  "status": "running",
  "progress": {
    "current_fold": 3,
    "total_folds": 5,
    "current_phase": "training"
  }
}
```

**Response 200 (Failed):**
```json
{
  "id": "uuid",
  "status": "failed",
  "error_message": "Insufficient training data: minimum 100 samples required"
}
```

---

**POST /experiments/{id}/cancel**

Authorized for the submitting analyst (`experiments.created_by == sub`) or a partition admin; any other caller receives 403. Executes the conditional terminal transition in Section 1.1.3 (first terminal commit wins).

**Response 200 (Cancelled):**
```json
{"id": "uuid", "status": "cancelled", "completed_at": "2024-01-15T10:33:00Z"}
```

**Response 409 (Already terminal - completion or failure committed first):**
```json
{
  "error": {
    "code": "CONFLICT",
    "message": "Experiment already in a terminal state",
    "request_id": "uuid",
    "timestamp": "2024-01-15T10:33:00Z",
    "details": [{"field": "status", "issue": "completed"}]
  }
}
```

---

**GET /experiments/{id}/predictions**

Retrieves depth-track predictions with 90% conformal intervals. `set=oof` returns out-of-fold predictions for development wells; `set=holdout` returns predictions for the reserved holdout well (if any).

**Query Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `set` | `string` | No | "oof" (default) or "holdout" |
| `well_id` | `string` | No | Filter to one well |
| `format` | `string` | No | "json" (default) or "parquet" |

**Response 200:**
```json
{
  "experiment_id": "uuid",
  "set": "holdout",
  "holdout_well_id": "WELL-003",
  "evaluation_label": "blind_well",
  "predictions": [
    {
      "well_id": "WELL-003",
      "depth_m": 2000.0,
      "measured_toc": 2.5,
      "lower_90": 1.8,
      "prediction": 2.3,
      "upper_90": 2.8,
      "residual": 0.2
    }
  ],
  "summary": {
    "row_count": 1500,
    "depth_range": [2000.0, 3500.0],
    "nominal_coverage": 0.90
  }
}
```

`evaluation_label` is `"blind_well"` for Protocol B and `"within_well_interpolation"` for Protocol A. All numeric fields are finite; non-finite values are a server error, never serialized.

---

**GET /experiments/{id}/shap**

Retrieves SHAP explanations.

**Query Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `scope` | `string` | No | "global" (default) or "well" |
| `well_id` | `string` | No | Required if scope="well" |
| `format` | `string` | No | "json" (default) or "parquet" |

**Response 200 (Global):**
```json
{
  "experiment_id": "uuid",
  "scope": "global",
  "feature_importance": [
    {"feature": "DT", "mean_abs_shap": 0.42},
    {"feature": "LOG10_RES", "mean_abs_shap": 0.38},
    {"feature": "GR", "mean_abs_shap": 0.25},
    {"feature": "RHOB", "mean_abs_shap": 0.18},
    {"feature": "NPHI", "mean_abs_shap": 0.12}
  ],
  "shap_values_summary": {
    "total_samples": 15000,
    "features": ["GR", "RHOB", "NPHI", "DT", "LOG10_RES"]
  }
}
```

**Response 200 (Per-Well):**
```json
{
  "experiment_id": "uuid",
  "scope": "well",
  "well_id": "WELL-003",
  "shap_values": [
    {
      "depth_m": 2000.0,
      "shap_GR": 0.15,
      "shap_RHOB": -0.08,
      "shap_NPHI": 0.22,
      "shap_DT": 0.45,
      "shap_LOG10_RES": 0.31
    }
  ]
}
```

---

**GET /experiments/{id}/export/script**

Exports the signed prediction-parity bundle (Section 5.7). Requires the `export:script` permission. By default the parity fixture is **synthetic** (`fixture_kind: "synthetic"`); requesting `include_real_rows=true` additionally requires `export:real_data` (403 `FORBIDDEN` otherwise). Available only after the parity gate has passed for this experiment. Appends `export.script` to the audit ledger.

**Query Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `include_real_rows` | `boolean` | No | Default `false`; requires `export:real_data` |

**Response 200:**
```json
{
  "experiment_id": "uuid",
  "files": {
    "predictor_template.py": "base64-encoded-content",
    "predictor_config.json": "base64-encoded-content",
    "fitted_pipeline.joblib": "base64-encoded-content",
    "requirements.lock": "base64-encoded-content",
    "parity_fixture.parquet": "base64-encoded-content",
    "parity_expected.json": "base64-encoded-content",
    "bundle_manifest.json": "base64-encoded-content",
    "bundle_manifest.sig": "base64-encoded-content"
  },
  "verification": {
    "fixture_kind": "synthetic",
    "parity_gate_passed": true,
    "row_count": 512,
    "coverage_hit_count": 463,
    "tolerance": {"abs": 1e-10, "rel": 1e-10},
    "bundle_manifest_sha256": "hex-hash",
    "signing_key_id": "pv-export-ed25519-2026-01"
  }
}
```

---

**GET /experiments/{id}/export/certificate**

Exports signed PDF assurance certificate.

**Query Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `format` | `string` | No | "pdf" (default) or "json" |

**Issuance preconditions:** experiment `completed`; evaluation data grade is not **D** (grade D blocks production certification - the certificate is not issued, 422 `DATA_GRADE_BLOCKED`); for Protocol A the certificate is labelled "within-well interpolation" and cannot claim blind-well generalization; a signed ledger checkpoint anchor covering the `experiment.complete` record exists in the WORM prefix (Section 3.4.5) - it is written before issuance if absent.

**Response 200 (PDF):** Binary PDF download with:
- Experiment metadata
- Protocol summary (A vs B)
- Model configuration
- Performance metrics with conformal coverage
- Hash chain verification status
- Digital signature (PKCS#7)

**Response 200 (JSON):**
```json
{
  "certificate": {
    "experiment_id": "uuid",
    "issued_at": "2024-01-15T10:40:00Z",
    "protocol": "B",
    "model_type": "XGBoost",
    "evaluation_label": "blind_well",
    "data_grade": "B",
    "metrics": {...},
    "audit_chain_valid": true,
    "audit_chain_length": 15,
    "anchored_checkpoint": {"sequence": 15, "record_hash": "sha256-hex", "anchor_version_id": "minio-version-id"},
    "signature": "base64-pkcs7-signature"
  }
}
```

---

#### 3.4.5 Audit Ledger Endpoints

**GET /audit/ledger**

Retrieves audit ledger entries (admin only).

**Query Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `resource_type` | `string` | No | Filter by resource type |
| `resource_id` | `uuid` | No | Filter by resource ID |
| `action` | `string` | No | Filter by action |
| `since` | `datetime` | No | Filter entries after timestamp |
| `limit` | `integer` | No | Max entries (default: 100, max: 1000) |
| `offset` | `integer` | No | Pagination offset |

**Response 200:**
```json
{
  "entries": [
    {
      "sequence": 42,
      "event_id": "uuid",
      "actor_id": "user-uuid",
      "action": "experiment.complete",
      "resource_type": "experiment",
      "resource_id": "exp-uuid",
      "payload_hash": "sha256-hex",
      "prev_hash": "sha256-hex",
      "record_hash": "sha256-hex",
      "created_at": "2024-01-15T10:35:00.123456Z"
    }
  ],
  "pagination": {
    "total": 150,
    "limit": 100,
    "offset": 0
  }
}
```

---

**POST /audit/ledger/verify**

Verifies hash chain integrity (admin only).

Verifies the caller's partition chain only. The snapshot is read in a single `REPEATABLE READ` transaction, every `payload_hash` and `record_hash` is recomputed (Section 1.1.4), sequence gaps and duplicate `prev_hash` values are flagged, and the chain is compared against the **latest signed checkpoint anchor** read from the WORM prefix (signature verified with the offline checkpoint public key). Records after the latest anchored sequence are reported explicitly as an unanchored tail.

**Request Body:**
```json
{
  "from_sequence": 1,
  "to_sequence": null
}
```

**Response 200 (Valid Chain):**
```json
{
  "valid": true,
  "verified_entries": 150,
  "first_sequence": 1,
  "last_sequence": 150,
  "latest_checkpoint": {
    "sequence": 148,
    "record_hash": "sha256-hex",
    "signature_valid": true,
    "matches_ledger": true,
    "anchor_version_id": "minio-version-id"
  },
  "unanchored_tail": {"from_sequence": 149, "to_sequence": 150, "count": 2},
  "verification_timestamp": "2024-01-15T10:45:00.000000Z"
}
```

**Response 200 (Invalid Chain):**
```json
{
  "valid": false,
  "verified_entries": 42,
  "first_sequence": 1,
  "last_sequence": 150,
  "break_at_sequence": 43,
  "break_reason": "record_hash_mismatch",
  "expected_hash": "sha256-hex",
  "actual_hash": "sha256-hex",
  "latest_checkpoint": {
    "sequence": 148,
    "record_hash": "sha256-hex",
    "signature_valid": true,
    "matches_ledger": false,
    "anchor_version_id": "minio-version-id"
  },
  "unanchored_tail": {"from_sequence": 149, "to_sequence": 150, "count": 2},
  "verification_timestamp": "2024-01-15T10:45:00.000000Z"
}
```

`break_reason` is one of `record_hash_mismatch`, `payload_hash_mismatch`, `prev_hash_mismatch`, `sequence_gap`, `checkpoint_mismatch`, `checkpoint_signature_invalid`. `unanchored_tail` is `null` when the latest anchor covers the chain head.

---

**Signed Checkpoint Anchors**

Written (a) upon every experiment reaching `completed` (after the `experiment.complete` record commits) and (b) before issuing any assurance certificate, if the latest anchor does not already cover the relevant record.

```json
{
  "ledger_id": "petrovault-audit-v1",
  "tenant_id": "tenant-abc",
  "sequence": 148,
  "record_hash": "sha256-hex",
  "signature": "base64-ed25519-signature"
}
```

- `signature` is Ed25519 over the RFC 8785 canonical JSON of `{ledger_id, tenant_id, sequence, record_hash}`, using the offline checkpoint signing key (local PKI; `signing_key_id` recorded in `ledger_checkpoints`).
- Stored at `petrovault-ledger-anchors/{tenant_id}/checkpoints/{sequence:020d}.json` in a bucket with Object Lock **COMPLIANCE** retention; the version ID is recorded in `ledger_checkpoints` and a `ledger.checkpoint` audit record is appended.
- Anchors are monotonic: a new anchor's `sequence` must exceed the previous anchor's.

---

### 3.5 Durable Async Execution Contract (Celery)

**Serialization:** `task_serializer = "json"`, `result_serializer = "json"`, `accept_content = ["json"]` on API and worker. Pickle is disabled everywhere.

**Message content:** Task arguments are **only** the opaque `job_id` (ingest job or experiment UUID). Tenant, inputs, curve versions, feature schema, and split definition are re-loaded by the worker from the DB (Section 1.1.3a); nothing in the message is trusted.

**Delivery & retries:**
- `acks_late = True`, `task_reject_on_worker_lost = True`, `worker_prefetch_multiplier = 1`.
- Bounded retries: `max_retries = 3` with exponential backoff (30 s base, 10 min cap) for transient dependency errors only; validation/data errors fail immediately.
- Exhausted retries transition the job to `failed` with a sanitized `error_message` and append the corresponding audit record.

**Lease & fencing token:**
```sql
-- Lease acquisition (atomic): increments the monotonic fencing token
UPDATE petrovault.experiments
   SET status = 'running', lease_token = lease_token + 1,
       lease_owner = :worker_id, lease_expires_at = NOW() + INTERVAL '5 minutes',
       attempt = attempt + 1, started_at = COALESCE(started_at, NOW())
 WHERE tenant_id = :tenant_id AND id = :job_id
   AND (status = 'pending' OR (status = 'running' AND lease_expires_at < NOW()))
   AND attempt < :max_attempts
RETURNING lease_token;
```
- The worker renews `lease_expires_at` periodically, conditioned on `lease_token = :fencing_token`.
- All outputs are written to **attempt-specific** versioned keys (`.../attempts/{lease_token}/...`, Section 1.2.2). Publishing (recording artifact keys/version IDs, metrics, and the terminal transition) is a single conditional update requiring `lease_token = :fencing_token` and `status = 'running'`; a stale worker whose token has been superseded publishes nothing.
- Cancel-vs-complete uses the conditional terminal transition in Section 1.1.3; the first terminal commit wins and the loser returns without side effects.

**Stalled-job recovery scan:** A periodic beat task (every 60 s) selects `running` jobs with `lease_expires_at < NOW()` and `pending` jobs older than 5 minutes with no queued message, and re-enqueues their `job_id`. Re-acquisition increments the fencing token, so any surviving stale attempt is fenced out. Jobs at `max_attempts` are failed.

`ingest_jobs` follow the same lease/fencing/terminal-transition rules.

---

## 4. Red-Team Assurance Gate JSON Contract

### 4.1 Assurance Gate Payload Schema

```json
{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "title": "AssuranceGateResult",
  "type": "object",
  "required": [
    "experiment_id",
    "evaluated_at",
    "data_grade",
    "passed",
    "checks"
  ],
  "properties": {
    "experiment_id": {
      "type": "string",
      "format": "uuid"
    },
    "evaluated_at": {
      "type": "string",
      "format": "date-time"
    },
    "data_grade": {
      "type": "string",
      "enum": ["A", "B", "C", "D"]
    },
    "passed": {
      "type": "boolean"
    },
    "checks": {
      "$ref": "#/definitions/AssuranceChecks"
    }
  },
  "definitions": {
    "AssuranceChecks": {
      "type": "object",
      "required": [
        "leakage_firewall",
        "blind_well_integrity",
        "physical_bounds",
        "washout_analysis",
        "covariate_drift"
      ],
      "properties": {
        "leakage_firewall": {
          "$ref": "#/definitions/LeakageFirewallCheck"
        },
        "blind_well_integrity": {
          "$ref": "#/definitions/BlindWellIntegrityCheck"
        },
        "physical_bounds": {
          "$ref": "#/definitions/PhysicalBoundsCheck"
        },
        "washout_analysis": {
          "$ref": "#/definitions/WashoutAnalysisCheck"
        },
        "covariate_drift": {
          "$ref": "#/definitions/CovariateDriftCheck"
        }
      }
    },
    "LeakageFirewallCheck": {
      "type": "object",
      "required": ["passed", "blocked_columns", "predictor_columns_used"],
      "properties": {
        "passed": {"type": "boolean"},
        "leakage_pattern": {
          "type": "string",
          "const": "(?i)(toc|passey|lom|rx_eval|stdev|pyrolysis|s1|s2)"
        },
        "blocked_columns": {
          "type": "array",
          "items": {"type": "string"},
          "description": "Columns that were blocked due to leakage pattern match"
        },
        "predictor_columns_used": {
          "type": "array",
          "items": {"type": "string", "enum": ["GR", "RHOB", "NPHI", "DT", "LOG10_RES", "CALI"]},
          "description": "Effective allowlisted predictor columns, in final order"
        },
        "derived_features": {
          "type": "array",
          "items": {"type": "string", "const": "DELTA_LOG_R"},
          "description": "Features produced internally by fold-fitted transformers"
        },
        "target_column": {
          "type": "string",
          "const": "MEASURED_TOC"
        },
        "curve_provenance": {
          "type": "object",
          "additionalProperties": {
            "type": "object",
            "required": ["source_name", "canonical_name"],
            "properties": {
              "source_name": {"type": "string"},
              "canonical_name": {"type": "string"},
              "source_unit": {"type": "string"},
              "conversion": {"type": "string"}
            }
          },
          "description": "Per well/curve-version raw-name -> canonical-name provenance"
        },
        "excluded_identifiers": {
          "type": "array",
          "items": {"type": "string"},
          "const": ["WELL_ID", "DEPTH_M"],
          "description": "Identifier columns excluded from X and SHAP inputs"
        }
      }
    },
    "BlindWellIntegrityCheck": {
      "type": "object",
      "required": ["status", "protocol", "cv_strategy", "evaluation_label"],
      "properties": {
        "status": {
          "type": "string",
          "enum": ["passed", "failed", "not_applicable"],
          "description": "not_applicable for Protocol A (within-well interpolation); passed/failed for Protocol B"
        },
        "passed": {
          "type": ["boolean", "null"],
          "description": "null when status = not_applicable"
        },
        "protocol": {
          "type": "string",
          "enum": ["A", "B"]
        },
        "evaluation_label": {
          "type": "string",
          "enum": ["within_well_interpolation", "blind_well"]
        },
        "cv_strategy": {
          "type": "string",
          "enum": ["KFold", "LeaveOneGroupOut"]
        },
        "group_column": {
          "type": "string",
          "description": "Grouping key for LOGO CV (canonical physical WELL_ID / physical_well_key for Protocol B)"
        },
        "n_development_wells": {
          "type": "integer",
          "description": "Must be >= 3 for Protocol B"
        },
        "holdout_well_id": {
          "type": ["string", "null"],
          "description": "Reserved external holdout well (reserved before any data-dependent step)"
        },
        "train_wells": {
          "type": "array",
          "items": {"type": "string"}
        },
        "test_wells": {
          "type": "array",
          "items": {"type": "string"}
        },
        "fold_well_overlap": {
          "type": "boolean",
          "const": false,
          "description": "Must be false - no well appears in both train and test"
        }
      }
    },
    "PhysicalBoundsCheck": {
      "type": "object",
      "required": ["passed", "column_stats"],
      "properties": {
        "passed": {"type": "boolean"},
        "column_stats": {
          "type": "object",
          "additionalProperties": {
            "$ref": "#/definitions/ColumnBoundsStats"
          }
        }
      }
    },
    "ColumnBoundsStats": {
      "type": "object",
      "required": ["min_bound", "max_bound", "actual_min", "actual_max", "out_of_bounds_count", "null_count", "total_count"],
      "properties": {
        "min_bound": {"type": "number"},
        "max_bound": {"type": "number"},
        "actual_min": {"type": ["number", "null"]},
        "actual_max": {"type": ["number", "null"]},
        "out_of_bounds_count": {"type": "integer", "minimum": 0},
        "null_count": {"type": "integer", "minimum": 0},
        "total_count": {"type": "integer", "minimum": 0},
        "passed": {"type": "boolean"}
      }
    },
    "WashoutAnalysisCheck": {
      "type": "object",
      "required": ["passed", "intervals"],
      "properties": {
        "passed": {"type": "boolean"},
        "bit_size_in": {"type": "number"},
        "total_intervals": {"type": "integer"},
        "severe_intervals": {"type": "integer"},
        "intervals": {
          "type": "array",
          "items": {
            "$ref": "#/definitions/WashoutInterval"
          }
        },
        "affected_depth_fraction": {
          "type": "number",
          "minimum": 0,
          "maximum": 1
        }
      }
    },
    "WashoutInterval": {
      "type": "object",
      "required": ["well_id", "start_depth_m", "end_depth_m", "severity"],
      "properties": {
        "well_id": {"type": "string"},
        "start_depth_m": {"type": "number"},
        "end_depth_m": {"type": "number"},
        "max_caliper_in": {"type": "number"},
        "severity": {
          "type": "string",
          "enum": ["minor", "moderate", "severe"]
        }
      }
    },
    "CovariateDriftCheck": {
      "type": "object",
      "required": ["passed", "drift_flags"],
      "properties": {
        "passed": {"type": "boolean"},
        "reference_distribution": {
          "type": "string",
          "description": "Training wells used as reference"
        },
        "test_distribution": {
          "type": "string",
          "description": "Holdout well tested for drift"
        },
        "drift_flags": {
          "type": "array",
          "items": {
            "$ref": "#/definitions/DriftFlag"
          }
        }
      }
    },
    "DriftFlag": {
      "type": "object",
      "required": ["feature", "test_statistic", "p_value", "drifted"],
      "properties": {
        "feature": {"type": "string"},
        "test_statistic": {"type": "number"},
        "p_value": {"type": "number"},
        "effect_size": {"type": "number"},
        "drifted": {"type": "boolean"},
        "drift_severity": {
          "type": "string",
          "enum": ["none", "low", "medium", "high"]
        }
      }
    }
  }
}
```

### 4.2 Data Grade Determination

| Grade | Criteria | Experiment Eligibility |
|-------|----------|----------------------|
| **A** | All checks pass, no washouts, no drift | Full production use |
| **B** | All checks pass, minor washouts only, low drift | Production with monitoring |
| **C** | Checks pass, moderate washouts OR medium drift | Research/validation only |
| **D** | Any check fails OR severe washouts OR high drift | **Blocked from training at preflight (422 `DATA_GRADE_BLOCKED`)** and **blocked from production certification at evaluation** |

**Grade D enforcement points:**
1. **Preflight** (`POST /experiments`, before queuing): the grade is computed from the frozen inputs using leakage firewall, physical bounds, washout analysis, and (where a holdout is reserved) covariate drift of holdout vs. development wells. Grade D returns 422 `DATA_GRADE_BLOCKED`; no experiment row is queued.
2. **Evaluation** (after training): the grade is recomputed with the full assurance checks. Grade D sets `passed = false`, and no production assurance certificate may be issued (`export/certificate` returns 422 `DATA_GRADE_BLOCKED`). Grade C remains research/validation only.

A Protocol A run whose `blind_well_integrity.status` is `not_applicable` is never treated as a blind-well failure, but its certificate is labelled "within-well interpolation" and may not claim field-deployment readiness.

**Deterministic Grading Algorithm:**

```python
def compute_data_grade(checks: AssuranceChecks) -> Literal["A", "B", "C", "D"]:
    # D-grade: Any hard failure
    if not checks.leakage_firewall.passed:
        return "D"
    if checks.blind_well_integrity.status == "failed":   # not_applicable (Protocol A) is not a failure
        return "D"
    if not checks.physical_bounds.passed:
        return "D"

    # Count severity levels
    severe_washouts = checks.washout_analysis.severe_intervals
    high_drift = sum(1 for d in checks.covariate_drift.drift_flags
                     if d.drift_severity == "high")
    medium_drift = sum(1 for d in checks.covariate_drift.drift_flags
                       if d.drift_severity == "medium")

    # D-grade: Severe issues
    if severe_washouts > 0 or high_drift > 0:
        return "D"

    # C-grade: Moderate issues
    moderate_washouts = sum(1 for w in checks.washout_analysis.intervals
                            if w.severity == "moderate")
    if moderate_washouts > 0 or medium_drift > 0:
        return "C"

    # B-grade: Minor issues
    minor_washouts = sum(1 for w in checks.washout_analysis.intervals
                         if w.severity == "minor")
    low_drift = sum(1 for d in checks.covariate_drift.drift_flags
                    if d.drift_severity == "low")
    if minor_washouts > 0 or low_drift > 0:
        return "B"

    # A-grade: Clean
    return "A"
```

### 4.3 Covariate Drift Detection

**Method:** Kolmogorov-Smirnov test with effect size (Cohen's d).

```python
from scipy.stats import ks_2samp
import numpy as np

def detect_drift(
    train_values: np.ndarray,
    test_values: np.ndarray,
    alpha: float = 0.05
) -> DriftFlag:
    """
    Detects covariate drift between training and test distributions.

    Thresholds:
    - none: p >= 0.05 OR |d| < 0.2
    - low: p < 0.05 AND 0.2 <= |d| < 0.5
    - medium: p < 0.05 AND 0.5 <= |d| < 0.8
    - high: p < 0.05 AND |d| >= 0.8
    """
    stat, p_value = ks_2samp(train_values, test_values)

    # Cohen's d effect size
    pooled_std = np.sqrt(
        (np.var(train_values) + np.var(test_values)) / 2
    )
    effect_size = abs(np.mean(train_values) - np.mean(test_values)) / pooled_std

    if p_value >= alpha or effect_size < 0.2:
        severity = "none"
    elif effect_size < 0.5:
        severity = "low"
    elif effect_size < 0.8:
        severity = "medium"
    else:
        severity = "high"

    return DriftFlag(
        test_statistic=stat,
        p_value=p_value,
        effect_size=effect_size,
        drifted=(severity != "none"),
        drift_severity=severity
    )
```

---

## 5. Dual-Protocol ML, Conformal UQ, Explainability & Prediction-Parity Contract

### 5.1 Protocol Definitions

#### 5.1.1 Protocol A: Row-Level Cross-Validation

- **Label:** **Within-well interpolation** (reported as `evaluation_label = "within_well_interpolation"`)
- **CV Strategy:** `KFold(n_splits=5, shuffle=True, random_state=seed)` (seeded)
- **Splitting Unit:** Individual depth samples (rows)
- **Use Case:** Baseline performance, interpolation within known wells
- **Limitation:** Samples from same well appear in both train and test; results do **not** measure generalization to unseen wells
- **Blind-well check:** `blind_well_integrity.status = "not_applicable"`

#### 5.1.2 Protocol B: Blind-Well Cross-Validation

- **Label:** `evaluation_label = "blind_well"`
- **CV Strategy:** `LeaveOneGroupOut()` with `groups` = canonical physical `WELL_ID` (`wells.physical_well_key`)
- **Splitting Unit:** Entire physical wells
- **Use Case:** True generalization assessment, field deployment readiness
- **Ordering of steps (mandatory):**
  1. Canonicalize every requested well to its `physical_well_key` so UWI/API/name aliases of one physical well form a single group (prevents the same well appearing on both sides of a split).
  2. Reserve the designated holdout well (if any) **before** any data-dependent step (imputation statistics, Passey baselines, scaling, drift reference, conformal calibration). The holdout is used only for final holdout evaluation.
  3. Require **>= 3** distinct development wells; otherwise 422 `INSUFFICIENT_WELLS`.
  4. Run LOGO over development wells only.
- **Invariant:** No samples from a held-out group (LOGO fold or reserved holdout) appear in any fit, including transformer and calibration fits

### 5.2 Model Configurations with Deterministic Seeds

| Model | Base Seed | Hyperparameter Defaults |
|-------|-----------|------------------------|
| `RandomForest` | 42 | `n_estimators=500, max_depth=None, min_samples_split=5, n_jobs=-1` |
| `GradientBoosting` | 42 | `n_estimators=500, max_depth=5, learning_rate=0.05, subsample=0.8` |
| `LightGBM` | 42 | `n_estimators=500, max_depth=6, learning_rate=0.05, num_leaves=31` |
| `XGBoost` | 42 | `n_estimators=500, max_depth=6, learning_rate=0.1, subsample=0.8` |

**Seed Propagation:**
```python
def get_model_seed(base_seed: int, fold_index: int) -> int:
    """Deterministic per-fold seed for reproducibility."""
    return base_seed + fold_index * 1000
```

### 5.3 MAPIE Conformal Prediction Contract

**Library pin:** `mapie==0.8.6` (no `Subsample`/bootstrap; MAPIE 0.8.3 is not permitted).

**Alpha:** 0.10 (90% nominal prediction intervals)

**Interval fields:** `lower_90`, `prediction`, `upper_90` (the former `p10`/`p50`/`p90` names are retired; the bounds are conformal interval limits, not quantiles).

```python
from sklearn.base import clone
from sklearn.model_selection import KFold, LeaveOneGroupOut
from sklearn.pipeline import Pipeline
from mapie.regression import MapieRegressor

MIN_CALIBRATION_ROWS = 10

def fit_conformal_predictor(
    pipeline_template: Pipeline,     # full Pipeline: passey -> imputer -> scaler/selector -> model
    X_dev: pd.DataFrame,             # allowlisted predictors only (no WELL_ID / DEPTH_M)
    y_dev: np.ndarray,
    protocol: Literal["A", "B"],
    seed: int,
    groups: np.ndarray | None = None,  # canonical physical_well_key, Protocol B only
) -> MapieRegressor:
    finite = np.isfinite(y_dev)
    if int(finite.sum()) < MIN_CALIBRATION_ROWS:
        raise ConformalFitError("At least 10 finite calibration rows are required")

    if protocol == "A":
        cv = KFold(n_splits=5, shuffle=True, random_state=seed)
        fit_groups = None
    else:
        cv = LeaveOneGroupOut()
        fit_groups = groups[finite]

    mapie = MapieRegressor(
        estimator=clone(pipeline_template),  # MAPIE clones the full pipeline per fold
        method="plus",
        cv=cv,
        agg_function="mean",
        n_jobs=1,
    )
    mapie.fit(X_dev.loc[finite], y_dev[finite], groups=fit_groups)
    return mapie

def predict_intervals(
    mapie: MapieRegressor, X: pd.DataFrame
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Returns (lower_90, prediction, upper_90), each shape (n,)."""
    y_pred, y_pis = mapie.predict(
        X,
        alpha=0.10,
        ensemble=False,
        optimize_beta=False,
        allow_infinite_bounds=False,
    )
    lower_90 = y_pis[:, 0, 0]
    prediction = y_pred
    upper_90 = y_pis[:, 1, 0]
    if not (np.isfinite(lower_90).all() and np.isfinite(prediction).all()
            and np.isfinite(upper_90).all()):
        raise ConformalFitError("Non-finite prediction or interval bound")
    return lower_90, prediction, upper_90
```

**Rules:**
- The `estimator` passed to MAPIE is the **entire** pipeline, so Passey baselines, imputer medians, and scaler statistics are refit inside every MAPIE training fold (no fitted state is shared across folds).
- Protocol A uses seeded `KFold(5)`; Protocol B uses `LeaveOneGroupOut` with `groups` = canonical `WELL_ID`. The reserved holdout well (if any) is excluded from `X_dev`.
- Out-of-fold predictions for development wells come from the per-fold estimators (OOF); holdout predictions come from `predict_intervals` on the reserved holdout.

### 5.4 Conformal & Regression Metrics

| Metric | Definition | Target |
|--------|------------|--------|
| `coverage_90` | Fraction of true values within [`lower_90`, `upper_90`] | ~0.90 (nominal) |
| `coverage_hit_count` | Integer count of true values within the interval | Reported exactly |
| `mpiw_90` | Mean Prediction Interval Width: mean(`upper_90` - `lower_90`) | Minimize |
| `rmse`, `mae` | Computed on `prediction` | Minimize |
| `r2` | Object `{value, reason, n_samples}` | See below |

**Reporting scopes (always reported separately, never blended):**
1. `pooled_oof` - pooled out-of-fold predictions across all development wells.
2. `per_well` - one entry per development well (from its OOF predictions).
3. `holdout` - the reserved holdout well, if one was designated (`null` otherwise).

**Coverage caveat:** 90% is a **nominal** marginal coverage level. Depth samples within a well are serially correlated, so empirical coverage is not an independent-sample guarantee; every metrics payload carries a `coverage_note` stating this.

**Undefined R2:** when R2 is undefined (fewer than 2 samples or zero target variance), serialize `{"value": null, "reason": "insufficient_samples" | "constant_target", "n_samples": n}`; never emit `NaN`.

**Finite-JSON rule:** all metrics JSON is serialized with `allow_nan=False`; any `NaN`/`Infinity` causes a sanitized failure rather than being written.

```python
def compute_conformal_metrics(
    y_true: np.ndarray,
    lower_90: np.ndarray,
    upper_90: np.ndarray,
) -> dict:
    """Computes empirical coverage, hit count, and MPIW."""
    in_interval = (y_true >= lower_90) & (y_true <= upper_90)
    return {
        "coverage_90": float(np.mean(in_interval)),
        "coverage_hit_count": int(np.sum(in_interval)),
        "mpiw_90": float(np.mean(upper_90 - lower_90)),
    }

def compute_r2(y_true: np.ndarray, y_pred: np.ndarray) -> dict:
    n = int(y_true.size)
    if n < 2:
        return {"value": None, "reason": "insufficient_samples", "n_samples": n}
    if float(np.var(y_true)) == 0.0:
        return {"value": None, "reason": "constant_target", "n_samples": n}
    return {"value": float(r2_score(y_true, y_pred)), "reason": None, "n_samples": n}
```

### 5.5 TreeSHAP Explanation Contract

#### 5.5.1 Global Explanations

```python
import shap

def compute_global_shap(
    model,
    X: pd.DataFrame,
    feature_names: list[str]
) -> dict:
    """
    Computes global SHAP feature importance.

    Returns:
        {
            "feature_importance": [
                {"feature": "DT", "mean_abs_shap": 0.42},
                ...
            ],
            "shap_values": np.ndarray  # shape (n_samples, n_features)
        }
    """
    explainer = shap.TreeExplainer(model)
    shap_values = explainer.shap_values(X)

    importance = []
    for i, feature in enumerate(feature_names):
        importance.append({
            "feature": feature,
            "mean_abs_shap": float(np.mean(np.abs(shap_values[:, i])))
        })

    importance.sort(key=lambda x: x["mean_abs_shap"], reverse=True)

    return {
        "feature_importance": importance,
        "shap_values": shap_values
    }
```

#### 5.5.2 Per-Well Explanations

```python
def compute_per_well_shap(
    model,
    X: pd.DataFrame,          # transformed model inputs only - never contains WELL_ID or DEPTH_M
    well_ids: np.ndarray,     # side-car array, aligned with X rows
    depths_m: np.ndarray,     # side-car array, aligned with X rows (reporting only)
    feature_names: list[str]
) -> dict[str, pd.DataFrame]:
    """
    Computes SHAP values grouped by well.

    Returns:
        {
            "WELL-001": DataFrame with columns [DEPTH_M, shap_GR, shap_RHOB, ...],
            ...
        }
    """
    assert not {"WELL_ID", "DEPTH_M"} & set(X.columns)
    explainer = shap.TreeExplainer(model)
    shap_values = explainer.shap_values(X)

    results = {}
    for well_id in np.unique(well_ids):
        mask = well_ids == well_id
        well_shap = pd.DataFrame(
            shap_values[mask],
            columns=[f"shap_{f}" for f in feature_names]
        )
        # DEPTH_M is attached for display only, AFTER SHAP computation
        well_shap.insert(0, "DEPTH_M", depths_m[mask])
        results[well_id] = well_shap

    return results
```

**SHAP input rule:** SHAP is computed on the fitted pipeline's transformed feature matrix (allowlisted predictors + internal `DELTA_LOG_R`) passed to the final model step. `WELL_ID` and `DEPTH_M` are never SHAP input features; they travel as side-car arrays.

### 5.6 metrics.json Export Schema

**Output Path:** `papers/artifacts/metrics.json`

```json
{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "title": "ExperimentMetrics",
  "type": "object",
  "required": [
    "experiment_id",
    "exported_at",
    "protocol",
    "model_type",
    "metrics",
    "feature_importance",
    "conformal"
  ],
  "properties": {
    "experiment_id": {"type": "string", "format": "uuid"},
    "exported_at": {"type": "string", "format": "date-time"},
    "protocol": {"type": "string", "enum": ["A", "B"]},
    "model_type": {"type": "string"},
    "random_seed": {"type": "integer"},
    "predictor_columns": {
      "type": "array",
      "items": {"type": "string"}
    },
    "evaluation_label": {
      "type": "string",
      "enum": ["within_well_interpolation", "blind_well"]
    },
    "metrics": {
      "type": "object",
      "required": ["pooled_oof", "per_well", "holdout", "coverage_note"],
      "properties": {
        "pooled_oof": {"$ref": "#/definitions/ScopeMetrics"},
        "per_well": {
          "type": "array",
          "items": {"$ref": "#/definitions/ScopeMetrics"}
        },
        "holdout": {
          "oneOf": [{"$ref": "#/definitions/ScopeMetrics"}, {"type": "null"}]
        },
        "coverage_note": {"type": "string"}
      }
    },
    "conformal": {
      "type": "object",
      "required": ["alpha", "nominal_coverage", "mapie_version", "method", "cv_strategy"],
      "properties": {
        "alpha": {"type": "number", "const": 0.10},
        "nominal_coverage": {"type": "number", "const": 0.90},
        "mapie_version": {"type": "string", "const": "0.8.6"},
        "method": {"type": "string", "const": "plus"},
        "cv_strategy": {"type": "string", "enum": ["KFold", "LeaveOneGroupOut"]}
      }
    },
    "feature_importance": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "feature": {"type": "string"},
          "mean_abs_shap": {"type": "number"}
        }
      }
    },
    "per_fold_metrics": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "fold": {"type": "integer"},
          "test_well_id": {"type": ["string", "null"]},
          "rmse": {"type": "number"},
          "r2": {"$ref": "#/definitions/R2"},
          "coverage_90": {"type": "number"}
        }
      }
    }
  },
  "definitions": {
    "R2": {
      "type": "object",
      "required": ["value", "reason", "n_samples"],
      "properties": {
        "value": {"type": ["number", "null"]},
        "reason": {"type": ["string", "null"], "enum": [null, "insufficient_samples", "constant_target"]},
        "n_samples": {"type": "integer", "minimum": 0}
      }
    },
    "ScopeMetrics": {
      "type": "object",
      "required": ["n_samples", "rmse", "mae", "r2", "coverage_90", "coverage_hit_count", "mpiw_90"],
      "properties": {
        "well_id": {"type": ["string", "null"]},
        "n_samples": {"type": "integer"},
        "n_wells": {"type": "integer"},
        "rmse": {"type": "number"},
        "mae": {"type": "number"},
        "r2": {"$ref": "#/definitions/R2"},
        "coverage_90": {"type": "number"},
        "coverage_hit_count": {"type": "integer"},
        "mpiw_90": {"type": "number"}
      }
    }
  }
}
```

All numbers in `metrics.json` are finite (serialized with `allow_nan=False`); the export fails rather than emitting `NaN`/`Infinity`.

### 5.7 Prediction-Parity Export Gate

The former "bit-identical codegen" claim is **withdrawn**. It is replaced by an independently enforced **prediction-parity gate**: the exported, already-fitted artifact is executed by a fixed template in an isolated subprocess against a signed synthetic fixture and must reproduce the platform's predictions within a strict tolerance. **No refitting** occurs in the export or in the gate.

#### 5.7.1 Bundle Files

| File | Description |
|------|-------------|
| `predictor_template.py` | Fixed, version-controlled template (identical bytes for every experiment; never code-generated per experiment, contains no embedded model or values) |
| `predictor_config.json` | Typed JSON config validated against a JSON Schema: `{schema_version, experiment_id, predictor_columns (ordered), target_column, alpha, artifact_sha256, fixture_sha256, expected_sha256, tolerance: {abs: 1e-10, rel: 1e-10}}` |
| `fitted_pipeline.joblib` | Exported fitted MAPIE-wrapped pipeline (the exact artifact produced by training; not refit) |
| `requirements.lock` | Pinned wheel versions with `--hash=sha256:` entries for every wheel |
| `parity_fixture.parquet` | Signed synthetic fixture (allowlisted predictor columns + `row_id` + synthetic `MEASURED_TOC` label; no real well data unless `export:real_data`) |
| `parity_expected.json` | Platform-computed expected `row_id`, `lower_90`, `prediction`, `upper_90`, and `coverage_hit_count` for the fixture |
| `bundle_manifest.json` | SHA-256 of every file above, `signing_key_id`, and `created_at` |
| `bundle_manifest.sig` | Ed25519 signature over the RFC 8785 canonical JSON of `bundle_manifest.json` |

#### 5.7.2 requirements.lock Format

```text
# Generated by PetroVault-QA
numpy==1.26.4 --hash=sha256:...
pandas==2.2.0 --hash=sha256:...
scikit-learn==1.4.0 --hash=sha256:...
xgboost==2.0.3 --hash=sha256:...
mapie==0.8.6 --hash=sha256:...
pyarrow==15.0.0 --hash=sha256:...
```
The lock file's own SHA-256 is recorded in `bundle_manifest.json` (not self-embedded).

#### 5.7.3 Parity Gate Contract

The gate runs after training and before the experiment may be exported; its result is recorded in the run manifest and the `experiment.complete` audit payload.

1. **Verify before load:** verify `bundle_manifest.sig` (Ed25519, offline export public key) and the SHA-256 of every bundle file **before** any file is deserialized. Any mismatch fails the gate; `fitted_pipeline.joblib` is never loaded unverified.
2. **Isolated environment:** create a fresh venv and install exclusively from the pinned offline wheelhouse:
   `pip install --no-index --find-links <wheelhouse> --only-binary=:all: --require-hashes -r requirements.lock`, then run `pip check` (must exit 0).
3. **Unprivileged subprocess:** execute `predictor_template.py --config predictor_config.json --fixture parity_fixture.parquet --output parity_actual.json` as an unprivileged UID, with no network namespace/egress, an empty environment (no DB/MinIO/Redis/JWT credentials or secrets), a read-only bundle directory, and a dedicated temporary working directory.
4. **Compare (no refitting):** the gate passes only if
   - output schema matches exactly (`row_id, lower_90, prediction, upper_90`, same dtypes),
   - row order matches `parity_expected.json` exactly (same `row_id` sequence, same row count),
   - `coverage_hit_count` matches exactly (integer equality), and
   - for every value: `abs(actual - expected) <= 1e-10 + 1e-10 * abs(expected)`, with all values finite.
5. **Outcome:** `parity_gate_passed` (boolean), per-check results, and the bundle manifest SHA-256 are stored; failure blocks `export/script` (no bundle is served) and is reported as a sanitized error.

```python
ABS_TOL = 1e-10
REL_TOL = 1e-10

def values_match(actual: np.ndarray, expected: np.ndarray) -> bool:
    if actual.shape != expected.shape:
        return False
    if not (np.isfinite(actual).all() and np.isfinite(expected).all()):
        return False
    return bool(np.all(np.abs(actual - expected) <= ABS_TOL + REL_TOL * np.abs(expected)))
```

#### 5.7.4 Template Requirements

`predictor_template.py` is a fixed file maintained in the repository and covered by tests. It MUST:
- Read only its JSON config (schema-validated), the fixture, and the artifact paths given on the command line.
- Verify `artifact_sha256` and `fixture_sha256` from the config before loading.
- Project the fixture to `predictor_columns` in config order (rejecting `WELL_ID`, `DEPTH_M`, `DELTA_LOG_R`, and non-allowlisted columns).
- Call `predict(X, alpha=0.10, ensemble=False, optimize_beta=False, allow_infinite_bounds=False)` and write `row_id, lower_90, prediction, upper_90` plus `coverage_hit_count` (when labels are present) as finite JSON (`allow_nan=False`).
- Perform no fitting, no network access, and no environment-variable reads.

---

## 6. Air-Gapped Deployment & DevSecOps Contract

### 6.0 Air-Gapped Release Completeness Requirements

A release bundle is importable only if **all** of the following hold:

| Requirement | Contract |
|-------------|----------|
| Images | Every image (first-party and third-party) is referenced by `repository@sha256:<digest>`; no mutable tags (`latest`, `16-alpine`) at deploy time |
| Helm | Chart dependencies are vendored in `charts/` with a committed `Chart.lock`; `helm dependency build` is never run on the target |
| Compose | Compose files reference digests only and are started with `docker compose up --no-build --pull never`; no `build:` keys in deploy Compose files |
| Bootstrap | DB migrations and MinIO bucket/Object-Lock/policy/service-account bootstrap run as one-shot jobs that must complete successfully before `api`/`worker` start and before `/readyz` returns 200 |
| Python deps | Offline wheelhouse with `requirements.lock` hashes (`--no-index --only-binary=:all: --require-hashes`) for runtime images and the prediction-parity gate |
| SBOMs | CycloneDX SBOM per image and for the wheelhouse |
| Release manifest | `release-manifest.json` listing SHA-256 of every file in the bundle, signed (Ed25519, offline release key); the install script verifies signature and every hash **before** `docker load`, `helm install`, or wheel import |
| Identity & PKI | Local PKI/offline CA issues all TLS certificates; JWT validation uses an offline issuer and a locally mounted trusted JWKS. No public ACME (Let's Encrypt), no remote JWKS, no outbound calls |
| Transport | Authenticated TLS (server cert verification + client credentials) for PostgreSQL (`sslmode=verify-full`), Redis (`rediss://` with ACL user), and MinIO (HTTPS) in the Helm/production profile |
| Celery | JSON-only serialization (`task_serializer=json`, `accept_content=["json"]`) |

### 6.1 Docker Compose Service Architecture

#### 6.1.1 Service Definitions

| Service | Image | Port | User | Description |
|---------|-------|------|------|-------------|
| `api` | `petrovault/api@sha256:<digest>` | 8000 | 1000:1000 | FastAPI backend (DB role `petrovault_api`, MinIO identity `pv-api`) |
| `worker` | `petrovault/worker@sha256:<digest>` | - | 1000:1000 | Celery ML worker (DB role `petrovault_worker`, MinIO identity `pv-worker`) |
| `migrate` | `petrovault/api@sha256:<digest>` | - | 1000:1000 | One-shot: Alembic migrations, roles, grants, RLS policies, ledger heads |
| `minio-bootstrap` | `petrovault/minio-bootstrap@sha256:<digest>` | - | 1000:1000 | One-shot: buckets, versioning, Object Lock, bucket policies, service accounts |
| `frontend` | `petrovault/frontend@sha256:<digest>` | 3000 | 101:101 | React SPA (nginx) |
| `postgres` | `postgres@sha256:<digest>` (16.x) | 5432 | 70:70 | PostgreSQL database (TLS) |
| `redis` | `redis@sha256:<digest>` (7.x) | 6379 | 999:999 | Celery broker/cache (TLS + ACL) |
| `minio` | `minio/minio@sha256:<digest>` (pinned RELEASE) | 9000, 9001 | 1000:1000 | Object storage (TLS) |

#### 6.1.2 Multi-Stage Dockerfile Template (API)

```dockerfile
# Stage 1: Build (offline wheelhouse only)
FROM python:3.11-slim@sha256:<digest> AS builder

WORKDIR /build
COPY wheelhouse/ /wheelhouse/
COPY requirements.lock .
RUN pip install --no-cache-dir --no-index --find-links=/wheelhouse \
        --only-binary=:all: --require-hashes --target=/deps -r requirements.lock

COPY backend/ ./backend/
RUN pip install --no-cache-dir --no-index --find-links=/wheelhouse --no-deps \
        --target=/deps ./backend

# Stage 2: Runtime
FROM python:3.11-slim@sha256:<digest> AS runtime

# Non-root user
RUN groupadd -g 1000 petrovault && \
    useradd -u 1000 -g petrovault -s /bin/false petrovault

WORKDIR /app
COPY --from=builder /deps /app/deps
ENV PYTHONPATH=/app/deps

# Security hardening (no package-manager network access in the runtime stage)
RUN chmod -R 555 /app

USER petrovault

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4).status == 200 else 1)"]

CMD ["python", "-m", "uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8000"]
```

#### 6.1.3 docker-compose.yml (Production Profile, Air-Gapped)

Started with: `docker compose -f docker-compose.yml up -d --no-build --pull never`

```yaml
x-celery-env: &celery-env
  CELERY_TASK_SERIALIZER: json
  CELERY_RESULT_SERIALIZER: json
  CELERY_ACCEPT_CONTENT: '["json"]'

services:
  migrate:
    image: petrovault/api@sha256:<digest>
    command: ["python", "-m", "backend.app.db.migrate", "--to", "head"]
    environment:
      # Migration-only credentials (owner role); never given to api/worker
      DATABASE_URL: postgresql://petrovault_owner@postgres:5432/petrovault?sslmode=verify-full&sslrootcert=/run/pki/ca.crt
      PGPASSWORD_FILE: /run/secrets/db_owner_password
    secrets: [db_owner_password]
    volumes:
      - ./pki/ca.crt:/run/pki/ca.crt:ro
    depends_on:
      postgres:
        condition: service_healthy
    restart: "no"
    user: "1000:1000"
    read_only: true
    security_opt: [no-new-privileges:true]

  minio-bootstrap:
    image: petrovault/minio-bootstrap@sha256:<digest>
    environment:
      MINIO_ENDPOINT: https://minio:9000
      MINIO_CA_FILE: /run/pki/ca.crt
      MINIO_ROOT_USER_FILE: /run/secrets/minio_root_user          # bootstrap only
      MINIO_ROOT_PASSWORD_FILE: /run/secrets/minio_root_password  # bootstrap only
    secrets: [minio_root_user, minio_root_password]
    volumes:
      - ./pki/ca.crt:/run/pki/ca.crt:ro
    depends_on:
      minio:
        condition: service_healthy
    restart: "no"
    user: "1000:1000"
    read_only: true
    security_opt: [no-new-privileges:true]

  api:
    image: petrovault/api@sha256:<digest>
    ports:
      - "8000:8000"
    environment:
      <<: *celery-env
      DATABASE_URL: postgresql://petrovault_api@postgres:5432/petrovault?sslmode=verify-full&sslrootcert=/run/pki/ca.crt
      PGPASSWORD_FILE: /run/secrets/db_api_password
      REDIS_URL: rediss://pv-api@redis:6379/0?ssl_cert_reqs=required&ssl_ca_certs=/run/pki/ca.crt
      REDIS_PASSWORD_FILE: /run/secrets/redis_api_password
      MINIO_ENDPOINT: https://minio:9000
      MINIO_CA_FILE: /run/pki/ca.crt
      MINIO_ACCESS_KEY_FILE: /run/secrets/minio_pv_api_access_key
      MINIO_SECRET_KEY_FILE: /run/secrets/minio_pv_api_secret_key
      OAUTH_ISSUER: petrovault-offline-issuer
      OAUTH_AUDIENCE: petrovault-api
      OAUTH_TRUSTED_JWKS_PATH: /etc/petrovault/jwks/trusted_jwks.json
    secrets: [db_api_password, redis_api_password, minio_pv_api_access_key, minio_pv_api_secret_key]
    volumes:
      - ./pki/ca.crt:/run/pki/ca.crt:ro
      - ./jwks/trusted_jwks.json:/etc/petrovault/jwks/trusted_jwks.json:ro
    depends_on:
      migrate:
        condition: service_completed_successfully
      minio-bootstrap:
        condition: service_completed_successfully
      redis:
        condition: service_healthy
    user: "1000:1000"
    read_only: true
    tmpfs:
      - /tmp
    security_opt:
      - no-new-privileges:true
    healthcheck:
      test: ["CMD", "python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/readyz', timeout=4).status == 200 else 1)"]
      interval: 30s
      timeout: 5s
      retries: 3

  worker:
    image: petrovault/worker@sha256:<digest>
    environment:
      <<: *celery-env
      CELERY_ACKS_LATE: "true"
      DATABASE_URL: postgresql://petrovault_worker@postgres:5432/petrovault?sslmode=verify-full&sslrootcert=/run/pki/ca.crt
      PGPASSWORD_FILE: /run/secrets/db_worker_password
      REDIS_URL: rediss://pv-worker@redis:6379/0?ssl_cert_reqs=required&ssl_ca_certs=/run/pki/ca.crt
      REDIS_PASSWORD_FILE: /run/secrets/redis_worker_password
      MINIO_ENDPOINT: https://minio:9000
      MINIO_CA_FILE: /run/pki/ca.crt
      MINIO_ACCESS_KEY_FILE: /run/secrets/minio_pv_worker_access_key
      MINIO_SECRET_KEY_FILE: /run/secrets/minio_pv_worker_secret_key
    secrets: [db_worker_password, redis_worker_password, minio_pv_worker_access_key, minio_pv_worker_secret_key, checkpoint_signing_key]
    volumes:
      - ./pki/ca.crt:/run/pki/ca.crt:ro
    depends_on:
      migrate:
        condition: service_completed_successfully
      minio-bootstrap:
        condition: service_completed_successfully
      redis:
        condition: service_healthy
    user: "1000:1000"
    read_only: true
    tmpfs:
      - /tmp:size=2G
    security_opt:
      - no-new-privileges:true
    deploy:
      resources:
        limits:
          memory: 8G
        reservations:
          memory: 4G

  frontend:
    image: petrovault/frontend@sha256:<digest>
    ports:
      - "3000:3000"
    user: "101:101"
    read_only: true
    tmpfs:
      - /var/cache/nginx
      - /var/run
    security_opt:
      - no-new-privileges:true

  postgres:
    image: postgres@sha256:<digest>
    command: >
      postgres -c ssl=on -c ssl_cert_file=/run/pki/postgres.crt
      -c ssl_key_file=/run/pki/postgres.key -c ssl_ca_file=/run/pki/ca.crt
      -c hba_file=/etc/postgresql/pg_hba.conf
    environment:
      POSTGRES_DB: petrovault
      POSTGRES_USER: postgres_bootstrap          # superuser: bootstrap/migration job only
      POSTGRES_PASSWORD_FILE: /run/secrets/db_bootstrap_password
    secrets: [db_bootstrap_password]
    volumes:
      - postgres_data:/var/lib/postgresql/data
      - ./pki/postgres:/run/pki:ro
      - ./deploy/postgres/pg_hba.conf:/etc/postgresql/pg_hba.conf:ro   # hostssl-only, scram-sha-256
    user: "70:70"
    healthcheck:
      test: ["CMD", "pg_isready", "-U", "postgres_bootstrap"]
      interval: 10s
      timeout: 5s
      retries: 5

  redis:
    image: redis@sha256:<digest>
    command: >
      redis-server --appendonly yes --port 0 --tls-port 6379
      --tls-cert-file /run/pki/redis.crt --tls-key-file /run/pki/redis.key
      --tls-ca-cert-file /run/pki/ca.crt --aclfile /run/secrets/redis_acl
    secrets: [redis_acl]
    volumes:
      - redis_data:/data
      - ./pki/redis:/run/pki:ro
    user: "999:999"
    healthcheck:
      test: ["CMD", "redis-cli", "--tls", "--cacert", "/run/pki/ca.crt", "--user", "healthcheck", "--pass", "healthcheck", "ping"]
      interval: 10s
      timeout: 5s
      retries: 5

  minio:
    image: minio/minio@sha256:<digest>
    command: server /data --certs-dir /run/pki/minio --console-address ":9001"
    environment:
      MINIO_ROOT_USER_FILE: /run/secrets/minio_root_user          # never given to api/worker
      MINIO_ROOT_PASSWORD_FILE: /run/secrets/minio_root_password
    secrets: [minio_root_user, minio_root_password]
    volumes:
      - minio_data:/data
      - ./pki/minio:/run/pki/minio:ro
    ports:
      - "9000:9000"
      - "9001:9001"
    user: "1000:1000"
    healthcheck:
      test: ["CMD", "curl", "-fsS", "--cacert", "/run/pki/minio/CAs/ca.crt", "https://localhost:9000/minio/health/live"]
      interval: 30s
      timeout: 5s
      retries: 3

secrets:
  db_bootstrap_password:   {file: ./secrets/db_bootstrap_password}
  db_owner_password:       {file: ./secrets/db_owner_password}
  db_api_password:         {file: ./secrets/db_api_password}
  db_worker_password:      {file: ./secrets/db_worker_password}
  redis_acl:               {file: ./secrets/redis_users.acl}
  redis_api_password:      {file: ./secrets/redis_api_password}
  redis_worker_password:   {file: ./secrets/redis_worker_password}
  minio_root_user:         {file: ./secrets/minio_root_user}
  minio_root_password:     {file: ./secrets/minio_root_password}
  minio_pv_api_access_key: {file: ./secrets/minio_pv_api_access_key}
  minio_pv_api_secret_key: {file: ./secrets/minio_pv_api_secret_key}
  minio_pv_worker_access_key: {file: ./secrets/minio_pv_worker_access_key}
  minio_pv_worker_secret_key: {file: ./secrets/minio_pv_worker_secret_key}
  checkpoint_signing_key:  {file: ./secrets/checkpoint_ed25519.key}

volumes:
  postgres_data:
  redis_data:
  minio_data:
```

#### 6.1.4 Local-Development Override (Explicit, Non-Production)

`docker-compose.local-dev.yml` is the **only** sanctioned way to disable TLS. It must be passed explicitly (`docker compose -f docker-compose.yml -f docker-compose.local-dev.yml up`), sets `PETROVAULT_PROFILE=local-dev`, may add `build:` keys, and switches DB/Redis/MinIO URLs to plaintext. The API and worker refuse to start with plaintext dependency URLs unless `PETROVAULT_PROFILE=local-dev`, and log a startup warning when it is set. The override file is excluded from the air-gap release bundle. Least-privilege DB roles, MinIO service identities, RLS, and JSON-only Celery remain in force in local-dev.

### 6.2 Helm Chart Values Structure

Chart dependencies (`postgresql`, `redis`, `minio`) are vendored under `deploy/helm/petrovault/charts/` with a committed `Chart.lock`. Migrations and MinIO bootstrap run as `pre-install`/`pre-upgrade` hook Jobs; API readiness depends on their completion.

> **Amended by A-T20 (§6.5):** the chart lives at `deploy/helm/petrovault-qa/`; PostgreSQL, Redis and MinIO are first-party StatefulSet templates (no vendored subcharts, no `charts/`, no `Chart.lock`); the bootstrap Jobs are `post-install,pre-upgrade` hooks, and the `api`, `worker` and `scheduler` pods are additionally gated by the `wait-for-bootstrap` initContainer.

```yaml
# values.yaml (production profile)
global:
  imageRegistry: "registry.local"     # air-gapped internal registry
  imagePullSecrets: []
  storageClass: ""
  profile: production                 # TLS mandatory; local-dev not permitted in Helm

pki:
  caSecret: petrovault-local-ca        # local PKI root, mounted read-only
auth:
  issuer: petrovault-offline-issuer
  audience: petrovault-api
  trustedJwksSecret: petrovault-trusted-jwks   # offline JWKS; no jwks_uri

celery:
  taskSerializer: json
  resultSerializer: json
  acceptContent: ["json"]
  acksLate: true
  maxRetries: 3

migrations:
  image:
    repository: petrovault/api
    digest: "sha256:<digest>"
  dbOwnerSecret: petrovault-db-owner

minioBootstrap:
  image:
    repository: petrovault/minio-bootstrap
    digest: "sha256:<digest>"
  rootCredentialsSecret: petrovault-minio-root   # bootstrap Job only

api:
  replicaCount: 2
  image:
    repository: petrovault/api
    digest: "sha256:<digest>"
    pullPolicy: Never
  dbSecret: petrovault-db-api                    # role petrovault_api
  minioSecret: petrovault-minio-pv-api           # identity pv-api
  redisSecret: petrovault-redis-pv-api
  resources:
    limits:
      cpu: "2"
      memory: 4Gi
    requests:
      cpu: "500m"
      memory: 1Gi
  autoscaling:
    enabled: true
    minReplicas: 2
    maxReplicas: 10
    targetCPUUtilizationPercentage: 70
  podSecurityContext:
    runAsNonRoot: true
    runAsUser: 1000
    runAsGroup: 1000
    fsGroup: 1000
  containerSecurityContext:
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    capabilities:
      drop:
        - ALL

worker:
  replicaCount: 3
  image:
    repository: petrovault/worker
    digest: "sha256:<digest>"
    pullPolicy: Never
  dbSecret: petrovault-db-worker                 # role petrovault_worker
  minioSecret: petrovault-minio-pv-worker        # identity pv-worker
  redisSecret: petrovault-redis-pv-worker
  checkpointSigningKeySecret: petrovault-checkpoint-ed25519
  resources:
    limits:
      cpu: "4"
      memory: 8Gi
    requests:
      cpu: "1"
      memory: 4Gi
  podSecurityContext:
    runAsNonRoot: true
    runAsUser: 1000

frontend:
  replicaCount: 2
  image:
    repository: petrovault/frontend
    digest: "sha256:<digest>"
    pullPolicy: Never
  resources:
    limits:
      cpu: "500m"
      memory: 256Mi

postgresql:
  enabled: true
  image:
    digest: "sha256:<digest>"
  auth:
    database: petrovault
    existingSecret: petrovault-db-bootstrap   # superuser: hook Jobs only
  tls:
    enabled: true
    certificatesSecret: petrovault-postgres-tls
    autoGenerated: false
  primary:
    pgHbaConfiguration: |
      hostssl all all 0.0.0.0/0 scram-sha-256
      hostssl all all ::/0 scram-sha-256
    persistence:
      enabled: true
      size: 50Gi
    resources:
      limits:
        cpu: "2"
        memory: 4Gi

redis:
  enabled: true
  image:
    digest: "sha256:<digest>"
  architecture: standalone
  auth:
    enabled: true
    existingSecret: petrovault-redis-acl
  tls:
    enabled: true
    authClients: true
    existingSecret: petrovault-redis-tls

minio:
  enabled: true
  image:
    digest: "sha256:<digest>"
  mode: standalone
  persistence:
    enabled: true
    size: 100Gi
  auth:
    existingSecret: petrovault-minio-root     # bootstrap Job only
  tls:
    enabled: true
    existingSecret: petrovault-minio-tls

ingress:
  enabled: true
  className: nginx
  annotations:
    cert-manager.io/issuer: petrovault-local-ca-issuer   # local CA Issuer; no public ACME
  hosts:
    - host: petrovault.internal
      paths:
        - path: /api
          pathType: Prefix
          service: api
        - path: /
          pathType: Prefix
          service: frontend
  tls:
    - secretName: petrovault-tls
      hosts:
        - petrovault.internal
```

### 6.3 Windows Air-Gap Export Script

**Path:** `deploy/export_airgap.ps1`

**Script contract:** `$ErrorActionPreference = "Stop"` and `Set-StrictMode -Version Latest`; every native command (`docker`, `helm`, `syft`, `tar`, `pip`) is followed by a `$LASTEXITCODE` check that throws; the export directory must not exist or must be empty (clean-dir check) - the script never merges into a previous export; images are resolved and saved by digest; the bundle includes vendored Helm chart, offline wheelhouse, SBOMs, Compose files, migrations, bootstrap assets, and a signed release manifest.

```powershell
#Requires -Version 7.2
<#
.SYNOPSIS
    Exports PetroVault-QA for air-gapped deployment.

.DESCRIPTION
    Creates a self-contained .tar archive with:
    - Digest-pinned Docker images
    - Vendored Helm chart (dependencies included)
    - Compose files (production profile)
    - Offline Python wheelhouse
    - CycloneDX SBOMs
    - Signed SHA-256 release manifest
    - Offline installation scripts (verify before import)

.PARAMETER OutputPath
    Directory for the export archive.

.PARAMETER ImageLock
    Path to images.lock.json mapping logical names to repository@sha256 digests.

.PARAMETER ReleaseSigningKey
    Path to the offline Ed25519 release signing key.
#>

param(
    [Parameter(Mandatory=$true)]
    [string]$OutputPath,

    [Parameter(Mandatory=$true)]
    [string]$ImageLock,

    [Parameter(Mandatory=$true)]
    [string]$ReleaseSigningKey,

    [Parameter(Mandatory=$true)]
    [string]$Version
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

function Assert-LastExit([string]$Step) {
    if ($LASTEXITCODE -ne 0) { throw "Step failed ($Step) with exit code $LASTEXITCODE" }
}

# Digest-pinned images only
$Images = (Get-Content -Raw $ImageLock | ConvertFrom-Json).images
foreach ($Image in $Images) {
    if ($Image -notmatch "@sha256:[0-9a-f]{64}$") { throw "Image not digest-pinned: $Image" }
}

$ExportName = "petrovault-airgap-$Version"
$ExportDir = Join-Path $OutputPath $ExportName
$ImagesDir = Join-Path $ExportDir "images"
$ChartsDir = Join-Path $ExportDir "charts"
$WheelsDir = Join-Path $ExportDir "wheelhouse"
$SbomDir   = Join-Path $ExportDir "sbom"
$ManifestPath = Join-Path $ExportDir "release-manifest.json"

# Clean-dir check: refuse to reuse a non-empty export directory or overwrite an archive
if (Test-Path $ExportDir) {
    if (Get-ChildItem -Force -LiteralPath $ExportDir | Select-Object -First 1) {
        throw "Export directory is not empty: $ExportDir"
    }
}
if (Test-Path "$ExportDir.tar") { throw "Archive already exists: $ExportDir.tar" }

foreach ($Dir in @($ExportDir, $ImagesDir, $ChartsDir, $WheelsDir, $SbomDir)) {
    New-Item -ItemType Directory -Path $Dir -Force | Out-Null
}

Write-Host "Exporting PetroVault-QA $Version for air-gapped deployment..." -ForegroundColor Cyan

# Export Docker images by digest (pull happens on the connected export host only)
foreach ($Image in $Images) {
    $SafeName = ($Image -replace "[:/@]", "_")
    docker pull $Image;                                      Assert-LastExit "docker pull $Image"
    docker save -o (Join-Path $ImagesDir "$SafeName.tar") $Image; Assert-LastExit "docker save $Image"
    syft $Image -o cyclonedx-json --file (Join-Path $SbomDir "sbom_$SafeName.json"); Assert-LastExit "syft $Image"
}

# Package Helm chart with vendored dependencies (no repo access; Chart.lock + charts/*.tgz committed)
if (-not (Test-Path ./deploy/helm/petrovault/Chart.lock)) { throw "Chart.lock missing" }
if (-not (Get-ChildItem ./deploy/helm/petrovault/charts -Filter *.tgz)) { throw "Vendored chart dependencies missing" }
helm package ./deploy/helm/petrovault -d $ChartsDir; Assert-LastExit "helm package"

# Offline wheelhouse (hash-locked, binary-only)
pip download --only-binary=:all: --require-hashes -r ./backend/requirements.lock -d $WheelsDir
Assert-LastExit "pip download"
syft "dir:$WheelsDir" -o cyclonedx-json --file (Join-Path $SbomDir "sbom_wheelhouse.json"); Assert-LastExit "syft wheelhouse"

# Compose files (production profile only), migrations, bootstrap, install scripts
Copy-Item ./docker-compose.yml $ExportDir
Copy-Item -Recurse ./deploy/postgres, ./deploy/minio-bootstrap $ExportDir
Copy-Item ./deploy/install_airgap.sh, ./deploy/install_airgap.ps1 $ExportDir
Copy-Item $ImageLock (Join-Path $ExportDir "images.lock.json")

# Signed SHA-256 release manifest over every file in the bundle
$Entries = Get-ChildItem -Recurse -File -LiteralPath $ExportDir |
    Where-Object { $_.FullName -ne $ManifestPath } |
    Sort-Object FullName |
    ForEach-Object {
        [ordered]@{
            path   = [IO.Path]::GetRelativePath($ExportDir, $_.FullName).Replace("\", "/")
            sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash.ToLower()
        }
    }
[ordered]@{ version = $Version; files = @($Entries) } |
    ConvertTo-Json -Depth 5 | Out-File -FilePath $ManifestPath -Encoding ascii
python ./deploy/sign_manifest.py --key $ReleaseSigningKey --in $ManifestPath --out "$ManifestPath.sig"
Assert-LastExit "sign release manifest"

# Create final archive
$ArchivePath = "$ExportDir.tar"
tar -cf $ArchivePath -C $OutputPath $ExportName; Assert-LastExit "tar"

$ArchiveHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $ArchivePath).Hash.ToLower()
"$ArchiveHash  $ExportName.tar" | Out-File -FilePath "$ArchivePath.sha256" -Encoding ascii

Write-Host "`nExport complete!" -ForegroundColor Green
Write-Host "Archive: $ArchivePath" -ForegroundColor Cyan
Write-Host "SHA-256: $ArchiveHash" -ForegroundColor Cyan
```

**Install-side contract (`install_airgap.ps1` / `install_airgap.sh`):** verify `release-manifest.json.sig` against the offline release public key, then verify the SHA-256 of every listed file and reject any unlisted file, **before** `docker load`, `helm install`, or wheelhouse use. *(Tightened by A-T20, §6.5: the installers are delivered out-of-band with the public key, embed their own verifier, verify the signature, the member list and every hash before extracting anything, and never execute a file from the archive before verification.)* Load images, confirm each loaded image digest matches `images.lock.json`, then start with `docker compose up -d --no-build --pull never` (or `helm install` with the vendored chart). `/readyz` must report ready only after the `migrate` and `minio-bootstrap` jobs succeed.

### 6.5 Amendment A-T20 - Deployment Packaging Decisions (approved)

Recorded with T-20 (containerization, Helm chart, signed air-gap export) and its audit remediation. Where this section and §6.0-§6.4 differ, this section governs; everything not listed here is unchanged.

| # | Decision | Replaces | Rationale |
|---|----------|----------|-----------|
| 1 | Deployment assets live under `deploy/`: `deploy/docker-compose.prod.yml` (production profile), `deploy/helm/petrovault-qa/`, `deploy/export_airgap.ps1`, `deploy/install_airgap.{ps1,sh}`, `deploy/docker/*.Dockerfile`. | Root `docker-compose.yml`, `deploy/helm/petrovault/` (§6.1, §6.2, §6.3 listing) | One self-contained tree that is exported as-is; the repository root stays application code. |
| 2 | Images are built only from the separate overlay `deploy/docker-compose.build.yml` on a connected build host (`deploy/scripts/build_images.ps1`). The production file never carries `build:` keys. | `build:` keys in the local-dev override (§6.1.4) as the only build path | The air-gapped profile can never build or pull; a build is an explicit, separate step that also resolves the digests. |
| 3 | PostgreSQL, Redis and MinIO are first-party StatefulSet templates inside the chart. There are no vendored subcharts, no `charts/*.tgz` and no `Chart.lock`; `helm dependency build` never runs. | Vendored Bitnami subcharts + committed `Chart.lock` (§6.2, §6.3) | The Bitnami charts/images are deprecated for free use; first-party templates keep every image digest-pinned and TLS/non-root settings under our control, with nothing to fetch offline. |
| 4 | Helm bootstrap ordering: the migrate (Alembic head + SPEC 1.1.7 grants + ledger partitions, weight -10) and MinIO-bootstrap (weight -5) Jobs are `helm.sh/hook: post-install,pre-upgrade` with `hook-delete-policy: before-hook-creation`. The `api`, `worker` and `scheduler` Deployments carry the `wait-for-bootstrap` initContainer (`python -m backend.app.db.bootstrap_gate`), which exits 0 only when the schema revision equals the Alembic head of the pod's own image and the MinIO bootstrap has completed, using the pod's least-privilege identities (`SELECT` on `alembic_version`, granted to `petrovault_api` and `petrovault_worker`; the ledger-verifier MinIO identity). | `pre-install`/`pre-upgrade` hooks only (§6.2) | With in-chart data services a `pre-install` hook would wait for a database Helm creates only after the hook; `pre-upgrade` keeps "schema first" on upgrades, and the initContainer enforces the order for first installs, reschedules and restarts. First install: do not use `helm install --wait` (Helm waits for readiness before post-install hooks); use `kubectl rollout status`. |
| 5 | Compose image fields are literally `${PV_<NAME>_IMAGE_REPO:-repo}@sha256:${PV_<NAME>_IMAGE_DIGEST...}` - the `@sha256:` is in the file, first-party digests are required (`:?`), third-party digests default to pinned values - and the installers reject any `docker compose config --images` output that is not `repository@sha256:<64 hex>`. The resolved set must also **equal the signed image set** (`images.lock.json` = signed manifest `images`) verbatim, and the installers refuse any ambient `*_IMAGE`/`*_IMAGE_REPO`/`*_IMAGE_DIGEST` variable whose value differs from the signed `release.env` (Compose prefers shell variables over `--env-file`), clearing the rest before invoking Compose. | `${PV_<NAME>_IMAGE}` full-reference variables | No environment value can turn a service into a mutable tag, or swap a signed digest for another validly formatted one. |
| 6 | Air-gap trust boundary and installer state machine: the installers and the release public key are delivered out-of-band next to the archive, and no file from the archive (including `airgap_bundle.py`, which is no longer shipped) is executed before verification. **Host threat boundary:** the installers protect against an untrusted archive, concurrent installs and signal interruption on an operator-controlled host; an active local adversary with write or administrator privileges inside `INSTALL_DIR` is out of scope. Within that boundary `INSTALL_DIR` must not be a symlink (Linux: opened with `O_NOFOLLOW`) or reparse point (Windows), and on Linux must be owned by the installing effective user and not group- or world-writable (`mode & 0o022 == 0`); the staging pointer is cleared the moment the empty staging directory is removed, so cleanup never revisits a deleted path. **One verifier per platform, one process, one cleanup owner:** `install_airgap.sh` is a POSIX shim that requires `python3` and `exec`s the Python 3 standard-library verifier embedded in it (no shell trap, no second verifier, no `jq`/`awk`/`sed`/shell JSON parsing); the Ed25519 signature is checked with `cryptography` when installed, otherwise with exactly one `openssl pkeyutl -verify -pubin -rawin` subprocess (OpenSSL >= 3.0) over the bounded manifest and its 64-byte signature. Selection: `PV_AIRGAP_VERIFIER=auto` (default) uses `cryptography` when it imports and otherwise falls back to `openssl`; an explicit `cryptography` or `openssl` forces that tool with no fallback (an explicit `openssl` runs OpenSSL even when `cryptography` is installed, and either explicit choice fails closed if its tool is missing). `install_airgap.ps1` does the same in .NET with `-Verifier auto|python|openssl` (signature: Python `cryptography` or the same `openssl pkeyutl` call; same auto-fallback and no-fallback rules). Both run six phases: **0** open the archive **once** (one Python file object; one .NET `FileStream` with `FileShare.None`) and never reopen it by pathname; **1** stream-verify the optional `.tar.sha256` (read only if <= 4 KiB, else refused), then scan the tar stream with explicit pre-signature memory bounds rather than unqualified O(1) RAM - the 4 KiB sidecar, the <= 16 MiB manifest, the 64-byte signature, at most 10,000 archive members (both installers), and on Linux every PAX/GNU extended header block <= 64 KiB, checked before `tarfile` reads it (global PAX headers and GNU sparse members refused) - hashing every other member as it streams past (one top directory `petrovault-airgap-<signed version>`, regular files and directories only, safe paths, no links, no duplicates, only directories that are parents of signed files), buffering only `release-manifest.json` (<= 16 MiB) and `release-manifest.json.sig` (exactly 64 bytes); verify the signature with the operator's key, the release policy (digest-pinned images, required SBOMs) and the exact member set, byte sizes and SHA-256; **2** require `INSTALL_DIR` to be absent (then created) or empty, create the private staging directory `INSTALL_DIR/.pv-stage-<random>` (mode `0700`; on Windows an ACL for the current user, SYSTEM and Administrators only) on the same filesystem, seek the same handle back to 0 and extract only allowlisted members into it, hash-checking each file as it is written; **3** inside staging only: exact file/directory set, no links or reparse points, every file re-hashed, every required SBOM through the gate of row 7, and `images.lock.json` parsed strictly (exactly one document, no duplicate keys) with its top-level `images` equal to the signed set and `services.api` a non-empty string in it; **4** promote `staging/<top>` to `INSTALL_DIR/<top>` atomically - Linux `renameat2(AT_FDCWD, src, AT_FDCWD, dst, RENAME_NOREPLACE)`, Windows `[IO.Directory]::Move` on the same volume - failing with `EEXIST`/`IOException` if `INSTALL_DIR/<top>` exists (never nesting into or replacing it); `install_airgap.sh` fails closed on `EINVAL`/`ENOSYS` (e.g. a Windows drive under `/mnt/<x>` in WSL: use `install_airgap.ps1` there, or a local ext4/xfs path); then remove the empty staging directory; **5** `docker load`, Compose checks (row 5), `.env` and secrets (with the verified `services.api` image), start. **Cleanup:** a single `finally` (`install_airgap.sh`: SIGHUP/SIGINT/SIGTERM exit 129/130/143 through it; every filesystem state transition - creating `INSTALL_DIR` and recording it, creating staging and recording it, the `renameat2` together with `promoted`, the staging `rmdir` and `stage = None` - and the whole cleanup run with those signals blocked by `pthread_sigmask`, so a signal is delivered only between consistent states) deletes only the staging directory before promotion (never `INSTALL_DIR/<top>`), only `INSTALL_DIR/<top>` after it, and a non-recursive `rmdir` of an `INSTALL_DIR` this run created; the tree is kept only once the install completes. | §6.3 install-side contract (verification order only) | The archive cannot vouch for itself; a path swapped or rewritten between verification and extraction (TOCTOU) must not change what is installed; one verifier per platform removes parity drift between parallel implementations; staging on the target filesystem makes promotion a single atomic rename that can never clobber another process's tree. |
| 7 | SBOMs are a release gate: `export_airgap.ps1` has no option to skip them (`syft` binary or the digest-pinned syft container); `airgap_bundle.py seal` refuses to sign unless `sbom/sbom_<image>.json` for every image and `sbom/sbom_wheelhouse.json` exist and pass the CycloneDX schema gate; the signed manifest declares them (`"sbom": {"format": "CycloneDX", "required": [...]}`) and the installers require them to be listed, hash-verified and to pass the same gate. The gate (identical in `airgap_bundle.py`, the Python verifier embedded in `install_airgap.sh` and the .NET installer; each SBOM must be exactly one strict JSON document - no duplicate keys, no trailing data): `bomFormat == "CycloneDX"`; `specVersion` in `1.4`, `1.5`, `1.6`, `1.7`; `version` an integer >= 1 (not boolean); `metadata` an object; `components` an array whose every element is an object with a non-empty string `name` and a `type` defined by **that document's** `specVersion` - `1.4`: `application`, `framework`, `library`, `container`, `operating-system`, `device`, `firmware`, `file`; `1.5`: those plus `platform`, `device-driver`, `machine-learning-model`, `data`; `1.6` and `1.7`: those plus `cryptographic-asset` (so a 1.4 BOM declaring `cryptographic-asset` is rejected). The installers apply the gate in phase 3 (row 6), inside the private staging directory and after the signature holds, to exactly the bytes whose SHA-256 they re-check; a failing SBOM is never promoted to `INSTALL_DIR/<top>`. | `-SbomTool none` smoke-test path | §6.4.2 "SBOM Generation" is blocking; a signed release without SBOMs is not a release. |

| 8 | Opt-in schema rollback: `templates/jobs.yaml` renders a `helm.sh/hook: pre-rollback` Job (`migrate-rollback`, weight -10, `backoffLimit: 0`) **only** with `migrations.rollbackHook.enabled=true` (default `false`). Its `target-head` initContainer runs the rollback target's image (`migrations.image`) and writes that image's Alembic head; its `downgrade` container runs `migrations.rollbackHook.image` (a newer image that carries the downgrade scripts) with `python -m backend.app.db.migrate --downgrade-to-head-of /shared/target-head` as the schema owner. It never upgrades, refuses (non-zero exit) an unknown revision, a `base` target or a database that is behind the target revision, and on failure Helm aborts the rollback before workloads change. A `migrate-rollback` NetworkPolicy (egress to PostgreSQL only) and PostgreSQL ingress for it are always rendered. | (none: rollback was unspecified) | A downgrade drops schema objects and their rows, so it must never happen implicitly; when chosen, it must run with code that knows both revisions. §6.5.1 is the operator procedure. |

CI workflow changes for these gates (`.github/workflows/ci.yml`, §6.4.1) are deferred to T-21.

#### 6.5.1 Helm Rollback and Schema Recovery

`helm rollback` restores workloads, not the database: the `pre-upgrade` migrate hook moves the schema forward and nothing moves it back implicitly.

1. **Mismatched pods never serve.** The `wait-for-bootstrap` initContainer (`backend.app.db.bootstrap_gate`) of every api/worker/scheduler pod exits 0 only when `petrovault.alembic_version` **equals** the Alembic head of the pod's own image. After a rollback across a migration the rolled-back pods stay in `Init` (no ready endpoints) until the schema matches; pods of the newer revision keep serving until replaced.
2. **Pre-upgrade snapshot (mandatory).** Before every `helm upgrade`: `pg_dump -Fc` of database `petrovault` (as `postgres_bootstrap`, from the `petrovault-postgres-0` pod), checked with `pg_restore --list`, stored with the Helm revision number. It also preserves the hash-chained audit ledger (`prev_hash`, `record_hash`) at that point.
3. **Why automatic downgrade is opt-in.** An Alembic downgrade is destructive (new tables/columns and their rows, possibly ledger records, are dropped), and Helm replays the stored hooks of the target revision without confirmation. Enabling it is therefore a per-rollback operator decision, made after step 2. Because Helm runs the hooks **of the revision rolled back to**, the hook takes the target head from that revision's image and downgrades with the newer image named in `migrations.rollbackHook.image`.
4. **Planned automatic rollback.** Before upgrading revision N to an image `sha256:NEW`: (a) snapshot; (b) "arm" N - `helm upgrade` with N's chart, `--reuse-values --set migrations.rollbackHook.enabled=true --set migrations.rollbackHook.image.digest=sha256:NEW` (revision N+1, no schema change); (c) upgrade to the new chart with `migrations.rollbackHook.enabled=false` (N+2). To undo, in this order (mandatory): (i) scale the `api`, `worker` and `scheduler` Deployments to 0 replicas and wait for their pods to terminate, so no newer-revision workload runs against a schema being downgraded; (ii) `helm rollback <release> N+1 --wait --timeout 20m` - the timeout must strictly exceed the hook's `activeDeadlineSeconds` (900 s) so Helm never abandons the release mid-downgrade - the `pre-rollback` Job downgrades the schema to N's head, then N's pods pass the gate; (iii) confirm the replica counts: a Deployment rendered without `replicas` (api with `api.autoscaling.enabled`) stays at 0 and is scaled back to `api.autoscaling.minReplicas` by hand.
5. **Manual recovery** (hook not armed, or it refused): either roll **forward** again (`helm rollback` to the newer revision; the schema already matches it), or render the `migrate-rollback` Job from the rolled-back revision's chart and values with `--set migrations.rollbackHook.enabled=true --set migrations.rollbackHook.image.digest=sha256:NEW --show-only templates/jobs.yaml`, apply only it (`kubectl apply -l app.kubernetes.io/component=migrate-rollback`), wait for completion - the held pods then start; or, if data must match the snapshot (or the downgrade is refused), scale api/worker/scheduler to 0, `pg_restore --clean --if-exists --exit-on-error` the snapshot, and scale back. Never `helm upgrade` to the old chart to downgrade: its `pre-upgrade` migrate Job would run the old image against the newer schema. A restore loses ledger records appended after the snapshot while their WORM anchors remain in MinIO: record the restore and run ledger verification before resuming ingest.
6. **Validation.** `helm lint --strict` and `helm template` pass both with the defaults (no `pre-rollback` Job rendered) and with `migrations.rollbackHook.enabled=true` plus a digest; enabling it without a `sha256:<64 hex>` digest, the misspelt key `migration.*`, or an unknown `rollbackHook` field fails rendering.

### 6.4 CI/CD Verification Gates

#### 6.4.1 GitHub Actions Workflow

```yaml
# .github/workflows/ci.yml
name: CI

on:
  push:
    branches: [main, develop]
  pull_request:
    branches: [main]

jobs:
  backend-tests:
    runs-on: ubuntu-latest
    services:
      postgres:
        image: postgres:16-alpine
        env:
          POSTGRES_PASSWORD: test
        options: >-
          --health-cmd pg_isready
          --health-interval 10s
    steps:
      - uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.11"

      - name: Install dependencies
        run: |
          pip install -r backend/requirements.lock
          pip install -e backend[dev]

      - name: Run pytest with coverage
        run: |
          pytest backend/tests \
            --cov=backend/app \
            --cov-fail-under=85 \
            --cov-report=xml

      - name: Run ruff
        run: ruff check backend

      - name: Run mypy
        run: mypy backend/app

      - name: Run bandit
        run: bandit -r backend/app -ll -f json -o bandit-report.json

      - name: OpenAPI contract drift gate
        # Fails if the FastAPI-generated schema differs from the committed contract.
        # docs/openapi.json is generated and committed in Sprint 1.
        run: |
          python -m backend.app.tools.dump_openapi --out /tmp/openapi.generated.json
          python -m backend.app.tools.compare_openapi docs/openapi.json /tmp/openapi.generated.json

      - name: Prediction-parity gate (synthetic fixture)
        run: pytest backend/tests -m parity --no-cov

      - name: Upload coverage
        uses: codecov/codecov-action@v4
        with:
          files: coverage.xml

  frontend-checks:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Set up Node.js
        uses: actions/setup-node@v4
        with:
          node-version: "20"
          cache: "npm"
          cache-dependency-path: frontend/package-lock.json

      - name: Install dependencies
        run: npm --prefix frontend ci

      - name: Run typecheck
        run: npm --prefix frontend run typecheck

      - name: Run build
        run: npm --prefix frontend run build

  security-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Build images
        run: |
          docker compose build

      - name: Run Trivy scan
        uses: aquasecurity/trivy-action@master
        with:
          image-ref: "petrovault/api:latest"
          format: "sarif"
          output: "trivy-results.sarif"
          severity: "CRITICAL,HIGH"
          exit-code: "1"

      - name: Generate SBOM
        run: |
          syft petrovault/api:latest -o cyclonedx-json > sbom-api.json
          syft petrovault/worker:latest -o cyclonedx-json > sbom-worker.json
          syft petrovault/frontend:latest -o cyclonedx-json > sbom-frontend.json

      - name: Upload SBOM
        uses: actions/upload-artifact@v4
        with:
          name: sbom
          path: sbom-*.json
```

#### 6.4.2 Gate Requirements Summary

| Gate | Tool | Threshold | Blocking |
|------|------|-----------|----------|
| Test Coverage | pytest | >= 85% | Yes |
| Linting | ruff | 0 errors | Yes |
| Type Safety | mypy | 0 errors | Yes |
| Security (SAST) | bandit | 0 high/critical | Yes |
| Container Scan | Trivy | 0 critical | Yes |
| SBOM Generation | CycloneDX | Valid JSON | Yes |
| OpenAPI Contract | FastAPI `app.openapi()` vs `docs/openapi.json` | Canonical JSON equality (no drift) | Yes |
| Prediction Parity | Section 5.7.3 gate on signed synthetic fixture | Exact schema/row order/hit count; `abs <= 1e-10 + 1e-10*abs(expected)` | Yes |
| Image Pinning | Compose/Helm lint | All images `@sha256:` digests | Yes |
| Frontend Types | TypeScript | 0 errors | Yes |
| Frontend Build | Vite | Success | Yes |

---

## Appendix A: Glossary

| Term | Definition |
|------|------------|
| **Blind-Well CV** | Cross-validation where entire wells are held out, not individual samples |
| **Conformal Prediction** | Distribution-free UQ method providing valid prediction intervals |
| **DeltaLogR** | Passey method overlay of resistivity and sonic logs for TOC estimation |
| **LOGO** | LeaveOneGroupOut cross-validation strategy |
| **MPIW** | Mean Prediction Interval Width |
| **OSDU** | Open Subsurface Data Universe standard |
| **SHAP** | SHapley Additive exPlanations for model interpretability |
| **TOC** | Total Organic Carbon (wt%) |
| **UWI** | Unique Well Identifier |

---

## Appendix B: Version History

| Version | Date | Author | Changes |
|---------|------|--------|---------|
| 1.0.0 | 2024-11-25 | PetroVault Team | Initial specification draft |
| 1.0.0 (audited) | 2026-11-25 | PetroVault Team | Architectural audit amendments: partition binding, offline JWT, default-deny RBAC, ingest job endpoint; tenant-scoped keys, FORCE RLS, least-privilege identities, storage broker; predictor allowlist and dual-name leakage firewall; tenant-local ledger sequence, heads locking, RFC 8785 hashing, WORM checkpoint anchors; durable async execution with idempotency, frozen inputs, fencing tokens; MAPIE 0.8.6, `lower_90`/`prediction`/`upper_90`, separated OOF/per-well/holdout metrics, Grade D enforcement, prediction-parity gate; air-gapped release completeness |
| 1.0.0 (A-T20) | 2026-12-06 | PetroVault Team | §6.5 deployment amendment: `deploy/` layout, separate `deploy/docker-compose.build.yml`, first-party StatefulSets instead of Bitnami subcharts/`Chart.lock`, `post-install,pre-upgrade` bootstrap hooks + `wait-for-bootstrap` initContainers, structurally digest-pinned Compose images, verify-before-extract air-gap installers, mandatory CycloneDX SBOMs |
| 1.0.0 (A-T20 r2) | 2026-12-07 | PetroVault Team | §6.5 re-audit: single-handle (no TOCTOU) verify-and-extract with cleanup on any failure; Compose images must equal the signed set, ambient image overrides refused; strict CycloneDX schema gate everywhere; opt-in `pre-rollback` downgrade Job and §6.5.1 rollback/schema-recovery procedure |

---

**END OF SPECIFICATION**

*This document is the authoritative contract for PetroVault-QA implementation. Any deviation requires explicit approval and specification amendment.*
