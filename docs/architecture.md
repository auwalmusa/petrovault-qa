# PetroVault-QA Architecture (C4 Model and Runtime Reference)

This document describes PetroVault-QA as it is built at the `t22-architecture-docs`
baseline. It is descriptive. [SPEC.md](SPEC.md) and [openapi.json](openapi.json) remain the
authoritative contracts; if this document and the SPEC disagree, the SPEC governs and this
document is wrong.

Companion documents: [security.md](security.md) (STRIDE threat model and supply-chain
controls) and [osdu.md](osdu.md) (OSDU WellLog mapping). For the offline installation
procedure, the only source is [deploy/AIRGAP_INSTALL.md](../deploy/AIRGAP_INSTALL.md).

## Scope and Conventions

- **Sources of truth used here:** [docs/SPEC.md](SPEC.md),
  [deploy/docker-compose.prod.yml](../deploy/docker-compose.prod.yml),
  [deploy/docker/](../deploy/docker/api.Dockerfile) (the four `*.Dockerfile` files),
  [deploy/helm/petrovault-qa/values.yaml](../deploy/helm/petrovault-qa/values.yaml),
  [.github/workflows/ci.yml](../.github/workflows/ci.yml) and the modules under
  `backend/app/` that each section links to.
- **Invariant labels.** `INV-01` to `INV-06` are the six non-negotiable invariants of
  [CLAUDE.md](../CLAUDE.md), numbered in the order they appear there:

  | Label | Invariant (CLAUDE.md) | Enforced in |
  |-------|-----------------------|-------------|
  | `INV-01` | Blind-well integrity: `LeaveOneGroupOut` by physical well; `WELL_ID` and `DEPTH_M` never in `X` | [backend/app/ml/pipeline.py](../backend/app/ml/pipeline.py), [backend/app/ml/conformal.py](../backend/app/ml/conformal.py) |
  | `INV-02` | Target-leakage firewall `(?i)(toc\|passey\|lom\|rx_eval\|stdev\|pyrolysis\|s1\|s2)` | [backend/app/petrophysics/contracts.py](../backend/app/petrophysics/contracts.py), [backend/app/assurance/leakage.py](../backend/app/assurance/leakage.py) |
  | `INV-03` | Fold-isolated physics: Passey DeltaLogR and imputers fit inside CV training folds | [backend/app/ml/models.py](../backend/app/ml/models.py), [backend/app/petrophysics/passey.py](../backend/app/petrophysics/passey.py) |
  | `INV-04` | SHA-256 hash-chained audit records (`prev_hash`, `record_hash`) in PostgreSQL | [backend/app/assurance/ledger.py](../backend/app/assurance/ledger.py), [backend/app/db/ledger_store.py](../backend/app/db/ledger_store.py) |
  | `INV-05` | Zero stack-trace leakage in 4xx/5xx responses | [backend/app/api/errors.py](../backend/app/api/errors.py) |
  | `INV-06` | Human-only manuscripts (`papers/*.qmd`, `papers/*.tex`) | [deploy/scripts/protected_paths.py](../deploy/scripts/protected_paths.py) |

  In the pipeline diagrams the regex appears as `toc|passey|lom|rx_eval|stdev|pyrolysis|s1|s2`;
  the exact pattern is `(?i)(toc|passey|lom|rx_eval|stdev|pyrolysis|s1|s2)` with
  substring-search semantics (SPEC §2.1a).
- **Not implemented (stated so it is not assumed).** There is no Merkle tree or Merkle root
  in the audit ledger. The ledger is a linear per-partition SHA-256 hash chain whose head is
  anchored by Ed25519-signed WORM checkpoints (SPEC §1.1.4–§1.1.6). There is no OSDU
  connector and no login service (see [osdu.md](osdu.md) and [security.md](security.md)).

## C4 Level 1: System Context

```mermaid
flowchart TB
    subgraph people["People (authenticated by RS256 at+jwt bearer tokens)"]
        P1["Petrophysicist<br/>JWT role: analyst"]
        P2["QA Reviewer<br/>JWT role: viewer"]
        P3["Partition Admin<br/>JWT role: admin"]
        P4["Service account / headless client<br/>any role, same /api/v1 contract"]
    end
    OP["Offline Air-Gap Operator<br/>runs install_airgap.sh / install_airgap.ps1"]

    subgraph tb_site["Trust boundary: operator-controlled site, no outbound network"]
        PV["PetroVault-QA<br/>LAS/CSV curve QC, leakage firewall,<br/>blind-well ML with conformal intervals,<br/>hash-chained audit ledger, signed exports"]
    end

    IDP["Offline token issuer (external)<br/>issues RS256 at+jwt access tokens;<br/>its public keys are mounted as trusted_jwks.json"]
    OSDU["OSDU / Enterprise Data Platform (external)<br/>no connector in this release;<br/>handoff by export files or API reads"]
    MEDIA["Release media (untrusted until verified)<br/>petrovault-airgap-v.tar + .tar.sha256"]
    OOB["Out-of-band trusted channel<br/>release public key + installers"]

    P1 -->|"HTTPS (Helm Ingress) or loopback HTTP (Compose)"| PV
    P2 --> PV
    P3 --> PV
    P4 --> PV
    IDP -.->|"public keys only, copied offline"| PV
    P1 -.->|"obtains token"| IDP
    MEDIA --> OP
    OOB --> OP
    OP -->|"verify-before-extract install"| PV
    PV -.->|"Parquet curves, predictions, signed bundles and certificates"| OSDU
```

**Actors and how the code sees them.** PetroVault-QA knows three roles only
(`viewer`, `analyst`, `admin`; `KNOWN_ROLES` in
[backend/app/core/security.py](../backend/app/core/security.py)) and two fine-grained
permissions (`export:script`, `export:real_data`). The human job titles above are a mapping
onto those roles, not separate identities in the system:

| Actor | Role / permission in the token | What it may do (SPEC §3.2.3, `ROUTE_ROLES` in [authorization.py](../backend/app/api/authorization.py)) |
|-------|-------------------------------|------------------------------------------------------------|
| Petrophysicist | `analyst` (+ `export:script`, optionally `export:real_data`) | Create wells, ingest LAS/CSV, submit and cancel own experiments, export the parity bundle |
| QA Reviewer | `viewer` | Read wells, ingest jobs, experiments, predictions, SHAP and assurance certificates |
| Partition Admin | `admin` | Everything an analyst may do, plus `DELETE /wells/{well_id}`, `GET /audit/ledger`, `POST /audit/ledger/verify`, cancelling any experiment in the partition |
| Service account / headless client | any of the three roles | Calls the same `/api/v1` routes with the same RBAC; PetroVault-QA does not distinguish service from human principals |
| Offline Air-Gap Operator | none (host access) | Transfers the release, runs the installer, manages `secrets/`, PKI and the trusted JWKS |
| OSDU / Enterprise Data Platform | none | External; receives data only through the handoff patterns in [osdu.md](osdu.md) |

All roles, including `admin`, are scoped to one data partition: the `X-Data-Partition-ID`
header must equal the token's `tenant_id` byte for byte (SPEC §3.1), and PostgreSQL row-level
security enforces the same partition on every query (SPEC §1.1.7). There is no global admin.

**Authentication model.** PetroVault-QA has no login page, password store or token
endpoint. The SPA asks the user to paste an access token and a partition ID and keeps them
in memory only ([frontend/src/session/SessionProvider.tsx](../frontend/src/session/SessionProvider.tsx)).
Tokens are minted by an offline issuer outside the system; the API verifies them against a
read-only, locally mounted JWKS file (no `jwks_uri`, no network fetch).

**Trust boundaries (context level).**

| ID | Boundary | Crossing | Control |
|----|----------|----------|---------|
| TB-1 | Client to edge | Browser or headless client to `frontend` / `api` | Bearer JWT + partition header on every data route; Compose binds `127.0.0.1` by default, Helm terminates TLS at the Ingress |
| TB-2 | Edge to data plane | `api` / `worker` to PostgreSQL, Redis, MinIO | Compose `backend` network is `internal: true`; Helm default-deny NetworkPolicies; authenticated TLS to every data service |
| TB-3 | Partition to partition | Any request or job | JWT `tenant_id` = header; `FORCE ROW LEVEL SECURITY`; object keys prefixed by partition |
| TB-4 | Release media to host | Archive to `INSTALL_DIR` | Out-of-band key and installers; signature and every SHA-256 verified before extraction (SPEC §6.5 row 6) |

## C4 Level 2: Container Diagram

```mermaid
flowchart LR
    user["Browser / headless client"]

    subgraph edge["Compose network: edge (bridge)"]
        frontend["frontend<br/>nginx-unprivileged 1.30-alpine, React SPA<br/>:3000, UID 101"]
        api["api<br/>FastAPI on uvicorn<br/>:8000, UID 1000"]
    end

    subgraph backend["Compose network: backend (internal: true, no egress)"]
        worker["worker<br/>Celery ML worker + embedded beat (-B)<br/>UID 1000"]
        postgres[("postgres<br/>PostgreSQL 16, TLS :5432<br/>UID 70")]
        redis[("redis<br/>Redis 7, TLS-only :6379, ACL users<br/>UID 999")]
        minio[("minio<br/>Chainguard MinIO, HTTPS :9000<br/>UID 1000")]
        migrate["migrate (one-shot)<br/>Alembic head as petrovault_owner"]
        grants["migrate-grants (one-shot)<br/>SPEC 1.1.7 grants"]
        mboot["minio-bootstrap (one-shot)<br/>buckets, Object Lock, IAM"]
    end

    user -->|"127.0.0.1:3000"| frontend
    user -->|"127.0.0.1:8000"| api
    frontend -->|"/api/ reverse proxy to api:8000"| api
    api -->|"sslmode=verify-full, role petrovault_api"| postgres
    api -->|"rediss:// ACL user, JSON tasks"| redis
    api -->|"HTTPS, identity pv-api"| minio
    worker -->|"role petrovault_worker"| postgres
    worker -->|"rediss:// ACL user"| redis
    worker -->|"HTTPS, identity pv-worker"| minio
    migrate --> postgres
    grants --> postgres
    mboot --> minio
```

`api` is attached to both networks; `frontend` to `edge` only; everything else to `backend`
only. Only `frontend` and `api` publish ports.

### Container inventory (Compose production profile)

Every row is taken from [deploy/docker-compose.prod.yml](../deploy/docker-compose.prod.yml).
Every service inherits the `x-hardening` anchor: `read_only: true`, `cap_drop: [ALL]`,
`no-new-privileges:true`, size-capped `json-file` logging.

| Service | Image (always `repository@sha256:<digest>`) | Published port | Container port | User (UID:GID) | Networks | Writable paths | Credentials / identity |
|---------|----------------------------------------------|----------------|----------------|----------------|----------|----------------|------------------------|
| `postgres` | `postgres:16-alpine` (pinned digest default) | none | 5432 (TLS, scram-sha-256) | `70:70` | `backend` | volume `postgres_data`; tmpfs `/var/run/postgresql`, `/tmp` | superuser `postgres_bootstrap` (init and grants only) |
| `redis` | `redis:7-alpine` (pinned digest default) | none | 6379 (TLS only; plaintext `--port 0`) | `999:999` | `backend` | volume `redis_data`; tmpfs `/tmp` | ACL file `redis_users_acl` |
| `minio` | `cgr.dev/chainguard/minio` (pinned digest default) | none | 9000 (HTTPS); console address 9001, `MINIO_BROWSER` off by default | `1000:1000` | `backend` | volume `minio_data`; tmpfs `/tmp` | root credentials (never given to `api` / `worker`) |
| `migrate` | `petrovault/api` (digest required) | none | none (one-shot) | `1000:1000` | `backend` | tmpfs `/tmp` | `db_owner_dsn` (role `petrovault_owner`) |
| `migrate-grants` | `petrovault/api` (digest required) | none | none (one-shot) | `1000:1000` | `backend` | tmpfs `/tmp` | `db_bootstrap_dsn` (superuser, grants step only) |
| `minio-bootstrap` | `petrovault/minio-bootstrap` (digest required) | none | none (one-shot) | `1000:1000` | `backend` | tmpfs `/tmp` | MinIO root (bootstrap only) + creates `pv-api`, `pv-worker`, `pv-ledger-verifier` |
| `api` | `petrovault/api` (digest required) | `${PV_API_BIND:-127.0.0.1}:${PV_API_PORT:-8000}` | 8000 | `1000:1000` | `backend`, `edge` | tmpfs `/tmp` (512m); `trusted_jwks.json` bind-mounted read-only | `db_api_dsn`, `redis_api_url`, MinIO `pv-api`, checkpoint and export Ed25519 keys |
| `worker` | `petrovault/worker` (digest required) | none | none | `1000:1000` | `backend` | tmpfs `/tmp` (2g) | `db_worker_dsn`, `redis_worker_url`, MinIO `pv-worker`, checkpoint and export Ed25519 keys |
| `frontend` | `petrovault/frontend` (digest required) | `${PV_FRONTEND_BIND:-127.0.0.1}:${PV_FRONTEND_PORT:-3000}` | 3000 | `101:101` | `edge` | tmpfs `/tmp` (rendered nginx config) | none |

**Start-up order** (Compose `depends_on` conditions): `postgres`, `redis`, `minio` healthy ->
`migrate` -> `migrate-grants` and `minio-bootstrap` completed successfully -> `api`,
`worker` -> `frontend` (after `api` is healthy on `/readyz`).

### Images

| Image | Dockerfile | Base (digest-pinned `ARG`) | Notes |
|-------|-----------|----------------------------|-------|
| `petrovault/api` | [api.Dockerfile](../deploy/docker/api.Dockerfile) | `python:3.11-slim-bookworm` | Hash-locked binary-only wheelhouse; pip/setuptools removed; setuid/setgid bits stripped; code `0555`/`0444`; also runs `migrate`, `migrate-grants` and (Helm) the api pods' `wait-for-bootstrap` gate |
| `petrovault/worker` | [worker.Dockerfile](../deploy/docker/worker.Dockerfile) | `python:3.11-slim-bookworm` | As `api`, plus the offline wheelhouse at `/opt/petrovault/wheelhouse` (`PV_WHEELHOUSE_PATH`) for the prediction-parity gate |
| `petrovault/frontend` | [frontend.Dockerfile](../deploy/docker/frontend.Dockerfile) | build `node:22-alpine`; runtime `nginxinc/nginx-unprivileged:1.30-alpine` | Unused dynamic modules removed; nginx moved to the nginx.org stable build through the tag-pinned `nginx@nginx~1.30` repository (1.30.9 when built in commit `6696b4a`); `server_tokens off`; health at `/nginx-health` |
| `petrovault/minio-bootstrap` | [minio-bootstrap.Dockerfile](../deploy/docker/minio-bootstrap.Dockerfile) | `cgr.dev/chainguard/minio` | Runs [bootstrap.sh](../deploy/minio-bootstrap/bootstrap.sh) with the policies in `deploy/minio-bootstrap/policies/` |

### Kubernetes (Helm) differences

The chart [deploy/helm/petrovault-qa/](../deploy/helm/petrovault-qa/values.yaml) runs the
same images with these differences:

- **Workloads:** `api` (2 replicas, HPA 2–10), `worker` (3 replicas), a separate
  single-replica `scheduler` Deployment for Celery beat (Compose runs beat inside `worker`
  with `-B`), `frontend` (2 replicas), and first-party StatefulSets for PostgreSQL, Redis
  and MinIO (no Bitnami subcharts, no `Chart.lock`; SPEC §6.5 row 3).
- **Jobs:** `petrovault-migrate` (hook `post-install,pre-upgrade`, weight -10) and
  `petrovault-minio-bootstrap` (weight -5); the opt-in `petrovault-migrate-rollback`
  `pre-rollback` Job renders only with `migrations.rollbackHook.enabled=true` (SPEC §6.5.1).
- **Bootstrap gate:** `api`, `worker` and `scheduler` pods carry the `wait-for-bootstrap`
  initContainer (`python -m backend.app.db.bootstrap_gate`), which exits 0 only when the
  schema is at the Alembic head of the pod's own image and the MinIO bootstrap is complete.
- **Pod security:** `runAsNonRoot`, seccomp `RuntimeDefault`, `readOnlyRootFilesystem`,
  `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, service-account token not
  mounted (`automountToken: false`).
- **Network:** default-deny NetworkPolicy plus per-component allow-lists
  ([networkpolicies.yaml](../deploy/helm/petrovault-qa/templates/networkpolicies.yaml)).
  The Ingress (`className: nginx`, host `petrovault.internal`) routes `/api` to the api
  Service (port 8000) and `/` to the frontend Service (port 3000), with TLS from the
  `petrovault-local-ca-issuer` cert-manager Issuer (local CA, no public ACME).
- **Images:** pulled from `registry.local` with `pullPolicy: Never` for first-party
  images; rendering fails unless every digest is `sha256:<64 hex>`.

## C4 Level 3: Core Pipeline and Data Flow

### Component view (api and worker)

```mermaid
flowchart TB
    subgraph apiC["api container (backend/app/api, backend/app/services)"]
        gate["AuthGateMiddleware + RequestSizeLimitMiddleware<br/>partition header, JWT, RBAC, 100 MB upload cap"]
        routes["v1 routers<br/>wells, experiments, audit, health"]
        svc["services<br/>ingest, experiments, exports, ledger"]
        broker["storage broker<br/>version-pinned, SHA-256-verified reads"]
        errs["errors.py<br/>sanitized envelope (INV-05)"]
    end
    subgraph workerC["worker container (backend/app/workers)"]
        tasks["Celery tasks<br/>opaque job_id only, JSON only"]
        petro["petrophysics<br/>LAS parser, alias map, bounds, washout"]
        assure["assurance<br/>leakage firewall, Red-Team gate, Data Grade"]
        ml["ml<br/>LOGO / KFold CV, MAPIE CV+ conformal, TreeSHAP"]
        codegen["codegen<br/>prediction-parity bundle and gate"]
        ledger["assurance/ledger.py<br/>hash chain + Ed25519 checkpoints"]
    end
    gate --> routes --> svc
    svc --> broker
    svc --> ledger
    svc -->|"enqueue job_id"| tasks
    tasks --> petro --> assure --> ml --> codegen
    tasks --> ledger
    routes -. "any exception" .-> errs
```

### Curve ingest to export (sequence)

```mermaid
sequenceDiagram
    autonumber
    actor A as Analyst (analyst role)
    participant API as api
    participant S3 as minio
    participant DB as postgres
    participant Q as redis (Celery broker)
    participant W as worker

    A->>API: POST /api/v1/wells/{well_id}/curves/ingest (LAS or CSV, Idempotency-Key)
    API->>API: partition header, JWT RS256 at+jwt, RBAC (analyst or admin)
    API->>S3: stream to petrovault-raw, SHA-256 while streaming, cap 100 MB (413)
    API->>S3: re-read version_id and verify stored SHA-256
    API->>DB: one transaction - ingest_jobs, idempotency_keys, audit curves.ingest
    API->>Q: enqueue job_id only
    API-->>A: 202 job_id, raw_sha256
    Q->>W: job_id
    W->>DB: acquire lease (fencing token), load job under RLS
    W->>S3: read raw object by recorded version_id, verify SHA-256
    W->>W: alias normalization and resolution (422 AMBIGUOUS_MAPPING on duplicates)
    W->>W: leakage firewall INV-02 on raw and canonical names
    W->>W: physical bounds, null rules, monotone depth, caliper washout
    W->>S3: write curves.parquet with OSDU footer to petrovault-curves
    W->>DB: well_curves row with sha256_hash, audit curves.version
    A->>API: POST /api/v1/experiments (protocol B, predictors, Idempotency-Key)
    API->>API: preflight - allowlist, firewall, at least 3 development wells, Data Grade not D
    API->>DB: frozen experiment_input_manifests, experiments row, audit experiment.create
    API->>Q: enqueue experiment id only
    Q->>W: experiment id
    W->>DB: audit experiment.start
    W->>W: LeaveOneGroupOut by physical_well_key INV-01
    W->>W: per fold clone firewall, passey, imputer, scaler, model INV-03
    W->>W: MAPIE CrossConformalRegressor CV+, 90 percent intervals
    W->>W: evaluation Red-Team gate and Data Grade, prediction-parity gate
    W->>S3: attempt-specific artifacts (models, SHAP, export bundle)
    W->>DB: fenced publish, audit experiment.complete
    W->>S3: Ed25519 checkpoint anchor to petrovault-ledger-anchors (Object Lock)
    W->>DB: ledger_checkpoints row, audit ledger.checkpoint
    A->>API: GET /api/v1/experiments/{id}/export/script (export:script)
    API->>S3: read bundle, verify Ed25519 manifest signature and hashes
    API->>DB: audit export.script
    API-->>A: signed prediction-parity bundle
```

### Stage reference

| Stage | What happens | Code | SPEC |
|-------|--------------|------|------|
| 1. LAS / CSV ingest | Synchronous acceptance: stage raw bytes, verify SHA-256 and version, idempotency, `curves.ingest` audit, enqueue `job_id` | [services/ingest.py](../backend/app/services/ingest.py), [api/v1/wells.py](../backend/app/api/v1/wells.py) | §3.4.3 |
| 2. Curve alias resolution | Normalize (NFKC, uppercase, strip LAS unit suffix), resolve against `ALIAS_REGISTRY`; one source per canonical mnemonic | [petrophysics/mnemonics.py](../backend/app/petrophysics/mnemonics.py), [petrophysics/las_text.py](../backend/app/petrophysics/las_text.py) | §2.1 |
| 3. Physical-bound QC | `PHYSICAL_BOUNDS`: out-of-range values become NaN with a warning; `-999.25` is null; `0 < DEPTH_M < 15000`, strictly increasing | [petrophysics/contracts.py](../backend/app/petrophysics/contracts.py), [petrophysics/loader.py](../backend/app/petrophysics/loader.py) | §2.2–§2.4 |
| 4. Caliper washout | Caliper / bit-size ratio: minor >= 1.1, moderate >= 1.25, severe >= 1.5, intervals >= 0.5 m, default bit size 8.5 in | [petrophysics/washout.py](../backend/app/petrophysics/washout.py) | §2.5 |
| 5. Data Grade A–D | A clean; B minor washouts / low drift; C moderate washouts / medium drift; D any failed check, severe washouts or high drift. D blocks training (preflight) and certification (evaluation) with `422 DATA_GRADE_BLOCKED` | [assurance/grading.py](../backend/app/assurance/grading.py), [assurance/drift.py](../backend/app/assurance/drift.py) | §4.2–§4.3 |
| 6. Zero-leakage firewall (`INV-02`) | Regex search on raw and canonical names; allowlist `GR, RHOB, NPHI, DT, LOG10_RES, CALI`; `WELL_ID`, `DEPTH_M`, `DELTA_LOG_R` reserved; `MEASURED_TOC` is the target only | [assurance/leakage.py](../backend/app/assurance/leakage.py), `PredictorFirewall` in [ml/models.py](../backend/app/ml/models.py) | §2.1a |
| 7. Blind-well CV (`INV-01`, `INV-03`) | Protocol B: `LeaveOneGroupOut` grouped by `physical_well_key`, holdout reserved first, at least 3 development wells; Protocol A: seeded `KFold(5)`, labelled within-well interpolation. Every fit clones `firewall` -> `passey` (when `LOG10_RES` and `DT` are present) -> `imputer` (median) -> `scaler` -> `model` | [ml/pipeline.py](../backend/app/ml/pipeline.py), [ml/models.py](../backend/app/ml/models.py) | §5.1–§5.2 |
| 8. Conformal prediction | MAPIE 1.6.0 `CrossConformalRegressor` (CV+), confidence 0.90 (alpha 0.10); nested CV+ for out-of-fold intervals; outputs `lower_90`, `prediction`, `upper_90` | [ml/conformal.py](../backend/app/ml/conformal.py) | §5.3–§5.4 |
| 9. Audit ledger (`INV-04`) | `pvqa-ledger-v1`: RFC 8785 payload hash, length-prefixed record hash, `prev_hash` of sequence 1 = 64 zeros, append under a per-partition head row lock; Ed25519 checkpoint anchors (`petrovault-audit-v1`) in the Object Lock COMPLIANCE bucket | [assurance/ledger.py](../backend/app/assurance/ledger.py), [db/ledger_store.py](../backend/app/db/ledger_store.py), [storage/anchors.py](../backend/app/storage/anchors.py) | §1.1.4–§1.1.6, §3.4.5 |
| 10. Export bundle | Prediction-parity bundle (fixed `predictor_template.py`, fitted pipeline, hash-locked `requirements.lock`, synthetic fixture, Ed25519-signed `bundle_manifest.json`); assurance certificate Ed25519-signed over its RFC 8785 JSON and rendered to PDF | [codegen/parity.py](../backend/app/codegen/parity.py), [services/exports.py](../backend/app/services/exports.py), [reports/certificate.py](../backend/app/reports/certificate.py) | §5.7, §3.4.4 |

Audit actions emitted by the services today: `well.create`, `curves.ingest`,
`curves.ingest_failed`, `curves.version`, `experiment.create`, `experiment.start`,
`experiment.complete`, `experiment.fail`, `experiment.cancel`, `ledger.checkpoint`,
`export.script`, `export.certificate`.

**Served routes.** `ROUTE_ROLES` registers every SPEC §3.2.3 row, but `GET /wells`,
`PUT /wells/{well_id}`, `DELETE /wells/{well_id}`, `GET /wells/{well_id}/curves` and
`GET /experiments` have no handler yet; they answer 404/405 through the sanitized envelope.

### Async execution contract

Celery ([workers/celery_app.py](../backend/app/workers/celery_app.py)) uses JSON
serialization only, `task_acks_late`, `task_reject_on_worker_lost` and
`worker_prefetch_multiplier = 1`. Messages carry only an opaque `job_id`; the worker reloads
the tenant, frozen inputs and split definition from PostgreSQL. A fencing token
(`lease_token`) makes stale attempts publish nothing; a beat task re-enqueues stalled jobs
(SPEC §3.5).

## Offline Air-Gap Delivery Flow

[deploy/AIRGAP_INSTALL.md](../deploy/AIRGAP_INSTALL.md) is the operator runbook and the only
place for commands, prerequisites and exit codes. This section shows the shape of the flow
only; SPEC §6.5 row 6 is the contract.

```mermaid
flowchart LR
    subgraph connected["Connected build host"]
        B1["build_images.ps1<br/>docker-compose.build.yml"]
        B2["export_airgap.ps1<br/>images, chart, wheelhouse, SBOMs"]
        B3["airgap_bundle.py seal<br/>SBOM gate + Ed25519 release signature"]
        B1 --> B2 --> B3
    end
    B3 -->|"archive (untrusted media)"| P0
    B3 -.->|"public key + installers (out-of-band)"| P0

    subgraph target["Air-gapped target host (operator-controlled)"]
        P0["Phase 0<br/>open archive once"]
        P1["Phase 1<br/>stream-verify, bounded, signature + hashes"]
        P2["Phase 2<br/>extract to private .pv-stage-random"]
        P3["Phase 3<br/>re-verify in staging, SBOM gate, images.lock.json"]
        P4["Phase 4<br/>atomic no-replace promotion"]
        P5["Phase 5<br/>docker load, compose checks, secrets, start"]
        P0 --> P1 --> P2 --> P3 --> P4 --> P5
    end
```

| Phase | Purpose (summary only; see the runbook for detail) |
|-------|-----------------------------------------------------|
| 0 | Open the archive once and never reopen it by pathname |
| 1 | Verify before extracting: sidecar checksum, member rules, Ed25519 signature, release policy, exact member set, sizes and SHA-256 |
| 2 | Extract from the same handle into a private staging directory inside `INSTALL_DIR` |
| 3 | Re-verify inside staging: file set, hashes, CycloneDX SBOM gate, `images.lock.json` |
| 4 | Promote atomically without ever replacing an existing tree |
| 5 | Load images, check the Compose image set against the signed set, prepare `.env` and secrets, start |

Helm installs reuse phases 0–5 with `--no-start` / `-NoStart`, then push the verified images
to the internal registry and install the chart (runbook section "Install (Kubernetes / Helm)").
