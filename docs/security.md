# PetroVault-QA Security: STRIDE Threat Model and Supply-Chain Controls

This document maps threats to the controls that exist in the repository at the
`t22-architecture-docs` baseline. Each control names the file that implements it, so a
reviewer can check every claim. [SPEC.md](SPEC.md) is the authoritative contract; the
deployment trust boundary is SPEC §6.5 (amendment A-T20), row 6.

Related documents: [architecture.md](architecture.md) (C4 views and container inventory),
[osdu.md](osdu.md) (data interoperability) and the offline runbook
[deploy/AIRGAP_INSTALL.md](../deploy/AIRGAP_INSTALL.md).

## Assets and Security Objectives

| Asset | Where it lives | Objective |
|-------|----------------|-----------|
| Raw LAS/CSV uploads | MinIO `petrovault-raw` (versioned) | Integrity (SHA-256 recorded before `202`), partition confidentiality |
| Normalized curves | MinIO `petrovault-curves` (Parquet), PostgreSQL `well_curves` | Integrity (`sha256_hash`), provenance (`curve_provenance_json`) |
| Models, predictions, SHAP | `petrovault-models`, `petrovault-shap` (attempt-specific keys) | Integrity, no leakage of the target into predictors (`INV-02`) |
| Audit ledger | PostgreSQL `audit_ledger`, `audit_ledger_heads`, `ledger_checkpoints`; WORM `petrovault-ledger-anchors` | Tamper evidence and non-repudiation (`INV-04`) |
| Export bundles and certificates | `petrovault-exports` (30-day expiry), `petrovault-certs` | Authenticity (Ed25519), parity with the platform's predictions |
| Signing keys | Docker / Kubernetes secrets (`checkpoint_ed25519_key`, `export_ed25519_key`, offline release key) | Confidentiality; never in images, `.env` or `values.yaml` |
| Trusted JWKS | Read-only mount `/etc/petrovault/jwks/trusted_jwks.json` | Integrity (it decides who is authenticated) |
| Release bundle | `petrovault-airgap-<version>.tar` on transfer media | Authenticity and integrity before anything is extracted |

## Trust Boundaries and Host Threat Boundary

The boundaries below follow SPEC §6.5 row 6 and SPEC §6.0. The identifiers match
[architecture.md](architecture.md).

```mermaid
flowchart LR
    client["Client<br/>browser or headless"]
    media["Release archive<br/>untrusted media"]
    subgraph host["Operator-controlled host (in scope)"]
        subgraph edgeZ["Edge"]
            fe["frontend :3000"]
            api["api :8000"]
        end
        subgraph dataZ["Data plane (backend network, internal)"]
            pg[("postgres<br/>RLS per partition")]
            rd[("redis")]
            mn[("minio<br/>WORM anchors")]
            wk["worker"]
        end
        inst["install_airgap.sh / .ps1<br/>delivered out-of-band"]
    end
    client -->|"TB-1: JWT + partition header"| fe
    client -->|"TB-1"| api
    api -->|"TB-2: verified TLS"| pg
    api -->|"TB-2"| rd
    api -->|"TB-2"| mn
    wk --> pg
    wk --> mn
    media -->|"TB-4: verify before extract"| inst
```

| ID | Boundary | Untrusted side | Trusted side | Enforced by |
|----|----------|----------------|--------------|-------------|
| TB-1 | Client to edge | Any HTTP client, browser, headless script | `frontend`, `api` | RS256 `at+jwt` verification, partition binding, default-deny RBAC ([security.py](../backend/app/core/security.py), [deps.py](../backend/app/api/deps.py), [authorization.py](../backend/app/api/authorization.py)) |
| TB-2 | Edge to data plane | `edge` network / Ingress | PostgreSQL, Redis, MinIO | Compose `backend` network `internal: true`; Helm default-deny NetworkPolicies; TLS with verification to every data service |
| TB-3 | Partition to partition | Another `tenant_id` | Caller's partition | Header equals JWT `tenant_id`; `FORCE ROW LEVEL SECURITY` with fail-closed `app.current_tenant_id`; partition-prefixed object keys (SPEC §1.1.7, §1.2.1) |
| TB-4 | Release media to host | The archive and its `.tar.sha256` sidecar | Installer and public key received out-of-band | Verify-before-extract installers ([install_airgap.sh](../deploy/install_airgap.sh), [install_airgap.ps1](../deploy/install_airgap.ps1)) |

### In scope (SPEC §6.5 row 6)

- An **untrusted archive**: modified, truncated, re-ordered, oversized, containing links,
  unsafe paths, duplicate members, extra or missing files, unsigned or wrongly signed.
- **Time-of-check / time-of-use swaps**: the archive is opened once and never reopened by
  pathname; extraction reads the same handle that was verified.
- **Concurrent installs**: staging lives in a private `INSTALL_DIR/.pv-stage-<random>`
  directory, and promotion is a single no-replace rename that never nests into or replaces
  another process's tree.
- **Signal interruption**: SIGHUP, SIGINT and SIGTERM end the Linux installer through one
  cleanup owner with exit codes `129`, `130` and `143`.
- **Ambient image overrides**: any `*_IMAGE`, `*_IMAGE_REPO` or `*_IMAGE_DIGEST` shell variable
  that differs from the signed `release.env` is refused (SPEC §6.5 row 5).

### Out of scope (explicit host threat boundary)

Quoting the boundary of SPEC §6.5 row 6: the installers protect against an untrusted
archive, concurrent installs and signal interruption **on an operator-controlled host**;
**an active local adversary with write or administrator privileges inside `INSTALL_DIR` is
out of scope**. Within that boundary `INSTALL_DIR` must not be a symlink (Linux: opened with
`O_NOFOLLOW`) or a reparse point (Windows), and on Linux it must be owned by the installing
effective user and not be group- or world-writable (`mode & 0o022 == 0`).

Also outside this system's boundary:

- **The token issuer.** PetroVault-QA verifies tokens; it does not issue them, has no
  login page or password store, and does not distinguish service accounts from people. Who
  may obtain a token, for how long, and whether a service principal can log in
  interactively are properties of the external offline issuer.
- **The host OS, Docker Engine / containerd and the Kubernetes control plane.**
- **The edge TLS in the Compose profile.** Compose publishes plain HTTP on `127.0.0.1` by
  default (`PV_API_BIND`, `PV_FRONTEND_BIND`); exposing it beyond loopback needs a TLS
  terminator chosen by the operator. The Helm profile terminates TLS at the Ingress with the
  local CA Issuer.

## STRIDE Threat Matrix

Status values: **Implemented** (code exists and is tested), **Partial** (some of the
threat is addressed), **Gap** (not addressed in this release).

### Spoofing

| ID | Threat | Control | Code / config | Status |
|----|--------|---------|---------------|--------|
| S-1 | Forged or algorithm-confused JWT (`alg: none`, HS256 with the RSA public key, embedded `jwk`) | `alg` must be exactly `RS256`; `jku`, `x5u`, `jwk`, `x5c`, `crit`, `b64` header parameters refused; RSA keys >= 2048 bits; `typ` must be `at+jwt` | `ALGORITHM`, `FORBIDDEN_HEADER_PARAMS`, `MIN_RSA_BITS` in [security.py](../backend/app/core/security.py) | Implemented |
| S-2 | Attacker-controlled key source | No `jwks_uri`; trusted keys only from the read-only mounted JWKS/PEM; any private key material rejects the whole file; trust set re-read and cached by SHA-256; unreadable file means every token fails | `FileKeySource`, `parse_jwks`, `parse_pem` in [security.py](../backend/app/core/security.py); `OAUTH_TRUSTED_JWKS_PATH` in [docker-compose.prod.yml](../deploy/docker-compose.prod.yml) | Implemented |
| S-3 | Replay of an old or long-lived token | `exp` required and in the future, `exp - iat <= 3600 s`, clock leeway 60 s, `iss` exact and `aud` contains `petrovault-api` | [security.py](../backend/app/core/security.py), [config.py](../backend/app/config.py) | Implemented |
| S-4 | Partition spoofing through `X-Data-Partition-ID` | Header must be present once, match `^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$`, and equal the JWT `tenant_id` byte for byte (`403 TENANT_MISMATCH`) before any query | [deps.py](../backend/app/api/deps.py) | Implemented |
| S-5 | Service account used interactively | Not enforceable here: there is no interactive login in PetroVault-QA; the SPA accepts a pasted token held in memory only ([SessionProvider.tsx](../frontend/src/session/SessionProvider.tsx)) | Issuer policy (out of scope) | Gap (issuer responsibility) |
| S-6 | Spoofed data service | PostgreSQL `sslmode=verify-full`, Redis `rediss://` with ACL users (`default` disabled), MinIO HTTPS, all against the local CA in `pki/ca.crt` | [docker-compose.prod.yml](../deploy/docker-compose.prod.yml), [pg_hba.conf](../deploy/postgres/pg_hba.conf) (`hostssl` + scram only) | Implemented |

### Tampering

| ID | Threat | Control | Code / config | Status |
|----|--------|---------|---------------|--------|
| T-1 | Rewriting audit history | SHA-256 hash chain `pvqa-ledger-v1` (RFC 8785 payload hash, length-prefixed record hash, `prev_hash`); `UNIQUE (tenant_id, prev_hash)` forbids forks; runtime roles have only `SELECT, INSERT`; `BEFORE UPDATE OR DELETE` and `BEFORE TRUNCATE` triggers raise | [ledger.py](../backend/app/assurance/ledger.py), [ledger_store.py](../backend/app/db/ledger_store.py), [0001_initial_schema.py](../backend/app/db/migrations/versions/0001_initial_schema.py) | Implemented |
| T-2 | Rewriting the chain together with its head (a database superuser) | Ed25519 checkpoint anchors over `{ledger_id, tenant_id, sequence, record_hash}` stored in `petrovault-ledger-anchors` with Object Lock COMPLIANCE retention; `POST /audit/ledger/verify` compares the chain with the latest signed anchor and reports the unanchored tail | [ledger.py](../backend/app/assurance/ledger.py), [anchors.py](../backend/app/storage/anchors.py), [bootstrap.sh](../deploy/minio-bootstrap/bootstrap.sh) | Implemented (records after the latest anchor are tamper-evident only up to that anchor) |
| T-3 | Swapped curve or model object | Storage broker resolves `{bucket, key, version_id}` from a DB row loaded under RLS and verifies SHA-256 before returning bytes; clients never supply keys | [broker.py](../backend/app/storage/broker.py) | Implemented |
| T-4 | Tampered export bundle | `bundle_manifest.json` lists the SHA-256 of every file and is signed with Ed25519; the signature and hashes are verified before `fitted_pipeline.joblib` is ever loaded, and again when served | [parity.py](../backend/app/codegen/parity.py), [exports.py](../backend/app/services/exports.py) | Implemented |
| T-5 | Tampered release archive | Ed25519 `release-manifest.json.sig` verified with the operator's out-of-band key; exact member set, sizes and SHA-256 checked before extraction; files re-hashed in staging (phases 1 and 3) | [install_airgap.sh](../deploy/install_airgap.sh), [install_airgap.ps1](../deploy/install_airgap.ps1), [airgap_bundle.py](../deploy/scripts/airgap_bundle.py) | Implemented |
| T-6 | Partial or interleaved install (TOCTOU, concurrent run, interrupted run) | Single open handle; private `0700` staging on the same filesystem; Linux `renameat2(RENAME_NOREPLACE)`, Windows `Directory.Move`; every filesystem state transition and the cleanup run with SIGHUP/SIGINT/SIGTERM blocked by `pthread_sigmask` | [install_airgap.sh](../deploy/install_airgap.sh) | Implemented |
| T-7 | Container filesystem modification | `read_only: true` root filesystems, code installed `0555`/`0444` and owned by root, tmpfs for scratch, `cap_drop: [ALL]`, `no-new-privileges` | [docker-compose.prod.yml](../deploy/docker-compose.prod.yml), [api.Dockerfile](../deploy/docker/api.Dockerfile) | Implemented |
| T-8 | Mutable image tags | Every Compose `image:` is literally `${PV_<NAME>_IMAGE_REPO}@sha256:${PV_<NAME>_IMAGE_DIGEST}`; installers require `docker compose config --images` to equal the signed set; Helm rendering fails on non-`sha256:<64 hex>` digests | [docker-compose.prod.yml](../deploy/docker-compose.prod.yml), [values.schema.json](../deploy/helm/petrovault-qa/values.schema.json) | Implemented |
| T-9 | Training on leaked target data | Leakage regex search on raw and canonical names, predictor allowlist, reserved `WELL_ID` / `DEPTH_M` / `DELTA_LOG_R`, `PredictorFirewall` as the first step of every fitted pipeline (`INV-02`) | [leakage.py](../backend/app/assurance/leakage.py), [contracts.py](../backend/app/petrophysics/contracts.py), [models.py](../backend/app/ml/models.py) | Implemented |

### Repudiation

| ID | Threat | Control | Code / config | Status |
|----|--------|---------|---------------|--------|
| R-1 | A user denies an ingest, run or export | Each `curves.ingest`, `experiment.create` and `export.*` record stores the JWT `sub` as `actor_id` and is appended in the same transaction as the state change | [ledger.py](../backend/app/assurance/ledger.py), [services/](../backend/app/services/ingest.py) | Implemented |
| R-2 | A retried event recorded twice, or not at all | `UNIQUE (tenant_id, event_id)` event idempotency; `Idempotency-Key` with request digest (`409 IDEMPOTENCY_CONFLICT` on reuse with a different body) | [ledger_store.py](../backend/app/db/ledger_store.py), [deps.py](../backend/app/api/deps.py) | Implemented |
| R-3 | A certificate issued for results changed after completion | Certificate requires a verified chain, a signed anchor covering `experiment.complete`, and a match between the experiment row and the audited payload digests; otherwise `409 CONFLICT` | [exports.py](../backend/app/services/exports.py) | Implemented |
| R-4 | A database restore silently drops ledger records | Pre-upgrade `pg_dump` procedure; anchors stay in WORM storage, so ledger verification after a restore shows the loss | [deploy/README.md](../deploy/README.md) "Rollback and schema recovery", SPEC §6.5.1 | Partial (procedural) |

### Information Disclosure

| ID | Threat | Control | Code / config | Status |
|----|--------|---------|---------------|--------|
| I-1 | Stack traces, SQL or paths in error responses (`INV-05`) | Every 4xx/5xx, including framework 404/405/413/422, uses the sanitized envelope; unhandled exceptions are logged server-side only | [errors.py](../backend/app/api/errors.py) | Implemented |
| I-2 | Cross-partition read | RLS on every tenant table; foreign and missing resources return byte-identical `404 NOT_FOUND` | SPEC §1.1.7, [session.py](../backend/app/db/session.py) | Implemented |
| I-3 | Real well data leaving in an export | Parity fixture is synthetic by default; real rows need the extra `export:real_data` permission | [authorization.py](../backend/app/api/authorization.py), [exports.py](../backend/app/services/exports.py) | Implemented |
| I-4 | Secrets in images, environment or repository | Secrets are Docker/Kubernetes secrets read through `*_FILE` variables; `.env` carries no secrets; `MINIO_ROOT_USER` and the PostgreSQL superuser never reach `api` or `worker` | [docker-compose.prod.yml](../deploy/docker-compose.prod.yml), [init_secrets.py](../deploy/scripts/init_secrets.py) | Implemented |
| I-5 | Caching of data responses | `Cache-Control: private, no-store` on data endpoints and errors; SPA HTML `no-store`; strict CSP and security headers on the frontend | [errors.py](../backend/app/api/errors.py), [security-headers.conf](../deploy/docker/frontend/security-headers.conf) | Implemented |
| I-6 | Data exfiltration from the data plane | Compose `backend` network has no egress; Helm default-deny NetworkPolicies; the parity-gate subprocess gets an empty environment (`isolated_env`), so no credentials reach it | [docker-compose.prod.yml](../deploy/docker-compose.prod.yml), [networkpolicies.yaml](../deploy/helm/petrovault-qa/templates/networkpolicies.yaml), [parity.py](../backend/app/codegen/parity.py) | Implemented |

### Denial of Service

| ID | Threat | Control | Code / config | Status |
|----|--------|---------|---------------|--------|
| D-1 | Oversized upload or request body | 100 MB upload cap on the ingest route, 1 MiB for every other body (`413`); nginx `client_max_body_size 101m`; Ingress `proxy-body-size: 101m` | [upload_limit.py](../backend/app/api/upload_limit.py), [config.py](../backend/app/config.py), [default.conf.template](../deploy/docker/frontend/default.conf.template) | Implemented |
| D-2 | Oversized or hostile token | Bearer token capped at 8192 bytes; trusted key file capped at 1 MiB and 64 keys | `MAX_TOKEN_BYTES`, `MAX_KEY_FILE_BYTES`, `MAX_TRUSTED_KEYS` in [security.py](../backend/app/core/security.py) | Implemented |
| D-3 | Hostile archive exhausting installer memory before the signature is checked | Pre-signature bounds: `.tar.sha256` sidecar <= 4 KiB, `release-manifest.json` <= 16 MiB, signature exactly 64 bytes, at most 10,000 archive members; on Linux every PAX/GNU extended header <= 64 KiB, global PAX headers and GNU sparse members refused | `SIDECAR_MAX`, `MANIFEST_MAX`, `SIG_BYTES`, `MAX_ARCHIVE_MEMBERS`, `EXT_HEADER_MAX` in [install_airgap.sh](../deploy/install_airgap.sh) | Implemented |
| D-4 | Runaway containers | PID limits, memory/CPU limits per service, size-capped tmpfs and logs | [docker-compose.prod.yml](../deploy/docker-compose.prod.yml), [values.yaml](../deploy/helm/petrovault-qa/values.yaml) | Implemented |
| D-5 | Stuck or duplicated jobs | Celery `acks_late`, prefetch 1, bounded retries (3), leases with fencing tokens and a stalled-job sweep | [celery_app.py](../backend/app/workers/celery_app.py), SPEC §3.5 | Implemented |
| D-6 | Request flooding by an authenticated client | `429 RATE_LIMITED` exists in the error catalog, but no request rate limiter is configured in the API, nginx or the Ingress | [errors.py](../backend/app/api/errors.py) | Gap |

### Elevation of Privilege

| ID | Threat | Control | Code / config | Status |
|----|--------|---------|---------------|--------|
| E-1 | Calling a route the role does not allow | Three roles only (`viewer`, `analyst`, `admin`); default-deny `ROUTE_ROLES` keyed by `(method, route template)`; unlisted methods and routes are `403`; unknown roles are ignored; `export:script` / `export:real_data` checked separately | [authorization.py](../backend/app/api/authorization.py) | Implemented |
| E-2 | Partition admin acting globally | All roles are partition-scoped; there is no global admin | SPEC §3.2.3 | Implemented |
| E-3 | Over-privileged database or object-store identity | DB roles `petrovault_owner` (migrations), `petrovault_api`, `petrovault_worker` (`NOSUPERUSER NOBYPASSRLS`); MinIO identities `pv-api`, `pv-worker`, `pv-ledger-verifier` without delete or retention-bypass actions | SPEC §1.1.7, §1.2.4, [policies/](../deploy/minio-bootstrap/policies/pv-api.json) | Implemented |
| E-4 | Container breakout through root or setuid | Non-root UIDs (`1000`, `101`, `70`, `999`), setuid/setgid bits stripped, pip/setuptools removed, seccomp `RuntimeDefault` and no service-account token in Helm | [Dockerfiles](../deploy/docker/api.Dockerfile), [values.yaml](../deploy/helm/petrovault-qa/values.yaml) | Implemented |
| E-5 | Code execution from an exported or unverified model | Bundle signature and hashes verified before deserialization; the gate runs the fixed template with `python -I -B`, an empty environment, a private working directory and a timeout. The unprivileged UID (`1000`) and the lack of egress come from the worker container and its network placement, not from the gate code. Celery accepts JSON only (no pickle) | [parity.py](../backend/app/codegen/parity.py), [celery_app.py](../backend/app/workers/celery_app.py) | Implemented |
| E-6 | Executing a file from the archive before it is trusted | Installers and key arrive out-of-band; no archive member is executed before verification (`airgap_bundle.py` is not shipped); `init_secrets.py` runs only from the verified API image with `--network none` | SPEC §6.5 row 6, [AIRGAP_INSTALL.md](../deploy/AIRGAP_INSTALL.md) | Implemented |

## Supply-Chain Controls

| Control | Where | What CI enforces |
|---------|-------|------------------|
| Actions pinned to full 40-character commit SHAs | [.github/workflows/ci.yml](../.github/workflows/ci.yml) | `PINNED_ACTIONS` in [test_ci_workflow.py](../backend/tests/test_ci_workflow.py) checks every `uses:` against an approved release commit |
| Read-only workflow token | `permissions: contents: read`; checkouts with `persist-credentials: false` | Tested in [test_ci_workflow.py](../backend/tests/test_ci_workflow.py) |
| Five blocking CI jobs | `backend`, `frontend`, `deploy-assets`, `windows-installer`, `containers` | Each job's gates are asserted by the workflow tests |
| Trivy CVE gate | Trivy `v0.70.0` (`TRIVY_VERSION`) through `aquasecurity/trivy-action` v0.36.0; `severity: CRITICAL,HIGH`, `ignore-unfixed: true`, `exit-code: "1"` for `api`, `worker`, `frontend`, `minio-bootstrap` | Compromised trivy-action / setup-trivy / Trivy releases (CVE-2026-33634) are banned by the workflow tests |
| Vulnerability exception policy | [.trivyignore](../.trivyignore) holds the policy text and **no exceptions** | Any entry must match `CVE-... exp:YYYY-MM-DD` (`test_trivyignore_documents_its_policy`), so every exception expires through Trivy's own `exp:` syntax |
| CycloneDX SBOMs | Syft v1.57.2 (digest-pinned container) for the four images and the wheelhouse; `airgap_bundle.py sbom-check` | Exactly 5 SBOMs; `bomFormat` CycloneDX, `specVersion` 1.4, 1.5, 1.6 or 1.7, integer `version` >= 1, `components` typed per spec version (SPEC §6.5 row 7) |
| Hash-locked Python dependencies | `backend/requirements.lock`, `backend/requirements-dev.lock` | `pip install --require-hashes --only-binary=:all:` in every job and every image build |
| Digest-pinned container images | Compose, Helm, Dockerfile `ARG`s, CI `HELM_IMAGE` / `SYFT_IMAGE` (step-level only) | Workflow tests forbid `*_IMAGE` in workflow or job env |
| Protected paths | `field_packs/goldwyer_benchmark/raw/` immutable; `papers/artifacts/` needs the `protected-paths-approved` label | [protected_paths.py](../deploy/scripts/protected_paths.py) in the `deploy-assets` job |
| Static analysis | `ruff`, `mypy`, `bandit -r backend/app -ll`, `git diff --check` | `backend` job |

## Residual Risks and Roadmap

| Item | Why it matters | Suggested owner |
|------|----------------|-----------------|
| No request rate limiting (D-6) | An authenticated client can queue many ingests or experiments | Platform team: Ingress or nginx `limit_req`, or an API middleware |
| Token issuance and service-account policy (S-5) | Interactive-login restrictions for service principals live in the issuer | Enterprise IAM |
| Compose edge is plain HTTP on loopback | Exposure beyond the host needs operator-provided TLS | Operator |
| Ledger records after the latest anchor | Tamper evidence for the unanchored tail relies on the database alone until the next anchor | Already reported by `POST /audit/ledger/verify` as `unanchored_tail` |
| Merkle-tree proofs | Not implemented; the ledger is a linear hash chain with signed checkpoints | Roadmap, if inclusion proofs are needed |

## Air-Gap Operational Security Checklist

For enterprise IT security review. Every procedure, command and prerequisite is in
[deploy/AIRGAP_INSTALL.md](../deploy/AIRGAP_INSTALL.md); this list only says what to check.

1. The release public key (`.release-signing.pub.pem`) and the two installers arrived through
   a channel separate from the archive, and the key fingerprint matches the one printed by
   the exporter.
2. The installer that runs is the out-of-band copy, never the reference copy inside the
   archive.
3. The target meets the runbook prerequisites: containerd image store, `python3` plus
   `cryptography` or OpenSSL >= 3.0 on Linux (PowerShell 7.4+ on Windows), a local POSIX
   filesystem for `INSTALL_DIR` on Linux.
4. `INSTALL_DIR` is absent or empty, is not a symlink or reparse point, and on Linux is owned
   by the installing user and not group- or world-writable.
5. No ambient `*_IMAGE`, `*_IMAGE_REPO` or `*_IMAGE_DIGEST` variables remain in the shell.
6. The installer exit status is recorded:

   | Exit status | Meaning (from the runbook) |
   |-------------|----------------------------|
   | `0` | Installed (and started unless `--no-start` / `-NoStart`) |
   | `1` | Any verification, staging, promotion or Docker failure; cleaned up |
   | `129` / `130` / `143` | Linux installer interrupted by SIGHUP / SIGINT / SIGTERM; cleaned up |

7. After start, `/readyz` reports ready only once `migrate`, `migrate-grants` and
   `minio-bootstrap` have completed (runbook section "Verify").
8. `secrets/`, `pki/` and `jwks/trusted_jwks.json` are generated on the target or supplied by
   the site PKI (`--no-start` path), and the JWKS contains only the site issuer's public keys.
9. Before every Helm upgrade a `pg_dump -Fc` snapshot is taken (SPEC §6.5.1).
