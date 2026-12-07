# PetroVault-QA deployment (T-20)

Hardened, air-gap-ready packaging for the stack described in docs/SPEC.md §6.

```
deploy/
  docker/                       multi-stage, non-root Dockerfiles (context: repo root)
    api.Dockerfile              FastAPI + one-shot `migrate` job       UID/GID 1000
    worker.Dockerfile           Celery ML worker + offline wheelhouse  UID/GID 1000
    frontend.Dockerfile         React SPA on nginx-unprivileged :3000  UID/GID 101
    minio-bootstrap.Dockerfile  one-shot buckets/Object Lock/policies  UID/GID 1000
    frontend/                   nginx.conf, security headers, /api proxy template
  minio-bootstrap/              bootstrap.sh + least-privilege IAM policies (SPEC 1.2.4)
  postgres/                     pg_hba.conf (hostssl + scram only), TLS-key wrapper, role init
  docker-compose.prod.yml       production stack: REPO@sha256:DIGEST only, no build keys
  docker-compose.build.yml      build overlay (connected build host only)
  .env.example                  non-secret settings + image digests (no secrets, ever)
  helm/petrovault-qa/           Kubernetes chart (first-party postgres/redis/minio templates)
  scripts/
    lock_backend.py             regenerate backend/requirements*.lock (hash-pinned, py3.11)
    init_secrets.py             offline PKI, credentials, Redis ACL, Ed25519 keys, JWKS
    build_images.ps1            build + resolve digests -> .env, images.lock.json
    airgap_bundle.py            build host: seal (SBOM gate + sign), check, tar, chart
  export_airgap.ps1             Windows 11 air-gap export (SPEC 6.3)
  install_airgap.ps1 / .sh      offline verify-before-extract installers (embedded verifier)
  AIRGAP_INSTALL.md             offline operator runbook (shipped inside the bundle)
```

## Security baseline (every container / pod)

* Dedicated non-root UID/GID, `read_only` root filesystem, tmpfs/emptyDir for scratch,
  `cap_drop: [ALL]`, `no-new-privileges`, seccomp `RuntimeDefault` (Helm), PID limits,
  no service-account token, setuid/setgid bits stripped from first-party images,
  pip/setuptools removed from the Python runtime images.
* Images by digest only. Every Compose `image:` is literally
  `${PV_<NAME>_IMAGE_REPO}@sha256:${PV_<NAME>_IMAGE_DIGEST}`: first-party digests come from
  `deploy/.env` (required - Compose refuses to start without them), third-party digests
  default to pinned values; no variable can supply a tag. Helm rendering fails on anything
  but `sha256:<64 hex>`.
* Authenticated TLS for PostgreSQL (`verify-full`), Redis (`rediss://`, ACL users with
  SHA-256-hashed passwords, `default` user disabled) and MinIO (HTTPS) from a local CA.
  The API and worker refuse plaintext dependency URLs outside `PETROVAULT_PROFILE=local-dev`.
* Credentials are Docker/Kubernetes secrets consumed through `*_FILE` variables (DSNs,
  Redis URLs, MinIO keys, Ed25519 signing keys); nothing secret is in `.env`, images,
  `values.yaml` or the repository.
* Least privilege: separate DB roles (`petrovault_owner` for migrations, `petrovault_api`,
  `petrovault_worker`; superuser only for the grants step) and MinIO identities
  (`pv-api`, `pv-worker`, `pv-ledger-verifier`; root only in the bootstrap job).
* Network isolation: Compose `backend` network is `internal` (no egress, not reachable
  from the host); only frontend :3000 and API :8000 are published, on 127.0.0.1 by default.
  Helm installs a default-deny NetworkPolicy plus per-component allow-lists.

## Approved T-20 decisions (SPEC §6.5, amendment A-T20)

These deviate from the original SPEC §6 text and are recorded in `docs/SPEC.md` §6.5 so
audits have the written decision:

1. **Paths under `deploy/`** - `deploy/docker-compose.prod.yml`, `deploy/helm/petrovault-qa/`,
   `deploy/export_airgap.ps1`, `deploy/install_airgap.{ps1,sh}` instead of a root
   `docker-compose.yml` and `deploy/helm/petrovault/`.
2. **Separate build overlay** - images are built only with `deploy/docker-compose.build.yml`
   (`deploy/scripts/build_images.ps1`, connected host); the production file has no `build:`.
3. **First-party StatefulSets** - PostgreSQL, Redis and MinIO are templates of this chart
   instead of the deprecated Bitnami subcharts, so there is no `charts/` directory and no
   `Chart.lock`, and nothing is fetched on the target.
4. **Bootstrap ordering** - the migrate (weight -10) and MinIO-bootstrap (weight -5) Jobs
   are `post-install,pre-upgrade` hooks (`before-hook-creation`). A `pre-install` hook cannot
   work here: PostgreSQL/MinIO are created by the same release, after pre-install hooks.
   The `api`, `worker` and `scheduler` pods carry the `wait-for-bootstrap` initContainer
   (`python -m backend.app.db.bootstrap_gate`): the main container starts only when the
   schema is at the exact Alembic head of its own image and the MinIO bootstrap is done.
5. **Structurally digest-pinned Compose images** (see Security baseline). The installers
   also require `docker compose config --images` to equal the signed image set exactly,
   and refuse ambient `*_IMAGE` / `*_IMAGE_REPO` / `*_IMAGE_DIGEST` shell variables that
   differ from the signed `release.env` (Compose prefers them over `.env`).
6. **Verify-before-extract installers**, delivered out-of-band, one verifier per platform
   (`install_airgap.sh`: a shim around an embedded Python-stdlib verifier, signature via
   `cryptography` or one `openssl pkeyutl` call; `install_airgap.ps1`: .NET). The archive is
   opened once (Python file object / .NET `FileStream` with `FileShare.None`) and verified,
   then extracted from that same handle into `INSTALL_DIR/.pv-stage-<random>` (private,
   same filesystem), re-verified there and promoted atomically (`renameat2`
   `RENAME_NOREPLACE` / `Directory.Move`) - never over an existing tree. One cleanup owner
   (`finally`): staging is deleted before promotion, only the promoted tree after it.
7. **Mandatory CycloneDX SBOMs** - no export path skips them; nothing is signed without
   them. Exporter and installers enforce the same schema: `bomFormat` CycloneDX,
   `specVersion` 1.4-1.7, integer `version` >= 1, `metadata` object, `components` array of
   objects with a non-empty `name` and a valid CycloneDX `type`; one strict JSON document
   (no duplicate keys or trailing data), checked in staging before promotion.
8. **Opt-in schema rollback** - `pre-rollback` Alembic downgrade Job, off by default
   (`migrations.rollbackHook.enabled: false`); see "Rollback and schema recovery".

## Local production-profile run (Docker Desktop / Linux)

```powershell
python deploy/scripts/init_secrets.py                       # PKI + secrets (git-ignored)
pwsh deploy/scripts/build_images.ps1 -Version 0.5.0         # build, write deploy/.env
docker compose -f deploy/docker-compose.prod.yml --env-file deploy/.env up -d --no-build --pull never
docker compose -f deploy/docker-compose.prod.yml --env-file deploy/.env ps
curl http://127.0.0.1:8000/readyz                           # {"status":"ready",...}
```

Start-up order is enforced with health/completion conditions:
`postgres`, `redis`, `minio` healthy → `migrate` (owner role: Alembic head + ledger
partition) → `migrate-grants` (SPEC 1.1.7 grants; needs superuser for the NOLOGIN
BYPASSRLS definer role) and `minio-bootstrap` → `api`, `worker` (`/readyz` = healthy) →
`frontend`. Requires Docker's containerd image store so `image@sha256:` resolves for
locally built images.

## Kubernetes

```sh
python deploy/scripts/init_secrets.py --k8s-namespace petrovault
kubectl create namespace petrovault
kubectl -n petrovault apply -f deploy/secrets/k8s-secrets.yaml
helm install petrovault deploy/helm/petrovault-qa -n petrovault \
  --set api.image.digest=sha256:... --set migrations.image.digest=sha256:... \
  --set worker.image.digest=sha256:... --set frontend.image.digest=sha256:... \
  --set minioBootstrap.image.digest=sha256:...
kubectl -n petrovault rollout status deploy/petrovault-api deploy/petrovault-worker
```

Bootstrap order (fresh install and upgrade): data StatefulSets → `petrovault-migrate`
hook (Alembic head, grants, ledger partitions) → `petrovault-minio-bootstrap` hook →
`api`/`worker`/`scheduler` main containers (each pod's `wait-for-bootstrap` initContainer
blocks until the schema matches its image's Alembic head and MinIO is bootstrapped).
On the **first install do not pass `--wait`** (Helm 3 waits for readiness before running
post-install hooks, and the app pods are gated on those hooks); `helm upgrade --wait` is fine.

Validation without a cluster:
`helm lint deploy/helm/petrovault-qa -f deploy/helm/petrovault-qa/ci/test-values.yaml --strict`
and `helm template ... | kubeconform -strict`, both also with
`--set migrations.rollbackHook.enabled=true --set migrations.rollbackHook.image.digest=sha256:...`
(`backend/tests/test_deploy_assets.py` runs these through the `alpine/helm` image).

### Rollback and schema recovery (SPEC §6.5.1)

`helm rollback` restores Deployments, not the database. The `pre-upgrade` migrate hook
moves the schema **forward**; nothing moves it back unless you say so. What protects you
in every case is the `wait-for-bootstrap` initContainer
(`backend.app.db.bootstrap_gate`): an api/worker/scheduler pod starts only when the schema
revision **equals** the Alembic head of its own image — not older, not newer. After a
rollback across a migration the old pods therefore stay in `Init` (and the Service has no
ready endpoints) instead of serving traffic against a schema they do not understand; the
pods of the newer revision that are still running keep serving until replaced. You then
choose one of the recoveries below. Nothing is ever downgraded automatically.

**Before every `helm upgrade`** take a logical snapshot (the migration may be irreversible
in practice — a downgrade drops the new tables/columns and the rows in them):

```sh
kubectl -n petrovault exec petrovault-postgres-0 -c postgres -- sh -c \
  'PGPASSWORD="$(cat /run/secrets/db_bootstrap_password)" pg_dump -U postgres_bootstrap -d petrovault -Fc' \
  > petrovault-pre-upgrade-$(date -u +%Y%m%dT%H%M%SZ).dump
pg_restore --list petrovault-pre-upgrade-<timestamp>.dump > /dev/null   # the dump is readable
helm -n petrovault history petrovault --max 1                          # note the revision
```

Store it with the release notes and the revision number; it also captures the SHA-256 audit ledger
(`prev_hash`/`record_hash`) at that point.

**Why the downgrade hook is opt-in** (`migrations.rollbackHook.enabled: false`): an Alembic
downgrade is destructive, Helm replays a stored revision's hooks without asking, and a
mistaken rollback would silently drop data and ledger records written since the upgrade.
It is therefore an explicit, per-rollback decision. Helm also runs the hooks **of the
revision you roll back to**, whose image does not contain the newer migrations' downgrade
scripts — so the Job takes the target head from that revision's image (`target-head`
initContainer) and runs the downgrade with a newer image you name
(`migrations.rollbackHook.image`, `python -m backend.app.db.migrate --downgrade-to-head-of`).
It never upgrades, refuses (non-zero exit) a revision it does not know, a `base` target
or a database that is behind the target revision, and has
`backoffLimit: 0`: if it fails, Helm aborts the rollback before touching any workload.

**A. Planned, automatic rollback ("arm" before upgrading).** With revision N running and
the upgrade's api image digest `sha256:NEW` known:

```sh
# 1. snapshot (above)
# 2. arm revision N: same chart + values, plus the hook pointing at the NEW image
helm upgrade petrovault <chart-of-N> -n petrovault --reuse-values \
  --set migrations.rollbackHook.enabled=true \
  --set migrations.rollbackHook.image.digest=sha256:NEW        # -> revision N+1 (no schema change)
# 3. the real upgrade (disable the hook in the new revision: it is for rolling back TO N+1)
helm upgrade petrovault <new-chart> -n petrovault --reuse-values \
  --set migrations.rollbackHook.enabled=false --set api.image.digest=sha256:NEW ...   # -> N+2
# 4. if it must be undone - REQUIRED order:
#    a) stop every schema user FIRST, so no newer-revision pod runs while the schema is
#       being downgraded under it
kubectl -n petrovault scale deploy/petrovault-api deploy/petrovault-worker \
  deploy/petrovault-scheduler --replicas=0
kubectl -n petrovault wait --for=delete pod -l 'app.kubernetes.io/component in (api,worker,scheduler)' --timeout=5m
#    b) roll back with --wait and a timeout ABOVE the hook's activeDeadlineSeconds (900 s):
#       Helm's default 5m would abort mid-downgrade
helm rollback petrovault <N+1> -n petrovault --wait --timeout 20m
#    pre-rollback Job: NEW image downgrades the schema to N's head, then N's pods pass the gate
kubectl -n petrovault logs job/petrovault-migrate-rollback   # "rollback hook: downgraded ..."
#    c) Helm restores the replica counts of revision N+1. A Deployment whose manifest has
#       no `replicas` (api with api.autoscaling.enabled) stays at 0: scale it back
kubectl -n petrovault get deploy petrovault-api petrovault-worker petrovault-scheduler
kubectl -n petrovault scale deploy/petrovault-api --replicas=<autoscaling.minReplicas>   # only if 0
```

Never run step 4b without 4a, and never with a shorter `--timeout`: the pods of N+2 would
keep serving against a schema that is being downgraded, and a Helm timeout during the
hook leaves the release `failed` with the downgrade still running.

**B. Manual recovery (hook not armed, or it refused).** The old pods are held in `Init`
by `wait-for-bootstrap`; the database is still at the newer revision.

1. Decide: roll **forward** again (`helm rollback petrovault <newer revision>` — the
   schema already matches it, pods start), or bring the schema back.
2. Schema back, keeping the data the downgrade does not drop: run the `migrate-rollback`
   Job once by hand — rendered from the **rolled-back** revision's chart and values (so
   `target-head` uses its image), with the newer image doing the downgrade. Do not
   `helm upgrade` to the old chart for this: its `pre-upgrade` migrate Job would run the
   old image against the newer schema and fail.
   ```sh
   helm -n petrovault get values petrovault -o yaml > target-values.yaml
   helm template petrovault <chart-of-target> -n petrovault -f target-values.yaml \
     --set migrations.rollbackHook.enabled=true \
     --set migrations.rollbackHook.image.digest=sha256:NEW \
     --show-only templates/jobs.yaml \
     | kubectl -n petrovault apply -l app.kubernetes.io/component=migrate-rollback -f -
   kubectl -n petrovault wait --for=condition=complete job/petrovault-migrate-rollback --timeout=15m
   kubectl -n petrovault logs job/petrovault-migrate-rollback   # "rollback hook: downgraded ..."
   kubectl -n petrovault delete job/petrovault-migrate-rollback
   ```
   The held pods pass `wait-for-bootstrap` as soon as the schema reaches their head.
3. Schema back **to the snapshot** (the downgrade is refused, or data must match the
   snapshot exactly): stop writers, restore, then let the gate admit the pods:
   ```sh
   kubectl -n petrovault scale deploy/petrovault-api deploy/petrovault-worker \
     deploy/petrovault-scheduler --replicas=0
   kubectl -n petrovault exec -i petrovault-postgres-0 -c postgres -- sh -c \
     'PGPASSWORD="$(cat /run/secrets/db_bootstrap_password)" pg_restore -U postgres_bootstrap -d petrovault --clean --if-exists --exit-on-error' \
     < petrovault-pre-upgrade-<timestamp>.dump
   kubectl -n petrovault scale deploy/petrovault-api deploy/petrovault-worker \
     deploy/petrovault-scheduler --replicas=<configured count>
   ```
   Ledger records appended after the snapshot are gone from the database; their WORM
   checkpoint anchors in MinIO are not. Record the restore in the incident log and run
   the ledger verification before resuming ingest.
4. Confirm: `kubectl -n petrovault rollout status deploy/petrovault-api deploy/petrovault-worker`
   and `/readyz` = ready.

## Python dependencies

`backend/pyproject.toml` declares ranges (runtime, `[dev]`, `[benchmark]`);
`backend/requirements.lock` / `requirements-dev.lock` pin exact versions with SHA-256 for
CPython 3.11 on Windows and Linux x86_64 (`pip install --require-hashes -r ...`).
Regenerate with `python deploy/scripts/lock_backend.py` (`--check` in CI). Note: Python
3.11 caps `shap` at 0.51.0 and `xgboost` at 3.2.0 (newer releases need Python ≥ 3.12);
MAPIE stays at 1.6.0.

## Air-gap export (Windows 11)

```powershell
pwsh deploy/export_airgap.ps1 -OutputPath D:\releases -ReleaseSigningKey D:\keys\release-ed25519.pem `
     -Version 0.5.0 -Build -Python .\.venv\Scripts\python.exe
pwsh deploy/export_airgap.ps1 ... -DryRun          # validate inputs only
```

Produces `petrovault-airgap-<v>.tar`, `.tar.sha256`, the release public key and the two
trusted installers (`<name>.install_airgap.ps1/.sh`) next to it; see `AIRGAP_INSTALL.md`
for the offline side. SBOMs (`syft`, or the digest-pinned syft container) are mandatory:
there is no `-SbomTool none`, and `airgap_bundle.py seal` refuses to sign unless the
CycloneDX SBOM of every image and of the wheelhouse is present and valid. `-DryRun`
validates inputs (including the SBOM tool and the signing key) and writes nothing.
