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
5. **Structurally digest-pinned Compose images** (see Security baseline).
6. **Verify-before-extract installers** with an embedded verifier, delivered out-of-band.
7. **Mandatory CycloneDX SBOMs** - no export path skips them; nothing is signed without them.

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
and `helm template ... | kubeconform -strict`.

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
