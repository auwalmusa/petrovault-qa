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
  docker-compose.prod.yml       production stack: digests only, no build keys
  docker-compose.build.yml      build file (connected build host only)
  .env.example                  non-secret settings + image digests (no secrets, ever)
  helm/petrovault-qa/           Kubernetes chart (first-party postgres/redis/minio templates)
  scripts/
    lock_backend.py             regenerate backend/requirements*.lock (hash-pinned, py3.11)
    init_secrets.py             offline PKI, credentials, Redis ACL, Ed25519 keys, JWKS
    build_images.ps1            build + resolve digests -> .env, images.lock.json
    airgap_bundle.py            sign/verify manifest, deterministic tar & chart package
  export_airgap.ps1             Windows 11 air-gap export (SPEC 6.3)
  install_airgap.ps1 / .sh      offline verify-then-install (T-23)
  AIRGAP_INSTALL.md             offline operator runbook (shipped inside the bundle)
```

## Security baseline (every container / pod)

* Dedicated non-root UID/GID, `read_only` root filesystem, tmpfs/emptyDir for scratch,
  `cap_drop: [ALL]`, `no-new-privileges`, seccomp `RuntimeDefault` (Helm), PID limits,
  no service-account token, setuid/setgid bits stripped from first-party images,
  pip/setuptools removed from the Python runtime images.
* Images by digest only: first-party via `deploy/.env` (required variables - Compose
  refuses to start without them), third-party pinned in the compose file / `values.yaml`.
  Helm rendering fails on anything but `sha256:<64 hex>`.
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
```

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

Produces `petrovault-airgap-<v>.tar`, `.tar.sha256` and the release public key; see
`AIRGAP_INSTALL.md` for the offline side.
