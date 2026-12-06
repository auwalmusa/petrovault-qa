# PetroVault-QA — offline (air-gap) installation

This file ships inside every `petrovault-airgap-<version>.tar` bundle produced by
`deploy/export_airgap.ps1` (docs/SPEC.md 6.3). It is the operator runbook for loading a
release on a host with **no network access** (T-23).

## What you receive

| File | Purpose |
|------|---------|
| `petrovault-airgap-<v>.tar` | the bundle (deterministic tar) |
| `petrovault-airgap-<v>.tar.sha256` | archive checksum |
| `petrovault-airgap-<v>.release-signing.pub.pem` | Ed25519 release public key — **must reach you through a separate, trusted channel** (compare its fingerprint with the one printed by the exporter) |

Bundle layout:

```
petrovault-airgap-<v>/
  release-manifest.json(.sig)   SHA-256 of every file, signed (Ed25519, offline key)
  images/*.tar                  docker save of every digest-pinned image
  images.lock.json              logical name -> repository@sha256:<digest>
  release.env                   PV_*_IMAGE=<digest refs> for .env
  charts/petrovault-qa-*.tgz    Helm chart (no remote dependencies)
  wheelhouse/*.whl              hash-locked Linux wheels (requirements.lock)
  sbom/*.json                   CycloneDX SBOM per image + wheelhouse
  docker-compose.prod.yml       production profile (no build keys)
  .env.example  postgres/  minio-bootstrap/  scripts/  install_airgap.{ps1,sh}
```

## Prerequisites on the target

* Docker Engine 24+ with the Compose v2 plugin, **containerd image store enabled**
  (Docker Desktop default; on Linux set `"features": {"containerd-snapshotter": true}` in
  `/etc/docker/daemon.json`) so that `image@sha256:` references resolve after `docker load`.
* Verification: OpenSSL ≥ 3.0 **or** Python 3 with `cryptography`.
* ~15 GB free disk for the extracted bundle plus loaded images.

## Install (Compose)

Linux:

```sh
sh install_airgap.sh petrovault-airgap-<v>.tar petrovault-airgap-<v>.release-signing.pub.pem /opt/petrovault
```

Windows 11 (PowerShell 7):

```powershell
pwsh .\install_airgap.ps1 -Archive .\petrovault-airgap-<v>.tar `
     -ReleasePublicKey .\petrovault-airgap-<v>.release-signing.pub.pem -InstallDir C:\petrovault
```

The installer, in this order, and stopping at the first failure:

1. checks the archive SHA-256;
2. extracts into an **empty** directory;
3. verifies `release-manifest.json.sig` with the trusted public key, then every file's
   SHA-256, rejecting unlisted files, symlinks and missing files — **before** any
   `docker load`, `helm install` or wheel use;
4. `docker load`s every image and confirms every digest in `images.lock.json` resolves;
5. writes `.env` from `.env.example` + `release.env`, and if `secrets/` is absent generates
   the local CA, TLS certificates, credentials, Redis ACL, Ed25519 keys and trusted JWKS by
   running `scripts/init_secrets.py` **inside the API image** (`--network none`);
6. starts `docker compose -f docker-compose.prod.yml --env-file .env up -d --no-build --pull never`.

Pass `--no-start` / `-NoStart` to stop after step 5 (for example to bring your own PKI:
replace `pki/`, `jwks/trusted_jwks.json` and `secrets/` before starting).

### Verify

```sh
docker compose -f docker-compose.prod.yml --env-file .env ps        # all services healthy, jobs exited 0
curl -fsS http://127.0.0.1:8000/healthz                              # liveness
curl -fsS http://127.0.0.1:8000/readyz                               # ready: DB at head, MinIO bootstrapped, JWKS loaded
curl -fsS http://127.0.0.1:3000/nginx-health                         # frontend
```

`/readyz` returns 200 only after the `migrate`, `migrate-grants` and `minio-bootstrap`
one-shot jobs have completed successfully.

## Install (Kubernetes / Helm)

1. Verify the bundle exactly as above (`install_airgap.sh ... --no-start` does steps 1–5).
2. Push the loaded images to the internal registry under the same repository names
   (for example `registry.local/petrovault/api`), preserving digests
   (`docker push` of the containerd-store image, or `skopeo copy --all`).
3. Generate Kubernetes Secrets (names must match `values.yaml`):
   `python scripts/init_secrets.py --out . --k8s-namespace <ns>` then
   `kubectl -n <ns> apply -f secrets/k8s-secrets.yaml`.
4. Install with digests from `images.lock.json`:

   ```sh
   helm install petrovault charts/petrovault-qa-*.tgz -n <ns> \
     --set api.image.digest=sha256:... --set migrations.image.digest=sha256:... \
     --set worker.image.digest=sha256:... --set frontend.image.digest=sha256:... \
     --set minioBootstrap.image.digest=sha256:...
   ```

   No `helm dependency build` is ever needed: PostgreSQL, Redis and MinIO are templates of
   the chart itself.

## Python wheelhouse

`wheelhouse/` holds exactly the Linux CPython 3.11 wheels pinned in `requirements.lock`.
Offline installs use only it:

```sh
pip install --no-index --find-links wheelhouse --only-binary=:all: --require-hashes -r requirements.lock
pip check
```
