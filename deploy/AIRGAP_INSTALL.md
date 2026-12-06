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
| `petrovault-airgap-<v>.install_airgap.sh` / `.ps1` | the trusted installers — delivered with the public key, **outside** the archive |

**Trust boundary.** The archive is untrusted until verified. Always run the installer you
received out-of-band, never a copy taken from inside the archive. The installers embed
their own verifier; nothing from the archive is extracted or executed before the
signature (checked with *your* public key) and every SHA-256 have been verified.

Bundle layout:

```
petrovault-airgap-<v>/
  release-manifest.json(.sig)   SHA-256 of every file, signed (Ed25519, offline key)
  images/*.tar                  docker save of every digest-pinned image
  images.lock.json              logical name -> repository@sha256:<digest>
  release.env                   PV_<NAME>_IMAGE_REPO / PV_<NAME>_IMAGE_DIGEST for .env
  charts/petrovault-qa-*.tgz    Helm chart (no remote dependencies)
  wheelhouse/*.whl              hash-locked Linux wheels (requirements.lock)
  sbom/*.json                   CycloneDX SBOM per image + wheelhouse
  docker-compose.prod.yml       production profile (no build keys)
  .env.example  postgres/  minio-bootstrap/  scripts/init_secrets.py
  install_airgap.{ps1,sh}       reference copies only (signed, never executed by an installer)
```

## Prerequisites on the target

* Docker Engine 24+ with the Compose v2 plugin, **containerd image store enabled**
  (Docker Desktop default; on Linux set `"features": {"containerd-snapshotter": true}` in
  `/etc/docker/daemon.json`) so that `image@sha256:` references resolve after `docker load`.
* Verification: Python 3 with `cryptography` **or** OpenSSL ≥ 3.0 (Linux: plus GNU tar and
  `sha256sum`). Windows: PowerShell 7.4+ (members and hashes are checked with .NET).
* ~15 GB free disk for the extracted bundle plus loaded images.

## Install (Compose)

Linux:

```sh
sh petrovault-airgap-<v>.install_airgap.sh petrovault-airgap-<v>.tar \
   petrovault-airgap-<v>.release-signing.pub.pem /opt/petrovault
```

Windows 11 (PowerShell 7):

```powershell
pwsh .\petrovault-airgap-<v>.install_airgap.ps1 -Archive .\petrovault-airgap-<v>.tar `
     -ReleasePublicKey .\petrovault-airgap-<v>.release-signing.pub.pem -InstallDir C:\petrovault
```

The installer, in this order, and stopping at the first failure:

1. checks the archive SHA-256 (when `.tar.sha256` is present);
2. **before extracting anything**, reading the archive as data: verifies
   `release-manifest.json.sig` with the trusted public key; checks the release policy
   (digest-pinned images, safe paths, the CycloneDX SBOM of every image and of the
   wheelhouse listed); checks the member list (one top directory, regular files and
   directories only, exactly the signed files); and verifies every member's SHA-256;
3. extracts into an **empty** directory;
4. re-verifies every file on disk (hashes, no unlisted/missing files, no links, SBOMs
   are CycloneDX, `images.lock.json` pins exactly the signed images) — on any failure the
   extracted tree is deleted and nothing is loaded;
5. `docker load`s every image and confirms every digest in `images.lock.json` resolves;
6. writes `.env` from `.env.example` + `release.env`, and if `secrets/` is absent generates
   the local CA, TLS certificates, credentials, Redis ACL, Ed25519 keys and trusted JWKS by
   running `scripts/init_secrets.py` **inside the API image** (`--network none`);
7. checks that `docker compose config --images` yields only `repository@sha256:<64 hex>`;
8. starts `docker compose -f docker-compose.prod.yml --env-file .env up -d --no-build --pull never`.

Pass `--no-start` / `-NoStart` to stop after step 7 (for example to bring your own PKI:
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

1. Verify the bundle exactly as above (`install_airgap.sh ... --no-start` does steps 1–7).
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
   the chart itself. Do **not** pass `--wait` on the first install: the migrate and MinIO
   bootstrap Jobs are `post-install,pre-upgrade` hooks and the api/worker pods wait for
   them in their `wait-for-bootstrap` initContainer. Follow with
   `kubectl -n <ns> rollout status deploy/petrovault-api deploy/petrovault-worker`.

## Python wheelhouse

`wheelhouse/` holds exactly the Linux CPython 3.11 wheels pinned in `requirements.lock`.
Offline installs use only it:

```sh
pip install --no-index --find-links wheelhouse --only-binary=:all: --require-hashes -r requirements.lock
pip check
```
