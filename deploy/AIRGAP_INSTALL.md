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
* Verification, Linux: **`python3`** (standard library only) is required; the Ed25519
  signature is checked with the `cryptography` package when it is installed, otherwise with
  `openssl pkeyutl` from **OpenSSL >= 3.0**. One of the two must be present.
  `PV_AIRGAP_VERIFIER=auto` (default) prefers `cryptography` and falls back to `openssl`;
  `PV_AIRGAP_VERIFIER=cryptography` or `=openssl` forces that tool with **no fallback** (an
  explicit `openssl` runs OpenSSL even when `cryptography` is installed; either explicit
  choice fails if its tool is missing). Windows: `-Verifier auto|python|openssl`, same rules.
* Linux install directory: a **local POSIX filesystem** (ext4, xfs, ...). The bundle is
  promoted with `renameat2(RENAME_NOREPLACE)`; a filesystem without it - for example a
  Windows drive under `/mnt/c` in WSL (9p/drvfs) - is refused before anything is installed.
  Install onto a Windows drive with `install_airgap.ps1` on Windows instead.
* Install directory ownership: it must not be a symlink (Windows: symlink, junction or
  other reparse point). On Linux an existing install directory must also be owned by the
  user running the installer and not be group- or world-writable (`chmod go-w`).
  The installers defend against an untrusted archive, a concurrent install and an
  interrupted run on a host you control; another local user with write or administrator
  rights inside the install directory is outside that boundary.
* Windows: PowerShell 7.4+ (members, hashes and JSON are checked with .NET; the signature
  with Python `cryptography` or OpenSSL 3).
* ~15 GB free disk **on the install directory's filesystem** for the staged bundle plus
  loaded images.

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

`install_airgap.sh` is a thin shell wrapper around one verifier written in Python's standard
library (embedded in the script, never taken from the archive); `install_airgap.ps1` is
the same design in .NET. Both run the same phases, stopping at the first failure:

0. **open the archive once** (one Python file object; one .NET `FileStream` with
   `FileShare.None`) and never reopen it by name: the checksum, the verification and the
   extraction all read that same handle;
1. **verify before extracting anything**, reading the archive as data: the archive SHA-256
   (when `.tar.sha256` is present; the sidecar is refused if larger than 4 KiB); one top
   directory, regular files and directories only, safe paths, no links;
   `release-manifest.json.sig` against the trusted public key; the release policy (digest-pinned images, the
   CycloneDX SBOM of every image and of the wheelhouse listed); exactly the signed files,
   with the signed sizes and SHA-256. Memory before the signature holds is bounded
   explicitly: the `.tar.sha256` sidecar (<= 4 KiB), `release-manifest.json` (<= 16 MiB)
   and its signature (exactly 64 bytes) are the only buffered contents; at most 10,000
   archive members are accepted; and the Linux installer refuses any PAX/GNU extended
   header block larger than 64 KiB (and global PAX headers and GNU sparse members) before
   `tarfile` reads it. Every other member is hashed as it streams past;
2. **stage privately on the target filesystem**: the install directory must be absent
   (it is created) or empty; the bundle is extracted from the same open handle into
   `<install-dir>/.pv-stage-<random>` (mode `0700`; on Windows readable only by you, SYSTEM
   and Administrators), each file SHA-256-checked as it is written. Nothing is written to
   `<install-dir>/petrovault-airgap-<v>` in this phase;
3. **re-verify inside staging**: exactly the signed files and directories, no links, every
   file re-hashed, every SBOM passes the strict CycloneDX check (one JSON document, no
   duplicate keys; `bomFormat`, `specVersion` 1.4-1.7, integer `version` >= 1, `metadata`
   object, `components` array of objects with a `name` and a `type` valid for that
   `specVersion`), and `images.lock.json` pins exactly the signed images, with
   `services.api` one of them;
4. **promote atomically**: `<install-dir>/.pv-stage-<random>/petrovault-airgap-<v>` is
   renamed to `<install-dir>/petrovault-airgap-<v>` in one step (Linux `renameat2` with
   `RENAME_NOREPLACE`, Windows `Directory.Move` on the same volume). If that path appeared
   in the meantime the install stops and leaves it untouched; it is never replaced or
   nested into. The empty staging directory is removed;
5. `docker load`s every image and confirms every digest in `images.lock.json` resolves;
   writes `.env` from `.env.example` + `release.env`, and if `secrets/` is absent generates
   the local CA, TLS certificates, credentials, Redis ACL, Ed25519 keys and trusted JWKS by
   running `scripts/init_secrets.py` **inside the verified API image** (`--network none`);
   refuses any `*_IMAGE`, `*_IMAGE_REPO` or `*_IMAGE_DIGEST` variable in your shell whose
   value differs from the signed `release.env` (Compose would prefer it over `.env`), and
   clears the others; requires `docker compose config --images` to equal the signed image
   set exactly; then starts
   `docker compose -f docker-compose.prod.yml --env-file .env up -d --no-build --pull never`.

**Cleanup.** One cleanup step owns every failure path (including SIGHUP, Ctrl-C / SIGINT
and SIGTERM; on Linux signals are deferred while a directory is created, renamed or removed
together with the state that records it, and during the cleanup itself): before promotion it deletes only the staging
directory; after promotion (for example a failed `docker load` or Compose check) it deletes
only `<install-dir>/petrovault-airgap-<v>`; an install directory the run created is removed
again if it is empty. A failed install therefore never leaves a half-prepared tree, and
never touches anything it did not create.

| Exit status | `install_airgap.sh` (Linux) | `install_airgap.ps1` (Windows) |
|-------------|-----------------------------|--------------------------------|
| `0` | installed (and started unless `--no-start`) | installed (and started unless `-NoStart`) |
| `1` | any verification, staging, promotion or Docker failure (cleaned up) | any failure (cleaned up) |
| `129` / `130` / `143` | interrupted by `SIGHUP` / `SIGINT` / `SIGTERM` (128 + signal; cleaned up) | - |

If phase 5 names an environment variable, `unset` it (PowerShell:
`Remove-Item Env:<NAME>`) and run the installer again.

Pass `--no-start` / `-NoStart` to stop before starting Compose (for example to bring your own PKI:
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

1. Verify the bundle exactly as above (`install_airgap.sh ... --no-start` does phases 0-5
   without starting Compose).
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

**Upgrades and rollbacks.** Take a `pg_dump -Fc` snapshot before every `helm upgrade`.
`helm rollback` does not downgrade the schema: pods whose image does not match the
schema's Alembic head stay in `Init` (`wait-for-bootstrap`) instead of serving. The
`pre-rollback` downgrade Job is opt-in (`migrations.rollbackHook.enabled=true` plus
`migrations.rollbackHook.image.digest` = the newer image); the full procedure, including
manual recovery and `pg_restore`, is docs/SPEC.md §6.5.1 / deploy/README.md "Rollback and
schema recovery".

## Python wheelhouse

`wheelhouse/` holds exactly the Linux CPython 3.11 wheels pinned in `requirements.lock`.
Offline installs use only it:

```sh
pip install --no-index --find-links wheelhouse --only-binary=:all: --require-hashes -r requirements.lock
pip check
```
