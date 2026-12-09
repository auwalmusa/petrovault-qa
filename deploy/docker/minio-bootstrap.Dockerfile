# syntax=docker/dockerfile:1.7
# One-shot MinIO bootstrap job (docs/SPEC.md 1.2, 6.0, 6.1.1): buckets, versioning,
# Object Lock (COMPLIANCE) on the ledger-anchor bucket, export lifecycle, least-privilege
# policies and the pv-api / pv-worker / pv-ledger-verifier identities. The only
# component that ever holds MINIO_ROOT_USER. Build context: repository root.
#
# Base: Chainguard's MinIO image (built from upstream source; ships `mc` and a POSIX
# shell), digest-pinned. The upstream minio/minio and minio/mc images are no longer
# distributed publicly.

ARG MINIO_IMAGE=cgr.dev/chainguard/minio@sha256:7cba7a29c46ea160cf4680fec4071732fb46837c2ef403bd322cd8ed8a7c2589
FROM ${MINIO_IMAGE}
ARG PV_VERSION=dev
LABEL org.opencontainers.image.title="petrovault-minio-bootstrap" \
      org.opencontainers.image.description="PetroVault-QA one-shot MinIO bootstrap" \
      org.opencontainers.image.version="${PV_VERSION}" \
      org.opencontainers.image.licenses="Proprietary"

# A COPY --chmod also applies to directories it creates: parents must exist first.
USER 0
RUN mkdir -p -m 0555 /opt/petrovault/policies && chmod 0555 /opt/petrovault
COPY --chown=root:root --chmod=0555 deploy/minio-bootstrap/bootstrap.sh /opt/petrovault/bootstrap.sh
COPY --chown=root:root --chmod=0444 deploy/minio-bootstrap/policies/*.json /opt/petrovault/policies/

ENV MC_CONFIG_DIR=/tmp/.mc \
    HOME=/tmp
USER 1000:1000
ENTRYPOINT ["/bin/sh", "/opt/petrovault/bootstrap.sh"]
