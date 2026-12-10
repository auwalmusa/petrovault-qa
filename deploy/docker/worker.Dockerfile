# syntax=docker/dockerfile:1.7
# PetroVault-QA Celery ML worker image (docs/SPEC.md 3.5, 5.7.3, 6.1.1). Context: repo root.
#
#   docker build -f deploy/docker/worker.Dockerfile -t petrovault/worker:<version> .
#
# Same hardened base as the API image, plus the hash-locked offline wheelhouse at
# /opt/petrovault/wheelhouse (PV_WHEELHOUSE_PATH): the prediction-parity export pins
# every runtime wheel of the fitted pipeline from it (SPEC 5.7.2 requirements.lock).
# JSON-only Celery, acks-late and prefetch=1 are fixed in backend/app/workers/celery_app.py.

ARG PYTHON_IMAGE=python:3.11-slim-bookworm@sha256:ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1

# --------------------------------------------------------------------------- wheels
FROM ${PYTHON_IMAGE} AS wheels
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_ROOT_USER_ACTION=ignore
WORKDIR /build
COPY backend/requirements.lock ./requirements.lock
RUN --mount=type=cache,id=pv-pip-cache,target=/root/.cache/pip \
    python -m pip download --only-binary=:all: --require-hashes \
        --dest /wheelhouse -r requirements.lock \
    && chmod -R a-w,a+rX /wheelhouse

# ----------------------------------------------------------------------------- deps
FROM wheels AS deps
RUN python -m pip install --no-cache-dir --no-index --find-links=/wheelhouse \
        --only-binary=:all: --require-hashes --target=/deps -r requirements.lock \
    && rm -rf /deps/bin
COPY backend/ /src/backend/
RUN rm -rf /src/backend/tests /src/backend/requirements*.lock \
    && find /src/backend -name '__pycache__' -prune -exec rm -rf {} + \
    && python -m compileall -q -j 0 /src/backend \
    && chmod -R a-w,a+rX /deps /src

# -------------------------------------------------------------------------- runtime
FROM ${PYTHON_IMAGE} AS runtime
ARG PV_UID=1000
ARG PV_GID=1000
ARG PV_VERSION=dev
LABEL org.opencontainers.image.title="petrovault-worker" \
      org.opencontainers.image.description="PetroVault-QA Celery ML worker" \
      org.opencontainers.image.version="${PV_VERSION}" \
      org.opencontainers.image.licenses="Proprietary"

# OS security refresh as in api.Dockerfile (installed packages only, never new ones).
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends libgomp1 \
    && rm -rf /var/lib/apt/lists/* /var/cache/apt/* /var/log/* \
    && python -m pip uninstall -y pip setuptools wheel \
    && groupadd --system --gid "${PV_GID}" petrovault \
    && useradd --system --uid "${PV_UID}" --gid petrovault --no-create-home \
        --home-dir /nonexistent --shell /usr/sbin/nologin petrovault \
    && find / -xdev -type f -perm /6000 -exec chmod a-s {} +

# Read-only code (0555 dirs / 0444 files) is set in the build stages: a chmod here
# would copy every file into a second layer.
WORKDIR /app
COPY --from=deps --chown=root:root /deps /app/deps
COPY --from=deps --chown=root:root /src/backend /app/backend
COPY --from=wheels --chown=root:root /wheelhouse /opt/petrovault/wheelhouse

ENV PYTHONPATH=/app:/app/deps \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    NUMBA_CACHE_DIR=/tmp/numba-cache \
    PETROVAULT_PROFILE=production \
    PV_PROCESS_ROLE=worker \
    PV_WHEELHOUSE_PATH=/opt/petrovault/wheelhouse

USER ${PV_UID}:${PV_GID}

# Broker round-trip to this node only (celery@<hostname>).
HEALTHCHECK --interval=60s --timeout=30s --start-period=60s --retries=3 \
  CMD python -m celery -A backend.app.workers.celery_app:app inspect ping --timeout 20 --destination "celery@${HOSTNAME}" >/dev/null || exit 1

# Single-threaded estimators (n_jobs=1) -> concurrency bounds CPU; tune via compose/Helm.
CMD ["python", "-m", "celery", "-A", "backend.app.workers.celery_app:app", "worker", "--loglevel=INFO", "--concurrency=2", "--without-gossip", "--without-mingle"]
