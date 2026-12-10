# syntax=docker/dockerfile:1.7
# PetroVault-QA API image (docs/SPEC.md 6.1.1 / 6.1.2). Build context: repository root.
#
#   docker build -f deploy/docker/api.Dockerfile -t petrovault/api:<version> .
#
# * Stage "wheels": hash-locked, binary-only wheelhouse (pip --require-hashes).
# * Stage "deps":   offline install from that wheelhouse only (--no-index).
# * Stage "runtime": python:3.11-slim (digest-pinned), no pip/setuptools, no setuid
#   binaries, read-only code (0555), dedicated non-root UID/GID 1000.
# The same image runs the one-shot `migrate` job (python -m backend.app.db.migrate).

ARG PYTHON_IMAGE=python:3.11-slim-bookworm@sha256:ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1

# --------------------------------------------------------------------------- wheels
FROM ${PYTHON_IMAGE} AS wheels
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_ROOT_USER_ACTION=ignore
WORKDIR /build
COPY backend/requirements.lock ./requirements.lock
RUN --mount=type=cache,id=pv-pip-cache,target=/root/.cache/pip \
    python -m pip download --only-binary=:all: --require-hashes \
        --dest /wheelhouse -r requirements.lock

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
LABEL org.opencontainers.image.title="petrovault-api" \
      org.opencontainers.image.description="PetroVault-QA FastAPI backend" \
      org.opencontainers.image.version="${PV_VERSION}" \
      org.opencontainers.image.licenses="Proprietary"

# OS security refresh (T-21 Trivy gate): the pinned base lags its own point/security
# releases; `apt-get upgrade` updates installed packages only and never adds new ones.
# libgomp1: OpenMP runtime required by the LightGBM/XGBoost wheels.
# The package manager, pip/setuptools and setuid/setgid bits are removed afterwards.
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

ENV PYTHONPATH=/app:/app/deps \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    NUMBA_CACHE_DIR=/tmp/numba-cache \
    PETROVAULT_PROFILE=production \
    PV_PROCESS_ROLE=api

USER ${PV_UID}:${PV_GID}
EXPOSE 8000

# Liveness only; the compose/Helm readiness gate is GET /readyz (SPEC 3.4.1).
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4).status == 200 else 1)"]

CMD ["python", "-m", "uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header", "--timeout-graceful-shutdown", "20"]
