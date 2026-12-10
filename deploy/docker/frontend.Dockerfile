# syntax=docker/dockerfile:1.7
# PetroVault-QA React SPA image (docs/SPEC.md 6.1.1: port 3000, UID/GID 101).
# Build context: repository root.
#
#   docker build -f deploy/docker/frontend.Dockerfile -t petrovault/frontend:<version> .
#
# * Stage "build": `npm ci` against the committed package-lock.json (no lifecycle
#   scripts), then `vite build`.
# * Runtime: nginx-unprivileged (digest-pinned, UID 101), static files read-only, all
#   writable paths under /tmp (tmpfs), /api/* reverse-proxied to the API service.

ARG NODE_IMAGE=node:22-alpine@sha256:4e5e4d771c83a7427bf92fa7706b43a3bb0e0374ff2583319a4af2e46e05e694
ARG NGINX_IMAGE=nginxinc/nginx-unprivileged:1.30-alpine@sha256:f5116ed4606f3eb015dd4a8e28cb9b351476dc0ad4bc6e9f93b19cec130cdf03

# ---------------------------------------------------------------------------- build
FROM ${NODE_IMAGE} AS build
ENV CI=1 NPM_CONFIG_UPDATE_NOTIFIER=false NPM_CONFIG_FUND=false NPM_CONFIG_AUDIT=false
WORKDIR /src
COPY frontend/package.json frontend/package-lock.json ./
RUN --mount=type=cache,id=pv-npm-cache,target=/root/.npm \
    npm ci --ignore-scripts
COPY frontend/ ./
RUN npm run build

# -------------------------------------------------------------------------- runtime
FROM ${NGINX_IMAGE} AS runtime
ARG PV_VERSION=dev
LABEL org.opencontainers.image.title="petrovault-frontend" \
      org.opencontainers.image.description="PetroVault-QA React SPA (nginx, non-root)" \
      org.opencontainers.image.version="${PV_VERSION}" \
      org.opencontainers.image.licenses="Proprietary"

# OS security refresh (T-21 Trivy gate): the pinned base lags its own repositories.
# * drop the dynamic modules nginx.conf never loads (they alone pull in libxml2,
#   libxslt, gd, tiff, geoip and njs);
# * `apk upgrade` the remaining Alpine packages (installed packages only);
# * move nginx to the current nginx.org stable build. The repository is tag-pinned
#   (@nginx) so apk can never substitute Alpine's differently packaged nginx; its
#   signing key ships in the base image. The line stays so /etc/apk/world resolves.
USER 0
RUN apk del --no-cache nginx-module-geoip nginx-module-image-filter nginx-module-njs \
        nginx-module-xslt \
    && apk upgrade --no-cache \
    && echo "@nginx https://nginx.org/packages/alpine/v$(cut -d. -f1,2 /etc/alpine-release)/main" \
        >> /etc/apk/repositories \
    && apk add --no-cache --upgrade 'nginx@nginx~1.30' \
    && rm -f /etc/nginx/conf.d/* /etc/nginx/*.apk-new \
        /docker-entrypoint.d/10-listen-on-ipv6-by-default.sh \
    && find / -xdev -type f -perm /6000 -exec chmod a-s {} + \
    && install -d -o root -g root -m 0555 /etc/nginx/templates
# A COPY --chmod also applies to directories it creates: parents must exist first.
COPY --chown=root:root --chmod=0444 deploy/docker/frontend/nginx.conf /etc/nginx/nginx.conf
COPY --chown=root:root --chmod=0444 deploy/docker/frontend/security-headers.conf /etc/nginx/security-headers.conf
COPY --chown=root:root --chmod=0444 deploy/docker/frontend/default.conf.template /etc/nginx/templates/default.conf.template
COPY --from=build --chown=root:root /src/dist /usr/share/nginx/html
RUN chmod -R a-w,a+rX /usr/share/nginx/html

# The stock entrypoint renders /etc/nginx/templates/*.template with envsubst into
# NGINX_ENVSUBST_OUTPUT_DIR (tmpfs), so the root filesystem can stay read-only.
ENV NGINX_ENVSUBST_OUTPUT_DIR=/tmp \
    PV_API_UPSTREAM=api:8000

USER 101:101
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:3000/nginx-health || exit 1
