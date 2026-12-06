# syntax=docker/dockerfile:1
#
# XGuard Core container image.
#
# Build from a checkout with submodules (`git submodule update --init`):
#   docker build --build-arg XGUARD_BUILD_VERSION=2.2.0 -t ghcr.io/sajjad-alaa/xguard-core:2.2.0 .
#
# The image runs as the unprivileged user `xguard` (UID/GID 10001). Core keeps its state in
# PostgreSQL and needs no volume.

ARG NODE_IMAGE=public.ecr.aws/docker/library/node:26-alpine
# Keep the builder on the same Debian release as the runtime image (glibc).
ARG RUST_IMAGE=public.ecr.aws/docker/library/rust:1.100-trixie
ARG RUNTIME_IMAGE=public.ecr.aws/docker/library/debian:13-slim

### Web UI ###################################################################
FROM ${NODE_IMAGE} AS web
WORKDIR /app
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
# Install exactly the pnpm version named in package.json ("packageManager"), so the image and
# the CI workflows cannot drift apart. Node 25+ no longer ships corepack.
RUN npm install -g "$(node -p "require('./package.json').packageManager")" && pnpm --version
RUN pnpm install --ignore-scripts --frozen-lockfile
COPY web/ .
RUN test -n "$(ls -A src/shared/xguard-ui)" || \
      { echo "web/src/shared/xguard-ui is empty: run 'git submodule update --init' first" >&2; exit 1; }
RUN pnpm build

### Rust toolchain with cargo-chef ###########################################
FROM ${RUST_IMAGE} AS chef
WORKDIR /build
RUN apt-get update && \
    apt-get -y install --no-install-recommends protobuf-compiler libprotobuf-dev libudev-dev && \
    rm -rf /var/lib/apt/lists/*
RUN cargo install --locked cargo-chef --version 0.1.78
RUN rustup component add rustfmt

FROM chef AS planner
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY tools tools
COPY proto proto
COPY migrations migrations
RUN cargo chef prepare --bin xguard --recipe-path recipe.json

### Build ####################################################################
FROM chef AS builder
# Dependencies first, cached as long as Cargo.toml/Cargo.lock do not change.
COPY --from=planner /build/recipe.json recipe.json
RUN cargo chef cook --release --locked --bin xguard --recipe-path recipe.json

# Version shown in the UI and used by the update check, for example "2.2.0" (no "v").
# Empty: the crate version (0.0.0) is reported.
ARG XGUARD_BUILD_VERSION=""
# Git commit for the version string. Read from .git when empty.
ARG VERGEN_GIT_SHA=""
ENV SQLX_OFFLINE=true

COPY Cargo.toml Cargo.lock ./
COPY .sqlx .sqlx
COPY crates crates
COPY tools tools
COPY proto proto
COPY migrations migrations
COPY --from=web /app/dist ./web/dist
# vergen reads the commit from .git. A git worktree's .git is a file that points outside the
# build context; then pass VERGEN_GIT_SHA (else "unknown" is used).
COPY .git .git
RUN test -f proto/buf.yaml || \
      { echo "proto/ is empty: run 'git submodule update --init' first" >&2; exit 1; }
RUN if [ -z "${VERGEN_GIT_SHA}" ]; then \
        if [ -f .git ]; then export VERGEN_GIT_SHA=unknown; else unset VERGEN_GIT_SHA; fi; \
    fi && \
    if [ -z "${XGUARD_BUILD_VERSION}" ]; then unset XGUARD_BUILD_VERSION; fi && \
    echo "Building XGuard Core ${XGUARD_BUILD_VERSION:-(crate version)}" && \
    cargo build --release --locked --bin xguard && \
    cp target/release/xguard /build/xguard

### Runtime ##################################################################
FROM ${RUNTIME_IMAGE} AS runtime
ARG XGUARD_BUILD_VERSION=""
ARG VERGEN_GIT_SHA=""
LABEL org.opencontainers.image.title="XGuard Core" \
      org.opencontainers.image.description="XGuard Core: identity, VPN management and web UI" \
      org.opencontainers.image.source="https://github.com/Sajjad-alaa/xguard-core" \
      org.opencontainers.image.url="https://github.com/Sajjad-alaa/xguard-core" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.vendor="XGuard" \
      org.opencontainers.image.version="${XGUARD_BUILD_VERSION}" \
      org.opencontainers.image.revision="${VERGEN_GIT_SHA}"

# OS security updates are applied on every build (the CI workflow does not cache this stage).
# libssl3t64: the binary links OpenSSL. curl is only used by the health check (Core serves
# HTTPS on its HTTP port once an admin uploads a certificate in Settings).
RUN apt-get update -y && apt-get upgrade -y && \
    apt-get install --no-install-recommends -y ca-certificates libssl3t64 curl && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd --system --gid 10001 xguard && \
    useradd --system --uid 10001 --gid xguard --home-dir /app --no-create-home \
      --shell /usr/sbin/nologin xguard

WORKDIR /app
COPY --from=builder /build/xguard /app/xguard
USER 10001:10001

# 8000: web UI and API (HTTP, or HTTPS with a certificate from Settings). 50055: gRPC for the
# optional YubiKey provisioning worker only; Core connects out to Edge and Gateway.
EXPOSE 8000/tcp 50055/tcp
# The compose files and Helm charts define their own probes; OCI-format builds (podman's
# default) drop HEALTHCHECK.
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
  CMD ["sh", "-c", "curl -fsS -o /dev/null --max-time 4 http://127.0.0.1:${XGUARD_HTTP_PORT:-8000}/api/v1/health || curl -fsS -o /dev/null --max-time 4 -k https://127.0.0.1:${XGUARD_HTTP_PORT:-8000}/api/v1/health"]
ENTRYPOINT ["/app/xguard"]
