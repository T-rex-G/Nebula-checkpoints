# Genesis development host (NX-6): the Node server, the native control plane
# and the scan worker in one image, run by scripts/genesis-host.js.
#
# Build from the repository root:
#   docker build -f deploy/genesis/Dockerfile -t nebulavisory-genesis-dev .
#
# Versions are the repository's own pins: Node 26.15.0 (.nvmrc, package.json
# engines) and Rust 1.100.1 (rust-toolchain.toml). Each base image is pinned by
# its digest as well as its tag, because a tag can move: the digests are the
# image indexes Render resolved for the first hosted build (2026-12-17); the
# Node one equals the index read from Docker Hub that day. Change a digest
# only with its tag, and record why.
#
# Nothing secret is built in. The service gives the image its configuration
# at run time: PORT, the database URLs (DATABASE_URL for the server's
# runtime role, NV_NATIVE_AUTHORITY_DATABASE_URL for the plane's reader and,
# once the GitHub App is set up, NV_NATIVE_ASSETS_DATABASE_URL for its
# writer), the Clerk settings, and the GitHub App's settings with its secrets
# as files (NV_GITHUB_*_FILE) mounted from the platform's secret files.

FROM rust:1.100.1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc AS native
WORKDIR /build
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY native ./native
RUN cargo build --locked --release -p nv-control-plane --bin nv-control-plane

FROM node:26.15.0-bookworm-slim@sha256:4a5807762790d6e489c993634938788d597859e636be4c5219f4f3690119ba2f AS web
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --include=dev --ignore-scripts
COPY . .
RUN npm run build && npm prune --omit=dev

FROM node:26.15.0-bookworm-slim@sha256:4a5807762790d6e489c993634938788d597859e636be4c5219f4f3690119ba2f
ENV NODE_ENV=production
# The slim image installs ca-certificates only to fetch Node, then purges it.
# The control plane verifies its databases (sslmode=verify-full) and GitHub
# against the platform's roots (rustls-native-certs), so the store is put back.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=web --chown=node:node /app /app
COPY --from=native --chown=node:node /build/target/release/nv-control-plane /app/bin/nv-control-plane
USER node
EXPOSE 10000
CMD ["node", "scripts/genesis-host.js"]
