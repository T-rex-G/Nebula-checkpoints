# Genesis development host (NX-6): the Node server, the native control plane
# and the scan worker in one image, run by scripts/genesis-host.js.
#
# Build from the repository root:
#   docker build -f deploy/genesis/Dockerfile -t nebulavisory-genesis-dev .
#
# Versions are the repository's own pins: Node 26.15.1 (.nvmrc, package.json
# engines) and Rust 1.100.1 (rust-toolchain.toml). Each base image is pinned by
# its digest as well as its tag, because a tag can move: the digests are the
# image indexes Render resolved for the first hosted build (2026-12-17), but
# for Node's: 26.15.1's index, read from Docker Hub on 2026-12-22 to patch
# CVE-2026-143945 (ADR-095). Change a digest only with its tag, and record why.
#
# Nothing secret is built in. The service gives the image its configuration
# at run time: PORT, the database URLs (DATABASE_URL for the server's
# runtime role, NV_NATIVE_AUTHORITY_DATABASE_URL for the plane's reader and,
# to serve connected assets, NV_NATIVE_ASSETS_DATABASE_URL for its writer),
# the Clerk settings, and which halves of the assets are served
# (NV_NATIVE_ASSETS_SERVES). Repositories also need the GitHub App's settings,
# its secrets as files (NV_GITHUB_*_FILE) mounted from the platform's secret
# files; domains and sites need no GitHub App and run no scan worker.
#
# The host runs as root, to supervise only: it runs the plane, the server and
# the worker as three system users of their own (nv-plane 10001, nv-server
# 10002, nv-worker 10003, the USERS of scripts/genesis-host.js), so none may
# read another's environment, signal it or open the copies of its secrets, and
# it gives each its own copy of its secret files. The originals stay as the
# platform mounted them; the host logs one that others, or a group other than
# root's, may read, and refuses it in production with connected assets. The
# code and the plane's binary are root's, so no process may change them. Run
# the container with no more than the host needs to do that:
#   --cap-drop ALL --cap-add SETUID --cap-add SETGID --cap-add CHOWN \
#   --cap-add KILL --security-opt no-new-privileges
# A root host without SETUID or SETGID refuses to start in every mode, since
# it starts the plane as its user; one without CHOWN refuses whenever a secret
# file or connected assets are configured. The three still share one kernel
# and one network; the worker's egress is not confined here.

FROM rust:1.100.1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc AS native
WORKDIR /build
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY native ./native
# One digest of what the plane is built from. The release's fingerprint counts it, since no digest can count the program:
# each build of the same sources has other bytes. scripts/image-tree.js says the same digest of a checkout.
RUN find Cargo.toml Cargo.lock rust-toolchain.toml native -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -d ' ' -f 1 > plane.sources
RUN cargo build --locked --release -p nv-control-plane --bin nv-control-plane

FROM node:26.15.1-bookworm-slim@sha256:91800df00693b328158b9ed5ed77eb28d63afdba500fed37789eed57dc17e214 AS web
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --include=dev --ignore-scripts
COPY . .
# The page is built with its own copy of its typefaces in it, and their
# notices in dist/web/licenses.txt. Nothing that runs here loads the packages.
RUN npm run build && npm prune --omit=dev && rm -r node_modules/@fontsource-variable

FROM node:26.15.1-bookworm-slim@sha256:91800df00693b328158b9ed5ed77eb28d63afdba500fed37789eed57dc17e214
ENV NODE_ENV=production
# The slim image installs ca-certificates only to fetch Node, then purges it.
# The control plane verifies its databases (sslmode=verify-full) and GitHub
# against the platform's roots (rustls-native-certs), so the store is put back.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*
RUN groupadd --system --gid 10001 nv-plane \
 && useradd --system --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin nv-plane \
 && groupadd --system --gid 10002 nv-server \
 && useradd --system --uid 10002 --gid 10002 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin nv-server \
 && groupadd --system --gid 10003 nv-worker \
 && useradd --system --uid 10003 --gid 10003 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin nv-worker
WORKDIR /app
# What the host, the server, the worker and the grants check load or read, and
# nothing else of the repository. From these lines alone
# test/runtime-image.test.js starts the server and the worker, and
# native/slice the host with all three: a file they come to need is added here.
COPY --from=web /app/node_modules ./node_modules
COPY --from=web /app/package.json ./
COPY --from=web /app/apps/package.json ./apps/
COPY --from=web /app/apps/api/src ./apps/api/src
COPY --from=web /app/packages/package.json ./packages/
COPY --from=web /app/packages/contracts/src ./packages/contracts/src
COPY --from=web /app/src/public-assets.js ./src/
COPY --from=web /app/db/migrations ./db/migrations
COPY --from=web /app/scripts/db-role-grants.js /app/scripts/genesis-host.js ./scripts/
COPY --from=web /app/dist/web ./dist/web
COPY --from=native /build/target/release/nv-control-plane /app/bin/nv-control-plane
COPY --from=native /build/plane.sources /app/bin/nv-control-plane.sources
# A digest decides what runs, and a tag beside it only says so: an image left on an unpatched Node does not build.
RUN node -e "const { node } = require('./package.json').engines; if (process.versions.node !== node) throw new Error('this image runs Node ' + process.versions.node + ', not ' + node)"
EXPOSE 10000
CMD ["node", "scripts/genesis-host.js"]
