# The app's network namespace and its worker egress rules (compose.yaml,
# service app-net). The base is the genesis image's own pinned Node base
# (deploy/genesis/Dockerfile), so this adds no new upstream: Debian bookworm
# with its nftables package. It runs `nft -f` once and then sleeps; the rules
# stay with the namespace, which the app joins. The package lists live in a
# build cache mount, not in the image.
FROM node:26.15.1-bookworm-slim@sha256:91800df00693b328158b9ed5ed77eb28d63afdba500fed37789eed57dc17e214
RUN --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
    apt-get update && apt-get install -y --no-install-recommends nftables
