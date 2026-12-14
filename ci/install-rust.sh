#!/usr/bin/env bash
# The native gates' Rust (ADR-106): the compiler rust-toolchain.toml pins, with
# rustfmt and Clippy, and cargo-deny at the version the gates were qualified
# with. Nothing here is trusted by name alone:
#
#  - rustup, when the machine has none, is rustup-init at a pinned version,
#    checked against its pinned SHA-256 before it runs. A machine that already
#    has rustup keeps it; rustup only fetches the toolchain, and the toolchain
#    it fetches is the one rust-toolchain.toml names, verified by rustup.
#  - the toolchain is installed from rust-toolchain.toml itself, so the pin
#    has one home and this script cannot disagree with it.
#  - cargo-deny is built from crates.io with --locked: its own lock file, its
#    own checksums. A cached binary of another version is rebuilt.
set -euo pipefail

readonly RUSTUP_VERSION=1.29.3
readonly RUSTUP_SHA256=b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55
readonly CARGO_DENY_VERSION=0.22.3

cargo_bin="${CARGO_HOME:-${HOME}/.cargo}/bin"

if ! command -v rustup > /dev/null 2>&1; then
  scratch="$(mktemp -d)"
  trap 'rm -rf -- "${scratch}"' EXIT
  curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location --retry 3 \
    --output "${scratch}/rustup-init" \
    "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/x86_64-unknown-linux-gnu/rustup-init"
  printf '%s  %s\n' "${RUSTUP_SHA256}" "${scratch}/rustup-init" | sha256sum --check --strict
  chmod +x "${scratch}/rustup-init"
  "${scratch}/rustup-init" -y --no-modify-path --profile minimal --default-toolchain none
  export PATH="${cargo_bin}:${PATH}"
  if [[ -n "${GITHUB_PATH:-}" ]]; then printf '%s\n' "${cargo_bin}" >> "${GITHUB_PATH}"; fi
fi

# From the repository root, so rust-toolchain.toml is the toolchain asked for.
cd "$(dirname "$0")/.."
rustup --version
rustup toolchain install --no-self-update
rustup show active-toolchain
cargo --version
cargo fmt --version
cargo clippy --version

if [[ "$(cargo deny --version 2> /dev/null || true)" != "cargo-deny ${CARGO_DENY_VERSION}" ]]; then
  cargo install --locked --force "cargo-deny@${CARGO_DENY_VERSION}"
fi
cargo deny --version
