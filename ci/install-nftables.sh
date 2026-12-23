#!/usr/bin/env bash
set -euo pipefail

# The kernel's packet filter for test/site-probe-namespace.test.js, from
# Ubuntu's own signed packages, where the runner's image does not have it. A
# developer's machine is not changed: without nft that test says it is skipped.
if [[ "${CI:-}" != true ]]; then
  printf '%s\n' 'Not in CI: nothing is installed.'
  exit 0
fi
if ! command -v nft > /dev/null; then
  sudo apt-get update -qq
  sudo apt-get install -y --no-install-recommends nftables
fi
nft --version
