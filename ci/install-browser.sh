#!/usr/bin/env bash
set -euo pipefail

# The hosted runner also configures Google's system Chrome repository. These
# tests use Playwright's pinned Chromium download, not that system package.
# Exclude the unused repository so its index publication/hash failures cannot
# block installation of Chromium's Ubuntu dependencies. Apt verification stays on.
#
# Microsoft's repository (packages-microsoft-prod) is excluded for the same
# reason: nothing here installs from it. On 13 December it refused two runners'
# requests for its signed index (403), apt treats a signed index that no longer
# verifies as an error, and the refresh below failed all three attempts on both.
# A package that ever moved there would fail loudly: apt cannot locate it and
# the final dry run reports it missing.
sudo rm -f /etc/apt/sources.list.d/google-chrome.list /etc/apt/sources.list.d/google-chrome.sources \
  /etc/apt/sources.list.d/microsoft-prod.list /etc/apt/sources.list.d/microsoft-prod.sources
browsers=("$@")
if ((${#browsers[@]} == 0)); then browsers=(chromium); fi

# The browsers' Ubuntu packages are installed here, under bounds of our own.
# `playwright install --with-deps` runs apt with none: on 26 October one
# runner's mirror stopped answering mid-index, and apt waited out the job's
# whole install budget in silence. A connection now gives up after 20 seconds
# of silence and is retried, every apt step that only reads the network has a
# wall clock and is retried, and the packages are fetched before they are
# installed, so that what a retry cuts short is a download, never dpkg. The
# list of packages is Playwright's own, read from its dry run, and the dry run
# then has to report nothing missing.
echo 'Acquire::Retries "3"; Acquire::http::Timeout "20"; Acquire::https::Timeout "20";' |
  sudo tee /etc/apt/apt.conf.d/99nebula-network > /dev/null
bounded() {
  local tries=$1 seconds=$2 attempt status
  shift 2
  for ((attempt = 1; attempt <= tries; attempt++)); do
    if timeout --kill-after=10 "$seconds" "$@"; then return 0; else status=$?; fi
    # 124 (137 after the kill) is the wall clock; any other status is the command's own.
    echo "attempt ${attempt} of ${tries} exited ${status} (124: passed ${seconds}s): $*" >&2
    sleep $((attempt * 5))
  done
  return 1
}
missing() {
  npx playwright install-deps --dry-run "${browsers[@]}" | sed -n 's/^  \([^ ]\+\)$/\1/p' || true
}
bounded 3 150 sudo apt-get update
# apt takes a package that is already in its archive by its name and size and
# never reads it again, so each one the workflow's cache put there is held to
# the signed index just fetched: one whose digest it does not name is removed,
# and downloaded below.
digests="$(mktemp)"
apt-get indextargets --format '$(FILENAME)' 'Created-By: Packages' | xargs -r -d '\n' /usr/lib/apt/apt-helper cat-file |
  sed -n 's/^SHA256: //p' > "${digests}"
for kept in /var/cache/apt/archives/*.deb; do
  [[ -e "${kept}" ]] || continue
  digest="$(sha256sum -- "${kept}")"
  grep -qxF -- "${digest%% *}" "${digests}" || sudo rm -f -- "${kept}"
done
mapfile -t packages < <(missing)
if ((${#packages[@]})); then
  echo "installing ${#packages[@]} system packages for ${browsers[*]}"
  bounded 3 240 sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --download-only "${packages[@]}"
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${packages[@]}"
fi
bounded 2 300 npx playwright install "${browsers[@]}"
npx playwright install-deps --dry-run "${browsers[@]}"
