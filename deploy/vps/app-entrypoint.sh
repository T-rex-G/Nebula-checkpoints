#!/bin/sh
# The app's entrypoint (compose.yaml): each non-empty file under
# /run/secrets/env becomes the variable it is named after, read by root alone
# (the files are 0400 root on the VPS), then the host runs. The host gives each
# process only its own variables (scripts/genesis-host.js), and the three run as
# users who cannot read another's /proc/<pid>/environ. The files stay mounted
# while they run, so one that anybody but root may open stops the start: a
# container sees each with its owner and mode on the VPS (DEPLOY_VPS.md 1).
set -eu
for f in /run/secrets/env/*; do
  [ -s "$f" ] || continue
  open=$(find -L "$f" \( -perm /077 -o ! -user root \) -print)
  if [ -n "$open" ]; then
    echo "app-entrypoint: $f may be opened by others than root: on the VPS, chown it root:root and chmod it 0600" >&2
    exit 1
  fi
  name=$(basename "$f")
  value=$(cat "$f")
  export "$name=$value"
done
exec node scripts/genesis-host.js
