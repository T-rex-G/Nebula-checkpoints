#!/bin/bash
# The VPS's backup (docs/operations/DEPLOY_VPS.md 5), run by root's daily timer:
#
#   nv-backup.sh [<deploy/vps directory>] [<backup directory>] [<age recipients>]
#
# The dump is taken inside the database's container, through its socket, and is
# encrypted to a public key on its way to disk: this machine writes backups and
# cannot read them, and no plaintext touches its disk. It is written under a
# name no reader looks for, and gets its own name only once the dump and the
# encryption have both ended well, so an interrupted run leaves no backup
# rather than half of one. It prints the file, its size and its digest.
set -euo pipefail
umask 077
profile=${1:-/srv/nebulavisory/deploy/vps}
into=${2:-/var/backups/nebulavisory}
recipients=${3:-/etc/nebulavisory/backup-recipients.txt}

backup="$into/nv-$(date -u +%Y%m%dT%H%M%SZ).dump.age"
trap 'rm -f -- "$backup.partial"' EXIT
cd "$profile"
docker compose exec -T postgres pg_dump -U postgres --format=custom --no-owner --no-privileges nebulavisory \
  | age -R "$recipients" > "$backup.partial"
if [ -e "$backup" ]; then
  echo "nv-backup: $backup is already there" >&2
  exit 1
fi
mv -- "$backup.partial" "$backup"
printf '%s %s bytes sha256 %s\n' "$backup" "$(stat -c %s "$backup")" "$(sha256sum "$backup" | cut -d' ' -f1)"
