#!/bin/bash
# The VPS's backup (docs/operations/DEPLOY_VPS.md 5), run by root's daily timer
# and by hand before an upgrade:
#
#   nv-backup.sh [<deploy/vps directory>] [<backup directory>] [<age recipients>] [<database>]
#
# The dump is taken inside the database's container, through its socket, and is
# encrypted to a public key on its way to disk: this machine writes backups and
# cannot read them, and no plaintext touches its disk. It is written under a
# name no reader looks for, and gets its own name only once the dump and the
# encryption have both ended well and its bytes are on the disk, so a run cut
# short, or a machine that loses its power, leaves no backup rather than half
# of one. It prints the file, the database it is of, its size and its digest.
#
# The database is `nebulavisory` until the service is moved to another: name
# the new one here then (runbook 06, "Back across a migration"), or the timer
# goes on backing up the database that was left.
set -euo pipefail
umask 077
profile=${1:-/srv/nebulavisory/deploy/vps}
into=${2:-/var/backups/nebulavisory}
recipients=${3:-/etc/nebulavisory/backup-recipients.txt}
database=${4:-nebulavisory}

# What a killed run left, encrypted and under no backup's name; one still being written is younger.
find "$into" -maxdepth 1 -type f -name 'nv-*.dump.age.partial' -mmin +1440 -delete
backup="$into/nv-$(date -u +%Y%m%dT%H%M%SZ).dump.age"
trap 'rm -f -- "$backup.partial"' EXIT
cd "$profile"
docker compose exec -T postgres pg_dump -U postgres --format=custom --no-owner --no-privileges -- "$database" \
  | age -R "$recipients" > "$backup.partial"
if [ -e "$backup" ]; then
  echo "nv-backup: $backup is already there" >&2
  exit 1
fi
sync -- "$backup.partial"
mv -- "$backup.partial" "$backup"
sync -- "$into"
printf '%s of %s, %s bytes, sha256 %s\n' "$backup" "$database" "$(stat -c %s "$backup")" "$(sha256sum "$backup" | cut -d' ' -f1)"
