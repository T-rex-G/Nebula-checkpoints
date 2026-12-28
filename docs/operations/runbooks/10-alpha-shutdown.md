# The service ended

## Trigger

Use this runbook when the owner ends the service, or when a risk requires it for good.

## Containment

Tell the people who have an account first, and give them time to export what they want to keep. Then set `NV_MAINTENANCE_MODE=1`, and create and verify the final encrypted backup. Stop immediately if backup verification fails: close nothing.

```bash
set -euo pipefail
NV_BACKUP_RESULT="$(node scripts/alpha-db.js backup --output-dir "$NV_BACKUP_OUTPUT_DIR")"
NV_BACKUP_FILE="$(node -e 'const r=JSON.parse(process.argv[1]); if(typeof r.backupPath!=="string"||!r.backupPath)process.exit(2); process.stdout.write(r.backupPath)' "$NV_BACKUP_RESULT")"
NV_BACKUP_MANIFEST="$(node -e 'const r=JSON.parse(process.argv[1]); if(typeof r.manifestPath!=="string"||!r.manifestPath)process.exit(2); process.stdout.write(r.manifestPath)' "$NV_BACKUP_RESULT")"
readonly NV_BACKUP_FILE NV_BACKUP_MANIFEST
node scripts/alpha-db.js verify --backup "$NV_BACKUP_FILE" --manifest "$NV_BACKUP_MANIFEST"
```

## Verification

Delete the GitHub App in its settings at GitHub, which ends every installation of it, and see that none is left. Webhooks that a release before NX-9 made in people's own repositories are not the App's: only somebody with rights on each repository can remove them there. Keep the service and the database until these checks finish.

## Recovery

After evidence is complete, disable/delete the dedicated Render service and dedicated Neon project through their consoles. Preserve only the approved encrypted backup and non-secret evidence. Opening it again takes new secrets.

## Evidence

Record who ended it, the final backup digests, service/database closure timestamps, and evidence retention location.

```bash
set -euo pipefail
sha256sum "$NV_BACKUP_FILE" "$NV_BACKUP_MANIFEST"
date -u +%Y-%m-%dT%H:%M:%SZ
```
