# Failed deploy and rollback

## Trigger

Use this runbook when the new Render deploy fails health/startup, repeatedly restarts, or produces a release-blocking regression.

## Containment

Stop invitations and mutations. In the Render deploy record, capture the failed deploy ID and its source commit; do not substitute the operator workstation's checkout. Preserve the failed deploy logs. Before selecting an older application image, determine whether its migration contract is compatible with the current database.

```bash
set -euo pipefail
test -n "$NV_FAILED_RENDER_DEPLOY_ID"
test "${#NV_FAILED_RENDER_SOURCE_COMMIT}" -eq 40
printf '%s\n' "$NV_FAILED_RENDER_SOURCE_COMMIT" | grep -qxE '[0-9a-f]{40}'
NV_HEALTH_RESPONSE="$(mktemp)"
NV_READY_RESPONSE="$(mktemp)"
trap 'rm -f -- "$NV_HEALTH_RESPONSE" "$NV_READY_RESPONSE"' EXIT
NV_HEALTH_TRANSPORT_EXIT=0
NV_READY_TRANSPORT_EXIT=0
NV_HEALTH_STATUS="$(curl --proto '=https' --silent --show-error --max-time 10 --write-out '%{http_code}' --output "$NV_HEALTH_RESPONSE" "$NV_ALPHA_BASE_URL/healthz")" || NV_HEALTH_TRANSPORT_EXIT=$?
NV_READY_STATUS="$(curl --proto '=https' --silent --show-error --max-time 10 --write-out '%{http_code}' --output "$NV_READY_RESPONSE" "$NV_ALPHA_BASE_URL/readyz")" || NV_READY_TRANSPORT_EXIT=$?
printf 'failed_deploy_id=%s source_commit=%s health_status=%s health_transport_exit=%s ready_status=%s ready_transport_exit=%s\n' \
  "$NV_FAILED_RENDER_DEPLOY_ID" "$NV_FAILED_RENDER_SOURCE_COMMIT" "$NV_HEALTH_STATUS" "$NV_HEALTH_TRANSPORT_EXIT" \
  "$NV_READY_STATUS" "$NV_READY_TRANSPORT_EXIT"
cat "$NV_HEALTH_RESPONSE"
cat "$NV_READY_RESPONSE"
```

Do not roll back across an incompatible migration. Use maintenance containment plus an isolated, verified database restore instead.

## Verification

Verify the encrypted pre-deploy backup and record the current migration before any rollback decision.

```bash
set -euo pipefail
node scripts/alpha-db.js verify --backup "$NV_BACKUP_FILE" --manifest "$NV_BACKUP_MANIFEST"
```

## Recovery

Roll back in Render only when compatibility is recorded: the release you go back to knows every migration the database holds. Otherwise follow "Back across a migration" below. Run smoke twice after recovery.

### Back across a migration

An application rolled back alone does not run on a migrated database. It stops at start, or answers 503, because the record holds migrations it does not know. There are no down migrations, and a restore over the migrated database is refused. The way back is the backup taken before the upgrade, in a **new** database, under the release before.

Have these in hand **before** the upgrade. If one is missing, do not migrate.

1. The exact release to go back to: its commit, a clean checkout of it, and the digest of its archive (`node scripts/package-release.js <directory>`, run twice, gives the same bytes). Keep `git bundle create <file> HEAD` of that checkout beside the backup, because the commit may live only in a pull request's branch.
2. The backup, taken with the service stopped, and verified. Its key is kept apart from it: never beside the dump, and never in the application's environment.
3. That release's own grants. The server's come from its own `scripts/db-role-grants.js`. The native reader's and writer's are in its own NX0 12.6. This release's `db-role-grants.js native` is for this release's schema, and an earlier plane refuses a role that holds more than its own list.
4. `pg_dump` and `pg_restore` of the server's major version. A newer `pg_restore` sets a parameter that an older server does not know, and the restore fails.

Then:

1. **Stop everything that writes.** Suspend the service. Leave the migrated database as it is: it holds the writes made since the backup.
2. **Make a new, empty database**, owned by the owner role. On Neon, a branch is a copy of the migrated database. So make a branch, make a new database on it, and name that one in `NV_RESTORE_DATABASE_URL`. On the VPS, use `CREATE DATABASE` in the container.
3. **Restore.** Use `node scripts/alpha-db.js restore` ([runbook 07](07-database-backup-restore.md)), or on the VPS the commands of [DEPLOY_VPS](../DEPLOY_VPS.md) §5. With `alpha-db.js` it is one transaction: a restore that fails leaves nothing. The printed `migration` must be the backup's `schemaVersion`.
4. **Grant.** Run `REVOKE TEMPORARY ON DATABASE <database> FROM PUBLIC`, then the three roles' statements from item 3 above. A backup carries no privileges. Then run that release's `db-role-grants.js check` with the service's own credential. It must exit 0.
5. **End every session**, as the owner: `DELETE FROM nv_account_sessions`. A session signed out of since the backup is open again in it.
6. **Compare** each `nv_` table's row count with the count recorded with the backup.
7. **Start exactly that release** on the new database. `/readyz` must name the backup's migration. Sign in, and read a scan and a decision you know from before. In a drill, refuse the service's outbound network first: queued scans run and pending webhook deliveries are sent as soon as it starts.
8. **Move the traffic**, and keep the migrated database until its lost writes have been read.

**What is lost.** Every write since the backup: accounts, repositories connected, scans, decisions. An account first made after the backup gets a new workspace when it signs in again. What was *removed* since the backup is back, so do an erasure or a disconnection again. With the service stopped from the backup to the end of the migration, the loss begins with the first write after the upgrade.

**How long it takes.** `test/integration/recovery-rehearsal.js` measures it on a local server: about 1 second to the restored and granted database and 2 more to the application, for a 0.4 MB dump. That is not a hosted time. There, the platform's build and start, the copy of the dump and a person's checks take most of it, and none of it has been measured.

**Rehearse it** with the release you would go back to, on a disposable local PostgreSQL of the hosted major version:

```bash
set -euo pipefail
: "${NV_TEST_DATABASE_URL:?a disposable loopback PostgreSQL and its superuser}"
: "${NV_FALLBACK_CHECKOUT:?a clean, built checkout of the release to go back to}"
node test/integration/recovery-rehearsal.js --fallback "$NV_FALLBACK_CHECKOUT"
```

## Evidence

Record failed and recovery deploy IDs, source commits, migration compatibility decision, backup manifest digest, rollback/restore timestamps, and smoke outputs.

```bash
set -euo pipefail
sha256sum "$NV_BACKUP_MANIFEST"
date -u +%Y-%m-%dT%H:%M:%SZ
```
