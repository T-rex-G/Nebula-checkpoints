# Failed deploy and rollback

## Trigger

Use this runbook when the new Render deploy fails health/startup, repeatedly restarts, or produces a release-blocking regression.

## Containment

In the Render deploy record, capture the failed deploy ID and its source commit; do not substitute the operator workstation's checkout. Preserve the failed deploy logs. Before selecting an older application image, determine whether its migration contract is compatible with the current database.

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

Roll back in Render only when compatibility is recorded: the release you go back to knows every migration the database holds. Otherwise follow "Back across a migration" below. Read `/healthz`, `/readyz` and `/api/version` twice after recovery. A site that `NV_STAGING_ACCESS` closes answers the last two, and the `/readyz` above, with 401: read them there with the credential of step 7 below.

### Back across a migration

An application rolled back alone does not run on a migrated database. It stops at start, or answers 503, because the record holds migrations it does not know. There are no down migrations, and a restore over the migrated database is refused. The way back is the backup taken before the upgrade, in a **new** database, under the release before.

Have these in hand **before** the upgrade. If one is missing, do not migrate.

1. The exact release to go back to: its commit, a clean checkout of it, and the digest of its archive (`node scripts/package-release.js <directory>`, run twice, gives the same bytes). Keep `git bundle create <file> HEAD` of that checkout beside the backup, because the commit may live only in a pull request's branch.
2. The backup, taken with the service stopped, and verified. Its key is kept apart from it: never beside the dump, and never in the application's environment. On the VPS this is the `nv-backup` file ([DEPLOY_VPS](../DEPLOY_VPS.md) §8 step 3): the one `alpha-db.js` makes opens the migration's gate, and `alpha-db.js restore` restores to Neon alone.
3. That release's own grants. The server's come from its own `scripts/db-role-grants.js`. The native reader's and writer's are in its own NX0 12.6. This release's `db-role-grants.js native` is for this release's schema, and an earlier plane refuses a role that holds more than its own list.
4. `pg_dump` and `pg_restore` of the server's major version. A newer `pg_restore` sets a parameter that an older server does not know, and the restore fails.
5. Every table's row count, read with the service still stopped and kept with the backup. No backup records them. As the owner, in `psql`:

   ```sql
   SELECT format('SELECT %L, count(*) FROM %I', relname, relname) FROM pg_class
   WHERE relnamespace = 'public'::regnamespace AND relkind = 'r' ORDER BY relname \gexec
   ```

6. No critical advisory against that release. An older one can bring back a hole that was closed since. If it does, patch it first: a commit of its own on top of that release, on a branch the platform can build. That commit is then the release of item 1, with its own archive digest and its own engine digest, and the one the rehearsal below is run with. Otherwise do not go back to it: a suspended service is the fallback. `ca2e4f1e`, the release of 20 December 2026, runs on Node 26.15.0, which has CVE-2026-143945, and one committed line can hold its scan worker until somebody stops the service. Never start it as it is.
7. The secrets its rows were written under, which no backup holds. For a service on Render, copy these from its environment into the operator's password manager, apart from the dump and from the dump's key: `SESSION_SECRET`, and where they are set `NV_GOVERNANCE_AUDIT_SECRET`, `NV_SNAPSHOT_SIGNING_SECRET` with its `NV_SNAPSHOT_SIGNING_KEY_ID`, `NV_EVIDENCE_RETIRED_SESSION_SECRETS_JSON`, `NV_EVIDENCE_LEGACY_SESSION_KEY`, `NV_SNAPSHOT_RETIRED_KEYS_JSON`, `NV_SNAPSHOT_LEGACY_KEYS_JSON`, `NV_ALPHA_INVITE_PEPPER`, and the file `NV_SCAN_SECRET_KEY_FILE` names. Those of the earlier product are needed as long as a release before NX-9 may be started again. A new service has new ones: every evidence record then reads as tampered with to that release, and stored webhook secrets cannot be opened. On the VPS they are the secrets directory ([DEPLOY_VPS](../DEPLOY_VPS.md) §1). The GitHub App's own secrets can be made again at GitHub, for the same App.
8. Where the deployment has a feed of advisories, its `feed.json` from before the upgrade, to be put back before the release before starts: that release may not read the one that this release made.

Then:

1. **Stop everything that writes.** Suspend the service. Leave the migrated database as it is: it holds the writes made since the backup.
2. **Make a new, empty database**, owned by the owner role. On Neon, a branch is a copy of the migrated database. So make a branch, make a new database on it, and name that one in `NV_RESTORE_DATABASE_URL`. On the VPS, use `CREATE DATABASE` in the container.
3. **Restore** the backup taken before the upgrade, and no newer one.
   - On Neon, use the commands below. Do not run [runbook 07](07-database-backup-restore.md) from its start: its first block takes a new backup, of the failed release's database.
   - On the VPS, use the commands of [DEPLOY_VPS](../DEPLOY_VPS.md) §8, "Going back". Those of its §5 are the restore test's, and leave every table owned by the superuser.

   Either is one transaction: a restore that fails while it runs leaves the new database empty. The migration it names must be the backup's.
4. **Compare** each table's row count with the one recorded with the backup, by the same query.
5. **Grant.** Run `REVOKE TEMPORARY ON DATABASE <database> FROM PUBLIC`, then the three roles' statements from item 3 above. A backup carries no privileges, and none of the server's role's own settings. Then run that release's `db-role-grants.js check` with the service's own credential, on the direct host. It must exit 0. In a release before 24 December 2026 it does not look at the settings: run its `db-role-settings.js check` too.
6. **End every session**, as the owner. A session signed out of or revoked since the backup is open again in it:

   ```sql
   DELETE FROM nv_account_sessions;
   DELETE FROM nv_sessions;
   UPDATE nv_alpha_sessions SET revoked_at = now() WHERE revoked_at IS NULL;
   ```
7. **Start exactly that release** on the new database.
   - `DATABASE_URL`, `NV_NATIVE_AUTHORITY_DATABASE_URL` and `NV_NATIVE_ASSETS_DATABASE_URL` all name the new database, each with its own role and `sslmode=verify-full`. `NV_DATABASE_MIGRATION_MODE` stays `verify`.
   - Set `NV_SCAN_RULESET_DIGEST` to the value in that release's own `apps/api/src/modules/uranus/domain/uranus-ruleset.ts`, or leave it out. With another release's value its worker is refused, and a release before 21 December 2026 then stops the whole service, again at each restart.
   - Leave `NV_NATIVE_ASSETS_DATABASE_URL` out, and `NV_NATIVE_ASSETS_SERVES` with it where it is set, for a first start without scans: accounts work, the repositories' pages say that they are not available, and no worker runs.
   - `/readyz` must answer 200, with the database `connected` and the backup's migration named; a 503 names one too. On a closed site read it with a current credential in the `x-nv-staging-token` header, taken from a variable or a file and never typed into the command. Then sign in, and read a scan and a decision you know from before.
   - In a drill, refuse the service's outbound network first, all but DNS and the new database's own host: queued scans run and pending webhook deliveries are sent as soon as it starts. Where the platform has no such rule, as Render has none, run the drill on the operator's machine.
8. **Move the traffic, and the backups.** The daily backup names its database: point it at the new one and take a first backup of it. Keep the migrated database until its lost writes have been read.

The restore on Neon, in the trusted shell and with the environment runbook 07 lists, `NV_RESTORE_DATABASE_URL` naming the new database. The first command changes nothing. Compare each identity it prints with the Neon console before you set the fingerprint for the second:

```bash
set -euo pipefail
: "${NV_BACKUP_FILE:?the backup taken before the upgrade}"
: "${NV_BACKUP_MANIFEST:?its manifest}"
node scripts/alpha-db.js verify --backup "$NV_BACKUP_FILE" --manifest "$NV_BACKUP_MANIFEST"
unset NV_RESTORE_TARGET_FINGERPRINT
node scripts/alpha-db.js restore-target
```

```bash
set -euo pipefail
: "${NV_RESTORE_TARGET_FINGERPRINT:?only the reviewed fingerprint printed above}"
node scripts/alpha-db.js restore --backup "$NV_BACKUP_FILE" --manifest "$NV_BACKUP_MANIFEST"
unset NEON_API_KEY
```

**What is lost.** Every write since the backup: accounts, repositories connected, scans, decisions. An account first made after the backup gets a new workspace when it signs in again. What was *removed* since the backup is back, so do each erasure, disconnection, and revocation of a tester or an invitation again. With the service stopped from the backup to the end of the migration, the loss begins with the first write after the upgrade.

**How long it takes.** `test/integration/recovery-rehearsal.js` measures it on a local server: about 1 second to the restored and granted database and 2 more to the application, for a 0.4 MB dump. That is not a hosted time. There, the platform's build and start, the copy of the dump and a person's checks take most of it, and none of it has been measured.

**Rehearse it** with the release you would go back to, on a disposable local PostgreSQL of the hosted major version. As it stands the rehearsal goes back to a release at migration 042, the one that is live, and refuses any other: move its baseline when the live release moves. It builds that release's control plane from the checkout again, so what runs is the commit it names.

```bash
set -euo pipefail
: "${NV_TEST_DATABASE_URL:?a disposable loopback PostgreSQL and its superuser}"
: "${NV_FALLBACK_CHECKOUT:?a clean, built checkout of the release to go back to}"
node test/integration/recovery-rehearsal.js --fallback "$NV_FALLBACK_CHECKOUT"
```

## Evidence

Record failed and recovery deploy IDs, source commits, migration compatibility decision, backup manifest digest, rollback/restore timestamps, and what the probes answered.

```bash
set -euo pipefail
sha256sum "$NV_BACKUP_MANIFEST"
date -u +%Y-%m-%dT%H:%M:%SZ
```
