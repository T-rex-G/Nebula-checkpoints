# Database backup, migration, and isolated restore

## Trigger

Use this runbook before migration, for the weekly backup rehearsal, or when database recovery evidence is required.

## Containment

Freeze new invitations and mutations. Use a trusted workstation with `pg_dump` and `pg_restore`; never create plaintext backup material on Render. The restore target must be an isolated Neon branch, never the cohort database. While a command runs, the dump lies unencrypted in a directory of its own under `TMPDIR`: point that at an encrypted disk or at memory. It goes when the command ends or is interrupted; a power cut or `kill -9` can leave it.

Taking a backup, proving it and restoring it change nothing in the database it came from. Only an approved upgrade does, and that is the one section below which names it. Recovery evidence and the weekly rehearsal leave that section out.

```bash
set -euo pipefail
NV_BACKUP_RESULT="$(node scripts/alpha-db.js backup --output-dir "$NV_BACKUP_OUTPUT_DIR")"
NV_BACKUP_FILE="$(node -e 'const r=JSON.parse(process.argv[1]); if(typeof r.backupPath!=="string"||!r.backupPath)process.exit(2); process.stdout.write(r.backupPath)' "$NV_BACKUP_RESULT")"
NV_BACKUP_MANIFEST="$(node -e 'const r=JSON.parse(process.argv[1]); if(typeof r.manifestPath!=="string"||!r.manifestPath)process.exit(2); process.stdout.write(r.manifestPath)' "$NV_BACKUP_RESULT")"
readonly NV_BACKUP_FILE NV_BACKUP_MANIFEST
node scripts/alpha-db.js verify --backup "$NV_BACKUP_FILE" --manifest "$NV_BACKUP_MANIFEST"
```

Continue every remaining phase in this same trusted shell so the readonly paths
remain bound to that exact backup result. Do not retype the paths or create a
second backup between verification, restore, and evidence capture.

No backup records how many rows a table held. With the service still stopped, run the query of [runbook 06](06-failed-deploy-rollback.md), "Back across a migration", item 5, on the source, and keep its answer beside the backup.

## Verification

In the Neon console, confirm the cohort and restore project/branch IDs and that the restore branch is isolated. Both database URLs must explicitly use `sslmode=verify-full`. On the trusted workstation only, set a transient `NEON_API_KEY`; the CLI uses Neon’s [official connection-URI endpoint](https://api-docs.neon.tech/reference/getconnectionuri) to bind both declared branches to the configured URLs and opens the target to verify its database and role.

`DATABASE_URL` is always the database the backup came from, with its owner's role, and `NV_RESTORE_DATABASE_URL` always the new one. The commands connect to Neon by the endpoint's own name even where `DATABASE_URL` names its pooler, which cannot hold the lock a backup needs. A restore into the database its backup was taken from is refused, also when the two addresses have been exchanged. A backup made before 23 December 2026 does not say which database it is of: it is restored into an empty one only, and opens no migration.

The required environment is `DATABASE_URL`, `NV_RESTORE_DATABASE_URL`, `NV_BACKUP_KEY_BASE64`, `PGSSLROOTCERT` set to an absolute trusted-CA file, `NEON_API_KEY`, `NV_COHORT_NEON_PROJECT_ID`, `NV_COHORT_NEON_BRANCH_ID`, `NV_RESTORE_NEON_PROJECT_ID`, `NV_RESTORE_NEON_BRANCH_ID`, and `NV_RESTORE_TARGET_KIND=isolated-neon-branch`. Run `restore-target` with `NV_RESTORE_TARGET_FINGERPRINT` unset, retain its sanitized JSON externally, compare every printed identity with the Neon console, and record its exact `fingerprint`. Only then set `NV_RESTORE_TARGET_FINGERPRINT` to that reviewed value. The destructive restore recomputes the fingerprint and repeats control-plane and live-session verification before decryption. Stop on any API, TLS, live-session, URL, project, branch, kind, or fingerprint mismatch. Unset `NEON_API_KEY` after the rehearsal.

```bash
set -euo pipefail
: "${DATABASE_URL:?set the cohort URL with sslmode=verify-full}"
: "${NV_RESTORE_DATABASE_URL:?set the isolated restore URL with sslmode=verify-full}"
: "${NV_BACKUP_KEY_BASE64:?set the transient backup key}"
: "${PGSSLROOTCERT:?set an absolute trusted-CA file}"
: "${NEON_API_KEY:?set a transient Neon control-plane key}"
: "${NV_COHORT_NEON_PROJECT_ID:?set the cohort project ID}"
: "${NV_COHORT_NEON_BRANCH_ID:?set the cohort branch ID}"
: "${NV_RESTORE_NEON_PROJECT_ID:?set the restore project ID}"
: "${NV_RESTORE_NEON_BRANCH_ID:?set the restore branch ID}"
test "${NV_RESTORE_TARGET_KIND:?set the restore kind}" = "isolated-neon-branch"
unset NV_RESTORE_TARGET_FINGERPRINT
node scripts/alpha-db.js restore-target
```

After the sanitized preview has been reviewed and its exact fingerprint has
been set out of band, restore. No application uses the new database yet:

```bash
set -euo pipefail
: "${NV_RESTORE_TARGET_FINGERPRINT:?set only the exact reviewed fingerprint from restore-target}"
node scripts/alpha-db.js restore --backup "$NV_BACKUP_FILE" --manifest "$NV_BACKUP_MANIFEST"
unset NEON_API_KEY
```

Then, before anything is started on it, and always by the new database's own
address:

1. Compare each table's row count with the one recorded from the source, by the
   same query. A server that starts removes old rows, and the count is lost.
2. Grant. A backup carries no privileges, so the role the service runs as holds
   on every table what it holds on a new one. Nor does it carry that role's own
   settings, its three time limits and the compiler off: they belong to the role
   and not to a database, and the same statements give them back. In a new
   project the roles do not exist yet: create them first
   ([the role the service runs as](../DEPLOY_RENDER_NEON.md#the-role-the-service-runs-as)).
   Write the statements with the tool of the release that will run
   (`db-role-grants.js sql <runtime role> <owner role> <restored database>`, and
   `native <reader> <writer>` for a native plane's two), read them, and run them
   on the restored database. A release before 21 December 2026 has neither: its
   `statements` prints the first as JSON, and its NX0 12.6 lists the native two's. The check, with the service's own role on that
   database, must exit 0 and name it. It reads the settings too, under
   `differing`; a release before 24 December 2026 does not, so with one run its
   `db-role-settings.js check` as well. Ask by the direct host: a session opened
   before, which a pooler hands out again, keeps the settings it had:

   ```bash
   set -euo pipefail
   : "${NV_RESTORE_RUNTIME_URL:?the service role's address on the restored database}"
   psql "$NV_RESTORE_DATABASE_URL" --single-transaction -v ON_ERROR_STOP=1 -c 'SELECT current_database()' -f grants.sql
   DATABASE_URL="$NV_RESTORE_RUNTIME_URL" node scripts/db-role-grants.js check
   ```
3. End every session: one signed out of since the backup is open again in it.
   In a rehearsal, also silence the governance webhooks, or what was waiting is
   sent to its real receivers a second time. A database that is to become the
   service keeps them on.

   ```sql
   DELETE FROM nv_account_sessions;
   DELETE FROM nv_sessions;
   UPDATE nv_alpha_sessions SET revoked_at = now() WHERE revoked_at IS NULL;
   UPDATE nv_governance_webhooks SET enabled = false; -- a rehearsal only
   ```

Only then expose a separately approved application deployment whose database
connection is the restored database. Record its immutable deploy ID and origin
as `NV_RESTORE_APP_DEPLOY_ID` and `NV_RESTORE_APP_BASE_URL`; never run the smoke
check against the cohort application. Continue in the same trusted shell:

```bash
set -euo pipefail
: "${NV_RESTORE_APP_DEPLOY_ID:?set the approved restore-backed application deploy ID}"
: "${NV_RESTORE_APP_BASE_URL:?set the approved restore-backed application origin}"
export NV_ALPHA_BASE_URL="$NV_RESTORE_APP_BASE_URL"
readonly NV_ALPHA_BASE_URL NV_RESTORE_APP_DEPLOY_ID
node scripts/alpha-smoke.js
```

### Only for an approved upgrade

This changes the source, and the release that ran on it before no longer does.
It needs the owner's approval of this migration and the restore above proven.

`migrate` refuses a backup older than 60 minutes, and the proof takes longer. It
also refuses one taken through any address but the one it is about to change, the
restored copy's for instance. So with the service still stopped, open a new shell, take and verify a fresh backup
with the first block of this page, and record the counts again: that backup is
the way back. Before 043, give the plane's reader and writer the grant that
[NX0 12.6](../../architecture/mission/NX0_RECONCILIATION.md), item 4, names, or
the migration is refused with the statement it lacks. Within the hour, in that shell:

```bash
set -euo pipefail
node scripts/alpha-db.js migrate --backup-manifest "$NV_BACKUP_MANIFEST"
```

Then the grants of the three roles again, by this release's statements, and the
check. A backup carries none, and neither does a migration.

What a backup and a restore hold to:

- A backup waits for a migration under way, and no migration starts while it
  dumps, so it is of the one schema version its manifest names. If the
  connection that holds the lock is lost, the backup fails: take it again.
- A restore brings back the version the backup is of, checks the restored
  record of migrations against it, checksum by checksum, and prints it as
  `migration`. It does not migrate. A backup taken before an upgrade is
  therefore served by the release before it, or migrated again, which needs a
  fresh backup of the restored database itself.
- Restore into an empty database, or over one at the same version or behind
  it. A restore replaces the tables the backup holds and leaves any other, so
  a target further on than the backup is refused before anything is replaced.
  A new Neon branch is a copy of its parent: for a backup taken before an
  upgrade, make a new database on the branch and restore into that.
- Use the release the backup was taken with, or a later one. An earlier one
  could not check what it restored, so it refuses the backup before it
  replaces anything.
- The restore itself is one transaction. One that fails while it runs leaves
  the target as it was. The check of the record comes after it: "verification
  failed" means that the target already holds the backup's rows.
- `pg_dump` and `pg_restore` are of the server's major version.

Going back to the release before an upgrade is more than a restore:
[runbook 06](06-failed-deploy-rollback.md), "Back across a migration".

## Recovery

Keep the encrypted backup outside source control. Promote no restored data automatically; record schema/count/smoke proof and use a separately approved recovery decision if cohort replacement is necessary.

## Evidence

Record source commit, backup/manifest paths, non-secret digests, the backup's `schemaVersion`, isolated target reference, table counts, smoke output, and plaintext-cleanup confirmation.

```bash
set -euo pipefail
sha256sum "$NV_BACKUP_FILE" "$NV_BACKUP_MANIFEST"
git status --short
# No dump was left in the open: this prints nothing.
find "$(node -p 'os.tmpdir()')/" -maxdepth 1 -name 'nvx-alpha-db-*'
```

For the protected Alpha.17 live-qualification workflow, configure the
`alpha17-live-qualification` environment with secrets
`ALPHA17_DATABASE_URL`, `ALPHA17_RESTORE_DATABASE_URL` and
`ALPHA17_NEON_API_KEY`. The backup key is not one of them: the job draws a
fresh one for the step that writes and restores the backup, masks it, and
drops it before anything else runs, so no stored key can open a backup a
cancelled job left behind. Configure variables
`ALPHA17_NEON_PROJECT_ID`, `ALPHA17_COHORT_NEON_BRANCH_ID`,
`ALPHA17_RESTORE_NEON_PROJECT_ID`, `ALPHA17_RESTORE_NEON_BRANCH_ID`, and the
out-of-band-reviewed `ALPHA17_RESTORE_TARGET_FINGERPRINT`, plus
`ALPHA17_RESTORE_APP_BASE_URL` and its immutable
`ALPHA17_RESTORE_APP_DEPLOY_ID` for the separately approved application wired
to that isolated branch; also configure
`ALPHA17_OPERATOR_KEY_ID` and `ALPHA17_OPERATOR_PUBLIC_KEY_BASE64` as one
reviewed Ed25519 verification-key binding. The hosted job
requires authorization schema `1.3.0`; its target hash binds all of those
project/branch identifiers, the isolated-target kind, and the reviewed
fingerprint. It verifies that signed target from an exact trusted checkout and
installs that checkout without lifecycle scripts before any of these secrets are
exposed. Its reviewed runner then
creates a fresh encrypted backup, verifies the isolated target, performs the
restore, records migration/count evidence, removes the backup directory, and
writes a bounded credential-free runner attestation directly under
`RUNNER_TEMP`. A per-run HMAC authenticates that record and binds the repository,
workflow path, workflow run, exact source/candidate identity, and reviewed
restore-target fingerprint; the ephemeral HMAC key is never written to an
artifact or exposed to candidate code.

Only the final sanitized hosted envelope is uploaded. It binds that complete
runner record and its SHA-256; neither the encrypted dump, its manifest, nor the
standalone runner record is an Actions artifact. The separate Ed25519-signed
operator record covers only the remaining console/operational observations and
must not claim `isolated-database-restore`.
