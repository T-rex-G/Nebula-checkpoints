# Database backup, migration, and isolated restore

## Trigger

Use this runbook before migration, for the weekly backup rehearsal, or when database recovery evidence is required.

## Containment

Freeze new invitations and mutations. Use a trusted workstation with `pg_dump` and `pg_restore`; never create plaintext backup material on Render. The restore target must be an isolated Neon branch, never the cohort database.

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
second backup between verification, migration, restore, and evidence capture.

## Verification

Verify the fresh backup before migration and apply/verify migrations through the operator CLI. In the Neon console, confirm the cohort and restore project/branch IDs and that the restore branch is isolated. Both database URLs must explicitly use `sslmode=verify-full`. On the trusted workstation only, set a transient `NEON_API_KEY`; the CLI uses Neon’s [official connection-URI endpoint](https://api-docs.neon.tech/reference/getconnectionuri) to bind both declared branches to the configured URLs and opens the target to verify its database and role.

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
node scripts/alpha-db.js migrate --backup-manifest "$NV_BACKUP_MANIFEST"
unset NV_RESTORE_TARGET_FINGERPRINT
node scripts/alpha-db.js restore-target
```

After the sanitized preview has been reviewed and its exact fingerprint has
been set out of band, expose a separately approved application deployment whose
database connection is the isolated restore branch. Record its immutable deploy
ID and origin as `NV_RESTORE_APP_DEPLOY_ID` and `NV_RESTORE_APP_BASE_URL`; never
run the smoke check against the cohort application. Then continue in the same
trusted shell:

```bash
set -euo pipefail
: "${NV_RESTORE_TARGET_FINGERPRINT:?set only the exact reviewed fingerprint from restore-target}"
: "${NV_RESTORE_APP_DEPLOY_ID:?set the approved restore-backed application deploy ID}"
: "${NV_RESTORE_APP_BASE_URL:?set the approved restore-backed application origin}"
export NV_ALPHA_BASE_URL="$NV_RESTORE_APP_BASE_URL"
readonly NV_ALPHA_BASE_URL NV_RESTORE_APP_DEPLOY_ID
node scripts/alpha-db.js restore --backup "$NV_BACKUP_FILE" --manifest "$NV_BACKUP_MANIFEST"
node scripts/alpha-smoke.js
unset NEON_API_KEY
```

Where the service runs as a role that owns nothing, a restore leaves that
role the privileges of a new table on every table, because a backup carries
none. Run the role's statements and its check again on the restored database
([the role the service runs as](../DEPLOY_RENDER_NEON.md#the-role-the-service-runs-as)).
A native plane's reader and writer need theirs again too:
`node scripts/db-role-grants.js native <reader> <writer>` writes them for this
release's schema. A database restored for an earlier release takes that
release's own.

What a backup and a restore hold to:

- A backup waits for a migration under way, and no migration starts while it
  dumps, so it is of the one schema version its manifest names. If the
  connection that holds the lock is lost, the backup fails: take it again.
- A restore brings back the version the backup is of, checks the restored
  record of migrations against it, checksum by checksum, and prints it as
  `migration`. It does not migrate. A backup taken before an upgrade is
  therefore served by the release before it, or migrated again.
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
