# A migration that waits for a decision

`retire_earlier_product.sql` would drop the 57 tables of the earlier product. **Nothing applies it.** The migration
runner reads `db/migrations/` alone, the image holds no other folder, and `test/retired-tables.test.js` keeps it so.
It is held to today's schema by `test/retirement-candidate-postgres.test.js`, so that it does not go stale.

It waits because it destroys rows, and only the owner of a database decides that. Since migration 062 no role that runs
has a right on these tables, so waiting costs space and care, and breaks nothing.

What was tried: local databases of made-up rows, on PostgreSQL 16 and 17. What any real database holds in these tables
is not known here.

## What the owner decides

| Group | Tables | What is in them | What is lost for good | First, outside of the database | Proposal |
|---|---|---|---|---|---|
| Provider sessions | `nv_sessions`, `nv_alpha_sessions`, `nv_alpha_provider_session_ownership` | Sealed tokens of people at GitHub; who was signed in | Nothing that anybody can use | Revoke at GitHub the tokens and the OAuth App's grants, or know that they have lapsed | Delete the rows of the first two now, before the decision about the rest: `DELETE FROM nv_sessions;` and `DELETE FROM nv_alpha_sessions;`. The third holds hashes alone, refuses every DELETE, and goes with the drop. Never export |
| Hooks | `nv_webhooks`, `nv_alpha_provider_webhook_ownership` | Which hooks were made in whose repository, and their sealed secrets | The only list of hooks that may still send | Remove each hook at GitHub, by the list in the export | Drop once the hooks are gone |
| Testers' data | `nv_alpha_invites`, `nv_alpha_testers`, `nv_alpha_feedback`, `nv_alpha_provider_bindings`, `nv_alpha_redemption_locks` | Names given to invited testers, their repositories, reports and hashed addresses | The data itself, which is the point | Look up what the testers were told. The schema was made for a purge 30 days after the test closed | Drop, and do not export: the export counts them only |
| Proof of deletion | `nv_alpha_purge_reports`, `nv_alpha_retained_integrity`, `nv_alpha_cleanup_manifest`, `nv_alpha_cleanup_tasks`, `nv_alpha_deletion_requests` | That a tester's data was removed, with hashes in the place of names | The proof, but for its export | Nothing | Export, then drop. Keep the export as long as somebody may ask |
| Signed evidence | `nv_evidence_chain`, `nv_recovery_snapshots` | A chain of what was done to repositories, and signed lists of their branches and files | Everything but the export | Find the secrets that they were signed under (runbook 06, item 7) | Export with the secrets given, read the verdict, then drop |
| Governance | `nv_governance_*`, 20 tables | Policies, reviews, approvals, every decision, two signed chains, signed exports | Everything but the export | As above | The same |
| Security results | `nv_exposure_*` (6), `nv_code_audit*` (7) | What the earlier scans found, by repository, and what people decided about it | Everything but the export. The present product shows none of it | Nothing | Export, then drop |
| Events and settings | `nv_intelligence_events`, `nv_security_state`, `nv_github_app_installations`, `nv_github_app_audit` | What a hook reported, which branches were protected, where the earlier App was installed | Everything but the export | Uninstall the earlier App where it still stands | Export, then drop |
| Used once | Counted among the above: `nv_governance_idempotency`, `nv_governance_notification_preferences`, `nv_governance_webhook_deliveries`. And `nv_alpha_deletion_blocks`, `nv_alpha_audit_purge_authorizations`, `nv_alpha_cohort_retention` | Keys of requests, what somebody had read, dates | Nothing of use | Nothing | Drop |

Two answers are wanted from the owner, and nobody else can give them:

1. **How long is an export kept?** We propose twelve months from the day of the drop for everything exported, and then
   its deletion with the key it was sealed under. A promise made to testers or a duty to keep records goes before that.
2. **May the encrypted backups from before the drop live on?** They hold everything, the sealed tokens and the testers'
   data too. Under the schedule of [DEPLOY_VPS](../../docs/operations/DEPLOY_VPS.md) §5 the last of them goes after
   twelve months.

## The export

On the operator's machine, with the owner's credential, as for a backup:

```bash
set -euo pipefail
node scripts/alpha-db.js retired --output-dir <dir>
node scripts/alpha-db.js retired-verify --manifest <dir>/nv-retired-<stamp>/manifest.json
```

- It reads all 57 tables in one transaction that can write nothing. It works on a database at 042 or later, and what it
  counts there is still right after the upgrade: no migration since changes one of these tables.
- Each table that is evidence, a result or a setting becomes one file, a row of JSON to a line, sealed under
  `NV_BACKUP_KEY_BASE64`. The columns `nv_webhooks.secret_enc` and `nv_governance_webhooks.secret_salt` are left out.
- Of what holds tokens or a person's data only the number of rows and their digest are said. `nv_governance_*` rows and
  the results name people by their login at GitHub: the export is to be kept as a backup is.
- `manifest.json` has each table's count and digest, and what the signatures say. `acknowledgement.json` has what the
  candidate wants to be told. Neither holds a row.
- `retired-verify` needs no database. With `--output-dir` it leaves the rows in the clear, for whoever has to read them.

**What was signed.** The chains are signed under secrets that no database holds. Give them in `NV_RETIRED_KEYS_JSON`,
one JSON object under the names that the settings had: `SESSION_SECRET`, `NV_GOVERNANCE_AUDIT_SECRET`,
`NV_SNAPSHOT_SIGNING_SECRET`, `NV_SNAPSHOT_SIGNING_KEY_ID`, `NV_SNAPSHOT_RETIRED_KEYS_JSON`,
`NV_SNAPSHOT_LEGACY_KEYS_JSON`, `NV_EVIDENCE_RETIRED_SESSION_SECRETS_JSON`. The verdict says for each kind how many
records there are, how many verify, and at which number a chain breaks. Without a key it says that it did not look.
- A record signed under a secret that is missing reads as one that was changed. Before you believe a break, look for
  the secret.
- A chain whose last records are gone still verifies. The count and the digest are what show that.

The verifier is `scripts/retired-tables.js`. It is held to fifteen records that the last release of the earlier product
(`7635a76f`) signed itself. It has never seen a real history. Where one matters, let that release verify it as well,
on a restored copy, before the tables go.

## If the answer is yes

In this order. From the first step to the last nothing is lost but the sessions.

1. Revoke the tokens, and delete the sessions if that is decided: `DELETE FROM nv_sessions;` and
   `DELETE FROM nv_alpha_sessions;`, as the owner. Later than this it would change what the export has counted.
2. Stop everything that writes, take a backup and verify it. It is the only way back.
3. Export, verify the export on another machine, and put it where backups go.
4. Remove the hooks at GitHub. Their list is `nv_webhooks.jsonl` in that export (`retired-verify --output-dir`).
5. Read `acknowledgement.json` beside the manifest. Whoever decides adds two fields to it:
   `"confirm": "DROP THE EARLIER PRODUCT"` and `"hooksRemoved": "yes"`.
6. Apply the migration of the release that has taken this file, with that text as `nv.retirement`. It locks the tables,
   counts and digests them again, and drops nothing at all where one row is another. It writes one line into
   `nv_identity_events` for each table that had rows: which, how many, their digest and the export's.

It refuses, whatever is acknowledged, while a scan of the earlier product is queued or running, or a cleanup of a
tester's is not verified. Nothing runs these any more: somebody has to look at each row and end it as the owner.

## What the release that takes it has to change

The file moves to `db/migrations/` under the next number. With it, in one release:

- **The runner** (`apps/api/src/platform/persistence/migrations.ts`) hands `nv.retirement` to the transaction, and
  `scripts/alpha-db.js migrate` takes the acknowledgement. `migrate` asks the guard's question **before** it applies
  anything. A refusal halfway leaves a database that neither the old release nor the new one starts on.
- **The receipts' actor**, `migration:retire_earlier_product`, takes the number.
- **The plane**: `SCHEMA` and both digests in `native/crates/nv-authority-pg/src/schema.rs`.
- **A restore** over a database that is behind the backup has to be refused, as one ahead is
  (`assertTargetNotAhead`): it would leave these tables standing under a record that says they are gone.
- **Runbooks 06 and 07** end sessions in `nv_sessions` and `nv_alpha_sessions`. That is right for a backup from before,
  and fails on one from after.
- **The check on `nv_single_use_guards.guard_kind`** still allows three kinds that only the earlier product used. This
  file leaves it.
- **Tests** that ask these tables something at the newest schema: `identity-directory-postgres`,
  `migrations-baseline-postgres`, `migrations-postgres`, `runtime-role-postgres`, `earlier-tables-postgres`,
  `role-grants` and the recovery rehearsal. `grep -rlE 'nv_(sessions|alpha_|governance_|evidence_chain)' test` finds them.
- **`retired`** goes from `scripts/alpha-db.js` with the tables. `retired-verify` stays for as long as an export is kept.
- **`CLAUDE.md`** says that no data is destroyed on the way. A decision record has to say why this once it is.
