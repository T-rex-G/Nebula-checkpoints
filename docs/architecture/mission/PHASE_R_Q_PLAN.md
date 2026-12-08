# Phases R and Q: the plan for the owner's authorization

**Status:** proposed on 5 December 2026. Revised on 6 December with the
owner's decisions of that day, the hosted configuration as it was read, and
the migration behaviour as it was measured. Revised on 7 December after the
design system (M7) and the database's Step 0 (M9), with the hosting Blueprint
as it was read that day. Nothing below runs without the owner's word.

Phase R is the dress rehearsal on isolated staging. Phase Q is the freeze and
the final qualification. Phase H is the owner's decision. G0, the roadmap's
"Modernization accepted", follows from H.

The candidate is the head of PR #82 that carries this plan. The commit cannot
name itself, so Q records its identities. The [report](REPORT.md) gives the
state of the work, and the [ledger](LEDGER.md) gives the evidence for each
step.

## Where the foundation stands

| | State |
|---|---|
| Architecture mission, Phases A to G | Complete on PR #82; every head qualified by CI and Alpha.17's automated jobs |
| Uranus 3.0 (PR #84) | Merged with both histories kept, improved (ADR-097) and qualified: [integration record](../../qualification/URANUS_3_0_INTEGRATION.md). PR #84 and its branch are untouched. |
| The product's name | NebulaVisory (ADR-098). Identifiers that receivers, signatures, repositories or browsers already hold keep the earlier name. |
| The design system | One system in black and white, with a light and a dark appearance and the device's own as the default (ADR-099, M7) |
| The database | Step 0 of [DATA_ARCHITECTURE.md](DATA_ARCHITECTURE.md) is built, with no schema change (M9). The statements that set the runtime role are written out and have been run on no hosted database. |
| Owner decisions recorded | ADR-087's React chrome deferred, not fulfilled; ADR-093's DOM deviations reviewed |
| Owner decisions of 6 December | Production's auto-deploy is off. A ruleset protects `main`. The repository stays public for now. Renaming the repository or a branch, and an independent repository backup, are deferred. PR #84 and its history are kept. The product version stays as it is until the Beta transition is decided. |
| Not yet done | Hosted (live) qualification, the manual assistive-technology check, Phase H |

## 1. Candidate identity and reproducible artifacts

Q records each identity for one exact candidate. Phase R's evidence must name
the same values.

| Identity | Computed by | Checked by |
|---|---|---|
| Source commit and tree | Git | Alpha.17's `authorize-live` binding |
| Release archive, `NebulaVisory-v5.3.0-alpha.17.0.zip`, and its SHA-256 | `scripts/package-release.js`, built twice and compared byte for byte | `npm run test:release`; Alpha.17's `automated` job, which extracts the archive into a fresh root and qualifies it again |
| Release tree fingerprint, `releaseTreeSha256` | `computeReleaseFingerprint` over the release tree | `/api/version` on the deployed process, against the hash the hosted harness computes itself |
| Served page, `servedAssetsSha256` | `servedAssetsDigest` over `dist/web` | `/api/version` and the hosted gate (F2) |
| Compiled server, `serverBuildSha256`, where compiled | The server build | `/api/version` and the hosted gate (F2) |
| Uranus engine and ruleset | `ENGINE` in `audit-catalog.ts`: version 3.0.0 and `RULESET_DIGEST` (`scripts/uranus-ruleset.js`) | `test/uranus-ruleset.test.js`; every kept audit records the digest it ran under |
| Runtime | Node 22.23.5 (`.nvmrc`, `engines`) and the lockfile | `test/package-contract.test.js`; Render reads `.nvmrc` at build |
| Product version | 5.3.0-alpha.17.0 | `test/release-contract.test.js` |
| CI verdicts | Push CI, pull-request CI, Alpha.17 run identifiers | GitHub check runs on the candidate commit |

A change to the tree after Q's freeze makes another candidate. No identity is
carried over to a successor. This is the supersession rule of
[QUALIFICATION_BASELINE.md](../../release/QUALIFICATION_BASELINE.md).

## 2. Infrastructure prerequisites and deployment configuration (Phase R)

Phase R runs on staging only. The production service and the production
database are not touched.

### What exists, as read on 6 December 2026

Read only: the hosting and database control planes, production's public
probes, and one `SELECT` of each staging database's migration record. No
identifier of a service, project or branch is written here; the workflow
reads them from repository variables.

| | State on 6 December | Needed for Phase R |
|---|---|---|
| Staging service | Suspended since 28 October. Deploys by hand, from this branch. Its live deploy is `4cb63c5`. It builds with `npm ci --omit=dev` and has no health check path. | Resume it. Set the build command to the Blueprint's, `npm ci --include=dev && npm run build && npm prune --omit=dev`, and the health check path to `/healthz`. Deploy the candidate commit. |
| Staging restore service | The same. | The same; its database is the restore branch. |
| Staging databases | PostgreSQL 17.12. The cohort branch and the restore branch are both at migration 032. Both are archived and their computes idle since October; they wake on a connection. Pooling is off on both endpoints. Six hours of history are kept. | Migration 033 on the cohort branch, by the operator, after a backup (section 3). |
| Staging configuration | `4cb63c5` refuses to start with `NV_QUALIFICATION_CAPABILITIES` set, and it ran there, so the variable is already gone. This release requires no variable that `4cb63c5` did not. | Nothing new. The values themselves were not read. |
| Production service | Suspended on 7 December, on the owner's word, until this release is deployed: it answers nothing. Auto-deploy is off. Its last deploy is `5326d2b` from `main`, under the hosted profile, so in verify mode, against a database at 032. It builds with `npm ci --omit=dev`. | Nothing in Phase R. Before it is resumed: the migrations, the build command and the maintenance switch, in the order of [DEPLOY_RENDER_NEON.md](../../operations/DEPLOY_RENDER_NEON.md). |
| Hosting Blueprint | One Blueprint manages the production service and nothing else. Automatic syncing was turned off on 7 December. The branch it follows no longer exists in the repository. It last synced on 1 September. | Nothing in Phase R (section 6). |
| `main` | A ruleset requires a pull request, resolved conversations, an up-to-date branch and 29 named checks, and forbids deletion and force-push. | Nothing. The two aggregate gates can replace the 29 names when the owner moves the rule ([RELEASE_SECURITY_GATES.md](../../release/RELEASE_SECURITY_GATES.md)). |

### What the owner does, in order

1. **Authorize Phase R**, for staging only.
2. **The two staging services.** Resume them and set the build command and
   the health check path above. Deploys stay manual: the drills refuse a
   service that deploys on its own.
3. **Check the credentials.** They last ran on 18 October, and a token may
   have expired since. The workflow reads:
   - secrets: `ALPHA17_GITHUB_MUTATION_CREDENTIAL`,
     `ALPHA17_GITHUB_READ_ONLY_CREDENTIAL`,
     `ALPHA17_GITHUB_NOTIFICATIONS_CREDENTIAL`,
     `ALPHA17_GITHUB_REPOSITORY_ADMIN_CREDENTIAL`, `ALPHA17_RENDER_API_KEY`,
     `ALPHA17_NEON_API_KEY`, `ALPHA17_DATABASE_URL` and
     `ALPHA17_RESTORE_DATABASE_URL`;
   - repository variables: `ALPHA17_GITHUB_REPOSITORY`,
     `ALPHA17_HOSTED_BASE_URL`, `ALPHA17_RENDER_SERVICE_ID`,
     `ALPHA17_NEON_PROJECT_ID`, `ALPHA17_COHORT_NEON_BRANCH_ID`,
     `ALPHA17_RESTORE_APP_BASE_URL`, `ALPHA17_RESTORE_APP_DEPLOY_ID`,
     `ALPHA17_RESTORE_NEON_PROJECT_ID`, `ALPHA17_RESTORE_NEON_BRANCH_ID` and
     `ALPHA17_RESTORE_TARGET_FINGERPRINT`.

   They are set in GitHub, never pasted into a conversation.
4. **Back up, then migrate the staging cohort database** (section 3). The
   runtime role's settings can be rehearsed in the same sitting: the
   statements `scripts/db-role-settings.js` writes out, run on the staging
   role and read back
   ([DEPLOY_RENDER_NEON.md](../../operations/DEPLOY_RENDER_NEON.md)).
5. **Deploy the candidate** to both staging services, and record the restore
   service's new deploy id in `ALPHA17_RESTORE_APP_DEPLOY_ID`. Every
   candidate is a new deploy.
6. **Dispatch** `run_github`, then `run_drills`.
7. **Sign the drill report.** The owner holds the Ed25519 operator key on
   their own device (`scripts/alpha17-operator-record.js`); it never enters
   the repository, an environment or a job. The signed record goes into
   `ALPHA17_OPERATOR_KEY_ID`, `ALPHA17_OPERATOR_PUBLIC_KEY_BASE64` and
   `ALPHA17_OPERATIONAL_RECORD_BASE64`, and is accepted for 72 hours.
8. **Dispatch** `run_hosted`, which makes its own encrypted backup and
   restores it into the restore branch.
9. **The manual assistive-technology check.**

The GitHub fixtures, the sandbox repository and the GitHub App for live
events are as [ALPHA17_LIVE_DISPATCH.md](../../operations/ALPHA17_LIVE_DISPATCH.md)
describes them.

## 3. Migration safety and historical compatibility

### What a hosted deployment does with migrations

The Blueprint runs the server under the hosted profile, and that profile
refuses to start in production unless `NV_DATABASE_MIGRATION_MODE` is
`verify`. In verify mode the server compares the database's migrations with
its own and never applies one. Measured against scratch databases, and held
by `test/migrations-postgres.test.js`:

| Release and database | What happens |
|---|---|
| The release is one migration ahead of the database | The process stays up and `/healthz` answers 200. `/readyz` answers 503 with `migration-mismatch`. The database is not changed. |
| The operator then applies the migration | The running server looks again at its first readiness check or request fifteen seconds after the mismatch, and `/readyz` answers 200 with no restart. Before M9 the mismatch stood until the process restarted, and production's release, `5326d2b`, still behaves so. |
| The release is one migration behind the database | The same refusal, for a migration it does not know. Production's release, `5326d2b`, has the same rule: its verifier, run with its own 32 migrations against a database at 033, refuses it. |
| A server without the hosted profile (a local checkout, or a hand-built service) | It applies pending migrations itself on its first use of the database. |

Production reports the hosted profile and production's headers, so it
verifies and does not apply.

**Correction.** This plan said on 5 December that a merge into `main` would
run migration 033 on production. It would not. A deploy of this release
against a database at 032 would stay up and not be ready until the operator
had applied 033. Since M9 it then becomes ready by itself.

### The order, wherever a migration is pending

1. **Take the way back first**: an encrypted backup
   (`scripts/alpha-db.js backup`, then `verify`), and a database branch at
   that moment.
2. **Apply the migration** with the operator's tool
   (`scripts/alpha-db.js migrate --backup-manifest ...`), on the direct host:
   the migrator takes a session lock, which a pooled connection does not
   keep.
3. **Deploy the release at once**, if it is not deployed already; one
   deployed before its migration becomes ready by itself.
   The release still running is now behind its database. It goes on
   answering until it next opens a connection, which it does after any idle
   disconnection, and then it reports the mismatch.
4. **Read `/readyz`**: 200, `connected`, the new migration's name.

This is the order used for migrations 031 and 032 on 18 October.

### This release

- **Migrations.** 001 to 035 run forward only. 032 and 033 each add one
  nullable column to `nv_code_audits`. 034 adds the identity directory
  (ADR-100): five tables with their rules, every identity key in use
  registered as a held scope, and the standard sessions ended. 035 keeps
  decisions, the record of migrations and the evidence chain to the role
  that owns the tables (ADR-101). 033 to 035 were applied to the staging
  cohort database on 8 December; the staging restore database and
  production are at 032.
- **The rename.** It changes no persistent identifier, so it needs no data
  migration (ADR-098):
  - cookies, storage keys and service-worker caches keep their `nv_` and
    `nv-` names;
  - the offline queue keeps its database;
  - the key derivation keeps its labels, so sessions and stored tokens
    survive the deploy.
- **Compatibility checks in Phase R**, against what staging holds from
  `4cb63c5`:
  - a session opened before the deploy stays valid after it, on staging,
    which runs invitations. A standard session does not: 034 ends it, and
    its account signs in again;
  - a snapshot taken before the deploy still previews and restores;
  - the evidence and governance chains still verify from their genesis
    values;
  - kept audits still read, and those recorded under an earlier ruleset
    digest are held out of the merge gate as designed (ADR-097).

## 4. Security invariants and operational readiness

The hosted gate and the drills prove these on the deployed candidate:

- **Access.**
  - The invitation gate and its allowlist hold.
  - A revoked session is answered `401`.
  - After a provider disconnect, a copied session cookie is refused with
    `401` or `403`, never a `500`.
- **Writes.**
  - Same-origin and CSRF checks hold on every write.
  - Step-up guards every protected action.
  - The mutation gateway lets through one bounded mutation at a time, on the
    sandbox repository only.
- **Leaks.**
  - No credential, invitation, cookie or database address appears in a
    report, a log or the evidence.
- **The page.**
  - It is served under `script-src 'self'`, and the deployed digests are the
    candidate's.
- **Operations.**
  - A restart, a scale-to-zero wake, a database interruption, a provider
    rate limit and a rollback each recover.
  - The tester purge leaves no active tester.
  - Runbooks 01 to 10 and the operator checklist are the response for each.

These hold by tests rather than by hosted observation:

- the analysis worker's empty environment and its closure (ADR-097);
- tenant isolation of the code-audit history.

## 5. Backup, restore, rollback and forward repair

- **Backup and restore.**
  - An encrypted backup is taken before the migration, and a database branch
    at the same moment. Only six hours of history are kept, so the branch is
    the copy that lasts.
  - One restore is made into the isolated restore branch. The workflow
    runner executes and attests it, and rechecks the destructive target
    through a live database session.
  - No dump is kept in the source, in Actions artifacts or on the service's
    disk.
- **Rollback of the application alone.** It is possible only between
  releases that carry the same migrations. The hosted rollback drill does
  exactly that: it deploys the candidate's parent commit and then the
  candidate again.
- **No rollback across a migration.** Once 033 is applied, a release without
  it is refused by its own verifier (section 3). The ways back are:
  - a repair forward, in a new release;
  - or the database as it was before the migration, from the branch or the
    backup, which loses what was written since. Runbooks 06 and 07 govern
    that decision. Across 034 that database is the one an earlier release
    keyed by login, so it is served only with `NV_MAINTENANCE_MODE=1`, which
    that release honours too.
- **A failed migration** is repaired by a new migration. An applied
  migration is never edited.
- **For production, later.** Restore and rollback are proven for staging
  only. Production needs its own backup and branch immediately before its
  migration.

## 6. Exceptions, risks and limitations

| Item | Treatment |
|---|---|
| ADR-087: React does not own the chrome | Deferred by the owner to the enterprise interface redesign; recorded as deferred, not fulfilled |
| ADR-093: DOM deviations | Reviewed by the owner; each is held by a spec |
| Production builds with `npm ci --omit=dev` | **Before any deploy of this release.** That build makes no page, and the server refuses to start without one. Auto-deploy is off since 6 December, so a merge no longer deploys; the build command is changed before the owner deploys. |
| Production's database is at 032 | Migrations 033 to 035 are the operator's act, immediately before the deploy and behind the maintenance switch, in the order of [DEPLOY_RENDER_NEON.md](../../operations/DEPLOY_RENDER_NEON.md). Nothing applies them on its own. |
| History kept before migration 034 is held | An account that claims it is read-only until the operator releases or retires the held scope. The decision, and the removal of what is retired, are the operator's, on the owner's word. |
| The service's role owns its tables | It could drop a trigger the directory's rules stand on, and make an operator's decisions. ADR-101 gives the service a role that owns nothing, with the difference held by the schema (migration 035) and checked by `scripts/db-role-grants.js`. Staging adopts it in Phase R. Production's adoption is part of the cutover decision. |
| The Blueprint follows a branch that no longer exists | Two effects. The Blueprint file on `main` is not what the Blueprint applies, so merging this release changes no build command. And a branch pushed under the old name would have its Blueprint file applied to the production service without passing `main`'s ruleset. Automatic syncing was turned off on 7 December, on the owner's word; the branch was left as it is. The build command is set on the service by hand. The Blueprint is pointed at `main` only once its file says what production is meant to run: a sync writes every value the file gives over what was set on the service by hand, so its plan is read before it is approved. The maintenance switch is marked `sync: false`, and no sync opens or ends a window. |
| The staging services are not in any Blueprint | Their build command and health check path are set by hand (section 2). |
| The runtime role's settings are set on no hosted database | The service asks for its limits as it connects and logs what a session lacks. Setting them is four statements on a live role: the operator's act, on the owner's word, rehearsed on staging first. |
| Each instance holds up to five database connections, where it held three | Two pools since M9: three for requests and two for background work. One instance of each hosted service runs. |
| No rollback across a migration | A release is refused by a database one migration ahead of it (section 3). The way back is a repair forward, or the database from before the migration. |
| The ruleset names 29 checks one by one | A thirteenth browser slice would be required by nothing. The aggregate gates close that; moving the rule to them is the owner's. |
| The repository is public; the project is proprietary, with no licence by decision | The owner keeps it public for now. The source is visible though not licensed. Infrastructure identifiers and the roadmap stay out of the repository. |
| Alpha.17's activation envelope is run-minted | It binds what ran, not who approved it. The nonce ledger lives in a CI cache, and losing the cache reopens replay of an unexpired approval. Separation of duties rests on the owner's review. |
| Identifiers that keep the earlier name | Each has a stated reason (ADR-098). Moving the Render service, the webhook headers, the policy path or the SARIF identity is the owner's to schedule. |
| Product version 5.3.0-alpha.17.0 | Kept, by the owner's decision of 6 December, until the Beta transition is decided. The roadmap names "Beta 0.0.1", and the October plan names `0.0.1-beta.1` for a qualified beta. |
| Free-tier hosting | Cold starts and scale-to-zero waits are measured by the drills; they are not service objectives |
| Uranus measurements | They come from a shared container and compare versions; they are not production latency |
| `test/package-release.test.js` fails in a checkout under the system temporary directory | The check that the output lies outside the source root cannot separate the two there. It passes in a normal checkout and in CI. |

## 7. Acceptance criteria

### Phase R: the dress rehearsal

R passes when all of the following hold for one candidate:

1. Migrations 033 to 035 are applied to the staging cohort branch by the
   operator, after the encrypted backup and the database branch.
2. The candidate is then deployed to the staging service. `/api/version`
   reports its tree, page and server digests, and `/readyz` reports 035.
3. Alpha.17 with `run_github` passes on the candidate.
4. Alpha.17 with `run_drills` reports `"ok": true` with its cleanup readback,
   and the owner signs the report.
5. Alpha.17 with `run_hosted` passes:
   - the isolated restore;
   - live-event delivery;
   - five testers;
   - one bounded mutation;
   - cleanup.
6. The compatibility checks of section 3 pass.
7. The transition from 032 through 033 and 034 to 035 is rehearsed whole, on
   staging's own data. No copy of production is served by a staging service.
   - The backup verifies, and restores into the isolated restore database.
   - A migration interrupted part-way leaves the database as it was, and
     applies when run again.
   - The count of every kept table is the same before and after. The keys in
     use are held, and the standard sessions are ended.
   - A standard session from before is refused, and its account signs in
     again.
   - An account that claims held history is read-only until an operator
     decides, and the decision lifts it.
   - Both access modes are qualified: the staging service runs invitations,
     and the restore service runs the same steps with invitations off. A
     session of one mode is refused in the other.
8. The manual assistive-technology check is recorded on
   [the template](../../qualification/accessibility/PUBLIC_ALPHA_MANUAL_AUDIT.md).

A failure stops R. The fix makes a new candidate, which repeats the affected
steps.

### Phase Q: freeze and final qualification

1. Freeze the head. No change after the freeze.
2. If anything changed since R, CI and Alpha.17 run again on the frozen head,
   and R's hosted evidence is rebound or repeated. The operator record is
   accepted for 72 hours.
3. One record holds:
   - every identity of section 1;
   - the run identifiers;
   - the digests of the operator record and the restore evidence;
   - the exceptions of section 6;
   - the environment;
   - the migration and rollback evidence.

### Phase H: the owner's decision

H is GO or NO-GO on the frozen candidate. It covers:

- merging PR #82 into `main`;
- deploying it to production: the maintenance switch and the build command
  first (section 6), then the backup, the migrations and the deploy, and the
  switch lifted last;
- what becomes of the history held from before migration 034: released to
  its accounts, or retired and removed;
- setting the runtime role's settings on the production database, and
  whether the service moves to the runtime role at the cutover;
- what happens to PR #84, whose work PR #82 now carries;
- the version identity.

### G0: modernization accepted

G0 follows from H, against the roadmap's criteria:

- **The oracles.** React/TypeScript and the existing route, identity, DOM,
  build and browser oracles pass on the frozen baseline, with the
  architecture inventory current.
- **The deviation.** The Gate E deviation is accepted explicitly. It already
  is: deferred, not fulfilled.
- **The record.** The baseline is frozen, with its artifact, commit and
  ruleset identities, known exceptions, environment, migration and rollback
  evidence, and required CI verdicts.
- **INF-01 for the current topology.** It covers the exact release, the host
  (Render), the runtime (Node 22.23.5), the database (Neon PostgreSQL),
  privileges and ports, and the bill. The roadmap also asks for a reviewed
  threat model, an authorized budget, an approved deployment tool and a
  portability decision. Those four are the owner's.
- **After G0.** The section 8.0 review follows, and it is read only. G1
  begins only with the owner's approval of a G1 slice.

## Reconciliation with Enterprise Roadmap v1.0

| Roadmap | This branch | Treatment |
|---|---|---|
| Section 0.2 and section 8.0 pin PR #82 at `d69c885`, with hosted checks pending | The branch has moved on through Phase G, M1 and M2. Each head passed CI and Alpha.17's automated jobs. No live run has been made. | Live qualification is Phase R |
| Section 0.2: PR #84 is separate, and combined qualification is pending | Integrated and qualified; the ruleset digest recomputed; PR #84 preserved | Done; PR #84's disposition is for Phase H |
| Section 0.1: keep "Beta 0.0.1" | The release identity is 5.3.0-alpha.17.0 | Discrepancy, decided on 6 December: the version stays until the owner decides the Beta transition. |
| Section 8.0: 196 typed modules and 18 React component files | 197 typed modules, and 18 React component files plus the entry, all under `apps/web/src`, with no JavaScript | Counted at the head; no action |
| Sections 1.3 and 5.8A: restrained monochrome, near-black `#171717`, no unapproved gradients | One design system in black and white, with two appearances; no violet and no second preset; the canvas is `#0A0A0A` and the artwork and motion are kept (ADR-099) | Done as M7. A flat `#171717` was tried and withdrawn by the owner on review; the direction that landed is the one the owner approved on 6 December. A candidate frozen before M7 carries the earlier look. |
| Section 1.4: shared product metadata, with `apps/web/src/app/product.ts` as the seam | The name lives in `packages/contracts/src/product.ts`, re-exported by the page and the release identity | Done (ADR-098) |
| Section 1.4: persistent state; qualify cache purge, session transition, restore and rollback | No persistent identifier changed. The existing tests hold the purge and the sessions. | Hosted restore and rollback in Phase R |
| Section 1.4: external accounts (repository, GitHub App, OAuth, webhooks, DNS) | Unchanged | The owner's, as listed in the report |
| Section 6A.9.1A: shared package and release contracts, and the DOMPurify pin | DOMPurify 3.5.1 is bundled and pinned by `test/package-contract.test.js`; vendoring stays retired | Done |
| Section 6A.3: workers receive no identity or credential state | The worker starts with an empty environment and loads no route, session, store or provider client | Done (ADR-097) |
| Section 9.1: retirements (offline queue, private caching, repository create and delete, OAuth scopes) | Not started | After G0. The offline queue's database kept its name partly because the queue is to be retired. |
| Section 8B.6, INF-01, a G0 gate | Not yet evidenced | Produced in Q; four parts are owner decisions |
| HAND02's runs, "refresh before acceptance" | Superseded by later heads' runs | Q records the frozen head's runs |
| Sections 0.3 and 10.1: no automatic merge; keep sensitive context out of public repositories | PR #82 is a draft, PR #84 is untouched, and the roadmap is not in the repository | Held |
