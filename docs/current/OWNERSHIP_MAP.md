# Current ownership map

What each part of the repository is for, what it may depend on, which data it
writes, and the test that holds each rule. It describes development main with
NX-8 (27 December 2026). It is not the historical inventory: `scripts/architecture-inventory.js`
keeps reproducing the classification of `3bf017a8`, and is left as it is.
`test/current-ownership-map.test.js` checks that every path named here exists,
and that every tracked top-level area, server module and native crate is named.

## Areas

| Area | Paths | Role | May depend on | Held by |
|---|---|---|---|---|
| Server | `apps/api/` | Accounts, sessions and workspaces, the pages, the way to the native plane, and the engine with its scan worker; and the whole earlier profile | `packages/`, the platform below its modules | `test/module-boundaries.test.js`, `eslint.config.js` |
| Page | `apps/web/` | The browser application, the account page and the older workbench | `packages/` only, never the server | `test/module-boundaries.test.js`, `eslint.config.js` |
| Shared contracts | `packages/` | Contracts both sides read: capabilities, envelopes, workspace contract, CODEOWNERS | nothing in `apps/` | `eslint.config.js` (`nebulavisory/contracts-boundary`) |
| Native | `native/`, `Cargo.toml`, `Cargo.lock`, `deny.toml`, `rust-toolchain.toml` | The authority over connected assets, scans, findings and sites, with the provider's credentials (ADR-112 on); and a shadow of the workspace contract, held to the server's by differential proof (ADR-106, ADR-111) | as below | `ci/native-dependency-policy.js`, `test/native-ci-contract.test.js` |
| Database | `db/` | The numbered migrations, and the baseline that makes a new database up to 055 (ADR-126), applied by the server's runner | none | `test/migrations-postgres.test.js`, `test/migrations-baseline-postgres.test.js`, `test/continuity-contract.test.js` |
| Tooling | `scripts/`, `src/`, `ci/` | Build, release, qualification and CI tooling (CommonJS); three `src/` modules are server run time (below) | the server's modules through their index | `test/module-boundaries.test.js`, `test/package-contract.test.js` |
| Tests | `test/` | Unit, server, PostgreSQL, browser and integration programs | anything | `scripts/run-unit-tests.js`, `test/package-contract.test.js` |
| Records | `docs/`, `README.md`, `CHANGELOG.md`, `WORK_CONTINUITY.json`, `PUBLIC_ALPHA_PROVENANCE.json` | Current truth, decisions, history and qualification records | none | `test/documentation-architecture.test.js` |
| Working context | `CLAUDE.md`, `.claude/skills/` | Where work on the repository begins, and how a change is verified. Text only: no hook, script, setting or permission | the records it points to | `test/documentation-architecture.test.js`, `test/working-context.test.js` |
| Configuration | `config/`, `staging/`, `.github/`, `render.yaml`, `deploy/`, `.dockerignore` | Capability documents, hosted rules, CI and deployment description; the single-host development image | none | `test/repository-codeowners.test.js`, `test/public-alpha-workflow-contract.test.js` |

The root also holds the manifests and tool settings (`package.json`,
`package-lock.json`, `tsconfig.base.json`, `jsconfig.json`, `eslint.config.js`,
`playwright.config.js`, `playwright.integration.config.js`, `.nvmrc`, `.npmrc`,
`.gitignore`, `.env.example`).

## Server modules

| Module | Path | Owns |
|---|---|---|
| Identity and access | `apps/api/src/modules/identity-access/` | Principals, provider and account sessions, workspaces, alpha access |
| GitHub provider | `apps/api/src/modules/github-provider/` | The GitHub App and the provider's client |
| Workbench | `apps/api/src/modules/workbench/` | Repository reads and the retired writes |
| Corona | `apps/api/src/modules/corona/` | Safeguards, snapshots, recovery previews and the evidence chain |
| Pulsar | `apps/api/src/modules/pulsar/` | The GitHub webhook intake, the live streams and the activity feed |
| Kepler | `apps/api/src/modules/kepler/` | Governance policy, reviews, delivery and exports |
| Uranus | `apps/api/src/modules/uranus/` | Code audits and their analysis worker |
| Quasar | `apps/api/src/modules/quasar/` | Exposure scanning |
| Parallax | `apps/api/src/modules/parallax/` | Site checks and rendered audits |
| Posture | `apps/api/src/modules/posture/` | The repository security posture |

The platform (`apps/api/src/platform/`) imports only the platform and the shared
contracts. The webhook intake loads no provider client, session code,
repository write path, composition or HTTP layer
(`test/module-boundaries.test.js`).

## Root `src/` modules

Nine CommonJS modules sit at the root. Three of them are not tooling: the
server loads them at run time through its composition. They stay where they
are; a package of their own waits until build or ownership isolation needs it
(audit R10).

| Module | Role | Loaded by |
|---|---|---|
| `src/capability-registry.js` | Server run time: resolves the capability document for a session | `apps/api/src/composition/commonjs.ts`, `apps/api/src/composition/withdrawn-capabilities.ts` |
| `src/public-assets.js` | Server run time and build: strips source comments from what a visitor receives; the security.txt contact | `apps/api/src/composition/commonjs.ts`, `scripts/build-web.js`, `apps/web/vite.config.js` |
| `src/qualification-capabilities.js` | Server run time: what a staging deployment GitHub can reach may serve while it awaits proof | `apps/api/src/composition/commonjs.ts` |
| `src/config-registry.js` | Tooling: every environment variable the project reads, and what it means | `scripts/doctor.js` |
| `src/public-alpha-qualification.js` | Qualification: the public alpha's release decision | `scripts/qualify-candidate-archive.js`, `scripts/public-alpha-gate.js`, `ci/run-hosted-alpha17-validation.js` |
| `src/qualification-evidence.js` | Qualification: evidence definitions, historical ones kept readable | `scripts/qualify-candidate-archive.js`, `scripts/public-alpha-gate.js`, `scripts/sign-restore-witness.js`, `ci/provider-alpha17-common.js` |
| `src/staging-validation.js` | Gate: the staging release check | `scripts/staging-gate.js`, `scripts/verify.js` |
| `src/test-matrix.js` | Gate: the one test discovery the unit gate and the matrix share | `scripts/run-unit-tests.js`, `scripts/test-matrix.js`, `scripts/verify.js` |
| `src/work-continuity.js` | Records: the continuity record's schema | `scripts/generate-continuity-docs.js`, `scripts/resume-work.js` |

## Native crates

| Crate | Path | May reach |
|---|---|---|
| Contracts | `native/crates/nv-contracts/` | no driver, runtime, network or HTTP crate; no other workspace crate |
| CODEOWNERS | `native/crates/nv-codeowners/` | the same |
| Authority | `native/crates/nv-authority/` | the same: decisions over facts handed in |
| Manifest reader | `native/crates/nv-manifests/` | no driver, runtime, network or HTTP crate; no other workspace crate: what a manifest's text states, read as Uranus reads it |
| Authority store | `native/crates/nv-authority-pg/` | the authority and sqlx (PostgreSQL over tokio, no defaults); no HTTP crate. Holds the authority's reads and the asset store, the only writer of the tables of 038, 039, 042, 044, 048 and 051; it reads 055's suspensions, which an operator writes |
| GitHub adapter | `native/crates/nv-github/` | HTTP over rustls (ring) and tokio; no database driver, no server, no other workspace crate |
| GitHub simulator | `native/apps/nv-github-sim/` | the adapter's codec and an axum server; a loopback development tool, never deployed |
| Public site prober | `native/apps/nv-site-probe/` | the authority, and HTTP and TLS over rustls (ring) and tokio; no database driver and no provider; in no image (ADR-121) |
| Control plane | `native/apps/nv-control-plane/` | everything above but the simulator and the prober; nothing depends on it |

`ci/native-dependency-policy.js` holds these on what `cargo metadata` resolves,
in the native CI job; `test/native-dependency-policy.test.js` holds the policy.

## Data

One schema (`db/migrations/`), reached by the numbered files or, in a new
database, by the baseline and those after it (ADR-126), written by the server's
owner role through the server's runner. Two identity families exist, and the connected assets:

| Family | Migrations | Tables | Status |
|---|---|---|---|
| Personal workspaces | `db/migrations/016_personal_workspaces.sql` | `nv_principals`, `nv_login_identities`, `nv_workspaces`, `nv_workspace_bootstrap`, `nv_workspace_connections`, `nv_workspace_sessions` | Gone: `db/migrations/018_remove_retired_identity_tables.sql` drops them. The files that made them stay, as an applied migration is never removed |
| Identity directory and accounts | `db/migrations/034_identity_directory.sql`, `db/migrations/036_account_workspaces.sql`, `db/migrations/037_account_session_lineage.sql` | `nv_identity_principals`, `nv_external_identities`, `nv_identity_scopes`, `nv_identity_scope_claims`, `nv_identity_events`, `nv_account_workspaces`, `nv_account_workspace_members`, `nv_account_sessions` | Current: identity and access writes them; a workspace is `personal` and its member the `owner`, nothing else |
| Connected assets | `db/migrations/038_asset_connections.sql` | `nv_asset_issuers`, `nv_asset_connections`, `nv_asset_proofs`, `nv_asset_repositories`, `nv_asset_grants`, `nv_asset_connect_states`, `nv_asset_webhook_deliveries`, `nv_asset_audit` | Current (NX-4, ADR-112): the native asset store writes them under its own role; the server's runtime role holds nothing on them. So with scans and findings (039, 042), dependencies (044, 051), sites (048, 055), and a repository's approval to be scanned on its own with what was learned of its branch (`nv_asset_watches`, `nv_asset_events`: 056, ADR-123); and the operator's feed of advisories with what it says of each repository's packages (`nv_advisory_feed`, `nv_advisories`, `nv_advisory_packages`, `nv_asset_advisory_judgements`, `nv_asset_advisories`: 057, ADR-125), what that feed covers and the states of it that were taken (`nv_advisory_coverage`, `nv_advisory_feed_history`: 059), which workspace had what in the list that it was made for, what it was made from and what that lacks (`nv_advisory_lists`, `nv_advisory_list_names`, `nv_advisory_snapshots`, `nv_advisory_lacks`: 060), and what each workspace was told by it, which is all that an owner's page reads of an advisory (`nv_workspace_advisories`, `nv_workspace_advisory_texts`, `nv_assurance_doubts`: 060); and what was claimed of a repository, on what evidence, and whether it still stands (`nv_assurance_records`, `nv_assurance_components`, `nv_assurance_claims`, `nv_assurance_needs`, `nv_assurance_standings`, `nv_assurance_changes`, `nv_assurance_reviews`, `nv_assurance_revocations`, `nv_assurance_rules`: 058, ADR-127), with the builders that the operator's file trusts and when it was last read (`nv_provenance_signers`, `nv_provenance_trust`: 061), and who signed a record and whether that counts now (`nv_assurance_signatures`, `nv_assurance_signature_standings`: 061) |

The two identity families share no table and no key. A personal workspace of 016 is not
an account workspace of 036, and nothing maps one to the other.

## Roles

| Role | Holds | Defined by |
|---|---|---|
| Owner | the schema and every table; applies migrations; the only one an owner-only decision accepts (035) | the deployment |
| Server runtime | connect, schema usage, and read and change on every table but those a migration restricts; no owner-only function | `apps/api/src/platform/persistence/role-grants.ts`, checked by `scripts/db-role-grants.js` |
| Native reader | `SELECT` on `nv_account_sessions`, `nv_identity_principals`, `nv_account_workspaces`, `nv_account_workspace_members` and the migration record; nothing else | refused at start by `AuthorityStore::verify_role` otherwise (ADR-111); created by the operator, not a migration |
| Native writer | the asset, scan, dependency and site tables, each with what `NATIVE_WRITER_TABLES` names; it reads who owns a workspace, the migration record and an operator's suspensions | the same file as the runtime's; refused at start by `AssetStore::verify_role` otherwise (ADR-112) |

Row security on the account workspace tables reads the request principal a
transaction sets (`nv_request_principal()`); it is a second wall, and every
query also names the principal itself.

## What is not part of the repository

Build output (`dist/`, `target/`), dependencies (`node_modules/`) and what a
developer's agent tools leave in a checkout (`.claude/` but for `.claude/skills/`,
`.cto-toolkit/`, `.harnesskit/`, `.serena/`, `.graph-indexer/`, `.impeccable/`,
`.ruff_cache/`, `receipts/`, `review-receipts/`) are never packed, and packing
beside them gives the same bytes (`test/package-release.test.js`). A file under
`.claude/skills/` that git does not track stops the packing, as it does anywhere
else in the tree.
