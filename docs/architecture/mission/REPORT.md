# Architecture mission report

The owner approved *Architecture Foundation — Independent Review and Execution
Plan, Revision 2* on 18 October 2026, starting from baseline `3bf017a`
([BASELINE.md](BASELINE.md)). This report closes the plan's Phase G. Phases A
to G are complete on the mission's branch. Phases R and Q (the dress rehearsal,
then the freeze and final qualification) and Phase H (the decision) are the
owner's to authorize, and [PHASE_R_Q_PLAN.md](PHASE_R_Q_PLAN.md) plans them.
The evidence for every line below is in the
[ledger](LEDGER.md), one entry per checkpoint, with the tests, mutants and
checks each one ran. After Phase G the owner authorized the integration of
Uranus 3.0 and the product's new name, NebulaVisory. Each is reported in its
own section below.

## What changed

| | At the baseline | Now | Held by |
|---|---|---|---|
| The server | `server.js` (8,925 lines) and 96 server files in `src/`, JavaScript | 285 files of strict TypeScript under `apps/api/src`: ten modules on a shared platform, composed in one root; no JavaScript | `npm run typecheck`; the route oracles |
| The page | classic scripts: 418 functions and 22 library objects reachable from any script on the page; `app.js` alone was 10,612 lines when E4 began | 196 strict TypeScript modules and 19 React files under `apps/web/src`, composed by `main.tsx`; no JavaScript; nothing published on `window`; no check reads its source as text | `test/e2e/no-globals.spec.js`, `test/page-rules.test.js`, `test/page-reads.test.js` |
| Shared contracts | none | 15 platform-free modules in `packages/contracts/src`, loaded by the server, the page and the tooling | `test/contracts.test.js` |
| The build | comment stripping at run time, `?v=` stamping, a hand-kept precache list, vendored copies served by a `/vendor/*` route with a CDN fallback | Vite builds the page into `dist/web` with content-hashed names and a generated precache list; packages are bundled; the vendor route and its copies are gone | the build check, built twice to the same digest |
| Release identity | the source fingerprint alone | source, served page and compiled server, each held by the hosted gates | `test/deployment-identity.test.js` |
| The unit gate | 394 programs chained by hand across four package scripts | every `test/*.test.js` found on disk (395), with 17 PostgreSQL programs left by name to the scripts CI runs | `test/run-unit-tests.test.js`, `test/package-contract.test.js` |
| Canonical JSON | 12 copies writing 3 forms | 4 copies writing 2 forms, one per trust domain | `test/canonical-json-forms.test.js` |

## What was held

- **The server's surface.** The route policy (195 routes and 14 pipeline steps,
  in order) and the negative-request matrix (1,011 refusals and answers across
  8 caller contexts) were recorded from the monolith in A1–A3 and have never
  been re-recorded. The server is held to them on every unit run, less the two
  intended removals listed with their reasons in
  `test/oracles/intended-changes.js`: the run-time stripper (B2) and the vendor
  route (G1). It answers 194 routes and 13 steps in the recorded order, and
  the matrix's other 1,008 answers are unchanged.
- **The page's markup.** The DOM contract's 38 recordings (19 views, at
  desktop and phone sizes) are compared on every browser run. They were
  re-recorded five times, for interface changes made on purpose. Its decision
  record describes how that departs from the decision's letter (ADR-093).
- **The behaviour.** At Gate E the whole browser suite ran on both projects:
  1,919 passed, 83 skipped and none failed. The ledger records 6,164 mutants
  across 101 of its entries.

## The phases

| Phase | Delivered | Ledger |
|---|---|---|
| A — baseline and oracles | The baseline inventory, and the route policy, negative-request matrix and DOM contract recorded from the monolith | A1–A3 |
| B — decisions and pilots | ADR-087 to ADR-094, the Vite build and the React pilot; Gate B passed | B1–B3 |
| C — foundation | The TypeScript foundation, the shared contracts, and which server runs and from what | C1–C4 |
| D — backend | The server as modules on a platform in strict TypeScript, and `server.js` removed; Gate D holds | D1–D14, Gate D |
| E — frontend | The page as typed modules and React views, and `app.js` removed; Gate E holds, with ADR-087's chrome not met (below) | E0–E4l |
| F — release tooling | A deployment held to its candidate whole; a qualification program compared with everything it loads | C4, F2, the qualifier entries |
| G — truth, residue and reports | G1: the vendored copies, their copy step and the vendor route. G2: the hand-kept unit chain and an unused review configuration. G3: canonical JSON. G4: the documents corrected, and this report | G1–G4 |

Alongside the plan, the Uranus code-audit engine was closed with an
independent qualification. Its benchmark claims are kept apart from its own
corpus. The October and November 2026 dependency advisories and two Node
updates were taken as they came (S1–S4).

## After Phase G: Uranus 3.0 integrated

PR #84's Uranus 3.0, at `03d132e`, was merged at `fc63150` with both histories
kept. Migration 033 has been applied to isolated test databases only, and
Uranus stays 3.0.0. The integration then changed how the engine meets the
server (ADR-097):

| | At the merge | Now | Held by |
|---|---|---|---|
| What the analysis worker loads | 206 files (2.89 MB of source), with every route, session, store and provider client of five modules | 99 files (1.52 MB): the engine and other modules' decisions, through their `domain.ts` | `test/module-boundaries.test.js` |
| The analysis worker's environment | a copy of the server's, its secrets included | empty | `test/code-audit-worker.test.js` |
| The ruleset digest | 213 files, moved by a route, the product version, a comment or any upgrade in the lockfile | the analyzer's 112 sources without comments, `.nvmrc` and TypeScript's lock entry | `test/uranus-ruleset.test.js` |
| A production worker run on a small input, median of 15 fresh processes | 1.00 s wall, 1.38 s CPU, 204.2 MiB peak | 0.74 s wall, 1.06 s CPU, 189.8 MiB peak | [the integration record](../../qualification/URANUS_3_0_INTEGRATION.md) |

Findings did not change. PR #84's head, the merge and the integration produced
the same output on every replay of the 3.0 qualification: the internal corpus
(262 findings in 337 cases), OWASP Benchmark Java and Python, the Juice Shop
and DOM-policy cohorts, the whole-repository replay and the nine compositional
panels.

## After Phase G: the product is NebulaVisory

The owner named the product NebulaVisory (ADR-098). The name is now written
once, in `packages/contracts/src/product.ts`. The server, the page, the build
and the tooling read it from there.

| | Before | Now | Held by |
|---|---|---|---|
| Where the name is written | twice: the server's release identity and the page | once, in the product contract; the build fills the page's markup from it | `test/product-naming.test.js`, `test/release-contract.test.js` |
| Lines naming the earlier product, outside the records of earlier work | 433, in 174 files | 159, each through one of 46 kept identifiers | [`config/legacy-names.json`](../../../config/legacy-names.json), [the naming inventory](../../reference/NAMING_INVENTORY.md) |
| The site check's robots token | `Nebulaverse-X-SiteCheck` | `NebulaVisory-SiteCheck`; groups written for the earlier token are still obeyed | `test/product-naming.test.js` |
| What a reader's browser holds | storage keys and caches named `nv_` and `nv-`; the offline queue's database and the installed app's id named for the earlier product | unchanged | `test/page-offline-queue.test.js`, `test/product-naming.test.js` |

The kept identifiers are read by something outside this code:

- hash and signature domains;
- signed and exported formats, and their media types;
- the governance webhook's headers;
- the audit and licence policy files in a customer's repository, such as
  `.nebulaverse/audit.json`;
- GitHub code scanning's tool names, fingerprints and categories;
- the SBOM's property names;
- the offline queue's database and the installed app's identity;
- the Render service's name.

The inventory gives each one's consumer and reason. A kept identifier is
accepted only in the files that keep it, test it or are recorded as quoting
it.

## Decided by the owner

- **ADR-087's chrome: deferred, not fulfilled (5 December 2026).** React
  renders the screens it was given. The rail, the workbench's header, its
  sections, sheets and dialogs are still the page's own markup, driven by
  typed controllers. The owner deferred React's ownership of the chrome to the
  enterprise interface redesign. It stays recorded as deferred.
- **ADR-093's re-recordings: reviewed (5 December 2026).** Each added a class,
  a role or an accessible name, and moved no protected action, gate, route or
  resource. A spec holds the behaviour each one adds (ADR-093).
- **Operations (6 December 2026).**
  - **Production's auto-deploy is off.** A merge into `main` no longer
    deploys.
  - **A ruleset protects `main`.** It requires a pull request, resolved
    conversations and an up-to-date branch, forbids deletion and force-push,
    lets no one bypass it, and requires 29 named checks.
  - **The repository stays public for now**, which keeps its CI free.
  - **Deferred:** renaming the repository or a branch, and an independent
    backup of the repository.
  - **Kept:** PR #84 and its history, and the product version until the Beta
    transition is decided.
- **One design system (6 December 2026, ADR-099).** The owner withdrew the
  acceptance of the earlier look and approved its replacement on review.
  - **What it is.** One system in black and white, with a dark and a light
    appearance and the device's own as the default. Hue is kept for meaning.
    The Neural map and the trust core stand on a black plate in either
    appearance. Glass is only what floats over still content; data and
    decisions are on solid surfaces. The shell uses the whole viewport, and
    settings are sections.
  - **On a phone**, the floating action stands in the bottom navigation's
    band, so no control of the page is under it.
  - **What it changed in the contract ADR-093 holds:** the animated ground
    and the plate round the application are gone, and the still ground and
    the black plate's class appear. No control's id, role, name or data
    attribute changed.
  - **What it did not do.** It moved no rendering into React (ADR-087), and
    it renamed nothing: the engines' names are the owner's to reconsider
    with the navigation.

- **Identity (7 December 2026, ADR-100).** The owner asked for the identity
  architecture resolved rather than patched.
  - **What it is.** An account is a principal's, known by the provider's
    immutable id. Kept state belongs to a scope that principal owns. Nothing
    is decided by a login.
  - **History kept before it is held**, and is released to a principal only
    where the provider's id proves it or an operator records the decision.
  - **The database holds the rules**, including which scopes a session may
    carry, so they hold against any release that runs on it.
  - **Held history restricts the account that claims it:** read-only, until
    the operator decides.
  - **The alpha keeps its own bindings**, and the directory's decisions bind
    its sessions too.
  - **What it did not do.** It built no workspace, membership or role, and
    brought no sign-in provider forward.

## For the owner

1. **Deploying this release needs two things done first, by hand.**
   - **The build command.** It is
     `npm ci --include=dev && npm run build && npm prune --omit=dev`. The
     server refuses to start without the built page, and the production
     service still builds with `npm ci --omit=dev`, which builds none. The
     install names the build tools because the service builds under
     `NODE_ENV=production` (found on staging, 8 December).
   - **Migration 033.** A hosted deployment verifies its database's
     migrations and never applies one. The operator applies 033, after a
     backup, immediately before the deploy
     ([PHASE_R_Q_PLAN.md](PHASE_R_Q_PLAN.md), section 3).
   - **Migration 034, which ends every standard session.** It is applied
     the same way. Everybody signs in again once. History kept before it is
     held until the operator releases each part to the account it belongs to
     ([DEPLOY_RENDER_NEON.md](../../operations/DEPLOY_RENDER_NEON.md)).
   - Auto-deploy is off since 6 December, so a merge no longer deploys.
   - This report said on 5 December that a merge would run migration 033 on
     production. That was wrong; the plan's section 3 has what was measured.
   - An application cannot be rolled back across a migration. The way back
     is a repair forward, or the database from before the migration.
2. **Hosted qualification at the final head is the owner's to authorize**
   (ADR-061). The automated qualification runs on every push. The hosted live
   checks and drills run only on the owner's word.
3. **Phases R, Q and H** are the owner's to authorize and decide. The plan
   gives:
   - each step's prerequisites;
   - the acceptance criteria for R, Q, H and G0;
   - the plan's reconciliation with the Enterprise Roadmap v1.0.
4. **What the rename leaves to the owner.** Each moves an identifier that
   someone outside this code reads, so each needs a transition the owner
   schedules (ADR-098):
   - renaming the Render service, the repository and the GitHub App, and the
     domain's DNS: provider changes;
   - a second governance webhook contract under new header names, sent beside
     the current one for a stated period;
   - accepting policy files under `.nebulavisory/` beside the current ones,
     with which one wins and the refusal of a disagreeing pair;
   - moving GitHub code scanning to a new tool name, with guidance for
     closing the old tool's alerts.
5. **Moving the branch rule to the two gates.** Each workflow now ends
   with one check that fails unless every job of its run ended as owed:
   `ci-gate` and `alpha17-gate`
   ([RELEASE_SECURITY_GATES.md](../../release/RELEASE_SECURITY_GATES.md)).
   The ruleset still requires its 29 names, and they are still reported.
   Requiring the two gates instead closes the gap a list of names leaves.
   It is a change to the protection settings, so it is the owner's.
6. **The data architecture.** The database and the persistence layer were
   investigated: the migration history, the schema, every statement, and
   measurements on synthetic workspaces
   ([DATA_ARCHITECTURE.md](DATA_ARCHITECTURE.md)). It gives the findings, a
   target in ten decisions, and the way there in steps. Its Step 0, seven
   corrections with no schema change, is built (M9 in the
   [ledger](LEDGER.md)): among them retention that clears a backlog, an
   event feed an index can serve, and a second pool so background work
   takes no connection a request waits for. Two things of Step 0 remain
   the owner's:
   - **The runtime role's settings.** Four `ALTER ROLE` statements, run by
     an operator on the live database
     ([DEPLOY_RENDER_NEON.md](../../operations/DEPLOY_RENDER_NEON.md)).
     Until then the server logs which of them a session lacks.
   - **Step 1's index for the event feed.** The statement is ready for it;
     the index is a migration.

   Nothing of Steps 1 to 7 is built.
7. **The hosting Blueprint.** It follows a branch that no longer exists in
   the repository, so the Blueprint file on `main` is not what it applies.
   Its automatic syncing was turned off on 7 December, on the owner's word,
   which closes the way a branch pushed under the old name would have been
   applied to the production service without passing `main`'s ruleset. What
   remains is in [PHASE_R_Q_PLAN.md](PHASE_R_Q_PLAN.md), section 6.
8. **The role the service runs as (ADR-101).** A deployment may now run its
   service as a role that owns nothing, with an operator's decisions, the
   record of migrations and the evidence chain kept to the owner by the
   schema itself. No hosted database has the two roles yet.
