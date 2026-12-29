# NX-0 reconciliation and NX-1 checkpoint record

This file holds the Genesis NX-0 reconciliation and the facts behind the NX-1 native foundation (ADR-106). Section 11 records the NX-3 checkpoint (ADR-111). The machine-readable ledger is [NX0_LEDGER.json](NX0_LEDGER.json). It holds 28 obligations and 361 retain/retire/refactor/defer rows. Each row gives a location, the current behaviour, a replacement or verification, and notes.

- **Baseline:** accepted main `f9eebcbff5fccbbbbb898c6662f740a38a67faf1` (the PR #87 merge). Every `path:line` cited here and in the ledger is at that commit. The NX-1 checkpoint changes no file under `apps/` or `db/`. In `packages/contracts/src/codeowners.ts`, only `escapeRegex` changed.
- **Recorded:** 2026-12-14, locally. Nothing here has been pushed, deployed or run against a hosted service.
- **Method:** read-only source traces, the GitHub REST API for this repository's pull requests and Actions runs, and local runs. Each ledger row and obligation cites its source.
- **Not authority:** this record grants nothing. Publication, remote qualification, merge, cutover and release remain the owner's decisions.

## 1. Obligations

Status counts: 3 completed, 19 pending, 6 unverified, 0 superseded-with-approval.

The identifiers A2, A3, A5–A7, B7, B8, C1 and G2–G9 appear nowhere in the repository: not in its files, its history, its branch names or PRs #60–#87. Their source is the owner's external register. Each was traced by content to the decisions and code cited in the ledger. Unrelated `A6`, `C1` and `G1`–`G9` labels elsewhere in the repository belong to other schemes.

| ID | Status | NX increment | Basis |
|---|---|---|---|
| A1 | completed | NX-3 parity | Owner merge of PR #87; ADR-105. Controlled development only. |
| A1-V1 | unverified | NX-2 / NX-3; close before NX-8 | No dedicated sign-in body bound; the global `express.json` limit is 30 MB (`http/pipeline/static-files.ts:13-16`). |
| A1-V2 | unverified | NX-2 / NX-3 | Lookup cost of untagged legacy cookies in guards was not measured. |
| A1-V3 | unverified | NX-4 / NX-3 | Webhook counter reachability in configured deployments was assessed by reading only. |
| A1-V4 | unverified | NX-3; load proof NX-8 | Local eviction under load has no load test. |
| A2 | pending | NX-8 | Key monitor runs are suspended until 2027-01-14; no live trust-set comparison has run. |
| A3 | pending | NX-8; decisions feed NX-2 | Production identity (issuer, MFA, registration, session policy, step-up) is undecided. |
| A4 | completed | NX-3 parity | Owner merge of PR #86; ADR-104. |
| A4-L1 | pending | NX-3 | A retry under a new key can create a governance record twice (ADR-104, line 1524). |
| A4-L2 | pending | NX-3; NX-8 | Migrations need the direct database host. |
| A4-L3 | unverified | NX-8 | The hosted pooler is not qualified; PgBouncer 9/9 was local only. |
| LEGACY-INVITE | pending | NX-2 | An invite redeemed by a COMMIT with an unknown outcome stays spent. |
| A5 | pending | NX-4 gate | A session ended at the provider closes only at the next confirmation, about 905 s at worst. |
| A6 | pending | NX-3; enforced NX-8 | Channel binding is requested and logged; nothing refuses a connection without it. |
| A7 | pending | NX-3; enforced NX-8 | TLS hostname verification is logged only. |
| G0 | unverified | NX-0 / NX-1 | No Phase Q, Phase H or G0 acceptance record exists. |
| INF-01 | pending | NX-1; owner; NX-8 | The infrastructure record is "not yet evidenced" (`PHASE_R_Q_PLAN.md:377`). |
| G1a | completed | into NX-2 / NX-3 | "G1a approved" (ADR-102); development identity instance only. |
| G1b | pending | NX-3 | "G1b has not started" (PR #85). |
| G2 | pending | NX-4 | Definition outside the repository. |
| G3–G5 | pending | NX-6 | Definition outside the repository. |
| G6 | pending | NX-7 | Definition outside the repository. |
| G7–G8 | pending | NX-8 | Definition outside the repository. |
| G9 | pending | later | Definition outside the repository. |
| B7 | pending | NX-8 | Off-provider backup and restore qualification: a backup held outside the hosting provider, and a restore proven from it. The owner deferred the repository backup on 6 December; whether B7 also covers the database needs the owner. A git bundle, or a restore to a Neon branch (runbook 07), is not B7 evidence. |
| B8 | pending | NX-2 proof; NX-8 gate | Manual screen-reader audit "Not executed" (`PUBLIC_ALPHA_MANUAL_AUDIT.md:3`). |
| C1 | pending | NX-2 / NX-4 | No standard OAuth rehearsal and no owner scope decision are recorded. |
| DRILLS | pending | NX-8 | Live, hosted and restore drills passed on 8 December on the PR #82 head only; they do not carry over to `f9eebcbf`. |

## 2. Retain, retire, refactor, defer

The ledger classifies 284 server surfaces and 77 client surfaces:

- **Server:** 204 routes, 41 capabilities, 14 credentials, 13 jobs, 7 permissions and 5 webhooks.
- **Client:** UI, caches, storage, workers, migrations, dependencies, tests, docs and runbooks.

| Disposition | Server | Client | Meaning |
|---|---|---|---|
| retain | 36 | 21 | Kept as is. |
| refactor | 160 | 26 | Kept, rebound to the workspace context or moved, with a named parity test. |
| retire | 59 | 22 | Removed only after the named replacement or verification is proven. |
| defer | 29 | 8 | Kept unchanged until a named increment decides. |

**Retire first:**

- Personal-access-token sign-in (`POST /api/login`, `CL-UI-01`) and standalone OAuth (`/api/oauth/login`, `/api/oauth/callback`).
- Generic GitHub writes, upload and LFS.
- Offline source caches, the IndexedDB commit queue and its replay.
- Provider notification routes (retired or refactored).

**Preserve:**

- The GitHub App callback (`GET /api/github-app/oauth/callback`) and setup (`GET /api/github-app/setup`) keep working, but are refactored, not retained as they are: both read a provider session in their handler, and the callback keeps the App user token in that session (`github-app-routes.ts:297-303`), against N4.2's "no user token in any row, cookie or log". N4.2 re-anchors them on the workspace.
- Evidence, signed snapshots and emergency manifests are refactored, not removed.
- Restore, reset and recovery routes are refactored or deferred, never retired.
- Read paths and the authentication and recovery primitives are kept.

**Client facts that constrain retirement:**

- `codemirror`, `marked`, `dompurify` and `archiver` also serve retained features.
- The private offline cache holds repository source.
- The IndexedDB queue and drafts hold plaintext.
- Old clients replay queued commits on boot.
- Deleting IndexedDB is blocked while connections are open.

The purge (N2.5) has to be proven against an upgraded old client. No row deletes anything: a retire row names the evidence that must exist first.

## 3. Provider and session coupling

1. **Two exclusive modes.** With the identity provider enabled, GitHub sign-in and the GitHub App are off (`server-settings.ts:176-177`). Of the 169 provider-session routes, 167 then answer 401. `POST /api/github-app/connect` and `POST /api/github-app/refresh` answer 404 `GITHUB_APP_DISABLED` instead, because their feature guard runs before authentication (`github-app-routes.ts:240`, `:400`). An account reaches 6 routes.
2. **The web app needs a GitHub identity to start.** `apps/web/src/app/session.ts:226` calls `requireGithubIdentity(await api('/api/me'))`, and `/api/me` sits behind the provider-session guard.
3. **`accountAuth` is a provider-session guard** (`request-guards.ts:146-159`). The real account-session guard is private to its module.
4. **Two ownership roots with no link.** One is principal → personal workspace (migration 036). The other is the GitHub-derived `identity_key` scope (migration 034, carried by 24 migrations).
5. **The repository is the tenant.** Governance and triage are keyed `provider:authority:owner/repo` (`packages/contracts/src/scope.ts:18-25`). Roles come from GitHub collaborator permission. No stable provider repository id is stored.
6. **The App install starts from the sign-in being retired.** `/api/github-app/connect` refuses unless the credential is a token or OAuth user (`github-app-routes.ts:240-249`). The installation is stored as a session account, not a workspace integration.
7. **Installation tokens are broad.** They are minted with an empty body (`github-app.ts:317-334`), so they cover every repository and permission of the installation. They are cached by provider identity. No `installation*` webhook is handled.
8. **A1 and A4 are reusable.** Rate admission already counts the principal in account mode. Transaction custody is identity-agnostic.

## 4. Shortest safe path

Strangle at the guard and the ownership root, not at the provider client:

- The GitHub-mode deployment stays the frozen behavioural reference until an owner-approved cutover.
- No request ever carries both session families.
- Schema changes are expand-only, and no kept row is re-keyed.

| Principle | Decision |
|---|---|
| P1 | One exported `workspaceContext` guard (principal, workspace, role, membership generation). It reuses the A1 per-request session lookup, so admission still costs one read. No membership generation is stored yet (no field in `AccountSessionState`, no column in 036): until N3.1 adds one, the guard fences by the principal's status and epoch, which the session read already joins. |
| P2 | The workspace owns integrations and assets, in new tenant-keyed tables with stable provider ids. Legacy `identity_key` rows remain retention partitions. |
| P3 | Re-anchor the App flow to the workspace. Pending legs are server-side and single-use. Ownership is proven once by the App's own user leg. The integration and its audit are persisted in one transaction. |
| P4 | Tokens are minted for the authorized `repository_ids` with read-only `permissions`. They are cached by `(integration, generation)`, and the generation is checked before use and before publishing. |
| P5 | One App-level webhook endpoint handles `installation.*`, `installation_repositories.*` and repository rename, transfer and delete, with polling reconciliation. Per-repository hook creation (a provider write) retires. |
| P6 | New governance, triage and evidence rows carry `workspace_id` and `asset_id`, not `owner/repo`. |

## 5. NX-2, NX-3, NX-4 order

```mermaid
graph TD
  P0["NX-1 workspace-contract prototype (not built)"] --> N22
  N21["N2.1 workspaceContext guard"] --> N22["N2.2 contract endpoint v1, read-only"]
  N22 --> N23["N2.3 web entry without /api/me"]
  N21 --> N24["N2.4 route disposition + account-mode oracle"]
  N23 --> N25["N2.5 browser legacy storage purge"]
  N24 --> N30["N3.0 ADR: workspace = tenant, repository = asset"]
  P0 --> N30
  N30 --> N31["N3.1 expand-only schema: roles, integrations, assets"]
  N31 --> N32["N3.2 pure authorization kernel, Rust + TS differential"]
  NX1["NX-1 native workspace"] --> N33["N3.3 SQLx custody parity (A4)"]
  N33 --> N34["N3.4 admission parity (A1)"]
  N32 --> N35["N3.5 native read-only authority, shadowed; owner-gated"]
  N34 --> N35
  N41["N4.1 read-only App permission manifest"] --> N42
  N21 --> N42["N4.2 workspace-anchored App connect and callback"]
  N31 --> N42
  N32 --> N42
  N42 --> N43["N4.3 asset selection with stable repository ids"]
  N43 --> N44["N4.4 narrowed, generation-checked token broker"]
  N42 --> N45["N4.5 App webhook lifecycle + reconciliation"]
  N44 --> N46["N4.6 disconnect, revoke, fence, retain"]
  N45 --> N46
```

**Critical path:** N2.1 → N2.4 → N3.0 → N3.1 → N3.2 → N4.2 → N4.3 → N4.4 → N4.6, with N4.1 as a second root of N4.2. (Corrected in NX-2: the earlier path skipped N2.4 and N4.3 and omitted N4.1.)

- **P0 was not built.** NX-1 delivered the CODEOWNERS and contract slices and the control plane; no workspace-contract prototype exists. N2.2 and N3.0 start without it.

- The native parity nodes (N3.3–N3.5) gate native authority, not the NX-4 design.
- NX-3's SQLx work must *require* channel binding (A6) and hostname verification (A7), not just log them.
- If NX-4 cannot wait for N3.5, it is built in whichever runtime owns workspace writes at the time. There are never two authorities.

| Node | Must be proven |
|---|---|
| N2.1 | The existing account-session tests stay green. A superseded value asks for re-verification. A suspended principal is refused on the next request. A foreign workspace gets the same 404 as an unknown one. The statement count equals ADR-105's figure. A GitHub session cookie opens nothing. |
| N2.2 | Schema-valid output for every fixture, with a TS vs Rust differential. An unknown input is `unavailable`, never `verified`. `no-store`. Cross-workspace gives 404. |
| N2.3 | Sign-in without a provider reaches a truthful empty workspace. No capability is shown before the contract answers. A cached identity never grants offline access. Manual accessibility (B8). |
| N2.4 | Retired routes are denied in account mode with pinned status and code. No provider write route is reachable. Pinned: until a row retires, account mode answers with the S1 route policy (401 `AUTH_REQUIRED` for provider-session routes, 404 for the rest); a retired route answers 410 problem+json with code `ROUTE_RETIRED` and makes no provider call. An old client marks a queued item as an error on 410 and never replays it (`offline-queue.ts:137-139`). |
| N2.5 | An upgraded old client purges caches, the IndexedDB queue and `nv_me`. Queued commits are never replayed. |
| N3.1 | The runtime role cannot bypass row-level security. Cross-workspace access is refused. The previous release still serves on the expanded schema. |
| N3.2 | Property tests: no allow without active membership, a stale generation denies, unknown input denies. TS vs Rust differential. No framework or database types in the crate. |
| N3.3 / N3.4 | The PostgreSQL scenarios behind ADR-104 and ADR-105, ported to SQLx against a real database. Exactly one implementation counts per deployment. |
| N4.2–N4.6 | Replay, cross-session and cross-workspace refusals. No user token in any row, cookie or log. Narrowed token bodies. Generation fencing. Disconnect denies at once, and an unconfirmed provider revocation is reported. |

## 6. Runtime bridge

The retained gates ran in a clean worktree of `f9eebcbf`, against a disposable PostgreSQL 16.15 (CI uses 17). Each Node tarball matched its entry in the `SHASUMS256.txt` that release key `5BE8A3F6C8A5C01D106C0AD820B1A390B168D356` clearsigned.

| Runtime | Unit programs | Migrations | Multi-instance | Composition | Database resilience | Compiled server | Web build |
|---|---|---|---|---|---|---|---|
| 22.23.5 (pinned) | 416 / 417, the one rerun passing | pass | pass | pass | pass | 48 / 48 | deterministic |
| 22.24.0 (9 Dec security release) | 416 / 417 | pass | pass | pass | pass | 48 / 48 | deterministic |
| 26.15.0 (Active LTS) | 416 / 417 | pass | pass | pass | pass | 48 / 48 | deterministic |

The web build's `servedAssetsSha256` is `3eb5bec2f103672f0174cad40976befd1499b0930a605db48031ac4f2bd810f3` on all three runtimes.

The unit gate on each runtime includes:
- the route-policy oracle (194 routes and 13 pipeline steps in recorded order);
- the HTTP framing server tests (23 framings refused, 4 answered);
- the in-tree Uranus benchmark (337 cases, precision 92%, recall 100%).

The results are the same on all three runtimes.

Not run on the new runtimes, and left to Part A below:
- the browser suites (`test:e2e`, `test:integration`, `test:restore-integration`);
- the out-of-tree Uranus cohorts (OWASP Benchmark, Juice Shop);
- the Express and guarded-transport probes;
- the memory and cold-start measurements.

**Unit results:**

- On 22.24.0 and 26.15.0, the one failure is the deliberate pin: `test/qualify-candidate-archive.test.js`, "candidate qualification requires Node v22.23.5". No other program differs.
- On 22.23.5, the first run failed `test/work-continuity.test.js`: "Accepted continuity commit/tree pair is not present in HEAD ancestry". Run again on the same tree, that program passed. It passed in both other runs and in the clean-tree gate of the candidate. It is recorded as one transient failure, not as a pass.
- No new warning appears on 22.24.0.
- Node 26 adds one: `ExperimentalWarning: localStorage is not available`.
  - Node 26 exposes a `localStorage` global by default.
  - `test/code-audit-ui.test.js:424` restores that global, then reads it through `apps/web/src/features/uranus/audit-memory.ts:39`.
  - The answer is `null` on both runtimes.
  - Before the Node 26 pin moves, the test must isolate the global, or the gate must run without web storage.

**Lifecycle (nodejs.org, 2026-12-14):**

- Node 22 reaches end of life on 2027-04-30.
- Node 24 is in maintenance until 2028-04-30.
- Node 26 is Active LTS until 2027-10-27, with end of life on 2029-04-30.
- 22.24.0, 24.24.0 and 26.15.0 fix four high-severity Node-core issues: an HTTP/2 use-after-free, TLS renegotiation, IPv6 SAN matching and PEM headers. They also update llhttp, OpenSSL, undici and zstd.

**Plan:**

1. **Security bridge (separate change).** Move the pin from 22.23.5 to 22.24.0 in one commit, in every place that enforces it:
   - `.nvmrc`, `engines` and the lockfile root;
   - the 12 `setup-node` steps;
   - the candidate qualifier and the alpha validator;
   - the test literals, adding 22.23.5 to the refused list;
   - the regenerated Uranus ruleset digest.

   It deploys only when the owner decides. Which Node production runs today was not verified.
2. **Node 26 (separable qualification).**
   - **Part A** changes the runtime alone, with the pins unchanged. It passes only if all of these hold:
     - only the pin tests fail;
     - the route-policy, negative-request, framing and Uranus oracles are identical;
     - no new warnings appear;
     - the Express 4 `url.parse` and guarded-transport probes give identical results;
     - worker memory and cold start stay within budget.
   - **Part B** is the pin move, full CI and a Render staging rehearsal, all owner-approved. The production cutover target is before 2027-03-31.
   *Superseded on 14 December 2026:* the founder set Node 26.15.0 LTS as the target, with no Node 24 step. The Node 22.24.0 branch is the patched fallback (ADR-095, last amendment).
3. **Node 24 only on a recorded blocker** (superseded, see above). A blocker is any one of:
   - an oracle difference with no bounded fix;
   - a required dependency that fails on 26;
   - Render unable to run 26;
   - resource budgets exceeded;
   - Render staging not reached by 2027-03-15.
4. **Express.**
   - Express 4.x reaches end of life on 2027-12-31; 4.22.3 is the latest 4.x. ADR-096's "no end date set" is now stale.
   - Express 5 is a bridge and never ships in the same change as a runtime move. It is qualified with ADR-096's recipe when any one of these holds:
     - by 2027-06-30, the ledger cannot show every retained Express route moved or retired by 2027-09-30;
     - a 4.x vulnerability has no 4.x fix;
     - Node 26 needs a patch inside Express 4;
     - customer service would otherwise run on an unsupported runtime.
5. **TypeScript stays 5.9.3.**
   - Uranus, the compiled-server build and the ruleset digest use the 5.x compiler API.
   - TypeScript 7.0 has no API, and 7.1 has a different, disposable one.
   - Any 7.x adoption goes under a separate alias, with 5.9.3 frozen under `typescript`.

## 7. CI

**Root cause.**

- On CI #1330 (`integration`) and alpha.17 #582 (`browser-matrix`), `packages.microsoft.com` answered 403 for the runner image's Microsoft source.
- apt treats that answer as "no longer signed" and fails the whole update.
- Reruns in other regions passed.

**Fix (local commit `4911ad62`):**

- `ci/install-browser.sh` removes the unused Microsoft list beside the Chrome list.
- `ci/install-postgres-client.sh` refreshes only its own PGDG source, with `--error-on=any`.
- No signature check, required step or evidence is weakened.
- `test/public-alpha-workflow-contract.test.js` pins all of it:
  - the whole scoped refresh: an empty parts directory, `List-Cleanup=0`, and nothing after the command;
  - both forms of each excluded list (`.list` and deb822 `.sources`);
  - the verification bypasses in every spelling, with case, punctuation and spacing folded.
- Thirteen mutations each fail the test, including every one an adversarial review found passing the first version.
- A local apt 2.8.4 simulation passed 13 of 13 cases.
- Remote qualification on hosted runners needs the owner.

**Profile** (55–60 recent runs):

- The CI critical path is `verify` (about 11 min), then the slowest of 12 browser shards (usually shard 1 or 7, at 11–16 min).
- Push runs that queued (#1321, #1323, #1326, #1328) took 30–36 min. Push runs that did not (#1320, #1325, #1330) took 24–28 min, like PR runs (24–27 min). The gap is queueing at the 20 concurrent-job limit: push, PR and alpha.17 all run on one SHA.
- The alpha.17 critical path is its serial `automated` job, median 106 min. The candidate build-and-freeze step takes about 96 min of that.
- The last 100 runs used 1,599 jobs and 14,941 billed minutes, about 1,807 a day.

**Recommended, not done:**

- Run candidate slices as a matrix over the frozen, digest-checked bytes.
- Restrict `push` to `main`, once it is confirmed that no required check depends on the push event.
- Rebalance browser shards by measured duration.

## 8. Licences and advisories

**npm:**

- 307 locked packages, all from `registry.npmjs.org`, all with integrity hashes.
- 292 are allowed after review. Eight of them, 7 OFL-1.1 fonts and BlueOak-1.0.0 (`minimatch`), are outside the constitution's generally allowed list and need explicit review records. 14 MPL-2.0 packages need review; `dompurify` is dual-licensed (elect Apache-2.0).
- None is GPL, AGPL, SSPL, BSL, unknown or missing.
- `axe-core` (MPL-2.0) runs server-side, unmodified, and is not bundled into the web app.

**Cargo:**

- `cargo deny --locked check` passes advisories, bans, licences and sources.
- The RustSec database is at `9af89d8d` (2026-12-11).
- There are no git sources; `openssl`, `openssl-sys` and `native-tls` are banned.
- The workspace forbids `unsafe_code`.

**Gaps:**

- A product SBOM is generated: `scripts/sbom.js` writes CycloneDX 1.5 for the npm and Cargo graphs, each component marked shipped or build-or-test, bound to the commit, both lock files and the artifact digests (NX-1R).
- `licenses.txt` now carries what the packages' own files leave out (NX-2, `apps/web/licence-notices.mjs`, held by `test/licence-notices.test.js`):
  - **DOMPurify.** It is taken under Apache-2.0, one of the two licences it offers (MPL-2.0 OR Apache-2.0).
  - **Adapted code.** Striped Waves by Sabo Sugi, adapted in `apps/web/src/visualizations/light-waves.ts`, with the author's MIT notice as the source keeps it. CodePen states that public pens are MIT licensed.
- **Source Code Pro is no longer served.** Its files' own copyright reads "© 2023 Adobe (http://www.adobe.com/), with Reserved Font Name ‘Source’", and the files were Fontsource's subsets under that name. Under OFL FAQ 2.6, subsetting is modification, and a modified version may not use a reserved name without the holder's permission. No upstream permission covering these subsets was established, so the font was removed rather than its use argued:
  - its `@font-face`, its place among the editor fonts, its package and its licence note are gone;
  - a reader's kept choice of it falls back to the default editor font;
  - `test/licence-notices.test.js` now fails if any file a stylesheet serves, or its package's licence, names a Reserved Font Name.

  The remaining six served faces (Geist, Geist Mono, JetBrains Mono, Fira Code, DM Mono, IBM Plex Mono) name none in their files or packaged licences. IBM's own upstream Plex licence was not read here, so whether it reserves a name is unchecked.
- **Platform packages.** The 24 locked platform packages not installed here are:
  - 15 MIT;
  - 9 MPL-2.0, all `lightningcss` build binaries marked dev.

  Their licences are read from the lock file.
- **Benchmark fixtures: written in this repository.** `test/fixtures/uranus-benchmark/**` holds 337 cases in 512 files (3,924 lines). Every file was added by one of six commits, each by the project's coding agent. Each commit's message describes its cases as written for the repair it made, mostly as paired unsafe and safe cases, some held out until after the repair:

  | Commit | Cases | Files | What the commit says it wrote |
  |---|---|---|---|
  | `7ecd2ef3` | 138 | 151 | The first corpus, in six languages, each case stating in its own comments what must be found (`expect:`, `known-fp:`) |
  | `5ff3958e` | 31 | 31 | Paired cases for context-specific sanitisers |
  | `5770a8fb` | 84 | 158 | Paired cases for cross-function and cross-file flow, then held-out pairs written afterwards |
  | `74a3aee3` | 39 | 97 | Ownership-check (ACC-002) pairs, then held-out pairs |
  | `a0b15a83` | 14 | 44 | Ownership through a service layer, then held-out pairs |
  | `12bc473f` | 31 | 31 | Each fix the external OWASP Benchmark run found, written first as an internal unsafe and safe case |

  Later edits came from three commits (`12bc473f`, `a99f1e1b`, `b761f86a`), by the coding agents and the owner. The files carry:
  - no licence, copyright, author or generator header;
  - no upstream project name;
  - only `example.com` addresses and one standard XML parser feature URI.

  They average under eight lines and carry this repository's own `expect:` annotations, which `scripts/uranus-benchmark.js` reads. No generator produced them.
  - **Classification:** first-party, written for this repository. No group is of unknown origin, so none is replaced, and the benchmark keeps its 337 cases and its figures.
  - **Limit:** this rests on the repository's history and the files' content. A short snippet that matches public code by coincidence or memory cannot be excluded by inspection. This is no legal certification.
- **The OWASP Benchmark itself is not distributed.** `scripts/uranus-owasp-benchmark.js` scores a local checkout of it, read as data and named in its header as not vendored because of its GPL licence. `test/fixtures/owasp-mini/**` (11 files, `12bc473f`) is a miniature in the Benchmark's file layout and names, written for `test/uranus-owasp-benchmark.test.js`. Its own CSV says "nothing here is taken from the Benchmark". Its files are 75 to 630 bytes, carry no Benchmark header, and hold one-statement cases. Only the layout, the test names and the CSV column header follow the Benchmark, so that the scorer can read it.
- `package.json` is `"private": true` (NX-1R), so npm refuses to publish it, and it declares no licence.
- The repository is public and carries no licence.

## 9. Stale continuity records

- `WORK_CONTINUITY.json`:
  - its `nextAuthorizedAction` still names PR #81, which merged on 2026-10-18;
  - its recorded baseline is still the August alpha.17 one;
  - no gate records the 8 December runs.
- `docs/current/PROJECT_STATE.md` and `CONTINUATION_PROMPT.md` are generated from that record.
- `ROADMAP.md` and `SIX_SYSTEM_HARDENING.md` still describe PR #81 as open.
- `PHASE_R_Q_PLAN.md` is still "proposed".
- The mission inventories are at `3bf017a8`.

These records carry authority statements, so they are left for the owner to restate rather than rewritten here. Adding enterprise gates to the record needs a schema change (`src/work-continuity.js:208-267`).

## 10. Decisions that belong to the owner

- **Destination for the native work.** The NX-1 commits are local only, and `origin` is the public repository.
- **Remote qualification** of the CI fix and of the Node 22.24.0 bridge.
- **Node 26 Part B** and the production cutover date.
- **The scope of B7:** the repository, the database, or both.
- **The external register text** for A2, A3, A5–A7, B7, B8, C1 and G2–G9.
- **G0 and INF-01 acceptance.**
- **CI plan choices:** push triggers and the candidate matrix.
- **Licence and publication:** `"private": true`, the licence position and secret scanning.

## 11. NX-3 checkpoint

- **Base:** main `ab4718df` (the PR #89 merge). **Branch:** `claude/laughing-galileo-a53zqr`, from `37bb4478` on, offered as one draft PR. Recorded 2026-12-15.
- **Not authority:** nothing here merges, cuts over, deploys or starts NX-4. The ledger (`NX0_LEDGER.json`) is unchanged: 28 obligations and 361 rows, 81 of them retired. Statuses below are evidence for the owner to restate, not new statuses.

### 11.1 What runs

The native authority decides `GET /api/native/v1/workspaces/current/contract` from one PostgreSQL snapshot (ADR-111).

- **Crates:** `nv-authority` holds pure decisions: authentication, membership, recheck, and asset authority v1. `nv-authority-pg` is the SQLx 0.9 store. Each read is one `REPEATABLE READ READ ONLY` transaction, bound to its principal with a transaction-local setting. A connection whose read did not commit is closed, never returned to the pool.
- **Role check:** the store refuses to start as a role that could do more than read four tables. That covers superuser, `BYPASSRLS`, any write privilege on a table or a column, ownership, membership of any other role, `CREATE` on the schema, and tables whose row security is off. The final review found the column and membership gaps; both are closed and tested.
- **Evidence:**
  - 10 PostgreSQL tests pass on 16.15 and 17.12. They cover other-principal denial, revocation seen by the next read, the role held to reading, a full pool refusing, a statement past its bound, cancel-closes and commit-cleans.
  - The differential (`native/differential/authority.cjs`) runs 23 cases against the TypeScript reference, with the reference's runtime role: 8 answer 200 and 15 answer 401. It shows the native server refuses to start as the runtime role or the owner, and writes no `last_seen_at`.
  - CI run 49644424872: the native job passed with a `postgres:17` service.
- **Edges:** `ci/native-dependency-policy.js` reads `cargo metadata`. The decision crates reach no driver, runtime or HTTP crate. The store reaches no HTTP crate, and nothing depends on the control plane. Twelve weakenings are each caught.
- **Not built:** TLS to the database, and a deployed least-privileged role. Both are cutover prerequisites; the native path stays a shadow.

### 11.2 Continuity C1–C5

| Item | Outcome | Commit |
|---|---|---|
| C1 | The restore preview grants no restore while `recovery.write` is withdrawn, and says so | `16176cab` |
| C2 | Retirement words name no address. The old page disables Commit, Stage, Revert and Restore when their capability is withdrawn. The webhook intake's import closure (8 files) is fenced from the provider client, sessions, repository writes, composition and HTTP | `c47709a5`, `0bdec8c0` |
| C3 | A queue that cannot be counted is still told. Counting always ends: blocked, refused, aborted, upgrade race and timeout. A late-opened database is closed unread. Return paths, CSRF, cross-tab and service-worker behaviour are already held (`test/e2e/account-address.spec.js`, `test/account-session-server.test.js`, `test/account-boundary.test.js`, `test/retiring-service-worker.test.js`) | `11b09fda` |
| C4 | The matrix bound is 15 min, from a measured 583 s for 462 programs (run 49576610477). Failing output is kept as 0600 files and uploaded. The upkeep test's CI failure (6 connections where the budget says 5) is root-caused: an autovacuum worker visiting the scratch database was counted. It now counts client backends only, and passed 25 of 25 runs with autovacuum every second, where the old count failed 3 of 32. Plugin state is kept out of packaging (see R8). The journey's name says what it does | `66f35e68` |
| C5 | Ledger and obligations preserved. The owner checklist is in 11.7 | — |

**Legacy ingress and sealed values (C2 inventory):**

- **Webhook intake:** `POST /hooks/github/:hookId` takes a 2 MB raw body. Where accounts sign in it meets `ROUTE_RETIRED`. Elsewhere it checks the signature against the hook's sealed value in `nv_webhooks`, records `nv_intelligence_events` and broadcasts to live listeners. No hook can be created in any profile. Hooks already made stay with GitHub until the owner removes them.
- **Sealed values the server opens:**
  - the `nv_session` cookie and its `nv_sessions` data;
  - the alpha access cookie;
  - webhook signing values;
  - recovery restore authorizations;
  - exposure sessions;
  - rate attribution, which reads the `nv_session` seal.
- No sealed value is logged or returned. This list is a read of the code, not a new proof.

### 11.3 Architecture audit R1–R10

| Finding | Disposition | Commit |
|---|---|---|
| R1 | `.github/CODEOWNERS` names only the confirmed owner, `@T-rex-G`, on the whole tree and on each trust boundary by a line of its own. A test holds the syntax, paths and owner. Requiring code-owner review is a hosted rule the owner decides | `a5d81578` |
| R2 | `docs/current/OWNERSHIP_MAP.md` maps areas, modules, crates, data families and roles, and a test holds it. The 3bf017a8 inventory is untouched | `a3cb21b3` |
| R3 | Native: Cargo metadata policy. TypeScript: every loader the graph cannot follow is named. There is one, Uranus's sibling `createRequire`, and a new one stops the test. Type-only imports stay outside the runtime graph | `37bb4478`, `c417a1e1` |
| R4 | Data owners and roles are in the map. Tables 016 and 034/036/037 are disjoint, and nothing live reads 016. The principal binding, pool cleanup and revoked, unknown and other-tenant denial are proven by the native PostgreSQL tests in 11.1 | `37bb4478`, `a3cb21b3` |
| R5 | Measured only (11.4). No split: Uranus 3.0.0 semantics are pinned by its benchmark and corpus tests | — |
| R6 | The unit gate and matrix share one discovery. A test file where no runner looks now stops the gate | `15aa0c2e` |
| R7 | Continuity record, generated state, docs index, tsconfig note and package description are restated | `3a1b67d9` |
| R8 | The release ships `git ls-files --cached`. The exclusion list now only disposes of untracked tool state: a tracked file it would hide stops packaging (0 of 2155 today) | `66f35e68`, `17a9978b` |
| R9 | One account shell, router and capability contract are kept. No placeholder page was added | — |
| R10 | Each root `src/` module's role is declared; three are server run time. No package split | `129cbf45` |

### 11.4 Measurements

Hotspots (R5). Churn counts commits since each file reached `apps/`. Test files counts direct references only; Uranus is mostly tested through its module index.

| File | Lines | Commits | Importers | Imports | Test files |
|---|---:|---:|---:|---:|---:|
| `apps/api/src/modules/uranus/domain/uranus-flow.ts` | 2515 | 20 | 6 | 15 | 1 |
| `apps/api/src/modules/uranus/domain/uranus-cfamily.ts` | 2130 | 9 | 7 | 10 | 1 |
| `apps/web/src/visualizations/vortex.ts` | 1447 | 2 | 1 | 1 | 5 |
| `apps/web/src/features/governance/governance-actions.ts` | 819 | 1 | 1 | 5 | 5 |
| `apps/api/src/modules/uranus/domain/uranus-ts-values.ts` | 777 | 12 | 6 | 16 | 0 |
| `apps/api/src/modules/quasar/application/exposure-worker.ts` | 740 | 12 | 2 | 8 | 2 |

Other measurements:

- **Gates:**
  - The unit gate ran 430 programs in 396 s in CI.
  - The checkout matrix ran 462 programs in 583 s.
- **Native bounds:**
  - 4 pooled connections, 2 s to acquire and 3 s per read.
  - Statement, lock and idle-in-transaction timeouts equal the read bound.
  - Tests hold the pool refusal and the statement bound.

### 11.5 Asset authority, designed

- **Contract:** `nv-authority/src/asset.rs` version 2 is the provider-neutral contract (ADR-111 §6). It records:
  - the immutable asset, its canonical target and its workspace;
  - the basis: technical control, provider access or delegation, with proof method, issuer and time;
  - the grantee and role, the purposes and actions, and the validity window;
  - the state, epoch fence, consent, approval and revocation progress (requested, cancellation requested, execution stopped, cleanup confirmed).
- **Decision:** `evaluate` makes the whole check at admission, before each action and before publication.
  - It denies by default, with a named reason.
  - Sign-in, public reachability or a typed URL grant nothing.
  - Active assessment needs consent and an approval besides control.
  - The proof's method must fit the basis and the asset, its issuer must be trusted for that method, and it must be fresh.
  - An approval must come from neither the grantee nor the delegator, and must name this authority, its epoch and a well-formed reference.
  - A delegation is checked against the delegator's own authority on the same facts, and never exceeds it. Revoking or fencing the delegator stops the delegate.
  - Seventeen synthetic tests pass, and each new rule fails a test when removed. No store supplies the facts, so in service every asset question is refused.
- **For NX-4 to activate it:**
  - Kepler issues and revokes authorities deterministically, with no model in the decision.
  - One store table holds the authority and its epoch.
  - Every decision is written to the audit trail with its stage and reason.
  - The job layer reports revocation progress.
  - Kepler holds the trusted-issuer registry and the proof verifiers that refresh proofs within their age.
  - A policy language (Cedar) is a later candidate only if the typed contract stops being enough.

### 11.6 Final review of the changed trust boundaries

One independent read-only review covered the native authority, the restore preview, the withdrawn-capability gating, the browser queue count, the release and qualification tooling, CI and CODEOWNERS. It found no critical, high or medium issue.

| Finding | Severity | Outcome |
|---|---|---|
| `verify_role` passed a role with a column write grant, or a membership of another role (for example one with `BYPASSRLS`) | low | Closed. Column grants and any role membership are refused, and ownership counts non-inherited membership. Two new PostgreSQL cases were shown failing before the fix and pass on 16 and 17 |
| The native CI job ran npm install scripts before saving the crate cache | low | Closed. It now runs `npm ci --ignore-scripts`, pinned by `test/native-ci-contract.test.js` |
| CODEOWNERS left route policy, composition, the capability contract and document, the registry and recovery routes to the default line | note | Closed. Each has its own line, and the test requires a boundary to be named by one |

Also noted, not changed: the browser queue count's 3 s bound starts after `databases()`, which has no bound of its own.

The owner's review of PR #90 added three items, all closed on the branch:
- Alpha.17 run 49659700083 failed two inventory tests that called `git ls-files` in the extracted candidate, which has no `.git`. They now read the release files there (`test/helpers/tracked-paths.js`), and a test runs them in such a tree.
- The reader role must reach nothing else in the database. Other relations and sequences, CREATE on any schema or on the database, owned objects and callable definer functions are now refused.
- Asset contract version 2, as in 11.5.

### 11.7 Owner checklist

1. Review the NX-3 draft PR. Merging, cutover and NX-4 are the owner's.
2. B8: the manual screen-reader audit is still not executed.
3. Rehearse real Clerk sign-in (G1b, C1, A3) and run the real-device checks.
4. Live GitHub qualification: dispatch the alpha.17 qualification workflow when wanted; nothing here ran it.
5. Run the hosted recovery and restore drills (DRILLS), and decide B7's scope.
6. Decide whether `config/github-main-ruleset.json` should require code-owner review (R1).
7. Native cutover prerequisites, none met by NX-3:
   - a deployed reader role that passes `verify_role`: SELECT on the four tables and nothing else in the database;
   - TLS to the database (not built), with A6 and A7 enforced rather than logged;
   - the NX-3 obligations in item 9 restated or closed;
   - a decision on when the shadow answers for real.
8. Remove the GitHub-side webhooks made before retirement, before the GitHub profile retires (NX-4).
9. NX-3 obligations still open:
   - A1-V1: a sign-in body bound now exists, 16 KiB at `apps/api/src/composition/rate-attribution.ts:43`; restate. **Corrected 23 December 2026: it does not.** That number decides how a request is counted. The body is read up to the JSON limit, 30 MB. A1-V1 stays unverified. **Later the same day:** where accounts sign in no JSON body is read past 32 KiB, measured as it opens (`http/pipeline/static-files.ts`); elsewhere the limit is still 30 MB.
   - A1-V2, A1-V3 and A1-V4: not measured.
   - A4-L1: the governance double-record on retry is not addressed.
   - A4-L2: migrations still need the direct database host.
   - A6 and A7: TLS is still logged only.
   - G1b: not started.

## 12. NX-4 and NX-5 checkpoint

- **Base:** main `326276b6` (the PR #90 merge). **Branch:** `claude/laughing-galileo-a53zqr`, offered as one draft PR. Recorded 2026-12-16.
- **Scope:** mission v1.1 §3–§7: a local, development-only vertical slice. No app is registered, no live GitHub or identity provider is called, nothing is deployed, and the TypeScript server stays the deployed authority. Live G2, G1b and production are owner gates (12.6).
- **Not authority:** the ledger (`NX0_LEDGER.json`) is unchanged.

### 12.1 What runs

| Piece | Where | Decision |
|---|---|---|
| Connected-asset data (038) and scan jobs (039) | `db/migrations/038_asset_connections.sql`, `039_code_scans.sql` | ADR-112 §4, ADR-113 §2 |
| GitHub adapter, simulator | `native/crates/nv-github`, `native/apps/nv-github-sim` | ADR-112 §2–3 |
| Connection decisions and the scan judge | `native/crates/nv-authority/src/connection.rs` | ADR-112 §5, ADR-113 §4 |
| Asset store (the tables' only writer) and scan store | `native/crates/nv-authority-pg/src/assets.rs`, `scans.rs` | ADR-112 §4, ADR-113 §2 |
| Asset, webhook, scan and broker routes | `native/apps/nv-control-plane/src/assets.rs`, `scans.rs` | ADR-112 §1, §6; ADR-113 §1, §3 |
| Scan worker (Uranus 3.0.0) | `apps/api/src/modules/uranus/application/scan-worker.ts` | ADR-113 §3, §5 |
| Bridge from the server | `apps/api/src/http/routes/native-assets.ts` (`NV_NATIVE_ASSETS_URL`, loopback only) | The plane decides; the bridge forwards the cookie and a correlation id |
| Pages | `apps/web/src/features/assets/`, `apps/web/src/features/code-security/` | Offered in the workspace contract only where the bridge is configured |

The one-path flow (start, GitHub's install, setup, authorize, callback) was found to lose the `SameSite=Strict` session cookie on GitHub's cross-site redirects in Chromium. The plane now resumes those two requests on its own origin (ADR-112 §2), and the browser slice shows both the loss and the resume.

### 12.2 Final review of the changed trust boundaries

One independent read-only review covered the plane's asset and scan routes, the stores, the adapter, the bridge, the worker and migrations 038/039. Each fix below has a test that fails without it.

| Finding | Severity | Outcome |
|---|---|---|
| A user with read access to one repository of an installation (a collaborator) could connect the whole installation to their own workspace, or hold it against its account: GitHub lists an installation to any user with explicit access to one of its repositories | high | Closed. A connect binds only an installation on the connecting user's own account; any other, an organization's included, is refused and nothing is recorded (`connection.rs`, `assets_flow.rs`) |
| A refused verification wrote the new account into the connection, so the next verification expected it | low | Closed. Facts change only when a verification passes; a second bind is held to the bound account (`tests/assets.rs`) |
| `resumed=0` or a repeated `resumed` made the resume page reload itself | low | Closed. Any `resumed` without the cookie lands refused |
| A signed body resent under another event header took that event's effect | low | Closed. A body takes effect only in its event's shape; a replay under a new delivery id only narrows again (recorded in ADR-112 §6) |

### 12.3 §3 activation gaps

| Gap | Outcome | Commit |
|---|---|---|
| A. Trusted facts for `asset.rs` v2 | Facts come only from GitHub's answers, through the adapter, bound to app, installation, account, repository and workspace; proofs are stored with version, issuer and time and stand a day; a refresh re-issues live authorities on the new proof, a change moves the epoch; every decision is audited with stage, reason, correlation and authority, never a credential or source | `c7098b6b`, `27a42a99` |
| B. Delegation, approvals, active assessment | Not activated. Repository static reading is the only kind | — |
| C. Role verifier | TEMP, PG17 `MAINTAIN`, large objects, `PUBLIC` grants, the pinned `search_path` and a check on every new connection (5-minute lifetime), on PostgreSQL 16 and 17. The native listener stays loopback; asset routes exist only when configured | `8808201f` |
| D. Browser `databases()` | Bounded with the count, by the same 3 s bound | `8808201f` |

A1-V1..V4, A4-L1, A4-L2, A6/A7 and G1b are as 11.7 states them: not changed here. The legacy write refusals, the Corona fix and the retirement ledger are unchanged.

### 12.4 Evidence (local, this branch)

- **Native:** workspace fmt and Clippy (`-D warnings`) clean; `cargo deny` advisories, bans, licences and sources ok; the dependency policy holds for 7 crates.
- **PostgreSQL 16 and 17:** the store's role tests (13), asset store tests (5), the control plane's HTTP flow tests (3: connect, tamper, replay, claims, unreachable installations, wider permissions, all-repositories, provider 404/429/503/timeout, webhooks once, the cookie-less resume, a scan admitted, read through the broker, published, cancelled and fenced), the authority differential (23 cases).
- **Browser:** `native/slice/vertical-slice.cjs` in Chromium on PostgreSQL 16 and 17, leaving no database or role behind; CI job `native-slice`.
- **TypeScript:** the bridge, the pages' models, the worker (Uranus finds the synthetic injection; no source text is published), route policy, codes, configuration registry, contracts, role grants and the runtime role.

### 12.4a Second review (this round)

An independent read-only review of the hardened boundaries found two medium and three low findings, four reproduced; each is closed with a test that fails without its fix (mutation-checked):

| Finding | Severity | Outcome |
|---|---|---|
| A removal event that only revokes did not move the connection's revision, so a verification read before it could restore the removed repository; the connect callback's `bind` had no revision check, so an answer read before a suspension could undo it | medium | Closed. Every applied event moves the revision; the callback reads it before asking GitHub and `bind` records only over it (`ASSET_CHANGED`) |
| The broker counted served blobs by content, the worker by path: a repository with two identical files failed every scan as `publication_invalid` | medium | Closed. Coverage is held to the paths served |
| `hostaddr` (address or `PGHOSTADDR`) could send a "local" address elsewhere without TLS | low | Closed. A non-loopback `hostaddr` needs `verify-full` |
| `complete` was accepted over a file withheld as too large | low | Closed. Withheld files are recorded; `complete` over one is refused |
| Anyone's repository webhook pointed at the route shared the app's delivery bucket, and a comment claimed GitHub redelivers | low | Closed. Counted per GitHub hook id; the claim is corrected (a refused delivery is caught by the day-long proof or redelivered by the owner) |

Also from that review: admission's authority re-read now holds the grant and connection rows (`FOR SHARE`), so a concurrent revocation is ordered with it.

### 12.4b Final security closure

The reviewed candidate `359af2b0` (base `326276b6`) passed CI on push and pull request and alpha.17's automated qualification; that evidence is of that head, not of this closure. An independent source review raised two findings. Both were reproduced first, against `359af2b0`'s code, by tests that force the interleaving and ask PostgreSQL who waits (`native/crates/nv-authority-pg/tests/scan_races.rs`), then closed; each guard is mutation-checked (fifteen removed one at a time, each failing its test).

| Finding | Reproduced | Outcome |
|---|---|---|
| `held()` locked the scan row but read the requester's membership and status, and the authority, without the protection admission had: a revocation committing between a step's read and its commit was not ordered with it | A deselection landed while a publication was between its read and its commit, and the publication then succeeded; a publication did not wait for a revocation written before it; a step accepted a lease that lapsed while it waited | Closed. ADR-113 §9: scan row, then connection and live grants `FOR SHARE` in the order every change takes them, then the requester's standing (an advisory lock that 040's triggers take on every status change and membership removal); reads after the locks; the clock read after the waits. Admission likewise. A change that committed first fences the step; a step that read first stands |
| `reserve_blob()` marked a blob served and counted it before GitHub was asked: a failed, oversized, binary, mis-sized or revoked read became evidence of a read | Yes: coverage was held to reserved files | Closed. ADR-113 §7: reservation (the budget's charge, never refunded) and release are separate; the answer is checked by git's blob id and listed size, and released only in a transaction that judges the step again, after which the text is sent. Coverage is held to released files, a finding citing a line needs released text, and complete needs the worker's own counts and the broker's records to agree |

A second, independent read-only review of this closure confirmed that no change commits between a step's read and its commit, found no deadlock among the steps and changes, and raised four points that are fixed (each with a test that fails without it): steps shared the connection row, and PostgreSQL lets share lockers overtake a waiting change, so steps of an installation's other scans could hold a revocation off past its 2 s bound (shown on PostgreSQL itself; steps now take it exclusively, and exclusive lockers queue in turn); releases were the scan's across attempts, so a second worker could claim what a first was given (now per attempt); admission did not hold the requester's standing (now it does, after recording the scan); and the page refused to show a scan published under the earlier record shape (now shown, without release figures). What it found inherent is listed in 12.5.

Schema: migration 040 (additive: one function, two triggers on the identity tables, new delivery columns and counts with their checks; no grant, policy or row change, and no role needs more than it holds). Evidence: the native workspace on PostgreSQL 16 and 17, the browser slice with the real worker on both, the role and migration tests; listed with the CI runs of the final head in the pull request.

### 12.5 Limitations

- GitHub's live behaviour, a hosted worker and throughput are not shown.
- Maintenance mode does not close the webhook route: deliveries only narrow an authority, and refusing them would keep a revoked one alive until its proof expires.
- In a workspace with more members, only the selecting owner holds the repository's authority (`GranteeMismatch` for others) until membership roles exist.
- Organization installations are refused until a proof of the user's organization role exists; only installations on the user's own account connect.
- A large repository can end `failed` on its budget rather than be partly published.
- A worker stopped mid-scan publishes nothing; the scan returns to the queue when its 60 s lease lapses, until its three attempts are spent.
- The broker knows what it released and to which lease (its release point is a commit), not what the worker received over HTTP or analysed: there is no attestation of analysis. The worker's coverage is a claim, held to the broker's records and shown apart from them.
- `complete` and `eligible` are the worker's word. The broker refuses them only where its own records contradict them; a worker that calls one file eligible and reads it can claim complete. A finding's line is held to its file's release, not to the line existing.
- The steps of one installation's scans follow one another (each holds the connection for milliseconds); the reservation charge is never refunded, so a byte budget much smaller than the default can fail an honest retry.
- The standing lock is an advisory key any connected database role can take; a compromised role could make a suspension or a removal fail at its bound. An owner transaction that removes a membership and then its workspace can deadlock with a scan step; PostgreSQL ends one of them.
- A `TRUNCATE` of the workspace membership (the owner's alone) takes no per-principal lock and is not ordered with scan steps; removing a member row is.

### 12.6 Owner checklist

Exact against this branch. Secret values go into the deployment's secret store as mounted files only: never chat, Git, a PR, logs, artifacts, command lines or documentation. No PAT or owner token is needed.

1. **Review** the draft PR. Merging, deployment and cutover are yours.
2. **Register a development GitHub App** on your personal account (nothing here registers one):
   - Repository permissions **Contents: Read-only** and **Metadata: Read-only**; nothing else; no organization or account permissions.
   - Installable on **Only select repositories** (an all-repositories installation is held, never used).
   - Setup URL `<origin>/api/assets/v1/connections/github/setup`, "Redirect on update" on. Callback URL `<origin>/api/assets/v1/connections/github/callback`. "Request user authorization (OAuth) during installation" **off**.
   - Webhook active, URL `<origin>/integrations/github/webhook`, a secret set; subscribe to **Repository**. For automatic scans (ADR-123) subscribe to **Push** too, once migration 056 and its plane run there: GitHub offers it to an App that may read contents, so no permission is added. Without it a repository followed for its branch is still looked at about once an hour.
3. **Mount four secret files** (generate the two random ones on your own machine, e.g. `openssl rand -base64 48`):
   - the app's private key → `NV_GITHUB_PRIVATE_KEY_FILE` (plane);
   - the app's client secret → `NV_GITHUB_CLIENT_SECRET_FILE` (plane);
   - the webhook secret, as entered in GitHub → `NV_GITHUB_WEBHOOK_SECRET_FILE` (plane);
   - the worker secret, 32+ characters, the same file content for both → `NV_SCAN_WORKER_SECRET_FILE` (plane and worker).
4. **Database** (one PostgreSQL 16 or 17, the server's):
   - Apply migrations 038 to 063 once with the server's runner as the owner (`NV_DATABASE_MIGRATION_MODE=apply`); hosted releases then run with `verify`.
     - Then run the file `node scripts/db-role-grants.js sql <runtime role> <owner role> <database> > grants.sql` writes out, and `DATABASE_URL=<the server's> node scripts/db-role-grants.js check`. The owner runs it where it created the runtime role and has `CREATEROLE`; where it has not (DEPLOY_VPS.md), a superuser does, because the last statements set the runtime role's own settings. The statements give the runtime role exactly the tables `RUNTIME_TABLES` names (`apps/api/src/platform/persistence/role-grants.ts`), and take back the owner's default privileges for it: a table a later migration creates gives the runtime role nothing, so "the runtime role gets nothing" below holds from the moment the table exists. Run the file with `psql --single-transaction -v ON_ERROR_STOP=1 -f grants.sql`, and again after every migration; run again it leaves the same privileges. The check also names a default the owner gives everybody, a role that may switch triggers off, and PostgreSQL 17's `MAINTAIN`. On a database where an earlier release's statements ran, that release's default stays until these run: until then a production server in verify mode reports `role-excess` (503 on every API route), by design.
     - Order of a schema change (NX-6 completion):
       1. As the owner, `GRANT SELECT ON nv_schema_migrations TO <reader>, <writer>;`. This fences a plane built before the schema gate, the development service's among them: it checks its role on every new connection, and refuses one that reaches a relation outside its own profile, which this table is. Such a plane cannot connect again until the grant is taken back. If the upgrade is abandoned, `REVOKE SELECT ON nv_schema_migrations FROM <reader>, <writer>;` lets it start again.
       2. Stop the native plane and let running scans' leases lapse (up to a minute). Back up (`scripts/alpha-db.js backup`).
       3. Migrate (`scripts/alpha-db.js migrate`). Before it applies anything, the runner refuses: a record that is not the release's own (a migration changed since it was applied, one it does not know, or one missing before a later one); default privileges that would let another role write the tables it is about to make (it lists the `ALTER DEFAULT PRIVILEGES … REVOKE` statements to run); a login role that may update `nv_code_scans` and lacks the grant of step 1; and a scan with a live lease or a connected session named `nv-native-authority`. `NV_DATABASE_MIGRATION_ALLOW_ACTIVE_WRITERS=1` overrides only the last of these, for the server's apply mode and for `alpha-db.js migrate`; hosted-alpha production refuses it, and where it is used the log, or `migrate`'s result, says so. A run that is cut off keeps the migrations it finished and nothing of the one it was in: run it again.
       4. Run the runtime role's statements again, and the reader's and writer's grants below. Until then no role but the owner holds anything on a new table.
       5. Start a plane built at the newest migration, then the server.
     - With connected assets the one-command host cannot bring an older schema forward by itself: it starts the plane first, and the plane refuses the older schema before the server could migrate it. Migrate with `alpha-db.js migrate` before starting the host.
     - The schema gate: a plane neither starts nor writes unless the record of migrations, every id and checksum of it, is the one it was built for, and none is being applied (the runner holds an advisory lock that each of the plane's writes takes shared). It looks again every 30 seconds, and stops when the schema has moved. So every migration ships with a plane built at it. Reads are not gated: they are answered from one snapshot, by a plane that is stopping.
     - 040 adds two triggers on the identity tables. They take an advisory lock and change no grant, so the server's existing roles need nothing new.
     - 041 (NX-6) adds a finding's evidence and a released file's line count. Both are checked columns on tables the writer already holds.
     - 042 (NX-6) adds the finding-decisions table, under row security. The writer needs it, as below. The runtime role gets nothing.
     - 043 (NX-6) adds a scan's stage and progress, and the stage on a scan's audit rows. Its header calls it additive, and its columns are, but its check that a scan in a terminal state has the stage `finished` is not additive for a plane built before 043: that plane never writes the stage, so every scan end it records (a publication, a cancellation, a lapsed lease's sweep) fails the check. Apply 043 with the plane stopped, and start only a plane built at 043 or later. Do not undo 043 to run an older plane: the runner has no down migrations, dropping its columns by hand leaves its row in `nv_schema_migrations`, and the stages recorded are lost. Roll forward: ship a plane built at the newest migration. Restore the backup taken before migrating only to abandon the release, and with the plane stopped. A first deployment applies 038 to 056 before the plane starts, so it has no such writer.
     - 044 (NX-6, ADR-114) adds six dependency-intelligence tables under row security: a scan's inventory and its components, an asset's lookup consents, the lookup cache, a scan's lookups and a finding's advisories. The writer needs them, as below, with DELETE on the lookup cache to evict stale answers. The runtime role gets nothing.
     - 045 (NX-6) adds the nullable column `nv_asset_audit.finding_id`, under 042's finding-id check: a triage row names the finding it concerns. No grant changes.
     - 046 and 047 (NX-6) add one nullable, checked column each: the attempt a dependency lookup was charged to (with a partial index for the sweep of lookups never answered), and how far a finding's advisories were bound at publication. No grant changes.
     - 048 (NX-6 continuation, mission §6) adds four site tables under row security: a workspace's sites (domains and hosts, no provider), their control challenges, their monitoring policies and the observations admitted under them. The writer needs them, as below. The runtime role gets nothing.
     - 049 (NX-6 continuation) adds two partial indexes on `nv_code_scans`, which the claim of a scan orders workspaces by. No row, table or grant changes.
     - 050 (NX-6 completion) counts a read of a control challenge before it is made, names who asked for an observation, and ties an observation's policy to its own site and workspace. The writer needs DELETE on the sites, the challenges and the observations as well: what is past its retention of 90 days is removed.
     - 051 (NX-6 completion) adds `nv_code_scan_manifests`, what the manifests released to a scan's attempt state, which is all a dependency lookup may name, and ties a kept advisory to the lookups that answered it. The writer needs SELECT, INSERT and DELETE on the new table. The runtime role gets nothing.
     - 052 (NX-6 completion) adds when a scan was last claimed and the seconds its earlier attempts held a lease for, and replaces one of 049's indexes. No grant changes.
     - 053 (NX-6 completion) adds what a repository's branch was last seen at. No grant changes.
     - 054 (NX-6 completion) asks who may read a scan and its findings once per statement. No grant changes.
     - 055 (NX-6 completion, ADR-122) adds a policy's schedule, when a site was first proven, and `nv_asset_site_suspensions`, an operator's stop to reads of sites. The writer needs SELECT on the new table and nothing more. The runtime role gets nothing.
     - 056 (NX-7, ADR-123) adds `nv_asset_watches`, what owners approved to be scanned on its own, and `nv_asset_events`, the changes learned of, both under row security, and says of each scan why it exists. The writer needs SELECT, INSERT and UPDATE on the first, those and DELETE on the second, and now DELETE on `nv_code_scan_files` too. The runtime role gets nothing. Nothing is scanned on its own until an owner turns it on, and with `NV_AUTOMATIC_SCANS=0` on the plane none is queued, whatever owners turned on; those queued already finish.
     - 057 (NX-7, ADR-125) adds the operator's feed of advisories (`nv_advisory_feed`, `nv_advisories`, `nv_advisory_packages`), and what it says of each repository's inventory (`nv_asset_advisory_judgements`, `nv_asset_advisories`, both under row security). The writer needs SELECT, INSERT and UPDATE on four of them, and SELECT, INSERT and DELETE on the packages. The runtime role gets nothing. Nothing is read or judged unless the plane is given a file, `NV_ADVISORY_FEED_FILE`.
     - 058 (NX-7, ADR-127) adds what was claimed of a repository, on what evidence, and whether it still stands: eight tables under row security, and one row for the whole deployment that says which rules its scans are held to (`nv_assurance_rules`). The feed's one row learns when a plane last read its file (`read_at`), which the writer may write already. The writer needs SELECT, INSERT and UPDATE on that one, on `nv_assurance_standings` and on `nv_assurance_reviews`, and SELECT and INSERT on the six that are only added to. The runtime role gets nothing. The plane asks about these on its own as soon as it serves repositories; it reads its database and nothing else for it.
     - 059 (NX-8, ADR-125) adds what the operator's feed of advisories says that it covers (`nv_advisory_coverage`, under row security: the plane's own work alone reads it) and the states of the feed that were taken (`nv_advisory_feed_history`), when the feed was made and its source, and which packages of an inventory it did not cover. The writer needs SELECT, INSERT and DELETE on both tables, and now DELETE on `nv_advisories` too. The runtime role gets nothing. A feed that was taken before says nothing of what it covers: what passed by it is not known to hold until one that does is taken.
     - 060 (NX-9, ADR-125, second addendum) has the feed speak to each workspace of its own packages alone. It adds seven tables under row security: the lists of packages that are given out (`nv_advisory_lists`, `nv_advisory_list_names`), what each source's part of the feed was made from (`nv_advisory_snapshots`) and which records its archives lack (`nv_advisory_lacks`), and what each workspace was told, with its earlier texts and the claims that it put in doubt (`nv_workspace_advisories`, `nv_workspace_advisory_texts`, `nv_assurance_doubts`). It adds row security to three tables that had none, and it takes what each workspace was told, and those claims, from the matches and answers that are there; no row is removed. What the judgements before it called covered, and of what date, was so for everybody at once, and is taken back. The writer needs SELECT, INSERT and UPDATE on the snapshots and on what a workspace was told, SELECT and INSERT on the names, the earlier texts and the claims, those and DELETE on what the archives lack, and all four on the lists. The runtime role gets nothing. A feed that was taken before names no list, so nothing is covered until one of the third form is made and taken.
     - 061 (NX-9, ADR-127, second addendum) lets a record of a build be signed. It adds one row for the whole deployment that says when the operator's file of trusted builders was last read (`nv_provenance_trust`), and three tables under row security: the keys in that file (`nv_provenance_signers`), which the plane's own work alone reads, and beside a workspace's record who signed it (`nv_assurance_signatures`) and whether that counts now (`nv_assurance_signature_standings`). A record has its envelope beside it, and a claim says whether its record came in one. No row changes, and every record that is there stays one that nobody signed. The writer needs SELECT, INSERT and UPDATE on the file's one row and on whether a signature counts, SELECT and INSERT on the signatures, and SELECT, INSERT and DELETE on the keys. The runtime role gets nothing. No signature counts unless the plane is given a file, `NV_PROVENANCE_TRUST_FILE`.
     - 062 (NX-9) has the database work out the key of an account of today, so that a first sign-in no longer counts rows in the earlier product's tables as the runtime role. Two functions are replaced; no table, row or index changes. The runtime role loses every right on those 57 tables and one view, and on all sequences: run its statements after this migration and never before it, or nobody new can sign in. The reader's and the writer's grants do not change.
     - 063 (NX-9) asks who may read the record of the activity, the decisions about findings and the inventories of packages once per statement, as 054 did for scans and findings. Whoever could read a row can, and nobody else. Three policies are written anew; no table, index or grant changes.
   - As the owner: `REVOKE TEMPORARY ON DATABASE <db> FROM PUBLIC;`
   - Reader: `CREATE ROLE <reader> LOGIN PASSWORD '<secret>' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;` then `GRANT SELECT ON nv_account_sessions, nv_identity_principals, nv_account_workspaces, nv_account_workspace_members, nv_schema_migrations TO <reader>;`
   - `node scripts/db-role-grants.js native <reader> <writer>` writes the reader's and the writer's statements as one file, which the owner runs whole with the plane stopped. The lists here are the same ones, for reading.
   - Writer, created the same way, then:
     - `GRANT SELECT ON nv_identity_principals, nv_account_workspaces, nv_account_workspace_members, nv_schema_migrations, nv_asset_site_suspensions TO <writer>;`
     - `GRANT SELECT, INSERT, UPDATE ON nv_asset_issuers, nv_asset_connections, nv_asset_repositories, nv_asset_grants, nv_asset_watches, nv_code_scans, nv_code_scan_lookups, nv_asset_site_policies, nv_advisory_feed, nv_advisory_snapshots, nv_asset_advisory_judgements, nv_asset_advisories, nv_workspace_advisories, nv_assurance_standings, nv_assurance_reviews, nv_assurance_rules, nv_provenance_trust, nv_assurance_signature_standings TO <writer>;`
     - `GRANT SELECT, INSERT ON nv_asset_proofs, nv_asset_webhook_deliveries, nv_asset_audit, nv_code_scan_findings, nv_code_finding_decisions, nv_code_scan_inventories, nv_code_scan_components, nv_asset_dependency_consents, nv_code_scan_finding_advisories, nv_assurance_records, nv_assurance_components, nv_assurance_claims, nv_assurance_needs, nv_assurance_changes, nv_assurance_revocations, nv_advisory_list_names, nv_workspace_advisory_texts, nv_assurance_doubts, nv_assurance_signatures TO <writer>;`
     - `GRANT SELECT, INSERT, DELETE ON nv_code_scan_manifests, nv_advisory_packages, nv_advisory_coverage, nv_advisory_lacks, nv_advisory_feed_history, nv_provenance_signers TO <writer>;`
     - `GRANT SELECT, INSERT, UPDATE, DELETE ON nv_asset_connect_states, nv_asset_events, nv_code_scan_files, nv_dependency_lookup_cache, nv_asset_sites, nv_asset_site_challenges, nv_asset_site_observations, nv_advisories, nv_advisory_lists TO <writer>;`
   - Both addresses end `?sslmode=verify-full` (add `&sslrootcert=<mounted CA file>` for a private CA). The plane refuses any other mode for a database beyond its host, and refuses a role that holds more than its grants.
5. **Configure the three processes** (12.7): server `NV_IDENTITY_PROVIDER=clerk`, `NV_NATIVE_ASSETS_URL=http://127.0.0.1:7810`; plane `NODE_ENV=production`, `NV_NATIVE_LISTEN=127.0.0.1:7810`, `NV_NATIVE_AUTHORITY_DATABASE_URL` (reader), `NV_NATIVE_ASSETS_DATABASE_URL` (writer), `NV_GITHUB_APP_ID`, `NV_GITHUB_APP_SLUG`, `NV_GITHUB_CLIENT_ID`, `NV_PUBLIC_ORIGIN=https://<origin>`, the four file variables, `NV_SCAN_RULESET_DIGEST=fe8424185bbd58c6ce6a2f390823911941eb9e15d88cf551da3c297d32de48c4` (Uranus 3.0.0's, from `apps/api/src/modules/uranus/domain/uranus-ruleset.ts` at the commit you deploy); worker `NV_SCAN_BROKER_URL=http://127.0.0.1:7810`, `NV_SCAN_WORKER_SECRET_FILE`, `NV_SCAN_WORKER_NAME`. Leave `NV_GITHUB_ALLOW_LOOPBACK_HTTP`, `NV_GITHUB_API_BASE`, `NV_GITHUB_WEB_BASE` and `NV_DEPENDENCY_LOOKUP_BASE` unset (the plane refuses the last in production). Dependency lookups stay off until `NV_DEPENDENCY_LOOKUPS=1` is set on the plane, and only with the owner's approval for that deployment (ADR-114); each asset then needs its owner's consent as well. Leave `NV_SITE_PROBE`, `NV_SITE_PROBE_LOOPBACK_PORT` and `NV_SITE_PROBE_FIXTURES` unset too: a public site check is written (ADR-121) and neither shipped in any image nor authorised, and in production the plane refuses to start with a lab's probe or with either of the other two set (ADR-119).
6. **Gates before hosted use**, none met here: A6/A7 on the hosted database; G1b (real Clerk sign-in) and the real-device checks; B8.
7. **Live G2**: one bounded verification on an owner-approved synthetic repository of your personal account, only after items 2–5 and your confirmation.
8. When the GitHub profile retires, remove the GitHub-side webhooks made before retirement (11.7 item 8).

### 12.7 Development deployment

One host, three processes, one database. Only the server listens beyond the host. NX-6 supervises the three from one command, `scripts/genesis-host.js`, which splits their environments as below. NX6_GENESIS.md section 5 has the image and the approval it needs.

| Process | Command | Listens | Reaches |
|---|---|---|---|
| Server | `node apps/api/src/main.ts` | the platform's port | the database (`DATABASE_URL`, normalised to `verify-full`); the plane on loopback |
| Control plane | `target/release/nv-control-plane` (`cargo build --release --locked -p nv-control-plane`) | `127.0.0.1:7810` only; any other address refused | the database twice (reader, writer), `api.github.com` and `github.com` over rustls |
| Scan worker | `node apps/api/src/modules/uranus/application/scan-worker.ts` | nothing | the broker on loopback only; never GitHub, a registry or the database |

- **Database.** TLS `verify-full` on every connection beyond the host, in both runtimes. Four roles: the owner (migrations only), the server's runtime role (nothing on the native tables), the plane's reader and its writer (exactly 12.6 item 4, verified on every new connection, replaced every five minutes). Row security keys every native table on the request's workspace or the system scope.
- **Ingress.** The browser reaches the plane only through the server's bridge (`/api/assets/v1/*`, `/api/code-security/v1/*`), which forwards the cookie, a correlation id and a scan request's `Idempotency-Key`. GitHub reaches `POST /integrations/github/webhook`: held to a per-sender rate, then relayed whole (1 MiB at most) for the plane's signature check. Where `NV_STAGING_ACCESS` is on, that POST alone passes the staging boundary (ADR-112 §6); everything else still needs a staging credential.
- **Lifecycle.** Start the plane, then the server, then the worker. The plane refuses to start, with the reason and never a secret, on any misconfiguration: an unreadable address, a database without `verify-full`, a role with more than its grants, a missing file or variable, a ruleset pin that is not 64 hex. Health: `GET /healthz` on the plane (loopback) and on the server. Stop with SIGTERM: the plane and the server shut down gracefully, the worker finishes or abandons its current scan (12.5) and exits. A worker the broker will not run (another engine or ruleset) exits 1 and says so; a supervisor that restarts it will see the same refusal until the pin or the build matches.
- **Credentials.** GitHub App key, client secret, webhook secret and worker secret are files the secret store mounts, read once at start; none is logged, passed on a command line, stored in the database or sent to the browser or the worker. Installation tokens are minted per repository with exactly `contents: read` and `metadata: read` and live in the plane's memory only.

## 13. Capabilities against the asset-centric architecture

- **Recorded:** 2026-12-16, at `cf263249`. The ledger's `capabilities` array holds 40 rows, one per capability of the seven engines. Each row gives the location, the current behaviour, whether it needs the GitHub session, the disposition, the target boundary and the rationale. `test/nx0-ledger.test.js` holds them.
- **New disposition:** `replace`. The capability is kept but re-implemented on the native asset path: the asset authority, the broker and workspace-keyed rows. Surface rows keep the four dispositions of §2.
- **Counts:** 8 retain, 8 refactor, 9 replace, 4 retire, 11 defer. 25 rows need the GitHub session today; none of them is retained as it is.
- **Not authority:** nothing is activated. Every row reads `not active`. The TypeScript server stays the deployed authority (§12).

Target boundaries use `asset.rs` v2 terms: kind · purpose · actions · stages. "All stages" means admission, pre-action and pre-publication.

| Engine | Capability | Disposition | Target boundary (next milestone) |
|---|---|---|---|
| Uranus | Analysis engine, Uranus 3.0.0 | retain | repository · static-analysis · run-analysis · pre-action, in the scan worker |
| Uranus | Audit read with the session's token | replace | repository · static-analysis · read-metadata, read-content, run-analysis, publish · all stages: scan job and broker (ADR-113) |
| Uranus | Dependency advisories, licences, exploit intelligence | defer | repository · static-analysis · run-analysis · pre-action; lookup outside the worker |
| Uranus | Audit watch | defer | repository · monitoring · run-analysis, publish · all stages |
| Uranus | Kept history, clocks, metrics | replace | repository · static-analysis · publish · pre-publication (039 rows) |
| Uranus | Triage decisions | refactor | repository · static-analysis · publish · pre-publication; keyed by workspace and asset |
| Uranus | Merge gate | retire | none: the governed merge retires |
| Quasar | Secret detection and fingerprints | retain | repository · static-analysis · run-analysis · pre-action, inside Uranus |
| Quasar | Tree, blob and archive scan with the session's token | replace | repository · static-analysis · read-metadata, read-content, run-analysis, publish · all stages |
| Quasar | History scan | replace | repository · static-analysis · read-content, run-analysis, publish · all stages; broker history read not built |
| Quasar | Credential liveness check | defer | cloud-account (to confirm) · active-assessment · probe · admission, pre-action; consent and approval |
| Quasar | Supabase readability probe | defer | host · active-assessment · probe · admission, pre-action; consent and approval |
| Quasar | Findings, verifications, accepted risk | refactor | repository · static-analysis · publish · pre-publication |
| Pulsar | Per-repository hook creation | retire | none |
| Pulsar | Per-repository webhook intake | retire | none: the App-level webhook replaces it (ADR-112 §6) |
| Pulsar | Event normalization and risk | refactor | repository · monitoring · read-metadata, publish · admission, pre-publication |
| Pulsar | Live stream hub | retain | repository · monitoring · publish · pre-publication |
| Pulsar | Activity feed | replace | repository · inventory · read-metadata · admission, pre-action; pull requests and issues need a wider manifest |
| Kepler | Evaluation, simulation, control mapping | retain | unchanged; acts on no asset |
| Kepler | Policy lifecycle, exceptions, audit chain | refactor | repository; rows keyed by workspace and asset |
| Kepler | Role from the GitHub collaborator permission | replace | repository · the authority's grantee and role · all stages |
| Kepler | Enforcement engine | refactor | repository · all stages; actions on rows this server owns |
| Kepler | Templates and repository baseline | replace | repository · inventory · read-metadata · admission, pre-action |
| Kepler | Signed outbound governance webhooks | retain | unchanged |
| Kepler | Signed evidence exports | refactor | repository · publish · pre-publication |
| Kepler | Repository audit policy file | retain | repository · static-analysis · read-content · pre-action |
| Corona | Evidence ledger | retain | unchanged |
| Corona | Evidence chain key (repository and identity) | refactor | repository · publish · pre-publication; workspace and asset key |
| Corona | Snapshot and emergency manifest read | replace | repository · inventory · read-metadata, read-content · all stages |
| Corona | Snapshot signatures and comparison | retain | unchanged |
| Corona | Restore, reset, reference restore | defer | none in `asset.rs` v2, which has no write action; consent and approval |
| Corona | Write containment | defer | decided with restore |
| Corona | Access surface | defer | repository · inventory · read-metadata · admission, pre-action; needs a wider manifest |
| Parallax | Deployed-site check | defer | domain · active-assessment · probe, publish · all stages; consent and approval |
| Parallax | Rendered audit | defer | domain · active-assessment · probe, publish · all stages; consent and approval |
| Parallax | Email policy (SPF, DMARC) | defer | domain · monitoring · read-metadata · admission, pre-action |
| Neural | Correlation graph and paths | refactor | repository · inventory · read-metadata · admission (`workspace.neural`) |
| Neural | Readings through session routes | replace | repository · inventory · read-metadata · admission: the plane's asset and scan reads |
| Neural | Live events connect | retire | none |
| Neural | Containment actions | defer | decided with Corona's rows |

**Before any of these activates, the next milestone must build:**

1. Grants beyond a repository's static reading. Only inventory and static analysis are granted (`connection.rs` `STATIC_PURPOSES`). Domain, host and cloud-account assets need DNS or HTTPS proof verifiers and trusted issuers.
2. Stored consent and approval records, with an approver who is neither the grantee nor the delegator. `asset.rs` already checks them, but nothing stores them. Active assessment (site checks, probes, credential checks) stays inactive until the owner approves it.
3. Broker reads beyond the tree and blobs: commit history, archives and repository metadata. Also expand-only, workspace-keyed rows for triage, exposure records, evidence and governance.
4. Workspace membership roles in place of GitHub collaborator permission, and the owner's decisions on any wider App manifest and on cutover.
