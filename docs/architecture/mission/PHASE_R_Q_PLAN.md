# Phases R and Q: the plan for the owner's authorization

**Status:** proposed on 5 December 2026. Nothing below runs without the owner's
word.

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
| Owner decisions recorded | ADR-087's React chrome deferred, not fulfilled; ADR-093's DOM deviations reviewed |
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
database are not touched. Each step needs the owner's authorization, given in
this order:

1. **The staging service's build.** It must build with ADR-091's command,
   `npm ci && npm run build && npm prune --omit=dev`, as `render.yaml` does,
   and start with `npm start`. The server refuses to start without the built
   page.
2. **The staging service's environment.**
   - Remove `NV_QUALIFICATION_CAPABILITIES`: a server that still carries it
     refuses to start.
   - Check the rest against [DEPLOY_RENDER_NEON.md](../../operations/DEPLOY_RENDER_NEON.md),
     section 3, before deploying.
   - Deploys stay manual: the drills refuse a service that deploys on its own.
3. **The databases.** Two isolated Neon branches:
   - the staging cohort branch the service uses;
   - an isolated restore branch, with its reviewed target fingerprint.
4. **The GitHub fixtures.** The sandbox repository, the permanent fixtures,
   and the GitHub App for live events
   ([ALPHA17_LIVE_DISPATCH.md](../../operations/ALPHA17_LIVE_DISPATCH.md)).
5. **The bindings.** The repository variables `ALPHA17_*` name the staging
   targets, and the `alpha17-live-qualification` environment holds the live
   credentials. The owner sets them. They are never pasted into a
   conversation.
6. **The operator key.** The owner generates the Ed25519 operator key on
   their own device, with `scripts/alpha17-operator-record.js keygen`, and
   signs the drill report. The key never enters the repository, an
   environment or a job.

## 3. Migration safety and historical compatibility

- **Migrations.** 001 to 033 run forward only.
  - 032 and 033 each add one nullable column to `nv_code_audits`, so the
    previous release runs against the migrated schema unchanged.
  - 033 has run only on isolated test databases.
  - Phase R applies the pending migrations to the staging cohort branch only,
    after the encrypted pre-deploy backup, and verifies them through
    `/readyz`.
- **Production.** Production's database stood at 032 at the baseline. A merge
  into `main` deploys there, so 033 would then run on production (see
  section 6).
- **The rename.** It changes no persistent identifier, so it needs no data
  migration (ADR-098):
  - cookies, storage keys and service-worker caches keep their `nv_` and
    `nv-` names;
  - the offline queue keeps its database;
  - the key derivation keeps its labels, so sessions and stored tokens
    survive the deploy.
- **Compatibility checks in Phase R**, against the previous staging release:
  - a session opened before the deploy stays valid after it;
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
  - An encrypted pre-deploy backup is taken.
  - One restore is made into the isolated restore branch. The workflow
    runner executes and attests it, and rechecks the destructive target
    through a live database session.
  - No dump is kept in the source, in Actions artifacts or on the service's
    disk.
- **Rollback.**
  - The previous staging deploy is redeployed, as in runbook 06.
  - The migrated schema stays, which is valid because 032 and 033 are
    additive.
- **Forward repair.**
  - A failed migration is repaired by a new migration. An applied migration
    is never edited.
- **For production, later.** Restore and rollback are proven for staging
  only. Production needs its own encrypted backup immediately before any
  deploy that the owner authorizes.

## 6. Exceptions, risks and limitations

| Item | Treatment |
|---|---|
| ADR-087: React does not own the chrome | Deferred by the owner to the enterprise interface redesign; recorded as deferred, not fulfilled |
| ADR-093: DOM deviations | Reviewed by the owner; each is held by a spec |
| Production auto-deploys from `main` with `npm ci --omit=dev` (BASELINE.md) | **Blocking for Phase H.** A merge into `main` would deploy this release with a build that makes no page, and the server refuses to start without one. Before any merge, the owner changes the production build command or turns off auto-deploy. A merge also runs migration 033 on production. |
| `main` has no branch protection and no ruleset | No required check gates a merge; merging stays the owner's act. Protection settings are the owner's. |
| The repository is public; the project is proprietary, with no licence by decision | The source is visible though not licensed. Infrastructure identifiers and the roadmap stay out of the repository. |
| Alpha.17's activation envelope is run-minted | It binds what ran, not who approved it. The nonce ledger lives in a CI cache, and losing the cache reopens replay of an unexpired approval. Separation of duties rests on the owner's review. |
| Identifiers that keep the earlier name | Each has a stated reason (ADR-098). Moving the Render service, the webhook headers, the policy path or the SARIF identity is the owner's to schedule. |
| Product version 5.3.0-alpha.17.0 | Kept. The roadmap names "Beta 0.0.1", and the October plan names `0.0.1-beta.1` for a qualified beta. The version moves only on the owner's decision. |
| Free-tier hosting | Cold starts and scale-to-zero waits are measured by the drills; they are not service objectives |
| Uranus measurements | They come from a shared container and compare versions; they are not production latency |
| `test/package-release.test.js` fails in a checkout under the system temporary directory | The check that the output lies outside the source root cannot separate the two there. It passes in a normal checkout and in CI. |

## 7. Acceptance criteria

### Phase R: the dress rehearsal

R passes when all of the following hold for one candidate:

1. The candidate is deployed to the staging service, and `/api/version`
   reports its tree, page and server digests.
2. The pending migrations are applied to the staging cohort branch after the
   encrypted backup, and `/readyz` reports 033.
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
7. The manual assistive-technology check is recorded on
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

- merging PR #82 into `main`, after the production build prerequisite of
  section 6;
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
| Section 0.1: keep "Beta 0.0.1" | The release identity is 5.3.0-alpha.17.0 | Discrepancy. Unchanged without the owner's decision; see section 6. |
| Section 8.0: 196 typed modules and 18 React component files | 197 typed modules, and 18 React component files plus the entry, all under `apps/web/src`, with no JavaScript | Counted at the head; no action |
| Sections 1.3 and 5.8A: restrained monochrome, near-black `#171717`, no unapproved gradients | The interface keeps its violet gradients | Discrepancy. It belongs with the deferred chrome in the approved redesign; the owner's acceptance for G0 is asked. |
| Section 1.4: shared product metadata, with `apps/web/src/app/product.ts` as the seam | The name lives in `packages/contracts/src/product.ts`, re-exported by the page and the release identity | Done (ADR-098) |
| Section 1.4: persistent state; qualify cache purge, session transition, restore and rollback | No persistent identifier changed. The existing tests hold the purge and the sessions. | Hosted restore and rollback in Phase R |
| Section 1.4: external accounts (repository, GitHub App, OAuth, webhooks, DNS) | Unchanged | The owner's, as listed in the report |
| Section 6A.9.1A: shared package and release contracts, and the DOMPurify pin | DOMPurify 3.5.1 is bundled and pinned by `test/package-contract.test.js`; vendoring stays retired | Done |
| Section 6A.3: workers receive no identity or credential state | The worker starts with an empty environment and loads no route, session, store or provider client | Done (ADR-097) |
| Section 9.1: retirements (offline queue, private caching, repository create and delete, OAuth scopes) | Not started | After G0. The offline queue's database kept its name partly because the queue is to be retired. |
| Section 8B.6, INF-01, a G0 gate | Not yet evidenced | Produced in Q; four parts are owner decisions |
| HAND02's runs, "refresh before acceptance" | Superseded by later heads' runs | Q records the frozen head's runs |
| Sections 0.3 and 10.1: no automatic merge; keep sensitive context out of public repositories | PR #82 is a draft, PR #84 is untouched, and the roadmap is not in the repository | Held |
