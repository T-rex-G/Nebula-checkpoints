# NX-6 Genesis: integrated product delivery record

This record covers milestone NX-6, which follows the merge of pull request 91
(main `d7191f85`). It holds the measurements, decisions and deferrals the
milestone produces, in the order the work happened. Claims carry the run,
file or command that shows them. Each section is of its own day: **the state
is section 16** (23 and 24 December 2026), and 16.7 lists the earlier sentences that
are no longer so.

## 1. Starting point

- Main `d7191f85` is the merge of pull request 91. Its tree is identical to
  the qualified head `f3e67af2` (`git diff f3e67af2 d7191f85` is empty).
- The account workspace serves three pages: Integrations, Assets and Code
  Security (`apps/web/src/account/WorkspaceShell.tsx`). Every other contract
  page shows "Not assessed".
- Every legacy engine route answers 401 in account mode
  (`apps/api/src/composition/account-route-table.ts`), and account mode
  marks each legacy capability "Not connected". The legacy engines run only
  in the GitHub-profile deployment.

## 2. Hosting inventory (read-only, 17 Dec 2026)

Nothing was created, woken, deployed or changed. The four services below
belong to this project; the workspace's four other services do not and are
out of scope.

| Render service (role) | Branch | State | Plan |
| --- | --- | --- | --- |
| `srv-db6fdqfavr4c73b9io5g` (legacy staging) | `claude/failed-ci-pr-merge-399ykp` | running | free |
| `srv-db6fe3vlot8c73a0u3s0` (staging restore) | `claude/failed-ci-pr-merge-399ykp` | suspended | free |
| `srv-dcddjcuq1p3s73eg67e0` (G1a qualification) | `claude/failed-ci-pr-merge-399ykp` | suspended | free |
| `srv-dabg6ufqj5pc739takeg` (public alpha) | `main` | suspended | free |

All four have automatic deploys off and start with `npm start`, which runs
the Node server alone. None of them can run the control plane or the scan
worker, so none can host the NX-4/NX-5 asset and scan path as configured.

| Neon project | Branches |
| --- | --- |
| `dark-lake-42832061` (staging) | `cohort` (default), `qual-g1a-20261210`, `g1a-accounts-20261209`, `rehearsal-035-20261207`, `recovery-032-20261207`, `restore` (archived) |
| `ancient-field-09975665` (alpha.17 cohort) | `main` and three recovery branches, all archived |

## 3. Continuous integration

### 3.1 Measured critical path, before

The measurements come from the push run of the final closure head
(run 49921514987) and the alpha.17 qualification run of the same head
(run 49921525345). The timings come from the job and step timestamps that
the Actions API returns.

**Developer feedback (`ci.yml`): 25 min 25 s.** The run starts at 22:31:07
and its gate finishes at 22:56:32. The critical path is:

1. `verify`: 11 min 08 s. Its longest steps are `npm test` (4 min 54 s),
   `test:multi-instance` (1 min 36 s), `test:database-resilience` (1 min 00 s)
   and `test:composition-postgres` (42 s).
2. `browser`, 12 shards. It starts only after `verify` because of
   `needs: verify`. The slowest shard is 1 at 13 min 36 s, of which
   `test:e2e` is 12 min 53 s. The fastest shard is 10 at 6 min 53 s.
   Shard 1 holds the two heaviest specs: `dom-contract.spec.js` (about 128 s)
   and `command-palette.spec.js` (about 104 s).
3. `release`: 25 s. `ci-gate`: 6 s.

`native` (5 min 54 s), `native-slice` (6 min 12 s), `server-compiled`
(5 min 12 s) and `integration` (3 min 35 s) run in parallel with `verify`.
None of them is on the critical path.

**Release qualification (`public-alpha-alpha17.yml`): 2 h 01 min.** The
`automated` job takes 2 h 00 min 58 s. Its step "Build candidate twice and
freeze bytes" takes 6541 s (1 h 49 min). That step builds the archive twice,
compares the bytes, then runs the whole browser suite against the extracted
candidate one slice after another on a single runner
(`scripts/qualify-candidate-archive.js`, the slice loop after "Each slice is
the command a CI shard runs"). `test:runtime:matrix` takes 533 s
(470 programs). The workflow runs on every pull request push.

### 3.2 Node 20 action runtimes

Each job carried the annotation "Node.js 20 is deprecated. The following
actions target Node.js 20 but are being forced to run on Node.js 24". Every
pinned action was a v4 release:

| Action | Pinned before | Pinned now (node24) |
| --- | --- | --- |
| `actions/checkout` | `11d5960a` v4.4.0 | `3d3c42e5aac5ba805825da76410c181273ba90b1` v7.0.1 |
| `actions/setup-node` | `49933ea5` v4.4.0 | `8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce` v7.2.0 |
| `actions/cache/restore`, `actions/cache/save` | `0057852b` v4.3.0 | `55cc8345863c7cc4c66a329aec7e433d2d1c52a9` v6.1.0 |
| `actions/upload-artifact` | `ea165f8d` v4.6.2 | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` v7.0.2 |
| `actions/download-artifact` | `d3f86a10` v4.3.0 | `9000827ccba6bdab643e8b6fd33ac0654aef8333` v8.0.2 |

Each new commit is the tag's own commit, read with `git ls-remote` and a
shallow clone of the tag, and each `action.yml` declares `using: node24`.
The behaviour changes between v4 and these releases, checked against our
use:

- checkout v6 keeps persisted credentials in a separate file, and v7
  refuses fork pull request code under `pull_request_target` and
  `workflow_run`. Every checkout here sets `persist-credentials: false`, and
  no workflow uses either trigger.
- setup-node v5 to v7 turn on caching automatically only when
  `package.json` names npm in `packageManager` or `devEngines`. Ours names
  neither, so a job without `cache: npm` still caches nothing. v7 removes the
  dummy `NODE_AUTH_TOKEN`, which matters only with `registry-url`; no
  workflow sets it.
- cache v5 and v6 change only the runtime and module format.
- download-artifact v8 fails on a digest mismatch by default
  (`digest-mismatch: error`). This adds a check and removes none.

The workflow contract tests pin these commits
(`test/public-alpha-workflow-contract.test.js`, `test/native-ci-contract.test.js`).

### 3.3 DEP0040 (`punycode`)

The two runs logged 95 `[DEP0040] DeprecationWarning: The punycode module is
deprecated` lines across 33 jobs. Each one directly follows either
"Attempting to download 26.15.0..." (setup-node's main step) or
"Post job cleanup." (an action's post step). None comes from a repository
step: `npm test`, lint and the browser tests emit none.

The old bundles call the built-in module: setup-node v4.4.0 twice, cache
v4.3.0 four times, upload-artifact v4.6.2 twice and download-artifact v4.3.0
once (`require("punycode")` in each `dist/`). The new releases call it zero
times. Locally, `uri-js` (through `eslint` → `ajv@6`) bundles its own copy
and does not load the built-in module.

### 3.4 After

The first push with the new pins was run 49954073348 (head `df18c2ad`). All
19 jobs carried no Node 20 annotation, and their logs held no `DEP0040`
line. The run took 26 min 31 s, so the critical path itself did not move:
that is what §3.5 is for. The alpha.17 qualification of the same head passed
(run 49954131873).

### 3.5 Proposals that need the owner

These change how checks run or when qualification runs, so they are
proposals only. Every existing gate stays as it is until the owner decides.

1. **Run browser shards beside `verify`.** Dropping `needs: verify` from
   `browser` would bring the developer path from about 25 min to about
   14 min. Every check stays required through `ci-gate`. The cost: when
   `verify` fails, twelve browser runners run anyway.
2. **Balance shards by measured duration.** Shard 1 takes twice as long as
   the median shard. Balancing by duration would bring the slowest shard to
   about 9 min.
3. **Spread candidate qualification across runners.** The alpha.17 browser
   slices could run as matrix jobs against the frozen archive, fetched by
   digest. That would take the 1 h 49 min step to about 15 min with the same
   bytes and the same assertions.
4. **Separate release qualification from pull request feedback.** Run
   alpha.17 on ready-for-review or on a label rather than on every push.

## 4. Evidence model, version 1

Before this milestone, the scan worker kept only nine fields of each Uranus
finding (`findingRows` in `apps/api/src/modules/uranus/application/scan-worker.ts`).
Every field that says how a finding was reached was dropped. Migration 041
keeps them as `evidence` on each finding. Each layer has its own check:

| Layer | What it does |
| --- | --- |
| Worker (`evidenceOf`) | Builds version 1 from the engine's own fields: `kind` (fact, pattern, traced or surface); `trace` (up to 32 steps, each with path, line, role and the engine's note, and `traceTruncated` when cut); `reach` (method, route, guard, framework); `origin`; `blocker` and `check` for a lead to confirm; `standards` (CWE, OWASP 2025, Top 25 rank, read from the rule's catalogue entry); `subject` (package, version, ecosystem, licence, the credential's kind). It never copies a value from the source. |
| Control plane (`Evidence::holds`) | Refuses unknown fields at every level. Bounds every text and refuses control characters. Accepts only known kinds, roles and guards, CWE and OWASP ids in their own notation, and a Top 25 rank from 1 to 25. |
| Store (`contradiction`) | A finding's line must lie within the released file. Every trace step must name a file the broker released to this attempt, at a line within it. The broker now records each released file's line count (`nv_code_scan_files.lines`), counted over the bytes it released. A step outside the release refuses the publication with `trace_outside_release`, and a line beyond the file with `finding_line_beyond_file`. |
| Database | `evidence` must be an object of version 1, at most 16 KiB. `lines` must be at least 1, and is present only on a released file. |

A finding's identity stays Uranus's own fingerprint (`findingId`), which
does not change from one run to the next. The broker still does not attest
what the worker analysed: it attests what it released, and the store holds
the places the evidence names to that release.

### 4.1 Coverage by class (§12.5)

The worker counts the commit's tree against the engine's own file selection
(`selectFiles`). That selection lies inside the ruleset digest, so the
eligibility policy is named by the ruleset:
`policy: { name: "uranus-selection", ruleset }`. If the selection changes,
the digest moves, and that is a new policy.

- **Eligible classes**: `manifests`, `locks_and_pipelines`,
  `application_source`, `supporting_source` and `scripts_and_config`. For
  each, the coverage gives the files in the tree and the files the broker
  released.
- **Ineligible paths**, counted by reason: `excluded` (vendored or generated
  paths), `unsupported`, `size_unknown`, and `not_followed` (symbolic links
  and submodules).

The plane accepts the three fields together or not at all, and accepts no
other key. The `broker` record is the store's to write. The store refuses
classes counted under another ruleset (`coverage_policy_mismatch`) and
classes that claim more files, or more releases, than the broker recorded
(`coverage_classes_exceed_broker`).

The broker's own counts stay beside these claims, unchanged. The difference
is the one §12.5 draws: what the broker observed against what the engine
claims.

### 4.2 Findings across scans, and decisions (042)

A finding keeps its identity from scan to scan: Uranus's fingerprint, which
does not move with the commit. `GET /api/code-security/v1/findings` (for one
asset with `?assetId=`) returns the findings of each asset's latest
succeeded scan. Each one carries:

- **First seen**: when the first scan that found it finished.
- **Occurrences**: how many succeeded scans found it.
- **Trend**: `new`, `persisting`, or `first_scan` when there is no earlier
  scan.
- **Disposition**: the owner's latest decision, if any.

The response also lists what the previous scan held and the latest does not.
Each such finding is marked with whether the latest scan's coverage was
complete. A finding missing from an incomplete scan was only not seen. It is
not reported as fixed. `assetsScanned` is the denominator for "found now".

Decisions (`POST .../assets/{asset}/findings/{finding}/decisions`) are
append-only, in `nv_code_finding_decisions`. There are three:

- **Accepted risk**: lasts until a day after today and within a year, by
  the database's clock. It lapses when that day ends.
- **False positive.**
- **Open again.**

Each decision needs the owner's reason and an idempotency key. A retry with
the same key returns the same decision. The same key on another finding is
refused. Only a finding that the asset's succeeded scans found can be
decided.

The write runs inside the fence that admissions use (040): the owner check
on entry, then the principal-standing lock, read after the insert. A
suspension or removal that committed first refuses the write. One that comes
later waits for it. Each decision also writes a `triage` row to the asset
audit, which holds the disposition and never the reason text. The runtime
role holds no privilege on the new table, and the asset store's role
verifier lists it.

## 5. Hosting: one host, measured, and the approval it needs

### 5.1 What runs

`scripts/genesis-host.js` runs the three processes as one service:

1. **The plane** (`bin/nv-control-plane`), on a loopback port of its own.
2. **The server**, on `PORT`, reaching the plane at that loopback address.
3. **The worker**, reaching the plane's broker with a secret the host makes
   at boot.

Each process gets only its own configuration. The plane alone gets the
GitHub App's secret files and its two database roles. The worker gets its
name, `NODE_ENV`, the broker's address and its secret's file, and nothing
else (`workerEnvironment`, checked key by key in
`test/genesis-host.test.js`). The host starts them in
order, each waiting for the one before to listen. If the plane or the
server exits, the host stops the others and exits non-zero. A worker that
exits is started again alone, after a second at first and at most a minute,
because the workspace needs the other two and a scan waits in the queue
(NX-6 completion; before it, a worker's exit stopped everything). SIGTERM
stops them in reverse order.

A host that runs as root, as the image's does, runs the three as three
system users (`nv-plane` 10001, `nv-server` 10002, `nv-worker` 10003). None
may then read another's environment (`/proc/<pid>/environ`), signal it or
open the copies of its secrets. Each secret is a copy of its own, mode 0400 and owned by
the process that reads it, in root's directories, which the others may not
list: the GitHub App's files for the plane alone, its paths rewritten, and
the worker's secret once for the plane and once for the worker. The host
removes the copies when it exits. A host that is not root cannot change
users: it logs `host-isolation` with `users: false`, and in production it
refuses connected assets rather than run the worker, which reads untrusted
code, as the plane's and the server's user. `test/genesis-host.test.js`
checks this on real users when it runs as root, the real worker and a stub
server included, and says it skipped that case when it does not (CI's
runner is not root).

The limits of that. The three still share one kernel and one network
namespace: the worker's own code reaches nothing but its broker, but the
operating system does not yet confine its egress (phase 2). The originals
of the secret files stay where the platform mounted them. A root host logs
`host-secret-exposed` for one that others, or a group other than root's, may
read, and in production with connected assets it refuses to start. The host
itself runs as root and holds the whole environment.

Until the deployment names the asset store's role
(`NV_NATIVE_ASSETS_DATABASE_URL`), the host runs accounts only. With it,
`NV_NATIVE_ASSETS_SERVES` says which halves are served, and repositories
alone need the GitHub App (15.3; before that, both did). Accounts only
means:

- the plane holds its authority role alone;
- the server gets no plane address, so it offers no asset page and
  registers no asset route;
- no worker runs.

The vertical slice now launches the stack through this host, so every CI
run of `native-slice` exercises it, as a host that is not root: the three
users are exercised only where `test/genesis-host.test.js` runs as root.

`deploy/genesis/Dockerfile` builds one image from the repository's pins:
the plane in Rust 1.100.1, then the web build and runtime dependencies on
Node 26.15.1. Its host runs as root, to supervise only, and the image
makes the three users; the code and the plane's binary are root's, so no
process may change them. Run it with only what the host needs to change
users and stop them: `--cap-drop ALL`, then `SETUID`, `SETGID`, `CHOWN` and
`KILL`, and `no-new-privileges`. Nebulavisory's own rule IAC-001 (a container
that runs as root) flags the image for that. Render built the image first (§5.5); it has
since been built and run on a local daemon (15.6). The runtime stage installs
`ca-certificates`: the slim Node image purges them after installing Node,
and the plane verifies its databases and GitHub against the platform's
roots. Each base image is pinned by tag and digest (§5.5).

### 5.2 Memory

The slice measures each process's peak resident memory (`VmHWM`) over one
connect, scan, findings and decision cycle on a synthetic repository:

| Process | Peak |
| --- | --- |
| Control plane | 20.5 MiB |
| Server | 238.9 MiB |
| Worker | 164.2 MiB |

The three peaks add up to about 424 MiB. They need not coincide, but
together they leave little room on a 512 MB instance. The host is a fourth
Node process, and its own memory is not measured here. The worker also grows
with the size of the repository it reads, up to its own read budget.

The worker's heap is now bounded: the host starts it with
`--max-old-space-size=128`. Node 26 does not apply a worker thread's own
`maxOldGenerationSizeMb`, and the flag sizes every isolate the process
makes, so the worker raises it to the analysis budget (224 MiB, the budget
`audit-worker.ts` also watches) before it makes its analysis thread
(`sizeAnalysisThreads` in `scan-worker.ts`); its own heap keeps the bound
it started with. On a scan of d7191f85 (600 files, 6 MB) the worker's main
thread peaks at 22 MiB of heap and the analysis thread at 158 MiB. Under
0.15 CPU and 512 MiB the process peaked at 394 MiB resident. The server's
heap is still not capped, and the host keeps `NODE_OPTIONS` from its
children, so the free plan's 512 MB is still not shown to be enough.

### 5.3 The approval asked for

This is one bounded request for a disposable development deployment of
this branch. Nothing below has been done. Every existing service, branch,
database and credential stays as it is: nothing suspended is woken, the
legacy staging service is not touched, and no automatic deploy is turned
on.

**Render.** One new web service.

| Setting | Value |
| --- | --- |
| Name | `nebulavisory-genesis-dev` |
| Workspace | `tea-d6idhu3h46gs73eqkb0g` |
| Region | Oregon |
| Plan | free |
| Runtime | Docker, `deploy/genesis/Dockerfile` |
| Branch | `claude/genesis-nx6-179747154726538` |
| Automatic deploys | off |
| Health check | `/healthz` |

**Neon.** One new project, `nebulavisory-genesis-dev`: PostgreSQL 17, AWS
us-west-2, free plan.

- It is empty, and it holds synthetic data only.
- Migrations 001 to 042 are applied there, and only there.
- The roles are created there: owner, runtime, native reader and native
  writer, with the grants `apps/api/src/platform/persistence/role-grants.ts`
  writes and the asset store's role verifier checks.
- If the plan does not allow another project, the alternative is a new root
  branch in `dark-lake-42832061` created schema-only, so that no staging
  data is copied. This alternative needs its own yes.

**Secrets.** Names only. The plan was that the owner enters the values in
the platform's settings. The owner then asked for them to be set during
the deployment (§5.5). (List corrected by the rehearsal in §5.5.)

- `SESSION_SECRET` and `NV_SNAPSHOT_SIGNING_SECRET` (Render generates
  each; production refuses to start without the second).
- `DATABASE_URL` (runtime role) and `NV_NATIVE_AUTHORITY_DATABASE_URL`
  (native reader). Each uses `sslmode=verify-full`.
- `NV_NATIVE_ASSETS_DATABASE_URL` (native writer) waits for the GitHub
  step: the plane refuses it without the App.
- `NODE_ENV=production`. The image sets it, and the host passes it to the
  control plane as well as to the server.
- `NV_IDENTITY_PROVIDER=clerk`. It is off by default, and nothing signs in
  without it.
- `NV_CLERK_ISSUER`, `NV_CLERK_JWKS` (the instance's public key set),
  `NV_CLERK_PUBLISHABLE_KEY` and `NV_CLERK_AUTHORIZED_PARTIES`, for a Clerk
  development instance.
- `NV_PUBLIC_ORIGIN`.
- Settings that are not secret: `NV_DATABASE_MIGRATION_MODE=verify` (the
  runtime role cannot apply migrations), `NV_SNAPSHOT_SIGNING_KEY_ID`,
  `NV_STAGING_ACCESS` and `NV_HOST_MEASURE_MS`. The staging value is
  `closed` until the owner issues a credential with
  `scripts/staging-access.js` and enters its entry, which holds a digest
  and no secret.
- For the later GitHub step: `NV_GITHUB_APP_ID`, `NV_GITHUB_APP_SLUG`,
  `NV_GITHUB_CLIENT_ID`, and three secret files: `github-client-secret`,
  `github-private-key.pem`, `github-webhook-secret`.

**Operations.**

1. Create the Neon project and its roles, and apply the migrations.
2. Create the Render service, suspended.
3. Set the variables.
4. Run one manual deploy.
5. Check `/healthz` and the account sign-in with a Clerk test user.
6. Measure memory on the instance.

Nothing else is done, and no live provider is tested until the next
approval.

**Scope and expiry.** The approval covers this branch only, and lasts 14
days from approval. When it ends, the service is suspended. Deleting the
service and the project waits for the owner's own word.

**Cost ceiling.** Zero. Any step that asks for a payment method or leaves
a free plan stops there.

### 5.4 What follows once it is approved

| Step | Needs |
| --- | --- |
| G1b: real Clerk sign-in on the dev host | A Clerk development instance and its keys, entered by the owner. |
| A6/A7: a connection and a scan against a real repository | The owner registers a development GitHub App (read-only contents and metadata; webhooks to the dev host) and installs it on one test repository. |
| B8: the hosted checklist | The two steps above. |

### 5.5 Hosting record (2026-12-17)

The owner approved §5.3 in their own words: "Yes i approve u have full
authority on render and neon".

| Step | State | Evidence |
| --- | --- | --- |
| Neon project | Created: `withered-poetry-47836136` (`nebulavisory-genesis-dev`), PostgreSQL 17.12, AWS us-west-2, free plan. The two existing projects are untouched. | Neon project description |
| Migrations | Applied statement by statement (the Neon SQL tool takes one statement a call), each migration in one transaction with its `nv_schema_migrations` record and checksum. The split was proven first: a local database built from it equals one built by `runMigrations`, by schema dump and by an eight-part catalog fingerprint. The same fingerprint is then compared on Neon. | Schema dumps of 6288 lines, identical; fingerprint digests |
| Roles | Runtime, native reader and native writer, created by SQL, so none joins `neon_superuser`. Grants: `scripts/db-role-grants.js statements`, and the asset store's grants. Checked as owner: no role is a member of another, can create temporary tables, can create in any schema, owns anything, or can call a SECURITY DEFINER function. The reader reads sessions but no asset table, and the writer the reverse. | Catalog query on Neon |
| Render service | Created: `nebulavisory-genesis-dev`, Docker, free, Oregon, this branch, automatic deploys off, `/healthz`. Render started a first deploy at creation. The service was suspended at once, which cancelled that deploy after 28 s. | Render service and deploy records |
| Variables | Set: everything in §5.3 that is not secret. The Clerk values are the existing development instance's public ones: issuer, key set and publishable key. | Render variable names |
| Secrets | The owner, in their own words: "if u need to set variables or credentials do it or ask me for it". The role passwords, `SESSION_SECRET` and `NV_SNAPSHOT_SIGNING_SECRET` were generated from the operating system's generator, set on Neon and Render, and the local file holding them was deleted. A staging credential (`gx01`, scope full, until 2026-12-30) was issued with `scripts/staging-access.js`. Render holds only its digest. None of these is in the repository. | Render variable names; the staging entry in the server's log |
| Deploy | One manual deploy of `9e8cde80`. Built and live in about 2.5 minutes. | Render deploy record |
| Checks | `/healthz` 200. `/readyz` 401 without the credential and 200 with it, migration 042 verified with nothing missing or changed. The database is reached over TLSv1.3, certificate and host name verified, SCRAM-SHA-256-PLUS. The plane verified its reader role over `verify-full`, so the certificate store fix holds. The served key set's thumbprint equals the instance's. A Clerk test user (`+clerk_test` address) signed in through the account page with the development instance's test code, and its workspace contract answered 200. | Server and plane logs; the browser check |
| Memory | About 194 MiB resident of the instance's 512 MiB, steady over three minutes: plane 7.7 MiB, server 186.6 MiB, in accounts-only mode with no worker. | `host-memory` log lines |

**What the rehearsal changed.** Before any hosted deploy, the Render start
was rehearsed locally:

- a database built from the same split statements;
- the same role statements;
- `scripts/genesis-host.js` in production;
- the runtime role in verify mode;
- TLS `verify-full` against a local CA;
- the Clerk development instance;
- the staging boundary.

It found five things the §5.3 plan would have failed on. All are fixed or
corrected above:

1. The image had no certificate store, so the plane could not verify
   Neon. Fixed in the Dockerfile.
2. The plane refuses the asset store's role without the GitHub App. Fixed:
   the host now runs accounts only.
3. The server's default migration mode applies migrations, which the
   runtime role cannot do. Corrected: `verify`.
4. Production needs `NV_SNAPSHOT_SIGNING_KEY_ID` and its secret. Added.
5. A hosted deployment with accounts needs `NV_STAGING_ACCESS`. Added:
   `closed` until the owner issues a credential.

With those fixes, the rehearsal answered:

- `/healthz` 200;
- `/readyz` 401 without the credential, and 200 with it, reporting
  migration 042 verified with nothing missing or changed;
- the database over TLSv1.3, certificate and host name verified,
  authenticated with SCRAM-SHA-256-PLUS;
- the runtime role's session settings as provisioned;
- the Clerk key set served by its RFC 7638 thumbprint.

Peak resident memory was 17 MiB for the plane and 236 MiB for the server.

**Open after this record:**

- The base images are now pinned by digest as well as tag: the image
  indexes Render resolved for the first build. The Node one equals the
  index read from Docker Hub; Docker Hub rate-limited the Rust read, so
  that digest has one source.
- The role passwords, `SESSION_SECRET` and `NV_SNAPSHOT_SIGNING_SECRET`
  passed through the deploying session's tool calls, so they are in its
  transcript. The owner chose to rotate them from the Neon and Render
  dashboards, so the new values never pass through a session: reset the
  two used role passwords, update `DATABASE_URL` and
  `NV_NATIVE_AUTHORITY_DATABASE_URL`, generate the two secrets again, and
  redeploy. Open until then.
- The GitHub step (`NV_NATIVE_ASSETS_DATABASE_URL` and the App) waits for
  its own approval.
- The approval lasts until 2026-12-31. Then the service is suspended.

## 6. Static benchmark: Juice Shop against an adjudicated expected set

**Corpus.** OWASP Juice Shop at
[`266448a`](https://github.com/juice-shop/juice-shop/tree/266448aba68cd8ba5915f526a128da4fa7bc3f9f)
(MIT), the revision the Uranus 3.0 qualification already pins. The tree is
read through the offline transport. No Juice Shop code is installed or run,
and no hosted Juice Shop is contacted.

**Expected set.** The set is in
[`juice-shop-expected-set.json`](../../qualification/juice-shop-expected-set.json).
Its base is every upstream `vuln-code-snippet vuln-line` marker outside
`data/static/codefixes`: 40 marker lines. Each was adjudicated before the
run, by whether the weakness shows in the code or configuration at that
line. The engine's rules were not consulted. The result is 17 entries in
scope, each with a CWE, and 6 groups out of scope, each with a reason.

Out of scope:

- guessable security answers held as data;
- contract snippets the application only serves;
- client routes;
- stale allowlist entries;
- chatbot prompts;
- the passkey ceremony.

Before it scores, the scorer reads the markers again and refuses the set
when either is true:

- a marker has no entry;
- a listed line is not its entry's marker.

**Counting.**

- **Located:** a finding lies in the entry's file within 3 lines of a marked line.
- **Classified:** the finding's rule also maps to the entry's CWE.
- **Confirmed:** that classified finding is also confirmed.
- **Unadjudicated:** a finding within 3 lines of no published marker. The set says nothing about these findings, so they are not counted as false positives.

**Run (17 Dec 2026).** Uranus 3.0.0, ruleset `5d8fdeab…`, engine commit
`faf3f708`. No engine rule changed. [proof: `node scripts/uranus-expected-set.js <juice-shop at 266448a>`, exit 0, 11 s]

| Measure | Value |
| --- | --- |
| Eligible files read | 999 of 1,000 (analysis incomplete: one oversized asset) |
| Findings | 139 (28 confirmed, 111 need validation) = 7 on entries in scope + 0 on out-of-scope markers + 132 unadjudicated |
| In scope | 17 places, 16 distinct weaknesses (one private key is committed in two files) |
| Located | 8 of 17 (7 when each finding is credited to one entry only: forged-review is located only by the CWE-943 finding on the line it shares) |
| Classified (CWE matches) | 7 of 17 |
| Confirmed and classified | 4 of 17 |
| On out-of-scope markers | 0 |
| Unadjudicated | 132 (24 confirmed, 108 need validation) |

| Entry | CWE | Result |
| --- | --- | --- |
| sqli-login, sqli-search | 89 | confirmed |
| iac-key-infrastructure, iac-key-terraform | 798 | confirmed |
| nosqli-reviews | 943 | classified, needs validation |
| xss-restful, xss-local | 79 | classified, needs validation |
| forged-review | 639 | located by the CWE-943 finding on the shared line; not classified |
| open-redirect | 601 | missed |
| directory-listing, log-disclosure, exposed-metrics | 548, 538, 200 | missed |
| rate-limit-key | 348 | missed |
| change-product, register-admin | 862, 915 | missed |
| weak-password-hash | 916 | missed |
| vulnerable-image | 1104 | missed |

**Reading.**

- Uranus finds injection and embedded keys at the exact line.
- Uranus has source rules for some missed classes, and none of them fired at these lines:
  - CWE-862: SEC-014, SEC-015, ACC-001 and ACC-004;
  - mass assignment: SEC-028;
  - weak password storage: SEC-023;
  - exposure: SEC-006 and SEC-019;
  - redirects: SEC-020.
- The redirect miss matches the Uranus 3.0 record.
- CWE-548 is mapped only to Parallax checks of a running site, such as WEB-022, so a static run cannot reach it.
- CWE-538 has Uranus static rules, HYG-001 and HYG-002, and neither fired at the log-serving lines.
- The image miss is expected: registry and advisory lookups are off in this run.

These misses are about where the rules reach. The evidence path is not at
fault. Widening the rules changes the Uranus ruleset and so its digest.
That needs the owner's decision under the Uranus 3.0 pins, so it is not
part of NX-6.

The 132 unadjudicated findings need their own adjudication before anyone
states a false-positive rate. No rate is stated here.

The figures from `scripts/uranus-repository-benchmark.js` are unchanged
after this change: 139 findings, and each of the four labelled sites
matched in its file.

## 7. Security Assurance Recall: an advisory slice on synthetic fixtures

**What it is.** A claim is bound to:

- its asset, revision and artifact;
- the evidence behind it (identity, engine, ruleset);
- the policy and version it answers;
- what it depends on and assumes;
- how long it stays fresh;
- until when authority over the asset holds.

As change events arrive, each claim is recalled as one of four statuses:

- **Supported:** nothing it rests on moved.
- **Stale:** something moved; requalify.
- **Contradicted:** a newer engine fact shows the claim false.
- **Unknown:** the record cannot say.

The method returns unknown in these cases:

- an event is missing;
- two different events share one number;
- a push's file list is unknown, or the push does not continue from the revision before it;
- the claim records no dependencies;
- authority over the asset lapsed.

Unknown never becomes supported. Each status names the dependency and the event that moved it, and whether that link was observed (the same path) or inferred (a path under a dependency's directory).

Kepler's appraisal is computed apart from the status. It asks whether the evidence's engine and ruleset meet the policy's current terms. An insufficient appraisal does not make a claim stale, and an unknown status does not make evidence insufficient.

The code is [`assurance-recall.ts`](../../../apps/api/src/modules/posture/domain/assurance-recall.ts), in the posture domain layer. It has no route, no store, no new service and no graph database. Nothing in the workspace uses it.

**Fixtures.** The fixture is [`synthetic-app.json`](../../../test/fixtures/recall/synthetic-app.json): one synthetic application with five claims. Two of the claims are mandatory: an injection claim and an admin-authentication claim. The cases are:

- 12 development cases: relevant, irrelevant and uncertain changes, out-of-order delivery, a missing event, a rewritten history, ageing, a lapsed authority, a package bump, and a claim with no recorded dependencies;
- 10 held-out cases: renames, a replayed delivery, a conflicting delivery, an unrelated policy, another asset's push, an assumption touched, and a fact older than the claim.

Every truth was written with its case, before either judge ran.

**Baseline.** The baseline is a competent revision-aware CI:

- It reruns a claim's check when a push it receives changes a path or package the claim's job filters on.
- It reruns everything when the push's file list is unknown or the job has no filter.
- It sees pushes only, in arrival order. It sees no policy, engine, authority, time or engine facts.

**Run (17 Dec 2026).** [proof: `node scripts/assurance-recall-record.js`; `node test/assurance-recall.test.js` exit 0]

| | Development, method | Development, CI | Held-out, method | Held-out, CI |
| --- | --- | --- | --- | --- |
| Judgements | 60 | 60 | 50 | 50 |
| Agree with the truth | 60 | 27 | 50 | 32 |
| False-current | 0 | 20 | 0 | 7 |
| False-current, mandatory claims | 0 | 9 | 0 | 2 |
| Uncertain kept unknown | 28/28 | 0/28 | 18/18 | 0/18 |
| Unnecessary requalifications | 0 | 0 | 0 | 0 |
| Missed contradictions | 0 | 1 | 0 | 0 |
| Cost (requalifications asked) | 35 | 16 | 23 | 16 |

**How far this goes.**

- **Circular agreement.** The method's full agreement is circular: the same author wrote its rules and every truth, in one sitting. The held-out set was written before the first run, but it is not independent adjudication.
- **What the figures show.** They show that the stated rules behave as stated on these fixtures.
- **What they do not show.** They do not show that the rules are the right ones, or how the method does on real repositories.
- **Where CI falls short.** The baseline's false-currents come from what CI does not see: policy, ruleset, authority, time, missing or rewritten history. They are not a claim about any product.
- **Cost.** The method's higher cost is the price of saying unknown. Every unknown asks for requalification.
- **Next step.** Running this on real change streams needs an independent adjudicator and real event sources. The ledger keeps this experimental.

## 8. Adversarial review of the branch

The review covered four dimensions:

- authority and isolation;
- evidence and coverage integrity;
- the web client;
- the honesty of the records, benchmark and hosting.

Each dimension's findings went to an independent skeptic, who tried to refute them. The review read the diff against `d7191f8` at `09c87e6`. Twenty-six findings were raised, and 23 were confirmed. [proof: workflow `genesis-branch-review`, 8 agents, journal `wf_a4a845a8-d43`]

| Finding | Severity | Disposition |
| --- | --- | --- |
| The host gave the control plane no `NODE_ENV`, so a hosted plane ran without its production posture: secure cookie, https origin, no loopback GitHub. | high | Fixed: the plane receives `NODE_ENV`. A test pins what the plane is given. |
| A decision's key replayed the first decision even when sent with another disposition. | medium | Fixed: replays compare every part and refuse otherwise (409). The page mints a new key when the request changes. |
| The broker counted lines by LF only, so an honest finding after a lone CR or U+2028 was refused. | medium | Fixed: lines are counted as the TypeScript compiler numbers them. |
| One control character in a trace path refused the whole publication. | medium | Fixed: the worker applies the plane's rules (control characters, UTF-8 bytes) before it publishes. |
| The findings read stopped at 5,000 and 1,000 without saying so. | medium | Fixed: `trackedTruncated` and `resolvedTruncated` are returned, shown and exported. |
| A decision under the default filter closed the finding and lost focus. | medium | Fixed: the opened finding stays open after a decision. |
| The §5.3 variable list could not start the deployment it asked for. | medium | Fixed: `NV_IDENTITY_PROVIDER`, `NV_CLERK_JWKS` and `NODE_ENV` added. |
| Impossible days (2027-02-30) gave a 503 and closed a pooled connection. | low | Fixed: the plane checks the calendar. |
| Evidence over the database's 16 KiB failed the insert, not the check. | low | Fixed: the plane refuses it cleanly, and the worker drops trailing trace steps to fit. |
| The class table called the scanner's split the broker's. | low | Fixed: it is labelled as the scanner's count. |
| Decision history was not read again after a second identical outcome. The outcome region appeared already holding its text. | low | Fixed. |
| A reason was checked in characters, not bytes, and allowed line breaks the plane refuses. | low | Fixed: it is sent as one paragraph, and bytes and control characters are checked. |
| SARIF URIs were not encoded, and repositories shared one run. | low | Fixed: segments are encoded, with one run per repository and commit, its base and its revision. |
| The filtered JSON export mixed a filtered summary with unfiltered extras. | low | Fixed: it states its scope and holds only what was shown. |
| The UTC day was not said. A failed "Read again" on Activity lost the list and focus. | low | Fixed. |
| The record wrongly said CWE-538 has no static rule. The memory budget left out the host, and its cap could not be applied. | low | Fixed in §5.2 and §6. |
| The build context did not leave out the local backup and evidence patterns git ignores. The host withheld the server's own push limit. | low | Fixed. |
| The accepted-risk day was not checked again after the standing wait. | refuted | The waits are bounded, and the risk still lapses on the day chosen. The re-check was added anyway, at no cost. |
| Ineligible counts were not held to the broker's. | refuted | Rejected as by design. A bound against the broker's listing was added, because it catches inflation without refusing honest counts. |
| A finding shared by overlapping entries was counted for each. | refuted | This matches the stated definition. A distinct count is now reported beside it. |

## 9. Risk-based test map

Where a change can hurt most, and what catches it. Developer feedback runs first. Release qualification is unchanged (§3.5): every existing gate still applies.

| Risk | Fast feedback (minutes) | Release qualification |
| --- | --- | --- |
| A workspace reads or changes another's assets, findings, decisions or activity | `cargo test -p nv-authority-pg --test assets` (other-account refusals and the activity bound); `--test scan_races another_workspace_changes_nothing` (every call on another workspace's ids refused, the owner's scans, grants, connections, decisions and audit unchanged) and `row_security_keeps_workspaces_apart_behind_the_filters` (every table with row security, a cross-workspace insert refused) | CI `native` on PostgreSQL 16 and 17; `native-slice` (another workspace reads none of it) |
| A revocation, lease or standing change races a scan step | `--test scan_races` (deterministic races; a deselection and reselection, and a proof older than a day, fence a scan in flight) | CI `native` |
| An untrusted worker publishes evidence beyond what was released, or of the wrong shape or size | plane unit tests (`evidence_is_held_…`, `lines_are_counted_…`, `evidence_larger_…`, `coverage_by_class_…`); store refusal cases `beyond-0001`, `trace-0001/2` and `classes-0001` to `0004`; `test/scan-worker.test.js` | CI `native`, `native-slice` |
| A decision is lost, replayed as another, or outlives its day | store `decide-0001` to `0007` plus the changed-key refusals; plane `a_decision_day_…`; `test/standing-model.test.js` | `native-slice` (record, retry, refuse, history) |
| A route is exposed or bridged that should not be | `test/account-route-policy.test.js`, `test/native-assets-bridge.test.js`, oracle `test/oracles/intended-changes.js` | CI `server-compiled` (`account-route-policy-server`) |
| A page misreads the plane, or loses state, focus or reflow | `test/standing-model.test.js`, `test/activity-model.test.js`, `test/scan-model.test.js` | `native-slice`: axe on Findings, Reports, Overview and Activity, overflow at 390 and 320 px |
| A process gets another's variables or secrets | `test/genesis-host.test.js`, `test/config-registry.test.js` | CI `verify` |
| A record overclaims | `test/nx0-ledger.test.js` (parity and prerequisites), `test/uranus-expected-set.test.js`, `test/assurance-recall.test.js`, `test/documentation-architecture.test.js` | CI `verify` |
| A CI action drifts or runs on a retired runtime | `test/native-ci-contract.test.js`, `test/public-alpha-workflow-contract.test.js` (full-SHA pins) | CI `verify` |

## 10. Before and after

| | `d7191f8` (main) | This branch |
| --- | --- | --- |
| A finding | id, rule, severity, title, line | Versioned evidence: trace, reach, CWE and OWASP, origin, blocker and check, subject; each line held to the released file |
| Coverage | counts | Also counted by class under a named policy, with why each file was not read; held to the broker's own counts |
| Findings across scans | the latest scan only | New, persisting or first seen; occurrences; not seen versus resolved; decisions that expire, append-only, audited |
| Workspace pages | Assets, Integrations, Code Security | Also Findings (list, detail, decide), Reports (SARIF, CSV, JSON), Activity, and the Overview posture with its denominator |
| Hosting | three processes started by hand | one supervised host with a split environment and an image pinned by digest; live on Render and Neon in accounts-only mode (§5.5) |
| Design | flat shell, colour-only states in places | one status language (word, glyph, tone), posture tiles and a severity split, a scan stepper and meters, a counted activity ledger, motion only on real changes (§12) |
| CI | Node 20 action runtimes, DEP0040 warnings | node24 releases pinned by full SHA; 0 Node 20 annotations, 0 DEP0040 |
| Benchmark | four labelled Juice Shop sites | 40 markers adjudicated into 17 entries in scope; located, classified and confirmed counts |
| Legacy | 40 capability rows | Plus 18 parity rows and a concrete prerequisite for every deferral |
| Assurance recall | none | Advisory slice on synthetic fixtures, measured against a CI baseline |

## 11. Continuity

- **Branch:** `claude/genesis-nx6-179747154726538`, draft PR #92. Nothing is merged. The development deployment of §5.3 is live (§5.5).
- **Owner actions waiting:**
  - rotate the deployment secrets from the dashboards (§5.5);
  - the GitHub step for the hosted deployment (§5.4);
  - the CI proposals (§3.5);
  - any change to the Uranus ruleset (§6), since its digest is pinned;
  - every deferred capability's prerequisite in `NX0_LEDGER.json`, each an authority, data, qualification or resource.
- **To pick up:**
  - Quasar in the worker under its own pin.
  - SBOM through the broker.
  - The Neural relationship read.
  - Governance once a workspace has more than one member.
  - Recall on real event streams, with an independent adjudicator.
- **Local reproduction:**
  - `npm test` with `NV_TEST_DATABASE_URL` (PostgreSQL 16 or 17).
  - `cargo test --workspace` in `native/`.
  - The slice: `node native/slice/vertical-slice.cjs` after `cargo build -p nv-control-plane -p nv-github-sim` and `npm run build:web`.
  - The benchmark: `node scripts/uranus-expected-set.js <Juice Shop at 266448a>`.
  - The recall record: `node scripts/assurance-recall-record.js`.

## 12. Design: what the workspace carried over from the legacy interface

A survey of the legacy interface (163 items: tokens, motion, data
presentation, the neural view and the current workspace) produced a plan
of seven steps. Each step was committed with its tests, and the vertical
slice asserts what each shows. Three independent reviews of the whole
pass raised 17 findings: 7 on correctness, 5 on accessibility and motion,
and 5 on data truth. All were verified and fixed. A final run then found
five small layout points, polished in one more commit.

**Carried over.**

1. **Ground rules.** One tone map, captions in the legacy mono signature,
   tabular numerals, fact grids joined by hairlines, one focus rule, 44 px
   targets on a coarse pointer. `test/workspace-style.test.js` holds the
   stylesheet to them.
2. **One status language.** Every state is a chip or mark with its word, a
   glyph and its tone; errors and warnings are callouts. A finished scan is
   neutral, not good: finishing is not a clean result.
3. **Posture.** Five tiles and a severity split whose parts sum to what is
   open. Zero counts recede in colour, not opacity. The bar is hidden from
   screen readers behind a legend in words.
4. **Investigation.** An opened finding is scrolled into view and its
   heading focused. The fix, the open question and the check stand apart.
   Identifiers are set off as identifiers.
5. **The scan.** A stepper that says "not recorded" where the data does
   not say whether a scan ran, a meter beside every count it draws, and
   the time from request to finish.
6. **Activity.** A ledger with counted filters. A read again marks only
   what arrived since the last read, never on the first read or on a
   filter change, and says when the plane's 200-event window cuts it.
7. **Shell motion.** The menu, a question and an outcome arrive; closing
   is instant and returns focus.

**Motion.** Every animation and transition sits in one block. It runs only
when the reader allows motion, both by the system setting and by the
product's own switch. Each runs a finite number of times, and none
carries meaning the words do not.

**Waiting for data the workspace does not have.**

- Progress while a scan runs, and its stages.
- Queue time against run time.
- Open findings over time.
- Time to fix.
- Activity by day.

Each needs a field or an endpoint the plane does not provide yet.

**Left out by rule.** Scores, grades and gauges are not drawn: no such
data exists, and inventing a metric would mislead. Also left out:

- decorative motion: shimmer, loaders, chart wipes, glow rings, ambient
  motion;
- exit animations.

**Next, with the data that exists.**

- Open findings by repository.
- Severity and trend filters with counts.
- An appearance switch.

## 13. Continuation: owner acceptance corrections (20–21 December 2026)

The owner used the hosted development deployment from a phone, connected the dedicated GitHub App and ran real scans. The
foundation held; the product did not. This section records what was found, what changed, and the evidence. Terms:
**verified** (checked here), **reproduced** (made to happen again locally), **not executed**.

### 13.1 The large scan that failed

- **Observed (production).** Scan `1eabaa9d` of `T-rex-G/Nebula-checkpoints` at `d7191f85` ended `failed / attempts_spent`
  after three attempts of about 98 s each; the worker logged `scan-worker-finished outcome stopped` three times
  (16:38:49, 16:40:27, 16:42:05 UTC). 554 blobs and 6,024,046 bytes per attempt; no coverage.
- **Root cause (reproduced).** Analysis ran synchronously on the worker's main event loop. At 0.15 CPU the loop stayed
  blocked for 64–68 s, longer than the 60 s lease; the 20 s heartbeat could not fire, the publish was refused as lapsed,
  and the worker claimed the scan again at once. A lapse left no record and no reason.
- **Fix.** Analysis and pattern scanning run on the existing analysis thread; the heartbeat follows the lease
  (at most a third of it) and carries the stage; a lapsed lease is told apart from a stop; each lapse, attempt, cancel
  and admission failure is audited with the stage it stopped at; a lapsed scan waits `attempts × 30 s` before another
  attempt; the worker's deadline follows the scan's remaining cumulative budget.
- **Coverage.** The overflow design (beyond the 600-file traced set) was dead: the broker reader had no batch read. A
  batch read of up to 100 blobs per step, under every single read's check, now feeds it.
- **Evidence (exact failed input, whole host in a 0.15 CPU / 512 MiB cgroup, PostgreSQL 17 and the simulator outside):**

| | before (`ca2e4f1e`) | after (`1d8cf3ff`) |
|---|---|---|
| outcome | failed, attempts_spent, 254.9 s | succeeded, 1 attempt, 85.4 s |
| coverage | none | complete: 2,057 of 2,057 eligible files read |
| findings | none | 12 (4 critical, 7 serious, 1 warning) |
| memory | worker VmHWM 360 MiB | see 13.2 |

### 13.2 Memory envelope
Coverage used to count the files a scan *read*, not the files its trace *followed*. At 0.15 CPU the analysis thread
stopped tracing at its 45 s soft deadline and the scan still said it was complete. Now the worker reads the engine's own
trace ledger: a trace stopped by its time or memory limit makes the scan incomplete and names the limit
(`analysis_time_limit` / `analysis_memory_limit`) with traced, cut, truncated and failed counts. A scan traces for what is
left of its own budget rather than the interactive 45 s.

A full trace of `d7191f85` needs about 560–594 MiB for the whole host. On 512 MiB a trace heap ceiling of 0.6 or 0.7 of
the thread's heap was killed for memory at 0.5 CPU (so was the old 45 s code): the ceiling bounds the V8 heap, not the
allocator's arenas. The host now reads its cgroup memory limit and gives it to the worker; a host of 640 MiB or less
traces at most 0.35 of the thread's heap.

Exact failed input, whole host in a cgroup, PostgreSQL 17 and the simulator outside:

| envelope | outcome | time | coverage | trace | findings | peak |
|---|---|---|---|---|---|---|
| 0.15 CPU / 512 MiB | published, 1 attempt | 60.2 s | 2,057/2,057 read; incomplete: `analysis_memory_limit` | 0 of 473 files | 7 | 447 MiB (87%) |
| 0.5 CPU / 512 MiB | published, 1 attempt | 18.3 s | same, incomplete | 0 of 473 | 7 | 486 MiB (95%) |
| 1.0 CPU / 1 GiB | published, 1 attempt | 19.2 s | complete | 473 of 473 | 12 | 560 MiB (55%) |

So the free envelope scans this repository and says plainly that its data-flow analysis was limited by memory (5 of 12
findings depend on it). The smallest envelope measured to analyse it fully is 1 GiB. Residual risk: at 0.5 CPU on
512 MiB the peak reached 95%; memory without any trace is dominated by the server (about 200 MiB) and the reading and
rule passes, and a heavier repository could still exceed 512 MiB. No infrastructure was changed.

### 13.3 Credentials rotated without exposure (done 20 Dec, ~18:35–18:42 UTC)
Three database role passwords (runtime, native reader, native writer), `SESSION_SECRET` and `NV_SNAPSHOT_SIGNING_SECRET`
had passed through the earlier deploying session's tool calls; all three role passwords were verified still live before
rotation. A script generated new values in memory; each role changed its own password while connected with its current
one; the Render variables were set through an API key the session's proxy injected (never seen by the session); the
snapshot key id moved to `genesis-dev-2` (no signed snapshot existed). Values never appeared in any transcript, log,
commit or output. Verified after the redeploy (`dep-dck22j4s728c739v6v1g`): the three old passwords are refused; the
plane reads its database with assets connected; the server connects over TLS 1.3 with SCRAM-SHA-256-PLUS; `/readyz` 200
at migration 042. New database connections failed for about six minutes between the password change and the deploy.
Open: the owner removes the Render key from the environment's network secrets.

### 13.4 Assessment truth
- **Scan state.** Each scan keeps its stage, progress counts and the stage it failed at (migration 043); the heartbeat
  reports the stage. Progress is counts with their denominators, never a percentage. A lapsed lease, a stop, an attempt,
  a cancel and an admission failure are each audited with the stage reached. A lapsed scan with attempts left says when
  it may be tried again (`retryAt`); one with none left says it will end with no result.
- **One set of repositories.** The findings answer carries a per-repository assessment (`Standing.assets`): each
  selected repository's latest scan, whatever its end, and its latest succeeded scan. The overview, findings, reports and
  exports count from it, so they agree. A repository with no finished scan has no counts, not zeros, and nothing read in
  part is called clean.
- **Coverage says what was not done.** A trace stopped by its limit, findings held back by the publication bound
  (`findings_truncated`, by bytes or past the plane's 5,000 rows) and dependency advisories (checked in full, in part or
  not at all, from the plane's answers and the engine's own count) each make the scan's coverage say so.
- **Exports.** The assessment export is JSON (`nebulavisory.assessment/1`), CSV and SARIF (one run per engine
  invocation), over every scoped repository; the findings exports are named by their scope and say they hold findings
  only.
- **Deadlines and decisions.** Each open finding's due day comes from its first-seen time and the SLA clock in effect:
  the repository's own audit policy file (read by the worker as Kepler reads it) or Kepler's defaults, named on screen.
  An overdue count counts only findings whose day is known. A triage decision in Activity names the finding it concerns
  (migration 045). Refusals the asset store audits are now kept: the store rolled back every refused answer, its audit
  row included.

### 13.5 The workspace
The account (sign-in, profile, the person's menu) is apart from the workspace (its repositories, scans, findings,
reports, activity). The workspace keeps the legacy interface's rail, which narrows to its marks; on a phone it becomes a
modal drawer that closes every way a drawer closes. A command palette goes where it is told and gives focus back. Every
page has an address that survives a reload, back and forward, including a finding opened beside its list. The Overview
leads with posture and next steps; Scan history says each scan's state, attempt and stages, can cancel and ask again,
and shows what changed in a repository's files between its two latest succeeded scans; Code review, Secrets and
Dependencies say what each scan read and claim nothing more; Activity reads day by day and links each record to what it
is about; Neural relates the workspace's records and is navigable by keyboard alone. Browser tests hold each of these
on a wide screen and on a phone, at 320 CSS pixels and with reduced motion, with no serious accessibility violation
(`test/e2e/account-workspace.spec.js`).

### 13.6 Dependency intelligence (ADR-114)
The worker publishes the component inventory it already computed, under its lease, naming only files it was given
(migration 044). It asks dependency questions of the plane, never of the internet: the plane builds each request itself
for an exact list of hosts (OSV, deps.dev, FIRST EPSS, CISA KEV; npm and PyPI only with a second consent), sends no
credentials, follows no redirect, bounds time, size and a per-scan quota, and caches answers with their source and
digest. Nothing is asked without the owner's consent for that repository, which is shown, audited and can be withdrawn;
lookups are off in a deployment unless `NV_DEPENDENCY_LOOKUPS=1`. The Dependencies page shows each repository's
components with their advisory, licence and registry status, the coverage as counts out of the whole, the consent and a
CycloneDX 1.5 bill of materials. SPDX is not offered, and joining a finding's advisories to the plane's own answers
(ADR-114 §5) is not built. Real lookups from a hosted deployment need the owner's approval.

### 13.7 Legacy systems
Carried over and tested in this candidate: Kepler's SLA clock, read from the repository's own policy file; the tree
changes between two listed scans (exact counts, the first 100 paths of each kind, and `unknown` with its reason rather
than a partial count; ADR-115); the bill of materials, now generated from the plane's stored inventory (CycloneDX 1.5);
Neural's workspace graph, built in the browser from records the workspace already has; and Pulsar's webhook intake, now
tested at the plane against a replayed delivery and another tenant. Still to pick up: Quasar in the worker under its own
pin; the server-side Neural relationship read; Recall on real event streams with an independent adjudicator; Corona's
preview and Recall's push of a change; Parallax's checks of a running site, which a static run cannot reach.

### 13.8 Engine requalification
Genesis and the legacy path give identical findings (rule, path, line, severity, verdict) on five identical inputs;
ids differ only for SCR-001, whose id no longer depends on the secret value. Juice Shop 266448a: located 8 (7 distinct),
classified 7, confirmed and classified 4 of 17 in scope, as §6; reading only the traced set would score 6/5/5/2 — the
overflow read recovers the two infrastructure key entries. At 0.15 CPU / 512 MiB Juice Shop scans in 72.4 s.
Uranus 3.0.0 and its digest are unchanged. A 3.0.1 candidate (HYG-003 checks every manifest against its nearest lock
or workspace root; HYG-009 recognises more test layouts and stops counting HTML as source; Quasar's keystore and
password-database path rules reported as SCR-001) is recorded, measured and not applied:
`URANUS_3.0.1_CANDIDATE.md`, with its exact patch. It moves the digest, so it waits for the owner.

### 13.9 Hosted findings adjudicated (verdicts only)
The owner's hosted scans were read at the exact scanned commits, as data; no target code was run and no source is
quoted here. They are of repositories that are not this one, so neither the names nor the verdicts are kept in a public
file. (Until 24 December they were. The owner has been told.) Two engine observations follow: one rule's wording should
say that a check *may* guard the value, a wording change only; and HYG-003 and HYG-009 feed the 3.0.1 candidate. Two of
the repositories were not read: this session was not given access to them.

### 13.10 Reviews, tests and qualification
- **Independent reviews.** An early read-only review of the new backend raised 13 findings, each confirmed by a
  separate verifier and each fixed with a test that fails without its fix: among them a publication bound quadratic on
  the thread the lease's heartbeat runs on, finding ids digested from a secret's value outside JavaScript and Python,
  a succeeded scan's advisories read from a cache a later lookup overwrote, a lapsed attempt's inventory shown for a
  succeeded scan, and retry times promised for scans that would never be claimed again. The check of those fixes found
  five more (a secret baked into an image, JSX text, a cgroup limit above the machine's memory, the plane's 5,000-row
  bound, a repository with no dependencies called unchecked), also fixed. The isolation tests found one real defect:
  the asset store rolled back the audit row of every refusal it recorded.
- **Isolation.** On PostgreSQL 16 and 17 and over HTTP: another tenant, a lapsed session and a replayed delivery change
  nothing; row security holds on every table that has it; the worker's code reaches nothing but its broker (the operating system
  does not yet confine it, §5.1).
- **Final review.** An independent review of the whole candidate, in six lenses (security, data, worker, truth,
  accessibility, the record), each finding put to a skeptic, raised 35 findings: 5 were refuted and 30 fixed, each with
  a test that fails without its fix, and a check of those fixes found 4 more, also fixed. Among them: a busy plane failed
  a scan instead of letting the attempt lapse and retry; a lookup cut by the plane's request timeout stayed charged and
  never answered; the test-only lookup base accepted a host after `user@`; a refused admission lost its audit row; the
  findings answer mixed snapshots; a lapsed scan with no attempt left read as scanning, and a healthy retry as stalled
  (the plane now says when a lease lapsed); unasked packages under a given consent read as "no consent"; due dates
  disappeared for repositories on the default days (each result now names the days it applied and whose); several
  controls dropped keyboard focus. The runbook now says to re-run the runtime role's grant statements after migrating:
  the schema's default privileges give that role rows on every new table until they run.
- **Final gate.** Every step of the CI jobs, run locally at `eab3562c` (the vertical slice again at `8075dcea`, which
  only updates the slice's posture check), all passing: documentation, inventory, the web build's determinism, syntax,
  lint and types; 451 unit programs on PostgreSQL 17; migrations, database resilience, multi-instance, exposure store,
  audit history, governance and composition on PostgreSQL; the production audit, the secret check, the staging gate and
  the release package; the compiled server; native fmt and clippy, 186 native tests on PostgreSQL 17 and the 107 of the
  asset store and the plane on PostgreSQL 16, cargo-deny, the dependency policy, the release builds and the differential
  harnesses; the vertical slice; 2,070 browser tests (1,979 passed, 91 skipped, none failed); the restore
  integration (on PostgreSQL 16, the local `pg_dump`'s version) and the real-browser journey in Chromium. WebKit runs in
  CI only.

### 13.11 Owner decisions
1. Remove the Render API key from the session environment's network secrets; the rotation it served is done (13.3).
2. Approve applying migrations 043, 044 and 045 to the development database, with the plane stopped, then re-running the
   runtime role's grant statements and the writer's grants (the writer also gains `DELETE` on the lookup cache;
   `NX0_RECONCILIATION.md`), and deploying this head to the development service.
3. Decide whether a hosted deployment may look dependencies up (`NV_DEPENDENCY_LOOKUPS=1`): it sends package names, with
   each owner's consent, to the hosts ADR-114 names.
4. Approve or decline Uranus 3.0.1 (`URANUS_3.0.1_CANDIDATE.md`).
5. Choose the envelope: the free 512 MiB instance scans `d7191f85` and says its analysis was limited by memory; a full
   analysis of it needs about 1 GiB (13.2).
6. Grant this work read access to the two repositories that were not read, if their hosted findings should be
   adjudicated (13.9).

## 14. Continuation: the unified security platform (21 December 2026)

The owner asked for one platform out of what NX-6 delivered: its deployment, privilege, evidence and reliability
defects closed; a code security workflow no provider owns; domains and sites as assets whose control is proven before
anything is observed; durable history with two distinct Neural experiences; and a VPS profile with CI proposals. It
included no deployment, purchase, merge, live external check or new credential, and there was none. Decision 1 of 13.11
is done: the owner revoked the temporary Render API key, removed its network secret and revoked the Render connector.

### 14.1 Deployment, privilege, evidence and reliability
- **Settings reach the process that judges them.** The host gives the dependency-lookup opt-in to the plane alone; it was
  dropped before, so the opt-in could never have taken effect. The site probe's settings follow the same rule.
- **No migration under live writers.** The runner refuses pending migrations while a scan holds a live lease or a plane
  session is open, and a hosted-alpha production deployment refuses the override. An override used elsewhere is said in
  the log and in the migration tool's result. The plane works on one schema only: it
  claims nothing while a migration runs and stops once the newest migration is not the one it was built for.
- **The runtime role holds a list, not a default.** The schema's default privileges gave that role rows on every new
  table. The grant statements now revoke them and name each table, and a production server whose role holds more is not
  ready until they run again. The hosted-contract test runs as such a role. `scripts/db-role-grants.js sql` writes the
  statements as a file `psql` runs; the runbooks had piped the tool's JSON into it.
- **A first install passes the gate.** The migration gate asks for a backup, and the backup tool refused a database with
  no migration in it. It now takes an empty one, and still refuses tables no migration recorded. The whole path (backup,
  verify, migrate, grants, check) was run on a local PostgreSQL 16 over verified TLS, with an owner without `CREATEROLE`
  as on the VPS: that owner's run of the grants is refused whole, and a superuser's passes the check.
- **Every lookup attempt is recorded (046)**, one cut by a timeout included, instead of staying charged and unanswered.
- **An advisory shown under a finding was looked up (047, ADR-114 §5).** The engine's advisory ids are claims. At
  publication the plane binds them to the scan's own answers for that package version, and the findings page says which
  are bound and which are not.
- **Three users, three sets of secrets.** The plane, the server and the worker run as 10001, 10002 and 10003, each with
  its own copies. In production with connected assets the host refuses to start when the worker could read an original,
  and the VPS entrypoint stops on a secret file that anybody but root may open. This closes the gap 13.10 records
  for a host that runs them so; the hosted development service still runs an earlier build.
- **Upgrades are tested from a populated 042 database**, with an interrupted migration and a schema mismatch.

### 14.2 Code security
- **Admission, fairness and back-pressure.** A workspace has at most ten scans queued or running; one more is refused
  `SCAN_QUEUE_FULL`, audited, and queues nothing. A worker takes the oldest scan of the workspace with the fewest
  running, and between equals of the one served longest ago, so one backlog starves nobody with a single worker either
  (049 indexes that order). A queued scan says how many of its workspace's scans are ahead of it.
- **A provider contract (ADR-117).** Identity, credential, pinned revision, tree, blob and signed delivery are one trait.
  GitHub's adapter is the only one a release compiles, and a test holds that. A second, synthetic adapter exists in
  tests alone: identities never collide, credentials and deliveries never cross, and a tree answered for another
  revision is refused.
- Uranus stays 3.0.0 with its digest. The 3.0.1 candidate waits for the owner.

### 14.3 Domains and sites (048, ADR-118, ADR-119)
- **A site is a name whose control is proven.** An owner registers a domain or a host by its canonical name. Addresses,
  ports, paths, wildcards and reserved names are refused, each with its own code. A domain is proven by a DNS TXT
  record, a host by that or by a file over HTTPS. The token is shown once and only its digest is kept. A challenge lasts
  at most 72 hours, may be read twenty times until it proves control, and is completed only by the owner it was issued
  to. A proof stands for seven days. A workspace has at most 100 live sites.
- **Monitoring is scoped and passive.** A policy names its checks (certificate, published email policy, home page
  security headers), an interval, a daily budget and an end. Rust admits each observation against it, for the site's own
  name only. A result that arrives after a revocation, a removal or a new proof is refused as stale.
- **No public check exists.** The reads are behind one boundary with three implementations: disabled, the only one
  production accepts; an in-process fixture; and a lab on `127.0.0.1`. There is no public resolver or client in the
  code. Until the owner approves one, a production deployment only registers sites: a challenge, a verification and an
  observation are refused `SITE_CHECKS_OFF` with nothing recorded, and the page says so before anyone publishes a record.
- **Findings are judged on read** from the latest observation of each check, by fifteen rules, and never stored. A check
  that was read and could not be judged in full says why, so finding nothing is not taken for a clean result.
- **In the workspace**, Domains & sites is a page of Assets, held at desktop, 390 and 320 pixels and by keyboard.

### 14.4 The two Neural experiences (ADR-116, ADR-119)
- **Code Security** opens on the overview alone and reads a repository when it is opened, as one bounded document made in
  the plane. Each relation is observed, verified or inferred and names the record that holds it. Each part is cut at its
  cap and says so. What was not recorded is named unknown, and a disconnected repository keeps its history.
- **Security Assessments** relates each proven site to its checks and what they found. A site never proven stands alone,
  and one whose proof has expired keeps what was last read of it, said as such.

### 14.5 Hosting and CI
- **A VPS profile** ([DEPLOY_VPS](../../operations/DEPLOY_VPS.md)) for a planned 4 vCPU and 16 GB: the three users, the
  worker held to the plane's port by a firewall rule, and secrets outside the image. Nothing was bought or deployed.
- **CI proposals** ([CI_PROPOSALS](CI_PROPOSALS.md)). No workflow, trigger or required check changed.

### 14.6 Reviews, tests and qualification
- **Three independent read-only reviews** of the whole continuation up to `40d9c65e`: security and authority, data and
  correctness, and product truth and accessibility. Their findings were read against the code and fixed in
  `af1ec90e` (the plane), `ee48ddcd` (the web app) and `1078d31d` (operations). The ones that mattered most:
  - *Plane.* One worker and equal leases let one workspace's backlog go first every time. A challenge was spent by its
    first read, so a slow DNS record cost the owner a new token. `127.0.0.0x1` was accepted as a name. A finding on
    `pyyaml` did not meet the lookup of `PyYAML`. A page that answered an error read as having no weakness.
  - *Web.* A late read could overwrite the answer of an action. A refusal left the page showing the state it had just
    been told was wrong. A site whose proof had expired lost what was known of it.
  - *Operations.* The runbooks' grant step could not run as written. A first install could not pass its own gate. The
    role check did not read three ways a role may hold more than it should.
- **Left as they are**, by choice: a publication refused for a contradicted advisory, and a `verified` binding read back,
  are held by unit tests and not yet on PostgreSQL (ADR-114). Docker is not available here, so the images and
  `compose.yaml` were not built or started; the entrypoint and the worker's firewall rules were run without it.
- **What the gate itself found**, before it passed. Two upgrade suites still listed the migrations to 047 (`4376392c`),
  and the route policy suite counted twenty-one bridged routes of thirty-one (`383a15f3`). The production audit refused
  `parse5` 7.3.0, which throws on two consecutive low surrogates (GHSA-wp8c-jm64-5g84). The site check decodes a page
  from UTF-8, which cannot produce them, so no page it fetched could reach the fault; `parse5` is 8.1.1 now.
- **Final gate.** Every step of the CI jobs, run locally at `383a15f3`, all passing: documentation, inventory, the web
  build's determinism, syntax, lint and types; 456 unit programs on PostgreSQL 17; migrations, database resilience,
  multi-instance, exposure store, audit history, governance and composition on PostgreSQL; the production audit, the
  secret check, the staging gate and the release package; the compiled server; native fmt and clippy, 280 native tests
  on PostgreSQL 17 and the 186 of the asset store and the plane on PostgreSQL 16, cargo-deny, the dependency policy,
  the release builds and the differential harnesses; the vertical slice, with the plane, the server and the worker as
  three users; 2,088 browser tests (1,996 passed, 92 skipped, none failed); the restore integration (on PostgreSQL 16,
  the local `pg_dump`'s version) and the real-browser journey in Chromium. WebKit runs in CI only.

### 14.7 Owner decisions
These replaced the list in 13.11, and 15.10 replaces them.

1. **Development database.** Approve applying migrations 043 to 049 to it, with the plane stopped and a backup taken, then
   running the runtime role's grants and the writer's grants again (`NX0_RECONCILIATION.md` 12.6 item 4), and deploying
   this head to the development service.
2. **Dependency lookups.** Decide whether a hosted deployment may make them (`NV_DEPENDENCY_LOOKUPS=1`). It sends package
   names, with each owner's consent, to the hosts ADR-114 names. It stays off until then.
3. **Uranus 3.0.1.** Approve or decline the candidate (`URANUS_3.0.1_CANDIDATE.md`). The release stays 3.0.0.
4. **The envelope.** The free 512 MiB instance scans `d7191f85` and says its analysis was limited by memory; a full
   analysis needs about 1 GiB (13.2). The VPS profile (14.5) is planned for 4 vCPU and 16 GB and is not bought.
5. **CI policy.** Approve or decline each proposal of `CI_PROPOSALS.md` on its own.
6. **Public site checks.** Approve or decline building the public resolver and client, with its own scope and environment.
   Until then a production deployment registers sites and reads none.
7. **Hosted findings.** Grant read access to the two repositories that were not read, if their hosted findings should
   be adjudicated (13.9).
8. **Acceptance** of pull request #92, and its merge.

## 15. Final completion (22 December 2026)

The owner's last NX-6 mission: close the defects a review of `0f81dc65` had named (A1 to A6), finish the code security
workflow, make domains and sites work without GitHub, finish the workspace and both Neural experiences, rehearse the way
back before any migration, and qualify the result once. It included no deployment, hosted migration, purchase, merge,
public check, engine adoption or new credential, and there was none.

**What is live is not this.** The development service runs `ca2e4f1ed98d4a3c4c935775f0b7c0b8b8a461f3` at migration 042,
with connected GitHub repositories, which is what the owner last tested. This branch is at migration 055. Nothing in
sections 14 and 15 is deployed. **That service is suspended since 22 December**, on the owner's word: it runs Node
26.15.0, which has a critical vulnerability (15.9).

### 15.1 The review's defects, A1 to A6
Four readers found 48 defects with a file and line each. A second reader tried to refute every one and could refute none.
Each fix began with a test that failed.

| | What was wrong | Now | Held by |
|---|---|---|---|
| A1 | A site read was admitted and recorded for someone who had stopped being an owner while it was under way | Standing is read again, under the locks, before anything is kept; an owner removed during a read is given nothing | `site_races.rs`, `sites.rs` on PostgreSQL 16 and 17 |
| A2 | A verification was read first and counted after, so the twenty-read limit did not bound what was sent; a new challenge started the count again | Each read is reserved before any network call; what bounds a name belongs to the name, not to the challenge | migration 050, `site_races.rs` |
| A3 | A dependency lookup took its package names from the worker's word | The plane reads each manifest itself and asks only about what one states (051); a withdrawn consent waits for, or stops, a question being charged | `nv-manifests/tests/golden.rs`, `native-manifests.test.js`, `scan_races.rs`, `assets_flow.rs` |
| A4 | Old evidence read as current after a new proof, a revocation, an expiry or plain age; a failed attempt looked like none | Each check says whether its reading is what the site shows now, why not, what the last try came to and when it may be read next; history is kept 90 days | `sites_flow.rs`, `sites-model.test.js` |
| A5 | A plane built before the schema gate could write through an upgrade; default privileges gave the server's role every new table | A grant fences every earlier plane before the first migration; every write takes the runner's lock shared and checks the whole record | `migrations-upgrade-postgres.test.js`, `scan_races.rs` |
| A6 | Overlapping claims were unfair and nothing bounded running scans | Claims take a try-only lock: four running for a deployment, ten live for a workspace, held by the database | `scan_races.rs`, measured with 10,000 queued scans |

Commits `6f13cd3c`, `ba74b391` and `8f64c0d7`. Residual: ending a session does not stop a request already past its session
check (A1-4, low); KEV and EPSS answers are shared across workspaces in the worker's memory, and are public data (A3-12, low).

### 15.2 Code security
- **The workflow (B1, B5).** A scan request that races a provider event is answered or says it may be retried. A finding
  is new, back, persisting or from a first scan by what the earlier scans could have seen. One that is gone says why, and
  none is called fixed. Each open finding is past due, due soon, on track or without a known day, in the page, the
  address and every export. What changed can be asked from any earlier scan. Whether the branch has moved is checked on
  request (053).
- **Quasar in the scan (B4, ADR-120).** Every text the broker releases is searched for committed credentials. Each is one
  finding, named by a fingerprint under a key lent for that asset, so a replaced credential is a new finding and never
  inherits a decision. No value is stored, shown, logged or tried. It is off until the plane has
  `NV_SCAN_SECRET_KEY_FILE`, which must be backed up with the database. Its first review found thirteen defects, two of
  them high: a replaced key could inherit a decision, and the engine's slow expression below. A second review read the
  fixes.
- **Uranus stays 3.0.0**, digest `fe842418…`: `5d8fdeab…` until Node was patched (15.9). A 3.0.1 candidate stands beside it as a patch, a record and one command that
  stages it outside the repository ([URANUS_3.0.1_CANDIDATE](URANUS_3.0.1_CANDIDATE.md)). On the same corpora nothing
  labelled is lost. Of 24 correct programs it wrongly reports 9, where 3.0.0 reports 14; of 26 weak ones it finds 23, where
  3.0.0 finds 20. It gains no published weakness on Juice Shop. The owner decides.
- **A slow expression in the pinned engine.** Its waiver pattern takes time that grows with the cube of a run of spaces:
  12 seconds for 800. The scan now tames such a line before the engine reads it. **The live development build has the
  weakness**, and a repository with such a line can hold its worker until the scan's limit.
- **Speed.** With 600,000 finding rows kept, a workspace's findings are read inside the statement's bound (054). The
  plane's sessions turn PostgreSQL's compiler off (`jit`), which could take longer than the whole bound.

### 15.3 Domains and sites
- **Without GitHub (C1).** `NV_NATIVE_ASSETS_SERVES` is `sites`, `repositories` or both. A half that is not served has no
  route, no process and no file read for it. A missing GitHub App still stops a deployment that serves repositories.
- **A public prober, built and in no deployment (C2, ADR-121).** `nv-site-probe` holds no database role, key or session. It
  reads only the exact names of an operator's approval, at most ten for at most thirty days, one bounded DNS or HTTPS
  read at a time. Every address is judged before use, no redirect is followed, and nothing is sent before the
  certificate is verified. The host refuses the mode without the program in the image, and no image contains it. It has
  been run against a lab on loopback and in a network namespace with no way out, and against nothing else.
- **Monitoring on a schedule (C3, C4, ADR-122, 055).** Off until the owner turns it on in the policy. Nothing is queued:
  what is due is worked out each time, so eight planes make one read. A proof is renewed while its record stays
  published, for ninety days at most from the owner's own answer. Reads anyone may ask for are counted apart from reads
  of proven names. An operator stops one name, one workspace or everything with a row only the tables' owner may write.
  With 2,000 sites and 538,000 observations the due list takes 46 to 84 ms on PostgreSQL 17.

### 15.4 The workspace and both Neural experiences
- **Code Security** and **Security Assessments** are each a map, a list and a timeline of the same records. Every relation
  says in words what it is and which record proves it. An inferred one is drawn apart and is left out of a path unless
  asked for. Filters, search and the opened record are in the address, and a finding, scan, repository or site opens in
  it. A part cut at its cap, an unread check, an expired proof and a disconnected repository each say so.
- **Domains & sites** leads from a name to its proof, its policy and what was found, one step at a time. No check is ticked
  for the owner.
- **Shown on the real stack.** `native/slice/vertical-slice.cjs` runs the plane, the server, the worker, PostgreSQL and a
  GitHub simulator, and walks connect, scan, findings, decision, both Neural experiences, a site proven, observed and
  revoked, and a disconnection. It captures each at desktop, 390 and 320 pixels. The data is synthetic.

### 15.5 The way back, rehearsed (E1)
`test/integration/recovery-rehearsal.js`, on local PostgreSQL 17.12 and 16.15, with the live release itself:

- **The fallback.** `ca2e4f1e` was rebuilt from its commit, twice to the same archive
  (`f96fc6c1f155da85030f6865e3bc81f55a734751b35dbe5314b2796cd613daf9`). It wrote the rows it was later given back.
- **Not a way back.** That release does not start on the migrated database, and a restore over it is refused.
- **The way back.** The backup, restored into a new database under that release's own grants, is the original by every
  table's digest, the migration record, the catalog and six roles' privileges. The comparison was tried on a changed row, a
  missing table, a grant left out and one too many, and saw each. The release then signed the same accounts in, read the
  scan and the decision made before the upgrade, and scanned again.
- **Measured, locally:** backup 0.9 s, migration 0.3 s, restored and granted 0.9 s, application ready 2.0 s later, for a
  0.4 MB dump of 110 rows. **Not measured:** any hosted time.
- **Lost:** every write after the backup, by table and count. What was removed since is back, sessions signed out of
  among them, so the procedure ends every session first: an account's, an invited tester's and the provider's.
- **Nothing left the machine:** zero packets, by a kernel counter first shown to count.

It found three defects, fixed here: the operator's tool cut its messages in the middle of a statement to run; a restore
could overwrite a database that had gone further; and the runbooks still named migration 015 as the newest. The procedure
is [runbook 06](../../operations/runbooks/06-failed-deploy-rollback.md), "Back across a migration".

**The release gone back to has to be patched too.** `ca2e4f1e` builds on Node 26.15.0 (15.9). Its image must be built
again on 26.15.1 before it serves anybody, whether it is resumed or gone back to. The rehearsal ran it on 26.15.1.

**Still blocked, and needed before any hosted migration:** a durable encrypted backup of the real development database, kept
off its host, and a restore of it into an isolated target. That needs the owner's approval, access and storage.

### 15.6 The deployment on a real daemon, and what a scan needs (E2, E3)
- **`npm run test:vps-compose`** brought the VPS profile up on Docker 29.9.3 from the unmodified Dockerfiles, as its guide
  says, and broke it on purpose. Shown: the first install; TLS 1.3 with a plain connection and another CA refused; three
  users with no capability who may not write the code or read each other's secrets; the worker reaching the plane and
  nothing else; no worker at all without the rules; the kernel's limits; each container killed; the daemon restarted, with
  all four back in 9 seconds and nobody's help; the encrypted backup restored on another server; and the way back on the
  same machine, from the stopped app's backup to the app on a new database, in 25 seconds.
- **What it found.** When `app-net` ends, the site stays down until an operator recreates two containers. The guide now says
  so, and that the alert on `/healthz` is what finds it. The guide had also said that `/readyz` answers a closed site's
  visitors, and it does not.
- **No worker without its rules.** The host asks, as the worker's user, whether it reaches more than the plane, and stops if
  so. Docker keeps no order of start after a reboot. Render has no such rules, and there the worker's egress stays open.
- **Not shown:** a real reboot, a provider's firewall, SSH, a public certificate, copies kept off the host, or the machine
  that will be bought.
- **The envelope**, on this build with the whole host in one control group, for `d7191f85` (2,057 files read):

| Limits | Time | Trace | Findings | Peak |
|---|---|---|---|---|
| 0.15 CPU, 512 MiB | 64 s | 0 of 473 files, `analysis_memory_limit` | 7 | 457 MiB |
| 1 CPU, 1 GiB | 19 to 20 s | 473 of 473, complete, three runs of three | 12 | 560 to 607 MiB |
| 2 CPUs, 4 GiB, two scans queued together | 15 s; both done in 31 to 34 s | 473 of 473, complete, two runs of two | 12 | 635 to 661 MiB |

  The analysis had the same heap on every host, and this repository stood at its ceiling. Before the change, two runs of
  four at 1 GiB were stopped for memory in the last pass, and so were both runs at 4 GiB. The heap is now a quarter of the
  host's memory, from 224 MiB to 448. The scan always said when it was cut. The plane held five database connections
  throughout. These are local results and say nothing yet of the VPS.

### 15.7 Continuous integration
Changed, with no trigger, job, check name or gate altered ([CI_PROPOSALS](CI_PROPOSALS.md)): a newer run of the same event
and ref ends the older one, never on `main` and never when an old run is started again by hand; the qualification job is bounded at 180 minutes; and the browser slices are
proven, by test name, to hold every test exactly once. What needs the owner is unchanged and waits.

### 15.8 An incident: a reviewer's two connection attempts
On 21 December, in the review recorded in 14.6, one review agent opened its own copy of the built page in a browser, at the
made-up address `https://workspace.fixture.test`.

- **Confirmed**, from that agent's own transcript: two requests were not caught by its mocks. They reached this session's
  proxy, which answered 502 because it could not connect to such a host. No connection to a host was made, so no page,
  cookie, header or body was sent; the proxy was given the name and the port. The name is under `.test`, which is reserved
  and is nobody's. The agent said so in its report, and then ran the browser with no proxy and no name resolution.
- **Not known:** which two requests they were. The page's own and the browser's are both possible.
- **Cause:** the brief forbade outside calls, and the agent had tools that could make them.
- **Since then** every review agent has only the tools to read, search and list files, so it has none to connect with.
- Nothing suggests an intrusion or an exposure, and no secret was rotated for it.

### 15.9 The last reviews, a critical advisory, and the gate
**Reviews.** Readers with no tool but reading looked at waves D and E and at everything they touch, and others tried to
refute them. Of 37 findings, 2 were refuted, 34 are fixed and one is kept as known: on a phone, Back needs a second press
after a record was closed. A second look at the fixes found 10 more, none of them high. All are fixed.

**CVE-2026-143945.** The pinned Node.js, 26.15.0, had a critical vulnerability since 17 December: a malformed, deeply
nested document given to `JSON.parse()` corrupts memory. [ADR-095](../ARCHITECTURE_DECISIONS.md), last amendment, has the whole of it.

- **Patched:** 26.15.1 in every pin and the three images. The Uranus digest names the runtime, so it is now
  `fe8424185bbd58c6ce6a2f390823911941eb9e15d88cf551da3c297d32de48c4`, approved by the owner. The engine is unchanged.
- **Missed, because** `npm audit` reads the lockfile and no lockfile names Node. CI passed on 21 December. The audit now
  asks about the pinned runtime too, of two sources, and fails when either does not answer.
- **The new check was wrong at first.** An npm set to work offline says zero for any version, and the check passed 26.15.0
  with one. An independent reader found it. It now asks about that version first and believes only an npm that finds its
  advisory. The main image also refuses to be built on another Node than the pinned one.
- **The live service ran it,** and is suspended since 22 December, by the owner's decision. Its logs were not searched for attempts.
- **Still blind:** the images' Debian packages, PostgreSQL, Caddy and the Rust toolchain; and every day without a push.
- **One line is the owner's:** `deploy/vps/app.env.example` still names the old digest. A VPS set up from it as it is
  refuses every scan. The qualification below used this build's own digest, and says so.

**The gate,** with Node 26.15.1, on `da00bff0`. After it came one browser fixture (`313eb021`), the runtime check with its
line in the image (`44f0ad3a`), and documents. What those reach was run again: the browser suite, the image, the VPS
profile, and on the last commit the unit programs, the static checks and the release.

| What | Result |
|---|---|
| Unit | 461 programs pass. One of them, the public prober under its kernel rules, skips that part when no prober is built, as in CI. It was run with one, and passes |
| Rust, on PostgreSQL 17 and 16 | 385 and 238 tests pass, none ignored; clippy, format, licences and advisories pass |
| Server on PostgreSQL | migrations, resilience, several instances, exposure, history, governance, composition and restore pass |
| Whole path (`native-slice`) | connect, scan, findings, relations, a site proven, observed and revoked, webhook, disconnect: passes against a simulated GitHub |
| Way back, on 17 and 16 | passes, with the live release |
| VPS profile on a Docker daemon | 18 checks pass, the daemon's restart (8 s) and the way back (27 s) among them |
| Browser | 2,110 tests: 2,018 pass and 92 are skipped, nearly all of them for the other screen size. Four failed in the first run and pass in the second, below |
| Release | the same archive twice; secrets, types, lint, licences and the audit pass |

**The four** came from how the suite was run here, two halves at a time in one checkout: each part builds the page's files
when it starts, under the other's feet, and the machine was loaded besides. The three parts they were in were run again
whole, on `44f0ad3a`, each half in a checkout of its own, and pass. In CI each part has a machine of its own.

**What CI found and this gate had not,** on the first push of it, `e3a46bd0`. Neither was wrong in the product:

- One Rust test compared findings of one place in the order the database sorts text. The databases here sort by bytes; CI's
  image, which is the VPS profile's too, sorts by `en_US`, where a hyphen counts for less. The test sorts what it compares
  now. The whole Rust suite was then run here on that image, every program of it, and passes.
- The 3.0.1 candidate was staged from a commit, and an unpacked release has none, so its test failed there. It copies the
  release's own files now. This gate had run no test from the unpacked release, so CI's own qualifier was run here on one.
  Of its 495 programs 494 pass. The last, `genesis-host.test.js`, starts other users when it is root, as here, and they
  could not enter the qualifier's private directory. It passes from the same release as an ordinary user, which CI is.
- The `verify` job was cancelled twice at its limit of 15 minutes, with every step passed. It took 11 to 13 before this
  delivery, which added one to two on average. A third of that was one test that searched a list for every finding: 30 s
  there and 42 s here, now 1 s, with the same assertions. The limit is 20 minutes; no step, job, check name or trigger
  changed.

### 15.10 Owner decisions
These replace the list in 14.7. None is taken by this branch. Each group waits for the one before it.

1. **Recovery.** Approve an encrypted, durable backup of the development database and its restore into an isolated target:
   who holds the key, where the copy is kept, and read access for the run (15.5). Nothing below is safe before it.
2. **Deployment.** Then approve migrations 043 to 055 there, by [runbook 07](../../operations/runbooks/07-database-backup-restore.md)
   and [NX0 12.6](NX0_RECONCILIATION.md), and this head on the development service, which is suspended until then. Set its
   `NV_SCAN_RULESET_DIGEST` to this build's (15.9). Decide whether Quasar gets its key.
3. **Checks beyond the platform.** Separately, and each off until approved: dependency lookups
   (`NV_DEPENDENCY_LOOKUPS=1`, package names only, with each owner's consent), and public site checks of one controlled
   name such as `nebulavisory.com`, with its duration, limits and place to run.
4. **Uranus 3.0.1.** Adopt the candidate or keep 3.0.0.
5. **Infrastructure.** Choose the VPS. One CPU and 1 GiB analyse the reference repository in full.
6. **CI policy.** Approve or decline each proposal of `CI_PROPOSALS.md` that is marked as yours.
7. **Acceptance** of pull request #92 on the deployed build, and its merge. NX-7 starts only after it
   ([NX7_HANDOFF](NX7_HANDOFF.md)).

Two smaller ones can be taken at any time: the line in `deploy/vps/app.env.example` (15.9), and whether the audit runs
every day (`CI_PROPOSALS.md`, the owner's list, 6).

### 15.11 The exit gates
PASS means shown, not only written. The run on the pushed commit is reported in the pull request.

| Gate | Here | What is missing, and whose it is |
|---|---|---|
| G1 Source and security | **PASS** | Two low residuals (15.1) |
| G2 Code security | **PASS**, in isolation | GitHub was a simulator. The same path on the real one is part of G7 |
| G3 Domains and sites | **PASS** on loopback; public checks **BLOCKED** | The owner: decision 3, for one controlled name |
| G4 Product | **PASS** on desktop and phone sizes; a real phone **BLOCKED** | The owner, after decision 2 |
| G5 Operations | Local recovery and the VPS profile **PASS**; the hosted backup and its restore **BLOCKED** | The owner: decision 1. A reboot, a firewall and a public certificate need a machine: decision 5 |
| G6 Release | Local gate **PASS**; CI on this commit is in the pull request | The four live and hosted alpha.17 jobs run only by hand with live inputs. Skipped is not passed |
| G7 Acceptance | **BLOCKED** | The owner: decisions 1, 2 and 7 |

**The milestone is NOT READY for acceptance.** What could be done without the owner is done. Acceptance is on the deployed
build, and nothing may be deployed before the development database has a proven backup. The next step is decision 1.

## 16. Closure (23 December 2026)

The owner's closure mission: correct what an independent review of `80875231` had named (F1 to F5), have our own stack
asked about on a schedule, look at the incident, prepare the way back exactly, and hand over once. It is finite and opens
no milestone. Nothing was deployed, migrated, activated, merged or bought, and no secret was read. Where this section and
an earlier one differ, this one is the state.

**The owner's decisions of 24 December.** There are no customers. The development service starts on a database made from
nothing, and the databases and backups there are stay as they are (16.6). No row leaves the provider, and the recovery
that was done is not done again (16.4). All five entries of the incident were the owner's own (16.3). NX-6 closes with the
merge of this branch as the development baseline, once the owner approves it. What has not run where it is hosted is
listed in 16.11, and is not a pass.

### 16.1 The review's findings
Each was made to happen in a test before it was corrected. None needed a migration.

| | Verdict | Now | Held by | What stays |
|---|---|---|---|---|
| F1 A renewal went on under a permission that had ended | **Reproduced**: a policy that expired, a schedule that ended, or a name an operator suspended, while the answer was under way, still renewed the proof. An owner's **revocation was already refused**, and so was a replaced policy: each moves the site's epoch | The settlement asks again, under the lock and by the database's clock, for the same policy, still scheduled and in date, its approver still the owner, no suspension and no later look (ADR-122, amended). No transaction spans the network | `sites.rs` `a_look_renews_nothing_once_its_permission_ended` | A read already sent when an operator stops may still come back within seconds. It is kept as the last one made and renews nothing |
| F2 A read was admitted at one and cost two | **Reproduced**: an email check asks two questions, so a name's hour and a deployment's or an approval's day could each end one over. And two changes made at once on two sites could put a workspace's day of changes one over | A read is admitted only if all it costs fits. The unit is a question for a record, or one exchange with the site; a workspace's 300 a day are observations. Two last changes of a day are one after another | `sites.rs` `a_read_is_admitted_only_if_all_of_it_fits`; `site_races.rs` `the_last_change_of_a_day_is_made_once` | An approval needs two reads a day for a check of one read, three for an email check |
| F3 A credential in a test file was only counted | **Reproduced**: a scan with one could read as "none found" | It is a finding, held at serious, "a lead to validate". Where one is waived or only counted, the scan says that not all is listed, and wherever a page says that nothing is open it says beside it that values were set aside. Pass version 2, so no old scan is compared with a new one as if they had looked alike (ADR-120, 5 to 7) | `scan-exposure.test.js`, `scan-model.test.js`, `standing-model.test.js`, `scan_races.rs` | Off until the owner approves it, now on the VPS profile too, which used to switch it on by itself. Key stores and passwords in addresses are counted in test paths, not listed |
| F4 The prober's kernel test never ran in CI | **Confirmed**: no prober was built, so it skipped and passed | The `native` job builds the release program, loads the rules, runs it under them and prints its digest. Asked for and unable to run, it fails | `site-probe-namespace.test.js`, `native-ci-contract.test.js` | The host does not look for those rules itself. Public mode is in no image and off |
| F5 Back needed two presses on a phone | **Reproduced** in Chromium at phone size, on Findings and on Domains & sites; Neural had the same defect in a copy of its own | Closing a record goes back over the step that opened it, on all three, and what takes the focus stays in view | `account-workspace.spec.js`, "a record closed leaves no step behind for Back to cross" | Shown in Chromium. The owner's iPhone is G4 |

**Still held (A6).** An analysis installs nothing and runs nothing of what it reads, the lease and the checks under it are
unchanged, and so is Uranus 3.0.0 with its digest.

**What the earlier profile leaves behind.** Asked by the owner after `4b8262f0`, and shown on a synthetic database that
the earlier profile had used: where accounts sign in, the server still sent that profile's due webhook deliveries, and
still took up a scan it had queued, opened the GitHub session stored for it and asked GitHub. And a production host started
without `NV_IDENTITY_PROVIDER` served the earlier profile itself, which asks for no staging access. Now neither worker
starts where accounts sign in, such rows stay as they are, and the host refuses any value but `clerk`. Held by
`account-session-server.test.js`, `governance-host.test.js` and `genesis-host.test.js`. The development database had no such
row on 23 December, so nothing of this happened there. The 177 refused routes stayed refused, however they were spelled.

**What a stranger could hold, and what one file could.** The gaps left for later were read again on the evening of
23 December, asking who can reach each on the current build. Those a stranger or one account could use are closed, each
made to happen in a test first. None needed a migration, and the engine and its digest did not move.

| Who could | What happened | Now | Held by |
|---|---|---|---|
| Anyone, through the provider's webhook, open where repositories are served | Each invented hook number left a row in the limiter's table, 1,200 a minute from one network, and nothing removed them | Closed counters go every ten minutes. The number stays in the key: without it, a stranger's webhook could use up the app's own allowance | `database-upkeep-postgres.test.js` |
| The same | A delivery was held in memory for as long as its sender liked: 150 unfinished ones from one address held 154 MB | 32 under way for a network, until the work on them ends; 64 MiB for all together; ten seconds for a body | `native-assets-bridge.test.js` |
| Whoever has the site's credential, and anyone once the site opens | A body was read up to 30 MB before anybody was known, a compressed one as it opened, on paths outside `/api` too | 32 KiB where accounts sign in | `account-route-policy-server.test.js` |
| Any account with a repository | The worker reads manifests on its own thread with the engine's expressions: 3,200 spaces in one `pom.xml` held it for 4.4 seconds, eight times longer for each doubling, and every workspace's scans with it | A worker silent for 90 seconds is ended and started again, and that scan ends after three attempts. The expressions change with the engine's next version | `scan-worker.test.js` |
| Nobody on purpose | The bound on slow waiver lines collapsed runs of spaces. An indented Python line with a comment about another rule lost its indentation, and an injection found under it was no longer called confirmed | Only the directive's own word is replaced, by one of its length, and only where it waives nothing | `scan-worker.test.js`, 20,000 lines against the engine |
| The operator, by mistake | `migrate` took any fresh backup, so one of the restored copy opened the migration of the source | It has to have been taken through the address that is migrated | `alpha-db-cli.test.js` |
| Anyone, on the VPS profile | No proxy was believed, so every visitor was counted as Caddy | The proxy's network is named. Over IPv6 this is untested, and the guide leaves AAAA out | `vps-deployment.test.js` |

**Not reachable, and why.** Patterns in CODEOWNERS and protection rules: those routes are refused where accounts sign in,
and no scan evaluates one. The older code audit's waiver lines: the same. Two optional features have gaps of their own,
and are off: the credential pass and dependency lookups. The public prober is in no image. All are in
[NX7_HANDOFF](NX7_HANDOFF.md), backlog 7, with what each waits for.

### 16.2 Asking about our own stack
[SELF_AUDIT](../../operations/SELF_AUDIT.md) has the components, sources, ages, and who does what. `npm run audit:self`
asks now. The daily workflow is written and **not active**: a schedule runs from `main` only, and no notice has ever
arrived. Asked and answered on 23 December: Node 26.15.1, the npm packages and the Rust crates, with nothing blocking.
**Not asked about by anything:** the Rust toolchain, the images' Debian packages, Caddy, PostgreSQL, the Actions, and what
is deployed.

### 16.3 The incident: the live build on a vulnerable Node.js
**Disposition: no indicator of compromise in the evidence that exists, and the evidence is incomplete.** That is less than
"not compromised". The owner approved reading the hosting platform's logs, deploys, events and metrics of this one service.
Nothing was changed, and no raw line is kept here.

- **Exposed** from the advisory of 17 December (or that build's own start the same day) until the suspension on
  22 December, 23:18 UTC. Three later deploys had the same Node. Idle, the free service sleeps: it was awake for about six
  hours of those five days.
- **In front of it:** the site was closed from its first second, by one credential that ends on 30 December, and that check
  comes before anything parses a body. The provider's webhook, open besides from 20 December, is passed on unparsed to the
  Rust plane. So a hostile document for `JSON.parse()` had to come from somebody with the credential, or lie in a
  repository that was scanned: the scanner reads manifests with it, and the repositories were the owner's.
- **Seen:** five entries, all with that credential. 26 requests that changed something, and all of a kind the owner does
  there: signing in, one connection, choosing repositories, scans. **All five were the owner's own**, they said on
  24 December. Eleven
  requests came without a credential and none with a wrong one. Eleven answers of 401 and none of 500. No crash, no memory
  error, no restart but the platform's own sleep.
- **Not seen, and it matters:** the platform kept no request log and no addresses on this plan. Our own server writes no
  line for a request refused late in a minute, nor for a webhook delivery. For two hours on the evening of 18 December the
  platform counts about 2.6 MB sent and there is no log line at all. Nothing explains it yet.
- **Not looked at:** the audit logs of the database, the identity provider and GitHub.
- **The evidence.** The platform keeps raw logs for seven days, so the first may be gone from 24 December. Those that were
  read are kept: checksummed, encrypted to a key only the owner holds, and given to the owner on 23 December. They are the
  runtime lines, deploys, events and metrics. Build logs were not read.
- **What follows.** No entry is a stranger's, so nothing is contained or rotated for this. The two hours of the 18th stay
  unexplained, and that is why the disposition does not change. The build stays suspended for its Node.js, and is not
  started again (16.6). The new service starts with a database, roles and a session secret that the old process never held.

**What it cost to look** is a requirement for later: a deployment has to record what it refused, what arrived by webhook,
and which revision runs ([NX7_HANDOFF](NX7_HANDOFF.md)).

### 16.4 The way back, exactly
**The runbooks could have cost the database they protect.** Reading them as the owner would follow them found: the
rehearsal migrated the source in its second step; with the two addresses exchanged, every check still passed and the
restore replaced the original; through the provider's pooler the backup's lock held nothing; an interrupted run left the
whole dump unencrypted; the grants were to be run on the source; and no list named the secrets the rows were written
under. All are corrected, and tests hold them (`663bdadb`).

**In three groups, each a separate yes.** The restored copy's identifiers, the backup's and the keys' are given to the
owner apart from this public file. The development project's own stands in 5.5; none of them is a credential.

| | What it does | State |
|---|---|---|
| **1. Backup** | One encrypted backup of the development database (PostgreSQL 17, migration 042), kept off the machine it was made on, its key apart | **Done by the owner**, 23 December, 18:06 UTC |
| **2. Isolated restore** | Into a new project of the same version, and compared | **Done by the owner** the same evening: the fingerprints of 80 of 80 tables are the same |
| **3. The earlier release on it** | The patched fallback of 16.5 against the restored copy, with no other way out | **Not run, and no longer to be.** The machine this work is done on opens no database connection to the provider, whatever key it has. The rows would have had to leave the provider, and the owner decided that they do not. What the copy holds was read there instead, below |

**Read on the copy, 24 December**, on a temporary branch of it, over the provider's HTTPS interface, with a key for that
project alone. The fallback's own checks were asked as the three real roles. Its 42 migrations, the server's role and both
of the plane's are as they must be. The catalog is the one its migrations make, line for line: 2,315 lines of columns,
constraints, indexes, triggers, functions, row security and grants. No sequence is behind its rows, and there is no large
object and no extension of its own. So the copy is whole by its release's measure. It was not compared with the source
again. **This is not the fallback running.** The branch and its passwords are gone, and the copy holds what it held.

**One fault, now corrected.** The server's role had lost its own settings: three time limits, and the compiler off. They
belong to a role and not to a database, so no backup brings them back, and `db-role-grants.js check` passed the role all
the same. The statements that grant always gave them; now the check asks for them too, and the runbooks say so. Held by
`runtime-role-postgres.test.js`, where the old check passed a role with none.

**What the owner's receipt says and does not.** The backup and the comparison were made and read by the owner, not here.
On the copy alone, three things differ from the source: temporary tables are no longer allowed to everyone, the server's
role may connect, and one session was ended. Its three roles exist and cannot sign in yet. **Not shown:** sequences, large
objects, extensions, triggers, every single privilege, and that the source was quiet from the first minute to the last.
The tool that would show them ran here on synthetic data only: 80 tables, 5 sequences, the whole catalog, 582 denied
actions.

*Kept:* the backup, the source and the copy, until the owner says otherwise. *Never run on the source:* `restore`,
`migrate`, any grant, `DELETE` or `UPDATE`. The new service has another database (16.6), so none of them is needed.

**Shown here, on local PostgreSQL 17.12 and 16.16** with the patched fallback itself: backup, migration to
055, the earlier release stopped by the migrated database, a restore over it refused, the restore into a new database
equal to the original by every table's digest, catalog and six roles' privileges, and the release working on it. Under
three seconds, and nothing sent off the machine. **It says nothing of the hosted database.**

### 16.5 The fallback for migration 042
- **Suspension is the fallback, and stays it.** The build that was live must not be started again: Node 26.15.0, and one
  committed line of 800 spaces holds its scan worker for ten seconds, growing with the cube of the spaces. With a database
  of its own for the new service (16.6), the way back from it is to suspend it. What follows is needed only if somebody
  wants the rows of 042 served again.
- **A patched one exists as a local candidate, now a second one.** The first, `3b275d62`, had Node 26.15.1 in every pin and
  that line bounded, but by collapsing spaces, which could weaken a finding (16.1). It also kept `parse5` 7.3.0, which has
  a high advisory (GHSA-wp8c-jm64-5g84) that nobody had said of it: no page it reads can reach the fault. The second is
  three commits on it, up to `acb657e96d71867cfb55db818c1a189ead6bfa1f`: the committed text is read, the three limits on
  strangers of 16.1, no worker of the earlier profile, no production start without the identity provider, and `parse5`
  8.1.1. No migration, grant, native file or engine digest (`fe842418…`) differs. **The first is not to be used.**
- **Shown for `acb657e9`:** 443 unit programs; 16.4; nothing known against its production packages on 23 December; the
  same archive twice, SHA-256 `1b24f4737028d3aa3f579fa4bb1cbc1c4436f8ba095495447b1b6243774d79f4`.
- **Shown for the image built from it** (local digest `f565853b…`; another machine's will differ), read-only, as an
  ordinary user, on a synthetic 042 database and a simulated GitHub, in a network that holds nothing else: Node 26.15.1
  inside; the worker is given no database, session or provider setting; the database sees its three roles only; sign in,
  connect, select, scan, findings, decision, webhook and disconnect in a browser; a scan cancelled; the container killed
  in the middle of a scan, and a second attempt finishing it; GitHub asked for reads and tokens only; stopped cleanly and
  started again with its sessions. It does not start on a role with one grant too many or too few, or without its
  identity provider in production, and serves nothing on a database short of a migration or migrated to 055.
- **Not shown:** any of that on the restored copy, and any host. And a crafted manifest can still hold its worker: ending
  the worker would end that release's whole host. It is for the owner's own repositories until the release is back. Its
  own `db-role-grants.js check` does not look at the role's settings (16.4): `db-role-settings.js check` does.
- **It is in no remote branch.** The owner has it encrypted. To be deployed it needs a branch that the platform can build,
  which is the owner's to allow.

### 16.6 A safe order for a later deployment
Changed by the owner's decision of 24 December: the development service starts on **a database made from nothing**, at 055.
The one at 042, its restored copy and the backup stay as they are. Nothing in them is carried over: everybody signs in
again, and GitHub is connected again. It needs one approval, the deployment's. Nothing of it has been done.

1. **A service of its own. The old one is never resumed.** The platform applies saved settings only with a deploy
   (`render.com/docs/configure-environment-variables`), so a resumed service first starts the old build, with its Node.js,
   on the addresses it had. The earlier order made that harmless by migrating the database under it. Now that database
   stays at 042, and would serve it. So: a new service from `deploy/genesis/Dockerfile`, with automatic deploys off, and
   not from `render.yaml`, which makes the earlier profile. Creating it starts a deploy even so (5.5): enter no address or
   secret yet, and suspend it at once. Its address is new at the identity provider and in the GitHub App (setup, callback
   and webhook).
2. **The database**, by [DEPLOY_RENDER_NEON](../../operations/DEPLOY_RENDER_NEON.md), "A database made from nothing": a new
   project, not a branch; the roles, made in SQL; a backup of the empty database; the migrations; the three roles'
   statements; the check. It takes a machine that can open a connection to the provider. The schema and the roles were
   made there once, on 24 December, in an empty database since removed (16.8).
3. **The settings.** A new service inherits none: all of 5.3's "Secrets" list, the GitHub step's among them. The ones that
   bite: the three database addresses on the **direct host**, never the `-pooler` one, with `sslmode=verify-full` (the plane
   asks for its search path as it connects, a pooler drops that, and the plane then refuses to start);
   `NV_DATABASE_MIGRATION_MODE=verify`, for unset it is `apply`, which the runtime role may not do;
   `NV_PUBLIC_ORIGIN` and `NV_CLERK_AUTHORIZED_PARTIES` at the new address; `NV_SCAN_RULESET_DIGEST` at `fe842418…`; new
   values for `SESSION_SECRET`, `NV_SNAPSHOT_SIGNING_KEY_ID` and `NV_SNAPSHOT_SIGNING_SECRET`; and a new credential for the
   site, for the old one ends on 30 December. The credential pass, dependency lookups and site checks stay off.
4. **Resume it and deploy** the commit whose qualification the pull request names, by its SHA.
5. With the site's credential, read `/readyz`, which must answer 200 with the database `connected` and name 055 (a 503 names
   it too, and proves nothing), and `/api/version`, whose `servedAssetsSha256` must be the
   qualified build's, `81fe45bbd669bccf31e86414ee4428cae1663de856a49d84b41057cd6a6c48ea`: the image and a checkout make the
   same one. Its `releaseTreeSha256` is the image's own, which holds a program that a checkout does not. The commit is in the
   platform's own record of the deploy. No route names Node: the image refuses to be built on another than the pinned one,
   and the build's log shows it. Anything else: suspend, keep what it said, and do not try again in a loop.
   If the host refuses because a secret file may be read by others, leave `NV_NATIVE_ASSETS_DATABASE_URL` and
   `NV_NATIVE_ASSETS_SERVES` out: accounts work while the files are put right, and no worker runs.
6. Point the identity key monitor at it, or nobody compares the keys it trusts: `NV_KEY_MONITOR_TARGET` and a new
   `monitor` credential, and `NV_KEY_MONITOR_SUSPENDED_UNTIL` removed
   ([DEPLOY_RENDER_NEON](../../operations/DEPLOY_RENDER_NEON.md), "Identity key monitor"). Run it once by hand.
7. Then the owner's own walk through the workspace, on a computer and on the iPhone.

**The way back** is to suspend the new service. Nothing older was touched.

**A database with rows that must be kept** is migrated instead, 043 to 055, in the order of [NX0 12.6](NX0_RECONCILIATION.md),
item 4, and with its service suspended. That was rehearsed with both images on synthetic rows (16.8), and never on real
ones. Read on the restored copy on 24 December: no row there would be refused by a rule that 043 to 055 add. After 055 there
is no way back by code alone. The ways on are this release, a corrected one, or a restore of the last backup into a new
database, which loses what was written since and brings back what was removed or revoked since. A scan that was waiting at
042 is taken up at the first start and ends as `proof_stale`, unless its connection is verified first.

### 16.7 What earlier pages still say
They are records of their day and stay as they were. These sentences are no longer so, or never were:

| Where | It says | It is |
|---|---|---|
| NX0 §3, items 5 and 7 | No provider id is stored and no installation event handled | True of the older GitHub-session path. The native one has both since NX-4 |
| NX0 §1 (A7), §11.1, §11.7 items 7 and 9 | TLS to the database is not built, or only logged | Since NX-4 the plane refuses a remote database without `verify-full`. The server sets it on every address, and in production refuses `disable` unless `NV_DB_INSECURE=1`. Channel binding (A6) is still only observed |
| **NX0 §11.7, item 9** | A sign-in's body is bounded at 16 KiB | **Never so.** That number decides how a request is counted. The bound was 30 MB, and is 32 KiB where accounts sign in since the evening of 23 December (16.1) |
| NX0 §12 | The ledger is unchanged | Its §13 added the capability rows the same day |
| NX0 §12.5 | A finding's line is not held to exist | It is, since migration 041 |
| NX0 §13, and the ledger's `activation` | Nothing is active or deployed | The state of 16 December. The ledger's `current` rows have today's |
| §7 "the ledger keeps this experimental" | A row for Recall | There was none until `current.recall` |
| **§9** | CI runs the native tests on PostgreSQL 16 and 17 | **17 only.** 16 is run by hand, as in 16.8 |
| §10, §11 | A live service, accounts only, waiting for GitHub | Connected and scanning from 20 December, suspended since the 22nd |
| §11 "To pick up", §12's missing data, 13.6, 13.7 | Quasar, the bill of materials, Neural's read, scan progress and advisory binding are to be built | Built: ADR-120, ADR-114, ADR-116, migrations 043 and 047. Live Recall, active checks and restoration are not |
| 13.5 | The two latest scans are compared | Any earlier one can be named (15.2) |
| 14.3 | There is no public resolver or client in the code | There is, since 15.3, in no deployment |
| 14.6 | The images were not built or started | They were, in 15.6 |
| §15 "What is live is not this" | Nothing in 14 and 15 is deployed | Nor is anything of 13 but the rotation of 13.3 |
| 15.2 | Each credential is one finding | In a test file it was only counted, until F3 |
| 15.9, 15.10, 15.11 | `app.env.example` names the old digest; Back needs two presses; the prober's part is skipped | The owner corrected the line in `80875231`; F5; F4. The digest in the **hosted** settings is still to be set |

The state of each legacy system, by its code, tests, CI job, evidence on the hosted service and switch, is in
[NX0_LEDGER.json](NX0_LEDGER.json), `current`. The research is in [NX7_HANDOFF](NX7_HANDOFF.md).

### 16.8 Qualification
**A database made from nothing, on the provider itself**, 24 December. An empty database on a temporary branch, PostgreSQL
17.12, as the provider's own owner role, which is no superuser. This release's runner applied 001 to 055 in 4.3 seconds, and
nothing when run again. Its statements made the three roles. Then its checks were asked as each: the 55 migrations, the
server's role with its settings, and both of the plane's have nothing wrong. The catalog is the one a local PostgreSQL 17.12
gets, line for line, 2,653 lines. With the settings taken away the check failed and named all four; given back, it passed.
It went over the provider's HTTPS interface, each migration as one transaction, and the branch is gone. So this shows the
schema, the roles and the checks. It does not show the tool on a connection, nor the application (16.11).

**The code to be merged** was qualified on `1a9c15b6`, 24 December, after which came only this paragraph. It is the evening's
corrections of 16.1, qualified before on `75581306`, and two changes after them: the check of the role's settings
(`8937bb48`) and one Rust test's timing (`b2f4c352`). The whole local gate passes: the lines of the table below but the last
two, with 462 unit programs and none failing alone, 388 and 241 Rust tests on PostgreSQL 17 and 16, the way back on both
with the second fallback, and the VPS profile on this commit's own image. A first run that day was red in one Rust test: on
a busy machine it asked before the connection it wanted taken was taken. Made to happen, and corrected in the test.
The browser's build is byte for byte the one of the table, so its 2,020 tests were not run again by hand; CI runs them.
**The upgrade was rehearsed with the images themselves**, on synthetic data and in a network that holds nothing else: the
fallback's image writes at 042; the migration is refused until the default privileges are taken back, and then until the
planes of 042 are fenced; it applies 043 to 055; the fallback's image no longer starts; and the release's image answers
200 at 055 and serves the session, the findings and the record that the other one wrote.

**The table**, of the day's first qualification: with Node 26.15.1, on `7addcdf4`. After it came one test (`09db8a1f`) and
this section; that test, what reads it and the release were run again. CI and the archive's own qualification of the pushed
commit are in the pull request.

| What | Result |
|---|---|
| Unit | 462 programs. Two failed when run two at a time. One rewrites a file of the checkout for a moment while another reads it, which cannot happen in CI, where they run in turn; it passes alone. The other was a sample of code in a new test, read as an import by the archive's qualifier: corrected in `09db8a1f` |
| Rust, on PostgreSQL 17 and 16 | 388 and 241 tests pass, none ignored, on the database images CI uses; clippy, format, licences and advisories pass. The run on 16 is by hand |
| The prober under its kernel rules | passes with the release build, as CI's new step runs it |
| Server on PostgreSQL 17 | migrations, resilience, several instances, exposure, history, governance, composition, restore and the compiled server pass |
| Whole path (`native-slice`) | passes against a simulated GitHub |
| Way back, on 17 and 16 | passes, with the patched fallback of 16.5 |
| VPS profile on a Docker daemon | passes from this build's image, the daemon's restart and the way back among it |
| Browser, Chromium | 2,112 tests: 2,020 pass and 92 are skipped, nearly all of them for the other screen size. None failed |
| Audit | 23 December, 12:36 UTC: nothing blocking; 12 moderate advisories in development packages |

**The second reading.** Four readers with no tool but reading looked for what this closure had broken or overstated, and
others tried to refute them. Of 39 findings 37 stood and are corrected (`7addcdf4`). The ones that mattered: a nearly full
day let a proof end whose record still stood; a one-line private key in a test file was called made up; a phone lost its
place in a long list after a record was closed; the self-audit could believe a mirror about the packages; and the order
of 16.6, as first written, would have been refused at the migration.

### 16.9 What is asked of the owner
**One approval: the merge** of pull request #92 into `main`, as the development baseline. It deploys nothing: every service
of this project has automatic deploys off, and the only one that follows `main` is suspended (read on 24 December). Two
things start with it: the daily audit (16.2), and `main`'s own CI. Merge it with a merge commit: this record names commits
of the branch, and a squash would leave them on no branch but this one. A merge commit also carries the branch's history,
and in it the older text of 13.9.

**Once, after the merge, on GitHub:** Actions, Self-audit, Disable workflow and then Enable workflow, so that the notice of
a failed run comes to the owner ([SELF_AUDIT](../../operations/SELF_AUDIT.md)); then run it once by hand. The other daily
job, the identity key monitor, was on `main` before. It passes as "suspended" until 14 January 2027, by a variable, and
fails every day after that unless there is a service to watch by then, the variable is moved, or the job is disabled.

After it, each with an approval of its own: the deployment of 16.6, then the walk on the iPhone. The other decisions of
15.10 stand as they are, but three: the first, for the recovery is done; the second, for the deployment is now 16.6's; and
the seventh, for the merge no longer waits for the deployed build. NX-7 starts on the owner's word after the merge, and the
consolidation of its backlog, items 8 and 9, comes before it. Keep the encrypted log
file and the encrypted fallback with your backups, one copy off the phone. The provider also holds one snapshot of the
source since 23 December, which you approved. The connector that read the platform's logs can also change things there. It
was used to read only, and can be disconnected now. So can the key for the recovery project.

### 16.10 The exit gates

| Gate | State | Whose, and what |
|---|---|---|
| G1 Source and security | **PASS** | F1 to F5 are closed, the runtime is patched in every pin, and the audit answers with nothing blocking. What a stranger or one account could use of the gaps left open is closed (16.1). The rest are in NX7_HANDOFF, backlog 7, each with what it waits for |
| G2 Code security | **PASS** in isolation; on the real provider **NOT SHOWN** | GitHub was a simulator. The owner: the deployment |
| G3 Domains and sites | **PASS** on loopback; public checks **DISABLED** | In no image, and refused at start. The owner: a target, dates and limits |
| G4 Product | **PASS** on desktop and phone sizes; the owner's iPhone **NOT SHOWN** | The owner: after the deployment |
| G5 Operations | Local recovery **PASS**, the earlier release from its checkout; the upgrade **PASS** with both images; the hosted backup and restore **done and compared by the owner**, and the copy read there on 24 December (16.4); a database made from nothing on the provider **PASS** for its schema and roles; any release running on a hosted database since 22 December **NOT SHOWN**; the VPS **NOT APPLICABLE** until there is one | The owner: the deployment |
| G6 Release | The local gate **PASS** (16.8); CI on the pushed commit is reported in the pull request | The four live and hosted jobs of alpha.17 are skipped, which is not a pass |
| G7 Acceptance | **The merge waits for the owner**; acceptance as a hosted product is **NOT SHOWN** | The owner: 16.9 |

**Ready for the owner's review and merge, as the development baseline.** Not accepted as a hosted product: the gates above
that say NOT SHOWN stay open after the merge, and 16.11 lists what each is made of. The earlier rule, acceptance on the
deployed build, holds for that acceptance and no longer for the merge: the owner's decision of 24 December.

### 16.11 What has not run where it is hosted
None of this is a pass, and none is waived. What is nearest to it is said, so that nobody takes one for the other.

| Not shown | The nearest that is | Shown by |
|---|---|---|
| This release's image built and started by the hosting platform, in its memory, behind its proxy | The same Dockerfile built and run here, read-only and in 512 MB. A large repository came to 95 % of that in 13.2: its trace was cut, and the scan said so | The deployment. One CPU and 1 GiB analyse it whole (15.10) |
| This release's server and plane on a connection to the hosted database: TLS with `verify-full`, how the password is proven, a compute that wakes from idle, a pooler | Its schema, roles and checks on that provider, over HTTPS (16.8); the whole path on local PostgreSQL 17.12, the provider's version; the build that was live until 22 December, which ran there at 042 | The deployment |
| `alpha-db.js backup` and `migrate` of this release against the provider | The same commands on local PostgreSQL 17 and in the VPS profile | Step 2 of 16.6 |
| `alpha-db.js restore` against the provider, and its check of who owns the target | On local PostgreSQL 17 with that check replaced; the owner's own backup and restore, with other tools | A restore into another project by runbook 07. No step of 16.6 does it |
| Migrations 043 to 055 over real rows | Both images on synthetic rows; no real row that a new rule would refuse | Only if rows of 042 are ever wanted |
| The patched fallback on the restored copy | Its checks, asked there as its three roles; the image on synthetic rows | Decided against (16.4) |
| The real GitHub: installing, connecting, a signed delivery, reading a repository, scanning it | A simulator. The build that was live did connect and scan there, from 20 December | The deployment |
| The real identity provider with this release | Tokens signed here. The build that was live did sign in there | The deployment |
| The owner's iPhone | Chromium at phone sizes | The owner, after the deployment |
| The four live and hosted jobs of alpha.17 | Nothing here stands for them | By hand, with live inputs |
| Public site checks; a VPS: its reboot, firewall, public certificate and visitors over IPv6 | Loopback, and the profile on a Docker daemon | A target and a machine, each the owner's to choose |
| How it holds under many users for days | Bounds shown one by one in tests. No load was measured on a host | After the deployment |
