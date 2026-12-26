# Nebulavisory Architecture

## The present product

Where an identity provider is named, three processes serve one origin beside
PostgreSQL, which is required. `scripts/genesis-host.js` runs them as one
service, each with only the settings and secrets it needs.

- **The server** (`apps/api`, Node.js) owns accounts, sessions and the pages.
  It passes what concerns a connected asset to the plane with the caller's
  session cookie, and passes GitHub's deliveries on as the bytes that arrived.
  It holds no provider credential and no right on the asset tables.
- **The control plane** (`native/apps/nv-control-plane`, Rust, on loopback)
  decides who may do what with an asset (ADR-111, ADR-112). It holds the
  GitHub App's key, checks each delivery's signature, reads source from GitHub,
  and admits, leases and publishes scans (ADR-113). It writes under a database
  role of its own.
- **The scan worker** (`apps/api/src/modules/uranus/application/scan-worker.ts`)
  runs the engine on the text the plane hands it, under a lease. It holds no
  provider credential, no database role and no route out, and it never runs
  what it reads.

PostgreSQL is the authority for state, jobs and the order of events. There is
no message broker. A scan names the authority and the epoch it was admitted
under, and every later step is held to both, so access that ends at GitHub or
here ends the work that stood on it. Row security keeps workspaces apart behind
the queries, which name the workspace themselves.

The sections below describe the whole server, the earlier profile included
([what that is](../reference/EARLIER_PROFILE.md)).

## The server's foundation

In the earlier profile Nebulavisory is one Node.js web service with
browser-delivered workspaces and a GitHub repository integration. PostgreSQL is optional for
basic repository work and required for durable sessions, verified events,
governance, and invitation access when invite mode is enabled. Durable state belongs in
Neon or the provider; Render local storage is disposable.

Repository mutations pass through server authentication, CSRF/origin checks,
step-up authorization where required, provider capability enforcement, a
central mutation gateway, provider permission and governance-role resolution,
and active-policy evaluation before provider transport. The server-owned
capability registry is projected read-only to the browser; client controls are
advisory, never an authorization boundary.

## Code structure

The service is TypeScript from end to end, in three parts that share one set of
contracts. ADR-087 to ADR-094 and ADR-097 decided the structure, and the
[architecture mission's ledger](mission/LEDGER.md) and
[report](mission/REPORT.md) record how the code reached it.

- **The server, `apps/api/src`.** `main.ts` starts it. Node runs the
  TypeScript as written, or the tree that `npm run build:server` compiles into
  `dist/server`; `/api/version` names which (`serverRuntime`). `composition/`
  is the composition root: it builds the settings, the stores and the request
  pipeline, and registers every route in one recorded order. `http/` holds the
  pipeline's steps and the platform's own routes. Each product area is a module
  under `modules/`:
  - identity and access;
  - the GitHub provider;
  - Kepler, for governance;
  - Quasar, for exposure;
  - Uranus, for code audits;
  - Parallax, for deployed sites;
  - Pulsar, for live activity;
  - Corona, for safeguards and recovery;
  - posture;
  - the workbench.

  Each module has the domain, application, persistence, client and HTTP parts
  it needs. The rest of the server reaches a module through its `index.ts`.
  Code that needs only the module's decisions reaches them through its
  `domain.ts`, which re-exports the domain layer and nothing else. Another
  module's domain layer must, and so must Uranus's analysis worker. That
  worker thread reads a customer's source, so it starts with an empty
  environment and loads no route, session, store or provider client
  (ADR-097). Every module stands on `platform/`: authorization and step-up,
  the mutation gateway, persistence, configuration, release identity, rate
  limits, jobs, and typed readers of untyped values.
- **The page, `apps/web`.** `index.html` and `src/main.tsx` are in strict
  TypeScript; `main.tsx` is the page's one entry and its composition root.
  `src/app/` composes each area of the page, `src/features/` holds the typed
  controllers and the React views, and `src/platform/` holds the router, the
  store and the test probe. Vite builds the page into `dist/web`
  (`npm run build`). Every file is named by its content under `/build/`, and
  the service worker's precache list is generated from that build. The server
  serves the build and does not start without it. The page publishes nothing
  on `window`.
- **The contracts, `packages/contracts/src`.** Platform-free TypeScript that
  the server, the page and the tooling all load:
  - identifiers and their formats;
  - guards;
  - the canonical JSON that signatures are taken over;
  - the mutation, capability, scope and evidence shapes;
  - the offline cache policy;
  - upload planning.
- **The database, `db/migrations`.** Numbered SQL migrations. A new database
  is made by `baseline/`, which stands for 001 to 055, and goes on from 056; one
  that 001 began goes on as it is (ADR-126). A hosted start only verifies them
  (`NV_DATABASE_MIGRATION_MODE=verify`).
- **The tooling.** These programs are CommonJS, and none of them loads the
  server it qualifies:
  - `scripts/`: the build and operator programs;
  - `ci/`: the harnesses the qualification workflow drives;
  - `src/`: the qualification, staging and configuration-registry modules the
    other two share.
- **The tests.**
  - `npm test` builds the page. It then runs the build verification and every
    `test/*.test.js` (`scripts/run-unit-tests.js`), except the PostgreSQL
    suites, which have scripts of their own.
  - `test/e2e` is the Playwright browser suite, run at desktop and phone sizes.
  - `test/integration` drives the real server against PostgreSQL.
  - `test/oracles` holds what was recorded from the server and the page before
    they were rebuilt: the route policy, the negative-request matrix and the
    DOM contract. The tests hold the code to those recordings.

## Data and evidence boundaries

- Provider credentials remain in encrypted server sessions or the optional
  GitHub App broker and are never capability metadata.
- Governance policies, approvals, decisions, exceptions, notifications, and
  signed export evidence use immutable or append-only PostgreSQL records.
- Private governance evidence is live/network-only in the browser.
- PWA private caching is opt-in, bounded, scope-partitioned, and excludes raw
  files, sessions, security, recovery, evidence, and writes.
- Uploads are streamed through bounded temporary storage and the built-in
  signature gate before supported writes; optional YARA is not a hosted claim.

## Alpha privacy and credential lifecycle

One privacy store owns tester bindings, structured feedback, cleanup evidence,
deletion requests, immutable purge reports, retention, and cohort closure. One
provider-disconnect service owns sequential session removal and provider
resource cleanup. Disconnect fails closed when webhook absence or ownership is
not verified; provider-side PAT, OAuth, and App revocation is always described
as a separate provider action.

The browser presents **Disconnect from Nebulavisory**, **Revoke at provider**,
**End alpha session**, and **Delete alpha data** as distinct operations. Every
identity boundary clears offline writes, session storage, in-memory repository
state, scoped API caches, and CSRF state. The service worker deletes only
private `nv-api-` caches and preserves the static shell.

Retention uses the published cutoffs: 7 days for alpha/provider sessions, 14
days for operational logs, 30 days for verified events, 30 days for snapshots,
30 days for evidence exports, and 30 days for invite/revocation metadata after
cohort close. Deletion may preserve retained pseudonymous integrity metadata
containing hashes and timestamps; it never preserves credentials, repository
content, provider payloads, or human-readable tester identity.

## Controlled-alpha boundary

The controlled hosted architecture applies two independent checks: invitation
access and provider authorization. Neither check grants the other. Each tester
is additionally restricted to exact canonical sandbox-repository allowlists in
`provider:hostname/owner/repository` form, checked before provider credential
resolution or transport. GitHub is the only product and golden-qualification
provider. Retired or unknown provider selections are rejected; stored legacy
connections are filtered or invalidated without provider egress. Users must
revoke any old remote credentials in their original provider settings.
Historical audit records retain their existing retention and cleanup rules.

GitHub repository creation/deletion and notifications are usable
experimental operations through ordinary connected accounts. Exact invitation
scopes still bound creation targets, deletion targets, search, and notifications.
Creation verifies the provider identity and repository readback; deletion keeps
fresh step-up, full-name confirmation, and provider administrator checks.
Connection-specific restrictions are privately projected to the interface.
Cohort administration remains a local-only invite CLI. Plaintext
invitation secrets are displayed once at issue time; PostgreSQL retains only a
keyed digest, never the plaintext code. The branch implements these controls,
but Plan 2 final branch review is pending and this architecture description is
not an acceptance claim.

The intended environment is one dedicated Render Free service and one dedicated
Neon Free PostgreSQL project, with distinct secrets and callback origin. Invite
mode fails closed until the operator supplies its dedicated `DATABASE_URL`, a
stable invitation pepper of at least 32 bytes, and terms version `2026-07-29`. Hosted
qualification, backup/restore, rollback, and cohort access remain pending
release gates. The privacy lifecycle is package-bound here; live qualification
remains a later exact-candidate release gate.

The CLI/store label and revocation-reason limits currently count JavaScript
UTF-16 code-unit values while PostgreSQL counts Unicode code point values. This
known minor remains deferred until the CLI and store contract change together.

Durable technical decisions are recorded in the
[architecture decision record](ARCHITECTURE_DECISIONS.md).

## Hosted operations boundary

The public-alpha service uses a verify-only hosted startup: the web process
checks that the numbered PostgreSQL migrations match the candidate and reports
a safe readiness state, but never silently changes an unknown schema. Migration
and recovery commands run from a trusted operator workstation with database
credentials supplied through the environment rather than command arguments.

Every hosted migration is preceded by an external encrypted backup whose
authenticated metadata and ciphertext digest are verified. Recovery is first
rehearsed as an isolated restore into a separate database branch. Render local
storage is treated as ephemeral and is never a backup destination. The live
Render/Neon and provider qualification still belongs to the exact-candidate
release gate.
