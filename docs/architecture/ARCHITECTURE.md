# Nebulavisory Architecture

## The present product

Three processes serve one origin beside PostgreSQL, which is required. `scripts/genesis-host.js` runs them as one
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

The product before this one, a GitHub workbench with token sign-in, was deleted in
NX-9. Its addresses answer 410. Its tables stay in the schema until a migration
drops them.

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
  - identity and access: accounts, their sessions and workspaces;
  - Pulsar: the live activity streams, and the limit on GitHub's deliveries;
  - Uranus: the engine, and the scan worker that runs it;
  - Kepler, Quasar and posture: what the engine reads of clocks, credentials and
    the names of standards. They have no route and no store. The digest of the
    engine's ruleset is made of their bytes, so files in them that do no work any
    more stay until there is another engine.

  The rest of the server reaches a module through its `index.ts`.
  Code that needs only the module's decisions reaches them through its
  `domain.ts`, which re-exports the domain layer and nothing else. Another
  module's domain layer must, and so must Uranus's analysis worker. That
  worker thread reads a customer's source, so it starts with an empty
  environment and loads no route, session, store or provider client
  (ADR-097). Every module stands on `platform/`: persistence, configuration,
  release identity, rate limits, and typed readers of untyped values.
- **The page, `apps/web`.** `account.html` loads `src/account-main.ts`: the
  account page, and the workspace in React once somebody is signed in. Vite
  builds it into `dist/web` (`npm run build`). Every file is named by its
  content under `/build/`. The server serves that build and does not start
  without it. `/sw.js` answers with a worker that deletes the earlier product's
  caches and unregisters itself.
- **The contracts, `packages/contracts/src`.** Platform-free TypeScript that
  the server, the page and the tooling all load:
  - identifiers and their formats;
  - guards;
  - the error envelope and its codes;
  - the canonical JSON that a digest or a tag is made of;
  - the workspace contract;
  - CODEOWNERS.
- **The database, `db/migrations`.** Numbered SQL migrations. A new database
  is made by `baseline/`, which stands for 001 to 055, and goes on from 056; one
  that 001 began goes on as it is (ADR-126). A hosted start only verifies them
  (`NV_DATABASE_MIGRATION_MODE=verify`).
- **The tooling.** These programs are CommonJS, and none of them loads the
  server it qualifies:
  - `scripts/`: the build and operator programs;
  - `ci/`: what the workflows judge a run by;
  - `src/`: the configuration registry, the test discovery and the state of the
    project, which the other two share.
- **The tests.**
  - `npm test` builds the page. It then runs the build verification and every
    `test/*.test.js` (`scripts/run-unit-tests.js`), except the PostgreSQL
    suites, which have scripts of their own.
  - `test/e2e` is the Playwright browser suite, run at desktop and phone sizes.
  - `test/integration` drives the real server against PostgreSQL.
  - `test/oracles` holds recordings that the tests hold the code to: the route
    policy, the shapes of the contracts, the ids of the engine's findings.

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
