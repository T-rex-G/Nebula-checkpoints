---
name: verify
description: Which checks a change in this repository needs, in which order, what each one shows and what it does not. Use it before saying that a change works, before a commit or a pull request, and when a check fails.
---

# Verify a change

This page says how to find out whether a change holds, and how to tell it truthfully. It grants no permission.

## Before the first check

- Node is the version in `.nvmrc`, and Rust the one in `rust-toolchain.toml`. A result on another version counts for
  nothing here.
- `NV_TEST_DATABASE_URL` is the address of a PostgreSQL on this machine that holds nothing but tests, as its superuser.
  Each program makes databases and roles of its own there and removes them. **Never give another address:** many
  programs do not check where it leads. Without the variable these programs fail. None of them skips.
- One browser run at a time: they share the port 21852.

## Which checks for which change

Cheap ones first. Stop at the first that fails. "Alone" means one program of `npm test` by itself:
`node test/<name>.test.js`. Some of them need the page, so run `npm run build:web` once before.

| You changed | Run, in this order |
|---|---|
| Any code | `npm run lint`, `npm run typecheck`, the programs in `test/` that name what you changed, then `npm test` |
| A document | `npm run docs:check`, then `documentation-architecture`, `current-ownership-map`, `public-alpha-documentation` and `working-context` alone |
| The state (`WORK_CONTINUITY.json`) | `npm run docs:generate`, `npm run docs:check`, then `work-continuity` and `continuity-generation` alone |
| The server (`apps/api/`, `packages/`) | As any code. If it touches SQL, a session or what several processes share: the database groups below. Then `npm run build:server:check` and `npm run test:server-compiled` |
| A page (`apps/web/`) | As any code, with `workspace-style` and `design-tokens` alone. Then `npm run build:web:check` and `npm run test:e2e -- test/e2e/<file>.spec.js` for each page that changed |
| The database (`db/migrations/`) | `npm run test:migrations`, `npm run test:database-resilience`, `npm run test:restore-integration`, then the native row: the plane starts only on the schema it was built for |
| Native code (`native/`, `Cargo.*`) | `cargo fmt --all --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, `cargo test --locked -p <crate>`, `cargo test --locked --workspace`, `node ci/native-dependency-policy.js` |
| What the server and the plane say to each other | Both rows, then `node native/slice/vertical-slice.cjs` |
| The engine and what it imports | `uranus-ruleset` alone. If the digest moved it is another engine: it has to be measured on cases it has not seen, and it waits for the owner |
| A workflow (`.github/`, `ci/`) | `aggregate-gate`, `ci-local`, `native-ci-contract` and `public-alpha-workflow-contract` alone |
| The image or a deployment file (`deploy/`) | `vps-deployment` and `genesis-host` alone, then `npm run test:vps-compose` |
| A dependency | `package-contract` alone and `node scripts/audit-production.js`. For a crate: `cargo deny --locked check` and `node ci/native-dependency-policy.js`. Then the row of the code that uses it |
| What a release holds: a new folder, a new root file | `current-ownership-map` and `tracked-paths` alone, then `npm run test:release` |

Before a commit, always: `npm run check:secrets`. It reads what git tracks, so add a new file first.

The database groups: `npm run test:database-resilience`, `npm run test:multi-instance`, `npm run test:exposure-store`,
`npm run test:code-audit-history`, `npm run test:governance-lifecycle` and `npm run test:composition-postgres`.

`npm run ci:local -- --list` prints every step that CI runs, and why it leaves some out. Without `-- --list` it runs the
rest, and that includes the steps that install the Rust toolchain and nftables on this machine. It installs no packages:
`npm ci` empties `node_modules` first, and in a worktree that folder may be a link to another tree's. Do not run `npm ci`
there by hand either.

`main` takes a pull request with two checks, `ci-gate` and `alpha17-gate`.

## What each shows, and what it does not

| Check | It shows | It does not show |
|---|---|---|
| `npm run docs:check` | The generated pages say what the record says | That the record is true |
| `npm run lint` | Names resolve, no promise is left alone, a page takes nothing from the server | That types agree |
| `npm run typecheck` | Types agree in the server, the pages, the contracts and the tooling | What comes in at run time |
| `npm test` | The page builds, and every program in `test/` passes that needs no database | SQL, two servers at once, a browser, native code |
| `npm run build:web:check`, `npm run build:server:check` | One tree gives the same bytes twice | That what was built works |
| `npm run test:server-compiled` | The compiled server answers as the source does | Anything the source gets wrong too |
| `npm run test:migrations` | A real PostgreSQL takes every file, from nothing, from 042 and from the baseline, and ends the same | How it goes on the rows of a deployment |
| `npm run test:restore-integration` | A backup comes back into an empty database, row by row, and the way back across a migration. It needs `pg_dump` and `pg_restore` of the server's version | A restore at a provider |
| The database groups | What only a database decides: races, constraints, roles, two servers on one database | The hosted database |
| `npm run test:e2e` | Pages in Chromium at desktop and phone size, on answers that the test makes up | That the server gives those answers; other browsers; a person with a screen reader |
| `npm run test:integration` | The server and PostgreSQL behind real pages, in Chromium and WebKit | GitHub: the provider is made up |
| `cargo test --locked --workspace` | The decisions, the store on PostgreSQL, the plane over HTTP | The server in front of it |
| `node native/differential/authority.cjs`, `node native/differential/contracts.cjs`, `node native/differential/codeowners.cjs` | Native code answers as the TypeScript it stands beside | That both are right |
| `node native/slice/vertical-slice.cjs` | A user's whole way through the processes that a deployment runs: sign in, connect, scan, a push, an advisory, disconnect | GitHub and the identity provider, which are made up here, and a host |
| `npm run test:release` | The archive holds what git tracks, and is the same each time | That it runs where it is hosted |
| `npm run test:vps-compose` | The image and the profile for one machine start and work under Docker | The same on a hosting platform. No job of CI runs it |

The slice needs three things built first: `cargo build --release --locked -p nv-control-plane --bin nv-control-plane`, the
same for `nv-github-sim`, and `npm run build:web`. A missing one is a failure, not a skip.

**No check here shows** GitHub itself, the identity provider, a hosted run, a real device or a person who uses a screen
reader. Those gates are in [Project state](../../../docs/current/PROJECT_STATE.md), and a skipped job of CI does not close
one.

## A change that reaches further than it looks

| You add | It must also be named in |
|---|---|
| A root file or a top-level folder | `docs/current/OWNERSHIP_MAP.md`; a root page also in `test/documentation-architecture.test.js` |
| A document | `docs/DOCUMENTATION_MANIFEST.json`, and a link in `docs/README.md` |
| A decision | The next number, and `ADR_COUNT` in `test/continuity-contract.test.js` |
| A migration | `SCHEMA` and `SCHEMA_DIGESTS` in `native/crates/nv-authority-pg/src/schema.rs`, `test/migrations.test.js` and `test/integration/vps-compose.js` |
| A table that the plane writes | `ASSET_WRITER` in `native/crates/nv-authority-pg/src/assets.rs`, and `NATIVE_WRITER_TABLES` in `apps/api/src/platform/persistence/role-grants.ts` |
| A route for signed-in accounts | `apps/api/src/composition/account-route-table.ts`, in the order the server registers it |
| A crate | `CRATES` in `ci/native-dependency-policy.js`, and the ownership map |
| An environment variable | `src/config-registry.js` |
| A test program that needs a database | `RUN_ELSEWHERE` in `scripts/run-unit-tests.js`, and the script in `package.json` that runs it |

## When a check fails

1. Read the first failure, not the last.
2. See whether it is yours: run the same check on the commit you began from, in another checkout.
3. Find the cause. One that comes and goes has a cause too: a file, a port, a clock or a row that two programs share.
4. Leave the check as strict as it was. If the check itself is wrong, change it apart from your work, with the reason.

## How to tell it

Name the commit, the command and what came of it. Write "not run" for what you did not run, and why. Do not call a thing
done that you did not see work. A result on made-up data is told as that.
