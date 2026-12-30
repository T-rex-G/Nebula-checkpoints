# ✦ Nebulavisory

**One workspace for the security of the code, domains and sites you control.**

Nebulavisory reads the repositories you select, analyses them with its own
engine, and keeps every finding with the evidence behind it: which commit was
read, how the engine came to it, what was not inspected, and what you decided.
It decides with rules and records. No AI model takes part, and none is needed.

It is under development. It is not deployed anywhere, public alpha is **NO-GO**,
and what it has not shown on a host is listed in the
[NX-6 record](docs/architecture/mission/NX6_GENESIS.md), section 16.11.

## What it does now

| Part | What works | What does not, or is off |
|---|---|---|
| Accounts | Sign-in through an identity provider, one workspace for each account | Teams and roles beyond owner |
| Repositories | GitHub App connection, read only, to the repositories you select. A removal or suspension at GitHub ends the access here | Other providers: the contract is tested with a simulated second one, and no real one is written |
| Overview | Where the workspace stands, and what to look at first. Each figure says what it leaves out, and one of what is open leads to the list it counts | How long a repair takes: what that needs is not kept yet |
| Code security | Scans of one commit, by a worker that holds no credential: when you ask, and, for a repository you turn it on for, after a push or on a schedule. JavaScript and TypeScript are traced through the compiler; Python, Go, Java and PHP by simpler means | GitHub's own pushes have not been tried: only a simulated GitHub's. The engine, 3.3.0, was put in force by the owner though it [misses its gate](docs/architecture/mission/URANUS_3.3.0_CANDIDATE.md) on two lines: it finds 58 of 64 weak programs where the one before found 30, and it reports one more program that is right and confirms four more |
| Findings | Evidence, history between scans, your decisions with an end date, and exports | Approvals and merge gates |
| Dependencies | An inventory from each scan, and a CycloneDX 1.7 file. Its versions are compared with a feed of advisories that an operator brings in, and again when the feed changes. A command makes such a feed from the public archives of OSV.dev, and says of each package whether it has every advisory of it. A workspace is told of its own packages alone | The service fetches nothing by itself, and no real archive was imported yet: the source's terms wait for the owner. Lookups during a scan: built, and off until a deployment and an owner allow them |
| Assurance | Which earlier results can still be relied on. Each is asked about again when an advisory, a rule, a version or its age changes. A record of a build is made from the build's own reports, and can be worked out again from them. One that a builder signed, whose key the operator trusts, is told by that builder's name | Nothing here sees what is deployed. A signature says who wrote a record, not that it is so, nor how the build was made. No workflow signs one yet. A result that rests on Node.js itself is not known to hold by a feed from OSV.dev alone, which has only some of its advisories |
| Domains and sites | Proof that you control a name, and what a site publishes, on loopback | Reads of public sites: off, and refused at start without an operator's approval |
| Activity and Neural | What the service decided and why, followed as it is recorded. A map of relations that names the record behind each. One advisory or one finding followed through all that it touches, now or at an earlier moment, and what changed between two | The map of all records does not follow: it is read again when you ask, or when you come back to it after five minutes. Whether a fault can be reached is said nowhere |

It never writes to a provider, never runs or installs the code it reads, and
never probes a target. A finding is a reading of the code. It does not say that
a weakness can be reached or was used.

The earlier product, a GitHub workbench with token sign-in, was deleted in NX-9.
`7635a76f` is the last commit that holds it. The tables it wrote are still made
by the migrations, and nothing here reads them.

## Run it

Node is pinned in `package.json` (`engines.node`), and Rust in
`rust-toolchain.toml`.

```bash
npm ci
npm run build
npm run doctor   # names what the settings still lack
npm start
```

This starts the Node server alone, on port `10000`. It refuses to start until its
settings name a PostgreSQL (`DATABASE_URL`) and the identity provider that
accounts sign in with: `NV_IDENTITY_PROVIDER=clerk`, `NV_CLERK_ISSUER`,
`NV_CLERK_AUTHORIZED_PARTIES` and `NV_CLERK_JWKS`. It serves the build in
`dist/web` and refuses to start without it: build again after a change under
`apps/web`.

The whole product is a server, a native control plane, a scan worker and
PostgreSQL. One command makes a database for itself on a local PostgreSQL 17,
starts all of them against a simulated GitHub, and walks through sign-in,
connection, scan, findings and disconnection:

```bash
cargo build --release --locked -p nv-control-plane --bin nv-control-plane
cargo build --release --locked -p nv-github-sim --bin nv-github-sim
NV_TEST_DATABASE_URL=postgresql://postgres:postgres@localhost:5432/postgres node native/slice/vertical-slice.cjs
```

`npm run doctor` says what the current environment lacks, by name and never by
value. To deploy: [Render and Neon](docs/operations/DEPLOY_RENDER_NEON.md), or
[one Linux machine](docs/operations/DEPLOY_VPS.md). Both need the owner's
approval.

## Verify a change

```bash
npm run lint && npm run typecheck
npm test                      # unit tests, without a database
npm run test:e2e              # browser tests
cargo test --locked --workspace   # native tests, with NV_TEST_DATABASE_URL set
npm run docs:check            # generated pages are current
npm run check:secrets         # no credential in the tree
```

Which checks belong to which change, and what each does not show, is in
[the verify skill](.claude/skills/verify/SKILL.md).

`main` takes a pull request with two required checks: `ci-gate`, the tests, and
`alpha17-gate`, the release from its own archive.

## Where things are

| Path | What it holds |
|---|---|
| `native/` | The control plane in Rust: who may do what, provider credentials, scans and their state |
| `apps/api/` | The Node server: accounts, the pages, the way to the plane, and the analysis engine with its worker |
| `apps/web/` | The workspace in the browser |
| `packages/contracts/` | Shapes both sides hold to |
| `db/migrations/` | Numbered, checksummed files, and in `baseline/` the one that makes a new database up to 055. An applied one is never changed |
| `deploy/` | The image, and the profile for one Linux machine |

## Read in this order

To change something here, begin with [CLAUDE.md](CLAUDE.md): who decides what,
the rules that stay, and what waits for the owner.

1. [Project state](docs/current/PROJECT_STATE.md), generated: what is qualified, what is not, and what may be done next.
2. [NX-6 record](docs/architecture/mission/NX6_GENESIS.md), section 16, and [NX-7 handoff](docs/architecture/mission/NX7_HANDOFF.md): the open gates, and the backlog.
3. [Architecture](docs/architecture/ARCHITECTURE.md) and [its decisions](docs/architecture/ARCHITECTURE_DECISIONS.md), from ADR-107 on for the present product.
4. [Ownership map](docs/current/OWNERSHIP_MAP.md): who owns each module, table and database role.
5. [Roadmap](docs/current/ROADMAP.md): what the last milestone, NX-9, added and what it left. [Founder vision](docs/vision/FOUNDER_VISION.md), and the [index of all documents](docs/README.md).

Release: [public-alpha contract](docs/release/PUBLIC_ALPHA.md) and
[release gates](docs/release/RELEASE_SECURITY_GATES.md). What changed:
[changelog](CHANGELOG.md).
