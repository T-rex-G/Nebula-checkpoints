# Data architecture: what was found, the target, and the way there

**Status:** investigation of 6 December 2026, at `187af5e` (schema at migration 033). Nothing in
this document is built. Each decision in section 4 and each step in section 5 is the owner's to
take.

**Asked for:** an evidence-based review of the database and persistence layer, a target
architecture, measured scalability considerations and a safe migration strategy, with no
speculative schema and no new infrastructure whose need is not shown.

## 1. How it was done

- **Read.** The 33 migrations, the schema they produce, and every SQL statement the release can
  send, taken from the syntax trees of its files rather than searched for as text.
- **Run.** The seven PostgreSQL suites against an isolated local cluster with statement
  statistics, to see what is actually sent.
- **Measured.** Two synthetic workspaces on that cluster. A seed tenant is written through the
  release's own stores, so every row has the shape the application gives it. The seed is then
  copied in SQL with its keys rewritten by one rule per column, so every declared constraint
  still holds.

  | Workspace | Repositories | Tenants | Audits | Audit findings | Events | Size |
  |---|---|---|---|---|---|---|
  | Small | 505 | 62 | 30,300 | 1.2 million | 0.5 million | 1 GB |
  | Medium | 5,005 | 962 | 300,300 | 12.0 million | 5.4 million | 9.5 GB |

  One tenant in each holds 200 repositories; every other holds five.
- **Reproduced by** the programs in `test/data-architecture/` at 7635a76f. They wrote and read
  through the earlier product's stores and were deleted with them (NX-9). Section 7 names the
  program behind each number.

**What the numbers are, and are not.** They were taken on one machine: four cores, a local
disk, every table in memory, PostgreSQL 16. The hosted databases run PostgreSQL 17 on a small
shared compute. An absolute time here is therefore a floor. The shapes carry over: what stays
flat, what grows with a tenant, what grows with everything, and where a limit is crossed.

No deployed database was read for a measurement or changed.

## 2. What exists

| | |
|---|---|
| Migrations | 33 files, 2,692 lines. 66 tables created and 7 dropped. |
| Schema | 60 tables, 712 columns, 162 indexes, 4 sequences. No extension. |
| Integrity declared | 458 check constraints, 45 foreign keys, 24 unique constraints, 44 triggers over 18 functions. |
| Isolation declared | No row-level security. One database role, which owns everything. |
| Statements | 481 in 43 files, and 5 built at run time. The suites send 1,276 distinct ones. |
| Connections | One pool of three per instance. Ten seconds a statement, three for a lock, five to get a connection. |
| Concurrency | 33 transaction-scoped advisory locks, 59 row locks, 4 `SKIP LOCKED` claims, 5 repeatable-read reads. No `LISTEN`. |

**By domain.** Governance has 20 tables, the alpha cohort 16, the code audit 7, exposure 6, and
eleven tables stand alone (sessions, events, evidence, snapshots, rate limits and the like).

**Already right, and to be kept:**

- **The database refuses bad rows.** 458 checks hold formats, enumerations and state. The
  governance and privacy records are append-only by trigger, not by convention.
- **Reads of one repository do not grow with the database.** They take about 1 ms in the small
  workspace and in the medium one (section 3.5).
- **A queue already exists.** Exposure scans are claimed with `FOR UPDATE SKIP LOCKED` under a
  lease; governance deliveries go through an outbox written by trigger in the transaction that
  made the event.
- **What several instances must share is in the database**: sessions, rate limits, single-use
  grants ([the multi-instance record](../2026-09-21-multi-instance-state.md)).
- **Nothing depends on a provider.** No extension, no provider-specific SQL. The one
  session-level lock is the migrator's.
- **Backups are encrypted, verified and restored into a fingerprinted target**
  (`scripts/alpha-db.js`).

## 3. Findings

Each finding gives what is, how it was seen, and what follows.

### 3.1 Identity and ownership

**ID-1. Who owns a row is a name, in every table.**

- 19 tables carry `identity_key`. 15 name a repository by `provider`, `authority` and its owner's
  and its own name, under two spellings (`owner_login`/`repo_name` and `owner`/`repo`). 11 carry a
  governance `scope_key`, and 10 a `tester_id`.
- No table holds a person, an organization, a workspace, a membership or a repository as a row
  of its own.
- A repository renamed or transferred is a new repository to every table. Its history stays
  under the old names.

**ID-2. The identity key has two derivations, chosen by a deployment setting.**

- With invitations on, it is a digest of the provider's own account id. With invitations off,
  it is a digest of the login (`identity-access/domain/account-identity.ts`).
- A deployment that changes the setting changes every account's key. Rows written under the
  other derivation are no longer read by their owner, and nothing removes them.
- Where the key is the login's, a renamed login loses its history.
- **Corrected (M8, ADR-100).** It was worse than a lost history: another account that took the
  login read it. An account is now a principal's, known by the provider's id in either setting,
  and the key is a scope the database issues.

**ID-3. Kept assessments belong to whoever ran them.**

- The Overview and the findings inbox read every repository an identity has audited or
  scanned, by the identity key alone.
- That is the design, and it means a kept assessment outlives its reader's access to the
  repository. An organization has no way to hold its repositories' findings as its own.

**ID-4. Shared decisions have no team.**

- A triage decision is keyed by the repository's names and no identity. It is shared by
  everyone the provider lets open the repository at the time of the request.
- That is a membership the database cannot see, cannot list and cannot enforce.

**ID-5. Names cost space in every key.**

- The five owner columns take 98 of an audit row's 459 bytes.
- Measured on the medium workspace, the same keys built on one identifier:

  | Key | By names | By one identifier |
  |---|---|---|
  | Audit history index | 80 MB | 19 MB |
  | Exposure findings key | 48 MB | 16 MB |
  | Audit resolutions key | 156 MB | 45 MB |

  The resolutions key is larger than its table (110 MB).

**ID-6. The migration history tried this once.** Migrations 016 and 017 created principals,
login identities, workspaces and workspace credentials "additive only", with no reference from
any table that held data. Migration 018 dropped all seven as unused. A model added beside the
data, with nothing reading it, does not survive.

### 3.2 Isolation and integrity

**ISO-1. Isolation is the application's alone.**

- Of 319 statements that read or change rows of a table that carries an owner, 229 name an
  identity, a tester, a scope or a session in their own text.
- 66 address a row by its key. For 29 of those the table carries an owner, and the caller has
  checked it first or checks it after. Every one read was correct.
- 24 name no owner: retention sweeps, purges by actor, operator tools, and statements whose
  scope sits in a shared fragment.
- No statement was found that crosses a tenant. Nothing in the database would stop one that
  did.

**ISO-2. Row-level security is affordable.** On the small workspace, with policies on the five
audit tables keyed by a setting the connection carries. Each cell is the range over three runs:

| Read | Without | With |
|---|---|---|
| Overview, 200 repositories | 175 to 250 ms | 196 to 221 ms |
| Findings inbox, 200 repositories | 79 to 81 ms | 83 to 95 ms |
| Overview, 5 repositories | 7 to 9 ms | 6 to 11 ms |
| One repository's audit list | 0.9 to 1.2 ms | 0.8 to 0.9 ms |

- Its cost does not rise above the variation between runs, except on the findings inbox, where
  it is 5 to 15 per cent.

- A statement with no predicate at all then reads one tenant's rows. A connection that carries
  no tenant reads none. A row cannot be changed in, or moved to, another tenant.
- The owner of a table passes every policy, so the server must not connect as the owner
  (SEC-1).
- A child table with no owner column needs its policy to go through its parent. The target
  puts the owner on every such table instead.

**ISO-3. Twenty-one foreign keys have no index of their own.** One of them costs:

- `nv_exposure_scans.parent_scan_id` refers to its own table. Deleting a scan checks it by
  reading the whole table.
- Deleting 500 scans of 30,030 spent 1,505 ms in that check, and 2.7 ms with an index on the
  column. The cost is the number deleted times the number kept, and the retention sweep is
  what pays it.

**ISO-4. The evidence chain is append-only by convention.** Governance history refuses change
by trigger. `nv_evidence_chain` has no trigger and no check, and the role that writes it may
also update and delete it.

### 3.3 Roles and credentials

**SEC-1. The server cannot run as a role that owns nothing.**

- An owner role migrated; a runtime role was given `SELECT`, `INSERT`, `UPDATE` and `DELETE`
  and nothing else.
- The stores work as that role: audits, scans, claims, advisory locks, triggers.
- The server does not become ready. Its verifier opens with
  `CREATE TABLE IF NOT EXISTS nv_schema_migrations`, which needs the right to create in the
  schema even when the table exists. It answers `unavailable`, not a mismatch.
- That statement is the only one in the release that is not a read or a change of rows.
- So today the server's credential can drop every table and disable every trigger.

**SEC-2. One credential does every job.** Serving, migrating, backing up and the operator's
tools all use `DATABASE_URL`. There is no read-only role for support or reporting, and no way
to rotate one job's credential without the others.

**SEC-3. Who did what is recorded for the product, not for the database.** Governance, privacy
and the GitHub App keep audit trails. A statement sent directly to the database by an operator
leaves no record in it.

### 3.4 Jobs, events and concurrency

**JOB-1. Audits and site checks are jobs in one process's memory**
(`platform/jobs/audit-jobs.ts`). A restart loses them, by design. With two instances, a job
started on one is unknown to the other, and the page that asks after it is told it is gone.

**JOB-2. The queue that exists is enough.** The scan queue, driven as a queue:

| Workers | Jobs finished a second | Claimed twice |
|---|---|---|
| 1 | 267 | 0 |
| 3 | 753 | 0 |
| 6 | 742 | 0 |

It levels off near 750 a second, and a scan or an audit runs for seconds to minutes. A broker
would add an operation to run and a second place for state to disagree, and nothing measured
calls for one.

**JOB-3. Three connections are shared by everything.** On the small workspace, one instance's
pool:

| Load | Ordinary requests a second | Their median wait |
|---|---|---|
| 48 clients, ordinary requests only | 1,370 | 34 ms |
| 12 clients, 1 request in 20 the large Overview | 154 | 58 ms |
| 48 clients, the same mix | 153 | 284 ms |
| 192 clients, the same mix | 204 | 979 ms |

- A few slow reads hold all three connections, and every other request waits behind them.
- The limit on an instance is this queue, not the database: thirty instances of three
  connections fit inside PostgreSQL's default of one hundred.

**JOB-4. One write makes a round trip per row.**

| Write | Statements | Same host | 1 ms round trip | 5 ms round trip |
|---|---|---|---|---|
| An audit: 400 findings, 1,000 components | batched | 47 ms | 81 ms | 116 ms |
| A scan recording 400 credentials | 1,204 | 332 ms | 2,312 ms | 3,983 ms |

The audit writes in batches of 500 and does not feel the network. The scan holds one of three
connections, a row lock and an advisory lock for as long as its rows take.

### 3.5 Volume

**VOL-1. Reads of one repository stay flat.** Median, small workspace then medium:

| Read | Small | Medium |
|---|---|---|
| A repository's audit list | 1.1 ms | 1.5 ms |
| Its latest audit, with findings | 1.2 ms | 1.9 ms |
| Its exposure findings, a page | 3.9 ms | 4.0 ms |
| A session by its id | 0.1 ms | 0.2 ms |

The medium workspace holds ten times the small one's rows.

**VOL-2. Reads across a tenant grow with the tenant.** The Overview's audit read takes 8 ms
for five repositories and 179 ms for two hundred, on the small workspace. It is computed from
every finding of every latest audit on each request, and it is the slow read of JOB-3.

**VOL-3. The planner's compiler adds a fixed cost once the database is large.**

- On the medium workspace the same read for five repositories took 50 ms, and 11 ms with
  `jit = off`; the findings inbox 31 ms, and 5 ms.
- The planner's cost estimate crosses the threshold for just-in-time compilation, and every
  execution then compiles. On the small workspace the setting changes nothing.
- For two hundred repositories the compiler helps a little: 217 ms with it, 251 ms without.
  The many small reads outweigh the few large ones.

**VOL-4. The event feed reads every event of the tenant for each page.**

- The page asks for one repository by `lower(owner)` and `lower(repo)`, ordered by the time
  truncated to milliseconds. No index holds either.
- To return 201 rows it read 221,400 on the medium workspace (19,864 blocks, 84 ms), and the
  whole table on the small one (36,530 blocks).
- With an index on the identity, the lowered names and the time: 1,103 blocks and 1.5 ms as
  the page asks today, and 208 blocks and 0.4 ms when it orders by the stored time and
  continues from a full-precision cursor.

**VOL-5. Retention has a cliff.**

- Events past their retention are removed by one `DELETE`, under the pool's ten-second limit.
- On the medium workspace, with 3.6 million rows to remove, the statement was cancelled and
  removed nothing. The next run meets more rows, so it never recovers.
- In ordinary running each sweep removes half a day of events and stays far below the limit.
  The cliff is met after any stretch in which sweeps failed, or when the retention is
  shortened.

  | Removal of 3.6 million of 5.4 million events | Time | WAL written | Space returned |
  |---|---|---|---|
  | One statement, under the server's limit | cancelled at 10 s | - | none removed |
  | One statement, no limit | 15.1 s | 2,053 MB | after a 17 s vacuum; the indexes stay bloated |
  | Batches of 10,000 | 23.0 s, the slowest 2.8 s | as above | as above |
  | Dropping 60 daily partitions | 2.0 s | 2.3 MB | at once: 4,042 MB to 1,392 MB |

**VOL-6. What a repository costs to keep.** All-in bytes a row, indexes included, from the
medium workspace: an event 887, an audit 811, an exposure finding 713, an audit finding 267, a
component 196. A repository audited daily on two branches, scanned weekly and sending twelve
events a day keeps about 1.2 MB under today's retention. Ten thousand such repositories are
about 12 GB, and a hundred thousand about 120 GB.

### 3.6 Changing the schema, backing up, coming back

**EVO-1. Every migration runs in one transaction, with no lock limit.**

- No index was built `CONCURRENTLY` (81), no constraint added `NOT VALID` (15), and no
  migration sets `lock_timeout`.
- A migration that waits for a lock makes every later query on that table wait behind it.
- What the forms the history used cost on 12 million rows:

  | Change | Lock | Held for |
  |---|---|---|
  | Add a nullable column | exclusive | 0.01 s |
  | Add a nullable column with a check (migrations 030 and 033) | exclusive | 1.3 s |
  | Add a check over existing columns | exclusive | 1.4 s |
  | Create an index | writers wait | 4.2 s |
  | Update every row in one statement | every row | 132 s |
  | Add the check `NOT VALID`, then validate it | none that blocks | 0.01 s, then 2.8 s |
  | Create the index `CONCURRENTLY` | none that blocks | 7.5 s |

- Every query that waits longer than three seconds for a lock fails, by the pool's own limit.

**EVO-2. A release and its database must match exactly.** A hosted server refuses a database
one migration behind it or one ahead of it (M5). So an application cannot be rolled back
across any migration, however harmless, and a migration cannot be applied ahead of its release.

**EVO-3. A running server does not look again** once it has seen a mismatch (M5). A release
deployed before its migration needs a restart after it.

**EVO-4. Recovery is as fast as a logical restore.** The medium workspace was dumped in 35 s
and restored in 167 s with one job, 100 s with four. A logical restore of 100 GB is
therefore tens of minutes on this machine and more on a small one, and everything written
since the dump is lost. The hosted provider keeps six hours of history; a self-hosted server
keeps what is set up for it.

### 3.7 Assumptions the design rests on

| Assumption | Where | Holds until |
|---|---|---|
| A login names one person for good | the identity key outside invite mode | a login is renamed |
| A repository's names are its identity | 15 tables' keys | a rename or a transfer |
| One process holds every running job | the job registry | a second instance |
| Sweeps never fall behind | retention by one statement | 2 to 4 million rows wait |
| A statement the server sends finishes in ten seconds | the pool | a table outgrows a full read |
| The server may define tables | the verifier | a role that owns nothing |
| The database is a hop of microseconds away | row-by-row writes | any network between them |
| Timeouts arrive as connection parameters | the pool | a transaction pooler that drops them |

## 4. The target

Ten decisions. Each says what, why, and what was considered instead.

**D1. A principal, an organization, a workspace, a membership and an asset are rows.**

- **Principal:** who acts. Its key is generated, never derived from a name.
- **External identity:** how a principal proves itself: `(provider, authority, subject)`, where
  the subject is the provider's own account id. The login is an attribute that may change. A
  principal may hold several, so a second way to sign in is a row, not a migration.
- **Organization:** the customer. A commercial account, when there is one, is a mapping from
  an organization to a billing provider's customer id, and what the organization is entitled
  to is kept as the product's own facts. Neither is built until the product sells.
- **Workspace:** the boundary of isolation. Every tenant-owned row belongs to one. A person
  alone has a personal workspace, which is what every identity has today in all but name.
- **Membership:** a principal's role in a workspace. It replaces "whoever the provider lets in
  at the time" (ID-4) with something the database can list and enforce.
- **Asset:** a repository, by the provider's own id for it. Its names are attributes.
- **Instead of:** keeping names as keys and following renames (every table rewritten on each
  rename); or deriving a stable key from the provider's id without a row (no place for a
  second identity, a membership or an organization).

**D2. An existing identity key becomes an alias, and is never rewritten.**

- A table maps each identity key, of either derivation, to its principal.
- The evidence chain, the governance history and every signed snapshot keep the bytes they
  have. Their hashes and signatures stay verifiable because nothing they cover changes.
- **Instead of:** rewriting keys in place, which would break every chained hash that covers
  one.

**D3. Every tenant-owned table carries its workspace, and references are composite.** A child
refers to its parent by `(workspace_id, parent_id)`, so a row cannot refer across a workspace
even by a mistake in the application.

**D4. Row-level security is the second wall, not the only one.** The application keeps its
predicates. Policies key on a setting each transaction carries. Measured cost: at most 15 per
cent on one slow read, and inside the variation between runs on the others (ISO-2).

- **Instead of:** a schema or a database per tenant. Either multiplies every migration and
  every connection by the number of tenants, and the pool is already the narrow place
  (JOB-3).

**D5. Four roles.**

| Role | May | Used by |
|---|---|---|
| Owner | define and migrate | the operator's migration, nothing else |
| Runtime | read and change rows; append only to evidence and history | the server |
| Read-only | read | support and reporting |
| Backup | read everything, for a dump | the backup |

The runtime role's settings (`jit = off`, the statement and lock limits) are set on the role,
so they hold through any pooler.

**D6. One job table, on the pattern the scan queue proved.** A job has a kind, an owner, a
state, a lease and its attempts. Audits and site checks become jobs in it, so they survive a
restart and are seen by every instance. Events keep the outbox they have.

- **Instead of:** a broker (JOB-2).

**D7. Partition the events, and only the events.**

- Events are appended, read by time and removed by time. Daily partitions make retention a
  drop (VOL-5).
- Audits and findings are kept by count for each branch, and read by repository. Partitioning
  them by time would match neither. Their retention moves to batches.
- **Instead of:** a separate store for events or analytics. Nothing measured needs one; the
  Overview's cost (VOL-2) is answered by keeping its sums as audits are recorded, in the same
  database.

**D8. Rules for changing the schema.**

- A migration sets `lock_timeout` and fails rather than queue.
- A column is added bare. Its check is added `NOT VALID` and validated in a later statement.
- An index on a table that holds rows is built `CONCURRENTLY`, by a migration marked to run
  outside a transaction, written so that running it twice is harmless.
- A backfill runs in batches, each its own transaction, and can be resumed.
- Every change is expand, then migrate, then contract, and the contraction ships in a later
  release than the expansion.
- **Compatibility is declared, not assumed.** The database records the oldest release it can
  still serve. A release accepts a database ahead of it when the database says it may. That
  restores rollback across an expanding migration, and keeps the refusal for one that is not.
- The verifier only reads (SEC-1), and looks again after a mismatch (EVO-3).

**D9. Recovery objectives, by stage.**

| Stage | Lose at most | Back within | By |
|---|---|---|---|
| Hosted alpha, today | 6 hours of history, or the last dump | the restore drill's time | the provider's history and the encrypted dump |
| One self-hosted server | 24 hours | a logical restore (EVO-4) | a nightly encrypted dump kept off the host, restored in a drill |
| Paying customers | minutes | under an hour | continuous archiving of the write-ahead log and a standby |

The third row needs an archive outside the host and a tool to manage it. That is new
infrastructure, and it is named here so it is chosen deliberately, not built now.

**D10. One server first, then more.**

- **One server:** the application and PostgreSQL on one host. Two pools for each instance: one
  for requests, one for sweeps, jobs and slow reads, so neither waits on the other (JOB-3).
- **More servers:** several application instances, one database. What that needs is D6 (jobs
  every instance can see) and nothing else in the database. A transaction pooler comes when
  instances times connections nears the server's limit; a read replica when a measurement
  asks for one.
- **Either provider:** nothing here is specific to one. The migrator keeps a direct
  connection for its session lock.

## 5. The way there

Each step is one release or more, leaves the release before it able to run, and ends with a
check that can fail.

**Step 0. No schema change.** Corrections the findings ask for whatever is decided above.

| Change | Finding | Held by |
|---|---|---|
| The verifier reads, and creates nothing | SEC-1 | the server ready as a role that owns nothing |
| The verifier looks again after a mismatch | EVO-3 | the M5 test, changed to expect it |
| Retention in batches, each under the limit | VOL-5 | a sweep over a backlog larger than one statement can clear |
| The event feed ordered by the stored time, from a full-precision cursor | VOL-4 | a page that reads only its rows |
| Scan observations written in batches | JOB-4 | the statements a recording sends, counted |
| `jit = off` and the limits on the runtime role | VOL-3 | the role's settings, read back |
| A second pool for background work | JOB-3 | ordinary requests' wait under a slow read |

Step 0 is built (M9 in the [ledger](LEDGER.md), which names the check that holds each row).
The sixth row is built as far as the application reaches: the statements that set the role are
written out by `scripts/db-role-settings.js` and run by an operator, on the owner's word.

**Step 1. Indexes, without blocking.** The migrator learns to run a marked migration outside a
transaction (D8). Then: the index the event feed needs, the index for
`nv_exposure_scans.parent_scan_id`, and one led by the identity for recovery points.

**Step 2. Roles.** The owner role migrates. The server moves to the runtime role. Evidence
and history lose `UPDATE` and `DELETE` for it (ISO-4). This is configuration and grants, and
is undone by pointing the server back at the old credential.

Step 2 is built (M10 in the [ledger](LEDGER.md), ADR-101), on the owner's word of 7 December,
and goes further than grants in one respect: an operator's decision is an update of a row, so
the schema itself keeps decisions, the record of migrations and the evidence chain to the
owner. It stops short in another: the evidence chain and the identity record lose `UPDATE` and
`DELETE` for the runtime role, and the other history tables keep the rules they already have
for every role.

**Step 3. Principals and aliases.** The principal and external-identity tables, and the alias
table of D2, filled at each sign-in from what the provider answers. Reads resolve a principal
to its keys. No data row changes. **Check:** every identity key that owns a row resolves to
exactly one principal.

Step 3 is built (M8 in the [ledger](LEDGER.md), ADR-100), ahead of Steps 1 and 2, on the
owner's word of 7 December. Its check is stricter than the one above: every identity key that
owns a row is a scope, and a scope is owned by exactly one principal or held by nobody. A key
of the login's derivation is held until an operator establishes whose it is, because a login
can change hands (ID-2).

**Step 4. Assets.** A repository row for each one a table names, by the provider's id, filled
as repositories are opened. Data tables gain a nullable `asset_id`, backfilled in batches.
**Check:** no row of a data table lacks one; then the reference is validated.

**Step 5. Workspaces.** A personal workspace for each principal. Data tables gain
`workspace_id` the same way. Composite references and row-level security follow, table by
table, each behind its own check. Organizations and memberships arrive with the first feature
that uses them, not before (ID-6).

**Step 6. Events by day.** A partitioned table beside the present one. New events go to both,
then reads move, then the present table is dropped once its retention has passed. Nothing is
copied.

**Step 7. Jobs.** The job table, then audits and site checks moved onto it one kind at a
time.

**What is preserved throughout.**

- No applied migration is edited. The migrator's checksums already refuse it.
- No hashed or signed byte is rewritten (D2).
- Every step's contraction waits for a release after its expansion, so the release before can
  still run.
- Before each migration: the encrypted backup and its restore check
  ([runbook 07](../../operations/runbooks/07-database-backup-restore.md)).

## 6. For the owner

1. **Step 0.** Seven corrections with no schema change. Each is small, each is held by a
   test, and two of them (the feed and retention) are limits the product will meet on its
   own.
2. **The identity key** (ID-2). Step 3 is built. Outside the alpha a deployment no longer
   depends on the setting. History released to a principal is reached with invitations off;
   with invitations on an account reads the scope its provider id derives, as it always did
   there.
3. **The target, D1 to D10.** In particular D1's names, D4, and the recovery objectives of D9
   by stage.
4. **The order of Steps 1 to 7**, and which belong before the product is sold.

Nothing here is started without that word.

## 7. Evidence

Every program is in `test/data-architecture/` at 7635a76f and runs against a local PostgreSQL named by
`NV_TEST_DATABASE_URL`. Each refuses a server that is not on this machine, and creates and drops
only databases named `nv_da_*`. The programs that count statements need the server started
with `pg_stat_statements`; the shell programs need `psql`, `pg_dump`, `pg_restore` and `bc`.

| Finding | Program | What it does |
|---|---|---|
| Section 2, ISO-1 | `sql-inventory.js`, `sql-ownership.js` | Reads every statement from the syntax trees; classifies each by the owner it names |
| The workspaces | `build.js` | Seeds through the stores and copies the seed |
| VOL-1, VOL-2, VOL-4 | `measure.js` | Times the release's reads and reports each one's statements and blocks |
| VOL-3 | `jit.js` | The Overview's reads with the compiler on and off |
| VOL-4, ISO-3, ID-5 | `indexes.sh` | The feed, the recovery points and the scan sweep, as they stand and with an index; keys by names and by one identifier |
| VOL-5 | `retention.sh` | The server's own statement, batches, and partitions |
| JOB-2 | `queue.js` | The scan queue driven by several workers |
| JOB-3 | `pool.js` | One instance's pool under ordinary and mixed load |
| JOB-4 | `round-trips.js` | The two heaviest writes through a relay that delays each packet |
| SEC-1 | `least-privilege.js` | The verifier, the server and the stores as a role that owns nothing |
| ISO-2 | `rls.js` | Policies on the audit tables: cost, and what they stop |
| EVO-1 | `ddl-locks.sh` | Each form of schema change, in a transaction that is rolled back |
| EVO-4 | `backup.sh` | A dump and a restore, timed |
