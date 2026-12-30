# Deploy Nebulavisory 5.3.0-alpha.17.0 Controlled Alpha

Public alpha: **NO-GO** until the exact documentation successor completes the
automated, live-provider, hosted, manual-accessibility, and final release gates.
Use one Render web service and one dedicated Neon project; do not reuse a
production environment.

The service is made from `deploy/genesis/Dockerfile`: one image with the server,
the native control plane and the scan worker. The Blueprint that made the
earlier product's service was deleted with it. A service it made keeps its
settings and its last build until somebody changes it at Render: do not resume
it.

The order, once the owner has approved the deployment:

1. **A service of its own**, from `deploy/genesis/Dockerfile`, with automatic
   deploys off. Making it starts a deploy even so: enter no address and no secret
   yet, and suspend it at once. Give its address to the identity provider, and to
   the GitHub App as its setup, callback and webhook addresses.
2. **The database**: [made from nothing](#a-database-made-from-nothing-instead-of-a-migrated-one),
   its roles, a backup of it, the migrations, the roles' statements, the check.
3. **The settings** of section 1.
4. **Resume it and deploy** the commit whose qualification was read, by its SHA.
5. **Hold it to that commit** (section 2). `/readyz` answers 200, says
   `connected`, and names the newest file of `db/migrations` in that commit; a
   503 names one too, and proves nothing. `/api/version` answers the two digests
   that the reviewed archive gives. Anything else: suspend, keep what it said, and
   do not try again in a loop.
6. **Point the [identity key monitor](#identity-key-monitor) at it**, and run it
   once by hand.

[NX6 16.6](../architecture/mission/NX6_GENESIS.md) is this order as it was
planned on 24 December 2026. The migration and the digest that it names are of
that release, and no later one answers them.

## 1. Settings

Keep these values on the service, beside the secrets that NX6 5.3 lists. Of the
settings named there, `NV_SNAPSHOT_SIGNING_KEY_ID` and
`NV_SNAPSHOT_SIGNING_SECRET` were the earlier product's and are read no more.
`NV_SCAN_RULESET_DIGEST` is the digest of the engine that the owner has approved.

```text
NODE_ENV=production
SESSION_SECRET=<random value of at least 32 bytes>
DATABASE_URL=<the runtime role's address, section 2>
NV_IDENTITY_PROVIDER=clerk
NV_DEPLOYMENT_PROFILE=hosted-alpha
NV_DATABASE_MIGRATION_MODE=verify
```

`NV_DEPLOYMENT_PROFILE=hosted-alpha` applies the hosted limit ceilings. With it
set, production requires `NV_DATABASE_MIGRATION_MODE=verify`, so a deploy checks
that migrations match and refuses rather than applying them itself.

No other sign-in exists. A server whose settings name no identity provider, or
another than Clerk, stops at start and says so. `NV_ALPHA_ACCESS_MODE` may be
`off` or unset, and nothing else.

### Check the configuration before deploying

```bash
npm run doctor            # runtime configuration for this profile
npm run doctor -- --all   # including operator, CI and tooling groups
```

`scripts/doctor.js` evaluates the current environment against
`src/config-registry.js`, which names every variable this project reads, and
reports what is missing and why. It calls the server's own configuration loaders
rather than repeating their rules, so a pass here is the same answer the server
will give at startup. It never prints a value, only whether one is set, so what
it says may be pasted into an issue. It exits non-zero when something required
for the selected profile is missing.

Run it from a checkout, with the service's settings in the environment: the
image does not hold it. **It judges the Node server alone.** The host that the
image starts asks for more before it starts anything: a `PORT`,
`NV_NATIVE_AUTHORITY_DATABASE_URL`, and, where repositories are served, the
settings of the GitHub App and of the scan worker with files that nobody but
root may read. The service's log says who refused. What the host itself misses
is in its line `host-refused`. What the plane or the server misses is in that
program's own line, marked `[plane]` or `[server]`, just before the host's
`host-process-exited`.

The Neon URL carries SSL parameters. Nebulavisory normalizes secure connections to `sslmode=verify-full` while retaining other parameters such as channel binding.

Check whether pooling is actually enabled on the endpoint before using a pooled
host. The Neon console offers the pooled string by default, and its host carries
a `-pooler` suffix, but that host accepts no connections at all when the
endpoint reports `pooler_enabled: false`. The failure is silent and misleading:
the compute stays healthy and `/readyz` reports `"database":"unavailable"`, so
the connection string is the last thing an operator suspects. Turn the console's
pooling toggle off and use the direct host unless pooling is enabled and needed.

Migrations want the direct host regardless. `runMigrations` takes a
session-level `pg_advisory_lock`, and session-level locks do not survive
transaction-mode pooling.

Do not create a Render database.

## 2. Deploy and verify

After deployment, open:

```text
https://YOUR-SERVICE.onrender.com/healthz
https://YOUR-SERVICE.onrender.com/readyz
https://YOUR-SERVICE.onrender.com/api/version
```

Expected:

```json
{ "ok": true }
{ "ok": true, "database": "connected" }
{ "product": "Nebulavisory", "releaseTreeSha256": "<64 lowercase hex characters>", "servedAssetsSha256": "<64 lowercase hex characters>", "serverRuntime": "native-ts" }
```

Both digests must be those that the frozen candidate gives for its image. In the
unpacked, reviewed release archive:

```bash
npm ci --include=dev && npm run build:web && node scripts/image-tree.js
```

`releaseTreeSha256` is taken over what the image holds of the tree, so a
checkout's own is another. `servedAssetsSha256` is the page's, and is the same
in both. The plane's program is compiled inside the image, and has other bytes
each time. So the build writes one digest of what it compiled beside it,
`bin/nv-control-plane.sources`, and `releaseTreeSha256` counts that: a release
that differs in the plane alone is another release here too.
A version string alone is not deployment identity, and
`/api/version` deliberately carries none. A server run from its compiled tree
reports `"serverRuntime": "compiled"` and that tree's digest as
`serverBuildSha256`, which must equal what `npm run build:server` prints in the
same archive. `npm run check:deployment` holds a deployment to all of these,
with the values that the [checklist](runbooks/OPERATOR_CHECKLIST.md) names.
While `NV_STAGING_ACCESS` keeps the site closed it needs the operator's
credential as well, in `NV_DEPLOYMENT_CHECK_STAGING_CREDENTIAL`.

### When the release carries a migration the database does not have

A hosted deployment verifies and never migrates. Verifying reads and creates
nothing, so the service's role needs no right to create a table. Deployed
against a database whose migrations differ from its own -- one behind, or one
ahead -- the service stays up, `/healthz` stays green, `/readyz` answers 503
with `"database": "migration-mismatch"`, and every API request except
`GET /api/version` and `GET /api/account/keys` is refused 503
`DATABASE_SCHEMA_MISMATCH` before anything is read or written (ADR-103). The
service looks again fifteen seconds after a mismatch, so it needs no restart:
the same requests are served once the record matches. Releases before ADR-103
only reported the mismatch on `/readyz` and went on serving the API against
the database; do not leave one running against a database migrated past it.
The order is:

1. Take an encrypted backup and a database branch
   ([runbook 07](runbooks/07-database-backup-restore.md)).
2. Apply the migration with `node scripts/alpha-db.js migrate`, on the direct
   host. It applies nothing while something could write meanwhile, and says
   what to do: with a native plane, its order is
   [NX0 12.6](../architecture/mission/NX0_RECONCILIATION.md) item 4's.
3. Run the runtime role's statements again and its check
   ([below](#the-role-the-service-runs-as)). A new table gives a role nothing
   until they run.
4. Deploy the release at once, if it is not deployed already.
5. Read `/readyz`: 200, `connected`, and the new migration's name.

A release with ADR-103 that was running before step 2 refuses its API in the
same way once it next verifies: this release looks once a minute, an earlier
one on a reconnect or a restart. A release before ADR-103 does not, and is
suspended or replaced before step 2. An application therefore
cannot be rolled back across a migration
([runbook 06](runbooks/06-failed-deploy-rollback.md)).
`test/migrations-postgres.test.js` holds all of this on a real server.

### A database made from nothing, instead of a migrated one

Where nothing in the old database is needed, a release may start on a new one.
The old database is not migrated, granted or written, and stays as it is with
its backup. Nothing in it is carried over: everybody signs in again and connects
GitHub again. It is the owner's decision, like a migration.

1. Make a new Neon project, PostgreSQL 17. Not a branch: a branch is a copy.
2. From a trusted machine, on the direct host, follow
   [DEPLOY_VPS](DEPLOY_VPS.md) §8, "First install": the roles, a backup of the
   empty database, `alpha-db.js migrate` behind it, the three roles' statements,
   and the check. The project's own role is the owner. Make the other three in
   SQL and not in Neon's console, which makes every role a member of
   `neon_superuser`: the check and the native plane refuse one. Neon refuses
   `\password` too. Give each a generated password in its `CREATE ROLE`, then
   reset it in the console, so that the one in use was in no statement.
   `PGSSLROOTCERT` is the machine's own list of authorities here, such as
   `/etc/ssl/certs/ca-certificates.crt`, and not the VPS's `pg-ca.crt`: without
   it `pg_dump` cannot check Neon's certificate, and the tool says only that it
   failed.
3. Give the release a service of its own, and leave the one that ran before
   suspended. Render applies saved settings only with a deploy, so a service
   that is resumed first starts its last build on the addresses it had. The old
   database is still that build's, and would serve it. The order is the one at
   the top of this page, and the settings are those of section 1.
4. All three of its database addresses name the direct host. The native plane
   asks for its search path as it connects, a pooler drops that, and the plane
   then refuses to start.

### Migration 034 and the identity directory

Migration 034 is applied in the order above. It differs from an additive
migration in three ways.

- **It ends every standard session.** Each was issued to an account no
  principal is bound to. Everybody signs in again once. An invitation session
  is its tester's and is left alone.
- **It holds the history kept before it.** Every identity key in use becomes a
  held scope: a key rows are kept under, a key a decision about a finding was
  made under, and a key a governance record only names. No kept row is
  changed.
- **Held history restricts the account that claims it.** An account that signs
  in under a name history was kept under is given a scope of its own, and is
  read-only with sync frozen until an operator decides about the held scope.
  The safeguards kept under it may have been stricter than a new scope's, and
  the person cannot switch the restriction off. `release` or `retire` lifts
  it, in the sessions already open.
- **The release before it cannot run on it.** Where that release verifies
  migrations it never becomes ready. Where it applies them it starts, and
  every sign-in fails: the database refuses the session it would write.

After the deploy, the operator reads what is held and decides. The tool
connects with `DATABASE_URL`; its credential must be able to write the
directory.

```
node scripts/identity-directory.js scopes --state held
node scripts/identity-directory.js scope --key <scope key>
```

The second shows how many rows each table keeps under the scope, with what
hangs from those rows by reference, every
principal that signed in under the name it was kept under, and every principal
whose sign-in the scope refused, with the provider's id and login of each. It
shows counts and identifiers, never the rows.

A person is found by the provider's id of their account, or by its login:

```
node scripts/identity-directory.js principal --subject <provider's account id>
node scripts/identity-directory.js principal --login <login>
```

It shows the principal's id, status, the scopes it owns, how many sessions it
has and its latest refused sign-ins. A login finds whom to look at and decides
nothing: every principal last seen under it is shown, and the provider's id
beside each says which account it is.

A scope whose key the account's own provider id derives is released to that
account when it signs in, with no decision. Any other is released only by:

```
node scripts/identity-directory.js release --key <scope key> --principal <id> \
  --retire-current yes --actor <who> --reason "<why>" --confirm RELEASE
```

Release a scope only once it is established, outside this tool, that the
history is that person's. A claim shows who holds the name now. It shows
nothing about who wrote the rows. Two claimants of one scope is a conflict to
resolve with the people, not with the tool. `--retire-current yes` retires the
empty scope the account was given at its first sign-in; without it the release
is refused if the account already uses one.

The other decisions are `hold`, `retire`, `suspend`, `restore`, `close` and
`revoke-sessions`. Each takes `--actor`, `--reason` and its own `--confirm`
word, and each is recorded in `nv_identity_events`, which cannot be edited.
`close` and `retire` are final.

- **`hold` is for review.** While a scope is held its account cannot sign in.
  The refusal is recorded with the principal and the scope, so a held scope
  can be released to the account it was refused to.
- **`retire` ends a scope's history. It does not stop the person.** At their
  next sign-in they are given a scope with nothing in it. To stop a person,
  `suspend` or `close` their principal.
- **A release made to the wrong principal is undone with `hold`.** The history
  is held again, and that principal signs in to a scope of its own. The scope
  `--retire-current yes` retired is not brought back: to keep it, `hold` it
  before the release in place of `--retire-current yes`, and release it again
  afterwards.

#### The order for this migration

The database before this migration is the one an earlier release keyed by
login. It is served only behind the maintenance switch.

1. `NV_MAINTENANCE_MODE=1` on the service, and its redeploy. `/healthz` says
   `"maintenance": true` and every `/api` route answers 503.
2. The encrypted backup and the database branch, and the backup verified.
3. Every migration of this release that the database lacks, 033 the first, by the
   operator, on the direct host. Then, as after every migration, the roles that are
   missing, the grants of all three, and the check (above): without them the control
   plane does not start, or `/readyz` answers 503.
4. This release deployed, still in maintenance. It is
   held to the candidate before anything else is done:
   `NV_DEPLOYMENT_CHECK_PURPOSE=maintenance npm run check:deployment`, run
   from the frozen candidate with the values of section 2. It passes only on
   a deployment that names the candidate's digests in `/api/version`, says
   maintenance in `/healthz` and `/readyz`, and answers 503 on the routes an
   account would use. The deploy's log carries the line
   `migration verification complete` with the newest file of `db/migrations` in
   that candidate, and with 0 for `missingCount`, `changedCount` and `unknownCount`.
5. The operator's decisions about what is held, and the removal of what was
   retired (below), where they are to stand before anybody signs in.
6. `NV_MAINTENANCE_MODE` unset or `0`, and its redeploy. `/readyz` answers 200
   with that same migration, and `/api/version` the candidate's digests.

Going back is the database of step 2. The earlier keys come back with it, so
the switch of step 1 is on from before the restore until this release, or a
repaired one, serves again. The earlier release honours the same switch.

A service that was suspended instead comes back on its last deploy, and a
variable saved while it was suspended applies only to a deploy started
afterwards. Resumed first and switched second, it would serve the earlier
release in between. So for a suspended service the order is: steps 2 and 3
while it is still suspended, then the switch saved, then the resume, then
step 4. What comes back at the resume is the earlier
release against a database it does not know, which serves nobody.

#### Removing what a retired scope kept

```
node scripts/identity-directory.js purge --key <scope key> --backup <name of the backup> \
  --actor <who> --reason "<why>" --confirm PURGE
```

It takes a retired scope and nothing else. It removes the rows kept under the
scope, what hangs from them by reference, and its evidence chains. What it
recorded is the count by table, taken before anything was removed, beside the
backup's name. Only that backup brings them back. A decision about a finding
is kept under the key of whoever made it, so it goes too, and the findings it
covered read as open again. A record that belongs to a
repository and only names the key stays: `scope --key` lists those as `named`.

### The role the service runs as

The service may run as a role that owns nothing (ADR-101). The owner role
keeps the tables, the migrations and an operator's decisions; the runtime
role reads and changes rows. Migration 035 holds the difference in the
schema, so it does not rest on the grants alone.

1. As the owner, on the direct host, create the role. Its password is
   generated and kept by the operator and is written nowhere else:

   ```
   CREATE ROLE <runtime role> LOGIN PASSWORD '<generated, 32 or more random characters>';
   ```

2. `node scripts/db-role-grants.js sql <runtime role> <owner role> <database> > grants.sql`
   writes the statements out as a file. Read it, and run it whole as the owner:
   `psql "$DATABASE_URL" --single-transaction -v ON_ERROR_STOP=1 -f grants.sql`.
   Run again, it leaves the same privileges. Its last statements set the runtime
   role's own settings: the owner may, having created the role in step 1.
   (`statements` prints the same as JSON, for a program to read.)
3. Give the service the runtime role's address as `DATABASE_URL`, and deploy.
4. `DATABASE_URL=<the service's own, on the direct host> node scripts/db-role-grants.js check`
   (a session that a pooler kept from before still has the settings it had then)
   exits 0 when the credential may do nothing the runtime role must not, lacks
   nothing the service needs, and has the role's settings. It names each
   difference otherwise.

Migrations, backups and `scripts/identity-directory.js` keep the owner's
credential, on the operator's machine. With the service's credential a
decision is refused, and the tool says whose it is. Going back is the
service's `DATABASE_URL` pointed at the owner again.

A backup carries no privileges, and none of the role's own settings. A restore
recreates the tables and the functions, and the runtime role then holds on each
of them what it holds on a new table. The rules of migration 035 are restored with the schema and hold
meanwhile. After a restore, run the statements of step 2 again, and the check
of step 4.

After a migration run them again too, and never before it. Migration 062 takes
back every right on the earlier product's tables: what a server says when the
order is another is in [DEPLOY_VPS](DEPLOY_VPS.md) §8, "The upgrade that passes
migration 062".

The runtime role cannot: make an operator's identity decision; write the
record of migrations; rewrite the identity record; read or write a table of
the earlier product;
define, alter, drop or empty anything; create a temporary table; switch
triggers off; or give itself more.

### The settings of the role the service runs as

The service asks for its limits as it connects: ten seconds for a statement,
three for a lock, fifteen for a transaction left idle. A transaction pooler
drops what a client asks for as it connects, and nothing asks for the
compiler (`jit`) to be off, which costs the short statements this service
sends more than it saves. Set on the role, all four hold for every session
whatever it asked for. The settings are in
`apps/api/src/platform/persistence/role-settings.ts`.

- `node scripts/db-role-settings.js statements <role>` writes out the four
  `ALTER ROLE` statements. It connects to nothing.
- An operator runs them, with a credential that may alter that role. They
  change the role's defaults and no row, and a session opened before keeps
  what it had. This is a change to a live database, so it waits for the
  owner's word, like a migration.
- `DATABASE_URL=<the service's own> node scripts/db-role-settings.js check`
  opens a session that asks for nothing, reads the four settings back, and
  exits 1 where one differs.

The service reads the same four back each time it becomes ready and logs
`database-session-settings`, with the names that differ and what each is. A
difference stops nothing. On a direct connection before the role is set, the
one difference is `jit`.

It also logs `database-transport` for the connection that made it ready: whether
TLS carried it, the protocol and cipher, whether the server's certificate chain
was verified (`verified`) and checked against the host name the URL names
(`hostnameChecked`), and how the password was proven (`authentication`). With
`SCRAM-SHA-256-PLUS` the password proof is bound to that TLS channel, so a party
that terminated TLS in between could not have completed it. The event names no
host, role, database or secret. Behind Neon's proxy, `pg_stat_ssl` on the compute
sees the proxy's own connection, not this one; this event is the service's side.
The driver names the host to TLS only when the URL gives a host name: given an
address, it checks the certificate against `localhost`, and the event says
`hostnameChecked: false`. Use the host name Neon gives.

### Staging access boundary

A deployment that signs accounts in with a development instance on a public
address admits only operators (ADR-103). A hosted service refuses to start
without `NV_STAGING_ACCESS`; everything except
`GET`/`HEAD /healthz` answers 401 without a credential.

- **Issue (operator, on their own machine):** `node scripts/staging-access.js issue --key-id <id> --scope full --days <1-14> --out <file>`
  writes the credential to a new 0600 file and prints the entry. Issue a
  `monitor` credential the same way (`--scope monitor --days <1-35>`). Keep
  each file in a secret store; never paste a credential into chat, a ticket,
  a URL or a log.
- **Configure (owner):** set `NV_STAGING_ACCESS` on the service to the printed
  entries, comma-separated (at most four). The entries are digests, not
  credentials. A `full` entry may expire at most 14 days after the service
  starts and a `monitor` entry 35; a longer one refuses startup.
- **Use:** a browser opens `/__staging/unlock` and submits a `full`
  credential, which sets an eight-hour HTTP-only cookie for this host
  (`POST /__staging/lock` ends it). A tool sends the `x-nv-staging-token`
  header to this host only. The monitor uses the `monitor` credential
  (identity key monitor, below). No credential is ever accepted in a URL.
- **Rotate:** add the new entry, move every holder to the new credential,
  remove the old entry. **Revoke:** remove the entry; its cookies end with it.
  **Contain:** `NV_STAGING_ACCESS=closed` admits no one but liveness; suspend
  the service for more. Every change of the variable redeploys the service.
- **Retire:** when accounts run on a production instance with its own
  controls and an inbound control the plan provides, or when the service is
  deleted.
- **Health check:** keep `/healthz`. `/readyz` cannot pass the boundary
  without a credential, and the API already refuses while the database is
  not ready; read `/readyz` with the header.

### Identity key monitor

A deployment that signs accounts in with Clerk trusts the keys `NV_CLERK_JWKS` holds and fetches none (ADR-102). Once a day `.github/workflows/identity-key-monitor.yml` compares the trust set the deployment actually runs with -- its `GET /api/account/keys`, keys by `kid` and thumbprint, and the instance they are trusted for -- with the keys that instance publishes, and fails when they differ, when the deployment trusts another instance than the one named, or when either side does not answer.

- **Set up once (owner):** two repository secrets (Settings, Secrets and variables, Actions, New repository secret): `NV_KEY_MONITOR_TARGET`, the deployment's origin (`https://<host>`, no path), and `NV_KEY_MONITOR_ISSUER`, the instance's Frontend API URL, exactly as the deployment's `NV_CLERK_ISSUER`. Neither is a credential; they are secrets so the public log never names them. The schedule runs from the default branch only: it starts once the workflow is on `main`. Until then, or to see the details, run it by hand.
- **Who is told (owner):** GitHub sends a failed scheduled run's notice to the user who last changed the workflow's cron line or last re-enabled the workflow, not to the repository's owner as such. Once the workflow is on `main`, disable and re-enable it once (Actions, Identity key monitor, the menu) so the notices are yours, keep Actions notices on for failed workflows (Settings, Notifications, System, Actions), and run it by hand once to see a run end as expected.
- **Behind the staging access boundary (owner):** add a third repository secret, `NV_KEY_MONITOR_STAGING_CREDENTIAL`, holding a `monitor`-scoped credential (35 days at most; renew it before it expires, or the monitor fails with `deployment-refused`). It reaches the trust set and nothing else, is sent to the target only and is never printed. To suspend the deployment on purpose, set the repository variable `NV_KEY_MONITOR_SUSPENDED_UNTIL` to an ISO 8601 time at most 35 days ahead: until then a deployment that does not answer passes with a warning while the provider is still checked, one that answers fails (`suspension-contradicted`), and once it passes silence fails again. Remove the variable when the deployment is back.
- **What it does not catch:** a run GitHub delays or skips under load, and a schedule GitHub disables because the public repository had no activity for 60 days (it says so on the workflow's page). Neither fails a run, so neither notifies anyone: the monitor is operational only while its runs keep appearing. Look at the workflow's page when you look at the deployment, and re-enable it if it was disabled.
- **By hand (operator):** `NV_KEY_MONITOR_TARGET=<origin> NV_CLERK_ISSUER=<issuer> node scripts/clerk-keys.js monitor` prints the full report: each side's keys by `kid` and thumbprint and what differs. `--public` prints the one line the workflow prints.
- **What a failure means:** `missing` -- the instance signs with a key the deployment does not trust yet: add it (`clerk-keys.js print`) and redeploy before sign-ins fail. `retired` -- the deployment still trusts a key the instance no longer serves: remove it and redeploy, or record the owner's overlap for this rotation (`--overlap-until`). `mismatch` -- a `kid` the deployment trusts names other key material at the instance: treat as a possible compromise, remove the key and redeploy, and sign the affected accounts out. `issuer-mismatch` -- the deployment trusts keys for another instance than the secret names: one of the two is wrong; until both name the same instance the trust set is not being watched. `deployment-unreachable` -- the deployment did not answer with its set (asleep beyond the wait, suspended, or not in accounts mode). `deployment-refused` -- the staging access boundary refused the monitor: its credential is missing, expired or revoked; issue a new `monitor` credential. `suspended` -- a declared suspension is in force (a warning, not a failure). `suspension-contradicted` -- the deployment answers while declared suspended: either it is running when it should not be, or the variable is stale. `unreachable`/`invalid` -- the instance's key set could not be read. `unconfigured` -- a secret is missing.
- **It never changes anything:** no key is added, removed or trusted by the monitor; every change is a redeploy the operator makes.

## Maintenance window

```text
NV_MAINTENANCE_MODE=1
```

Closes the API with `503`, a `Retry-After`, and a machine-readable
`SERVICE_IN_MAINTENANCE` reason. `/readyz` reports not-ready so a load balancer
drains, while `/healthz` deliberately stays green — a host restarts an instance
that fails its health check, which would take away the control you just reached
for. Static assets and the application shell keep loading, so the page shows a
notice rather than a browser error.

- **One read of the API stays open: `GET /api/version`.** It says which build
  is answering, from what the process observed of itself at startup, and
  reads no database, session or account. A release deployed behind the switch
  is held to its candidate with it before the switch is lifted
  (`NV_DEPLOYMENT_CHECK_PURPOSE=maintenance npm run check:deployment`).
- **GitHub's deliveries still pass.** They arrive outside `/api`
  (`/integrations/github/webhook`), and the switch does not close that
  address: a removal or a suspension at GitHub ends access here at once, also
  during maintenance.
- **The service's own housekeeping keeps running:** retention, the plane and
  the scan worker. For a database that nothing writes to, suspend the
  service.

Read once at startup. Changing it on Render redeploys the service, which is what
applies it; unset it or set `0` to return to service.

## 3. Safe rollback

Deploy the last externally qualified commit only after confirming database
compatibility and preserving an encrypted backup. Never delete a table as part
of rollback; use the verified migration and restore procedures. Across
migration 034 the way back is the earlier database, behind the maintenance
switch (section 2).

## Optional limits

```text
NV_LIVE_CLIENTS_PER_REPO=2
NV_LIVE_CLIENTS_TOTAL=10
```

They bound how many live streams one process holds, for one account and
in all. Do not raise them without checking memory and database connections.
