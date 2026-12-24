# Deploy Nebulavisory 5.3.0-alpha.17.0 Controlled Alpha

Public alpha: **NO-GO** until the exact documentation successor completes the
automated, live-provider, hosted, manual-accessibility, and final release gates.
Use one dedicated Render Free service and one dedicated Neon Free project for
the cohort; do not reuse a production environment.

This package intentionally deploys only one Render resource:

```text
nebulaverse-x-public-alpha — Web Service — Free
```

The service keeps its Render name, `nebulaverse-x-public-alpha`: renaming it is a
provider change, outside this release (ADR-098).

It does not create a Render PostgreSQL database.

The built-in bounded upload signature gate requires no extra package. The optional YARA adapter is not required for deployment and should remain disabled on Render Free unless you deliberately provide and maintain a trusted YARA binary and rules file.

## 1. Repository

Extract the ZIP and put its contents at the root of your private GitHub repository. Do not upload `node_modules`, `.env`, database URLs, PATs, or secrets.

## 2. Render Blueprint

Create or update the Blueprint from that repository. Confirm the review screen shows only the free web service.

The Blueprint runs:

```text
Build: npm ci --include=dev && npm run build && npm prune --omit=dev
Start: npm start
Health check: /healthz
```

The build installs every dependency, builds the page into `dist/web` and then
prunes the build tools, so the running service carries only its runtime
dependencies and the built page. The server refuses to start without that
build. A service created before the page was built, whose build command is
still `npm ci --omit=dev`, must take this command before it runs this release.

The install names the build tools (`--include=dev`) because the service's
`NODE_ENV` is `production` while it builds, and under it a plain `npm ci`
installs none of them: the build then stops with `Cannot find package 'vite'`
and the deploy fails, leaving the earlier deploy in place. A service whose
build command is set by hand takes the whole command, word for word.

A sync writes every value the Blueprint file gives over what the service has,
and leaves alone what the file marks `sync: false`. The maintenance switch is
marked so: it is the operator's, and a sync neither opens nor ends a window.
Read a sync's plan before approving it. A value set on the service by hand
goes back to the file's.

## 3. Environment

Open:

```text
Render Dashboard
→ nebulaverse-x-public-alpha
→ Environment
```

Keep these values:

```text
NODE_ENV=production
SESSION_SECRET=<Render-generated value of at least 32 bytes>
DATABASE_URL=<your existing Neon pooled connection string>
NV_ALPHA_ACCESS_MODE=invite
NV_ALPHA_INVITE_PEPPER=<independent random value of at least 32 UTF-8 bytes>
NV_ALPHA_TERMS_VERSION=2026-07-29
NV_SNAPSHOT_SIGNING_KEY_ID=<new unique snapshot-signing key ID>
NV_SNAPSHOT_SIGNING_SECRET=<independent random value of at least 32 bytes>
NV_DEPLOYMENT_PROFILE=hosted-alpha
NV_DATABASE_MIGRATION_MODE=verify
```

`NV_DEPLOYMENT_PROFILE=hosted-alpha` applies the hosted limit ceilings. With it
set, production requires `NV_DATABASE_MIGRATION_MODE=verify`, so a deploy checks
that migrations match and refuses rather than applying them itself. Both are set
by the Blueprint; they are listed here because a hand-built service will not
have them.

Repository connections are GitHub-only. Self-hosted Git-server connection
settings are no longer supported and do not enable additional providers.

### Check the configuration before deploying

```bash
npm run doctor            # runtime configuration for this profile
npm run doctor -- --all   # including operator, CI and tooling groups
```

`scripts/doctor.js` evaluates the current environment against
`src/config-registry.js`, which names every variable this project reads, and
reports what is missing and why. It calls the server's own configuration loaders
rather than repeating their rules, so a pass here is the same answer the process
will give at startup. It never prints a value, only whether one is set — it is
safe to run on the server and paste into an issue.

It exits non-zero when something required for the selected profile is missing.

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

Before opening the cohort, verify the deployed environment still reports
invite access as active. Do not issue or accept tester invitations while
`NV_ALPHA_ACCESS_MODE` is absent or `off`, and rotate the invite pepper only
through the documented invitation invalidation procedure.

Do not create a Render database and do not add a `fromDatabase` block.

## 4. Deploy and verify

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

The `releaseTreeSha256` value must equal the runtime release fingerprint recorded
for the frozen candidate, and `servedAssetsSha256` the digest of the page that
candidate builds: `npm run build:web`, run in the reviewed release archive,
prints it. A version string alone is not deployment identity, and
`/api/version` deliberately carries none. A server run from its compiled tree
reports `"serverRuntime": "compiled"` and that tree's digest as
`serverBuildSha256`, which must equal what `npm run build:server` prints in the
same archive. `npm run check:deployment` and the hosted qualification gates
hold a deployment to all of these.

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
   database is still that build's, and would serve it. The service is made from
   `deploy/genesis/Dockerfile` and not from the Blueprint of section 2, which
   makes the earlier profile. The order and the settings are in
   [NX6 16.6](../architecture/mission/NX6_GENESIS.md).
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
3. Migrations 033 to 035, by the operator, on the direct host.
4. The build command, then this release deployed, still in maintenance. It is
   held to the candidate before anything else is done:
   `NV_DEPLOYMENT_CHECK_PURPOSE=maintenance npm run check:deployment`, run
   from the frozen candidate with the values of section 4. It passes only on
   a deployment that names the candidate's digests in `/api/version`, says
   maintenance in `/healthz` and `/readyz`, and answers 503 on the routes an
   account would use. The deploy's log carries the line
   `migration verification complete` with `035_owner_only_decisions`.
5. The operator's decisions about what is held, and the removal of what was
   retired (below), where they are to stand before anybody signs in.
6. `NV_MAINTENANCE_MODE` unset or `0`, and its redeploy. `/readyz` answers 200
   with `035_owner_only_decisions`, and `/api/version` the candidate's digests.

Going back is the database of step 2. The earlier keys come back with it, so
the switch of step 1 is on from before the restore until this release, or a
repaired one, serves again. The earlier release honours the same switch.

A service that was suspended instead comes back on its last deploy, and a
variable saved while it was suspended applies only to a deploy started
afterwards. Resumed first and switched second, it would serve the earlier
release in between. So for a suspended service the order is: steps 2 and 3
while it is still suspended, then the build command and the switch saved,
then the resume, then step 4. What comes back at the resume is the earlier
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

The runtime role cannot: make an operator's identity decision; write the
record of migrations; rewrite the evidence chain or the identity record;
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

`/readyz` reports `optional-not-configured` when `DATABASE_URL` is intentionally absent. Basic repository functions can then use encrypted cookie sessions. When `DATABASE_URL` is configured, session storage fails closed during a Neon outage; verified live events, cross-session policies, signed snapshots, and evidence persistence also remain unavailable until readiness recovers.

### Staging access boundary

A deployment that signs accounts in with a development instance on a public
address admits only operators (ADR-103). Wherever accounts run hosted the
service refuses to start without `NV_STAGING_ACCESS`; everything except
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

## 5. Connect GitHub live events

Live events are Supported: the hosted gate proves GitHub delivers a push to a
deployment and that the deployment verifies and streams it. Do not set
`NV_QUALIFICATION_CAPABILITIES`. It once let a staging deployment serve live
events ahead of their proof; no capability awaits hosted proof now, so the
server refuses to start while it is set, and the cohort readiness check
(`scripts/check-deployment-readiness.js`) fails any deployment that reports a
capability served that way in `/api/config` (`qualification.capabilities`).

1. Sign in to Nebulavisory.
2. Open a GitHub repository.
3. Open **Neural**.
4. Select **Connect verified live events**.

Render supplies the callback origin through `RENDER_EXTERNAL_URL`. No extra callback environment variable is required for the default Render URL.

## 6. Existing Blueprint note

When updating an existing Blueprint, Render does not prompt again for manually managed secrets. If `DATABASE_URL` is missing, add it directly under the web service's Environment page and redeploy.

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
- **Webhook deliveries are refused too.** They arrive outside `/api`
  (`/hooks/github/…`) and are stored under the scope their hook belongs to,
  so during maintenance they get the same `503`. GitHub keeps a failed
  delivery, and it can be sent again from the hook's delivery log.
- **The service's own housekeeping keeps running:** retention and the
  background workers. For a database that nothing writes to, suspend the
  service.

Read once at startup. Changing it on Render redeploys the service, which is what
applies it; unset it or set `0` to return to service. It is entered on the
service by hand: the Blueprint marks it `sync: false`, so a sync leaves it as
the operator set it.

## 7. Safe rollback

Deploy the last externally qualified commit only after confirming database
compatibility and preserving an encrypted backup. Never delete a table as part
of rollback; use the verified migration and restore procedures. Across
migration 034 the way back is the earlier database, behind the maintenance
switch (section 4).


## Optional free-tier resource controls

```text
NV_LIVE_CLIENTS_PER_REPO=2
NV_LIVE_CLIENTS_TOTAL=10
NV_SNAPSHOT_RETENTION_COUNT=10
NV_SNAPSHOT_MANIFEST_MAX=5000
NV_EVENT_RETENTION_DAYS=30
NV_SESSION_RETENTION_DAYS=7
NV_GIT_DATA_MAX_MB=16
NV_NATIVE_PUSH_MAX_MB=16
NV_UPLOAD_MAX_MB=25
NV_UPLOAD_CONCURRENCY=1
NV_UPLOAD_TIMEOUT_MINUTES=10
NV_STALE_UPLOAD_HOURS=2

# Advanced/self-hosted only; leave empty on ordinary Render Free deployments
NV_YARA_RULES_PATH=
NV_YARA_BIN=yara
NV_YARA_TIMEOUT_SECONDS=5
NV_REQUIRE_YARA=0
```

The defaults are intentionally conservative for one Render Free Node process. Native pushes build an in-memory Git pack, so raising `NV_NATIVE_PUSH_MAX_MB` can multiply memory usage. Do not increase these values without checking memory, temporary disk, database, and connection usage.


## Optional GitHub App configuration

The GitHub App path is optional. If every `GITHUB_APP_*` value is absent, Nebulavisory starts normally and GitHub PAT/OAuth connectivity is unchanged. A partial configuration fails startup instead of silently running with broken authentication.

Create a GitHub App with these callback URLs:

```text
User authorization callback: https://YOUR-HOST/api/github-app/oauth/callback
Setup URL:                 https://YOUR-HOST/api/github-app/setup
```

Add the following values manually in Render Environment:

```text
GITHUB_APP_ID
GITHUB_APP_SLUG
GITHUB_APP_CLIENT_ID
GITHUB_APP_CLIENT_SECRET
GITHUB_APP_PRIVATE_KEY_BASE64
GITHUB_APP_CALLBACK_URL=https://YOUR-HOST/api/github-app/oauth/callback
```

`GITHUB_APP_CALLBACK_URL` can be omitted when `PUBLIC_BASE_URL` contains the canonical HTTPS origin. `GITHUB_APP_WEBHOOK_SECRET` is optional in this task and reserved for later verified App-webhook work. Encode the full PEM private-key file as base64 before pasting it into Render; never put it in Git, browser code, logs, or screenshots.

Recommended minimum repository permissions depend on the operations you intend to allow. Start with only the repositories and permissions required for your deployment, then verify the scope shown in Settings. User-scoped capabilities such as creating repositories remain intentionally unavailable through an installation token; use the existing PAT/OAuth account for those operations.

## Optional YARA adapter

YARA is optional and is not installed by the Render Free native Node environment. Leave `NV_YARA_RULES_PATH` empty to use the built-in whole-file signature gate only. On a compatible self-hosted/container deployment, set the rules path and binary. Set `NV_REQUIRE_YARA=true` only after confirming the scanner is present, because uploads then fail closed when it is unavailable.

## Governance API configuration (v5.3 alpha.6)

Governance policy and draft APIs require a reachable `DATABASE_URL`. When PostgreSQL/Neon is absent or unavailable, governance operations fail with `503 GOVERNANCE_DATABASE_REQUIRED`; existing non-governance features keep their prior behavior.

Set `NV_GOVERNANCE_AUDIT_SECRET` to a stable random value of at least 32 bytes before creating production governance data. Back it up securely and do not rotate it casually: it is used to derive both lifecycle audit hashes and runtime policy-decision chain hashes. When omitted, Nebulavisory derives a compatibility key from `SESSION_SECRET`, which means changing the session secret also changes the audit verification key.

Governance write clients may send an `Idempotency-Key` of 8–200 printable characters. Exact retries are replayed for 24 hours; the server stores only a SHA-256 hash of the key.


## Runtime governance rollout (v5.3 alpha.10)

Before deployment, confirm no repository scope has more than 100 active governance policies. Migration `011_governance_policy_decisions.sql` deliberately aborts with remediation guidance when this invariant is violated; deactivate excess policies under the previous release and rerun the migration.

Set `NV_GOVERNANCE_RUNTIME_FAILURE_MODE=warn` during the first deployment. This is also the explicit Render Blueprint default. It allows an existing repository mutation to continue when active-policy evaluation cannot reach PostgreSQL or encounters invalid stored evidence, while emitting a bounded `POLICY_EVALUATION_UNAVAILABLE` warning and server log. Use this mode while applying migration `011_governance_policy_decisions.sql`, verifying `/readyz`, and exercising representative mutations in staging.

Change the value to `block` only after all of the following are true:

1. Neon is reachable and all migrations have completed.
2. Policy decision history can be listed and `/api/repo/:owner/:repo/governance/decisions/verify` reports a valid complete chain.
3. Active policies have been simulated against representative scenarios.
4. Observe and warn evidence has been reviewed for false positives.
5. Repository deletion, branch reset, pull merge, file writes, and provider-specific mutations have been tested with the intended credentials.

Policy document rollout modes are independent of the deployment failure mode:

- `observe`: record the evaluated effect without changing the mutation result.
- `warn`: allow the mutation and return bounded policy warning headers.
- `block`: stop a matching deny or approval-required decision before the provider transport executes.

Existing policies created before alpha.10 have no enforcement field and therefore remain in `observe`; upgrading does not unexpectedly block them. Governance control-plane and recovery actions are evaluated and recorded, but active policies cannot block them. This prevents a malformed or overly broad policy from trapping an administrator. Authorization, approval, simulation evidence, optimistic revision, Neon availability, and immutable audit checks continue to protect those operations.


## Runtime decision verification

Use the reader-authorized history endpoint with strict integer pagination: `GET /api/repo/:owner/:repo/governance/decisions?limit=100&afterSeq=0`. Continue with the returned `nextAfterSeq` until `complete` is true. Verify the immutable chain with `GET /api/repo/:owner/:repo/governance/decisions/verify?limit=50000`; an otherwise-valid result with `POLICY_DECISION_VERIFICATION_LIMIT` means the requested bounded prefix passed but the full chain is longer.

## Task 14 exception/waiver deployment gate

Before enabling Task 14 in a production repository:

1. Apply and checksum-verify `012_governance_exceptions.sql`.
2. Keep control catalog `1.0.0` available for historical alpha.10 decision verification; Task 14 writes catalog `1.1.0` and engine version 2.
3. Verify a request, independent approval, exact requester/target runtime application, wrong-actor and wrong-target rejection, revocation, expiry and policy-head supersession in staging.
4. Verify that a partial waiver leaves uncovered restrictive rules effective.
5. Verify the runtime decision chain across both engine versions and both catalog versions.
6. Confirm the repository/action active-exception count remains below 100. A 101st approval is rejected; revocation remains available.
7. Exercise concurrent approval/revocation and policy activation against live Neon to confirm advisory-lock behavior.
8. Confirm target metadata remains under 2 KiB, contains no raw content or credentials, and that optional GitHub App operations bind the exception to the verified human actor rather than the installation principal.

Do not remove historical catalog support after migration. Missing exception persistence or unsupported overflow must enter the configured governance runtime failure mode and must never silently grant a bypass.
