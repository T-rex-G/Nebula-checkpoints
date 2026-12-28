# Security and deployment guide

What an operator has to keep when this is deployed. How it is deployed is in
[Render and Neon](DEPLOY_RENDER_NEON.md) and [one Linux machine](DEPLOY_VPS.md).
What a change to the code has to keep is in
[Security principles](../current/SECURITY_PRINCIPLES.md).

## Where things are kept

Nebulavisory 5.3.0-alpha.17.0 controlled alpha is one web service and one
dedicated PostgreSQL 17. Neither may be reused for something else.

The hosted web process verifies the expected migration set and fails readiness
when it is incomplete; it does not silently apply migrations. Operators apply
the versioned SQL migrations from a trusted workstation only after an encrypted
backup and isolated restore rehearsal. Migrations are additive and must not drop
existing application data as part of deployment.

Accounts, sessions, connections, scans, findings and decisions are in
PostgreSQL. A host's file system may be replaced at any deploy, and is never a
backup.

## Who may do what

- The server decides who is signed in. It holds no credential of a repository's
  provider.
- The control plane decides what an account may do with a repository, a domain or
  a site, and asks again at each step. It alone holds the GitHub App's key.
- The scan worker holds no provider's credential and no database role, and has no
  way out.
- The server and the plane have database roles of their own, and none of these
  owns a table. An operator's decisions and the migrations take the owner's role,
  whose credential stays on the operator's machine.

## Secrets

### `SESSION_SECRET`

At least 32 random bytes. Three keys are derived from it: the one that names a
caller in the rate limit, the one that marks a session's value as given out by
this server, and the one that signs a staging cookie. A new value therefore ends
every staging cookie, and callers are counted afresh. It ends no account's
session: a session is a row in the database, found by the digest of its value.
[Runbook 04](runbooks/04-credential-exposure.md) says how sessions are ended.

A release before NX-9 also sealed what it stored under this secret: its evidence
records and its webhook secrets. Whoever may have to start one again keeps the
value it ran with, beside the backup and apart from its key
([runbook 06](runbooks/06-failed-deploy-rollback.md), item 7).

### `DATABASE_URL`

The runtime role's address, and never the owner's. TLS certificate validation is
enabled by default. `NV_DB_INSECURE=1` turns it off and exists for a local
database only: without it, a production server refuses an address that turns TLS
off.

### The GitHub App

Its private key, client secret and webhook secret are files that the plane
alone may read (`NV_GITHUB_PRIVATE_KEY_FILE`, `NV_GITHUB_CLIENT_SECRET_FILE`,
`NV_GITHUB_WEBHOOK_SECRET_FILE`). They are three separate secrets: one that is
exposed is replaced alone. The plane mints an installation's token for the
repositories it is about to read, with read permissions only. A token is in no
table, log or answer.

### The identity provider

`NV_CLERK_JWKS` and `NV_CLERK_PUBLISHABLE_KEY` are public. The server fetches no
key: it trusts the ones it was given, and a workflow compares them with the
provider's once a day ([Identity key monitor](DEPLOY_RENDER_NEON.md#identity-key-monitor)).

## GitHub's deliveries

GitHub sends to `/integrations/github/webhook`, one address for the App.

- The server refuses a body over 1 MiB, and one sender's deliveries past 120 a
  minute for one hook or 1,200 for a network, before it reads them. It passes on
  the bytes that arrived, and decides nothing by them.
- The plane checks the signature over those bytes, and takes a delivery once by
  its id.
- Maintenance does not close this address, so a removal at GitHub ends access
  here at any time.

Repository webhooks that a release before NX-9 made still deliver to
`/hooks/...`. The server answers 410 without reading them. Only somebody with
rights on the repository can remove one, at GitHub.

## Browser security

- The session cookie is `HttpOnly`, `Secure` and `SameSite=Strict`, and its name
  begins with `__Host-` in production.
- A request that changes something needs the `X-NV: 1` header, which a page of
  another origin cannot send, and an `Origin` that is the service's own.
- The Content Security Policy allows scripts, connections and workers from this
  origin alone, no plugin, no frame around the page and none in it.
- Private API answers are not cached.
- Where the database is not available the API answers 503. No session is opened
  by its cookie alone.
- `/sw.js` answers with a worker that deletes what the earlier product cached in
  a browser and unregisters itself.

On Render, the service's own origin is `RENDER_EXTERNAL_URL`. On other hosts, set
`PUBLIC_BASE_URL` to the canonical HTTPS origin.

## Backups

A backup holds the database and no secret. The secrets are kept beside it and
apart from its key: without `NV_SCAN_SECRET_KEY_FILE`'s key, for instance, a
restored finding of a credential is not recognised again. The daily backup, the
restore and the way back are in runbooks
[06](runbooks/06-failed-deploy-rollback.md) and
[07](runbooks/07-database-backup-restore.md).

## Before anybody is let in

- Give the service the runtime role's address, and run
  `node scripts/db-role-grants.js check` with it.
- Keep `SESSION_SECRET` on the host, and one copy in the operator's password
  manager.
- Set `NV_TRUSTED_PROXIES` where another proxy than Render's stands in front, or
  every visitor is counted as one.
- Confirm `/healthz` and `/readyz`.
- Verify the App's callback and webhook addresses, and that it asks for read
  permissions only.
- Run `npm test`, `npm run check:syntax`, `npm run check:secrets`, and
  `npm run test:release` before each deploy.

## Qualifying an archive

Exact-archive qualification runs `npm ci` with lifecycle scripts disabled in a
minimal allowlisted environment, then builds the page from the candidate's own
sources with the reviewed build program; nothing is copied into the tree first.
Ambient CI tokens, npm credentials, `NODE_OPTIONS`, and unrelated variables are
not inherited by candidate tests. This limits accidental secret exposure; it is
not a network sandbox for malicious code.
