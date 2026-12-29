# Deploy Nebulavisory on one VPS (planning profile)

Status: a plan for a VPS the owner may buy later. Nothing has been bought and nothing
here has run live. The profile is in [`deploy/vps/`](../../deploy/vps/compose.yaml):
`compose.yaml`, the worker's egress rules `worker-egress.nft`, `pg_hba.conf`, the
`Caddyfile`, the app's entrypoint, the backup script and `app.env.example`.

It has been brought up on a local Docker daemon, with synthetic secrets, by
`npm run test:vps-compose` (as root, on a machine with a daemon, `pg_dump` 17, `openssl`
and `age`). That run follows this guide's own order and shows:

- the first install, from the empty database's backup to the runtime role's check;
- TLS 1.3 to the database, with a plain connection and another CA refused;
- three users with no capability, no write to the code, and no way to each other's secrets;
- the worker's egress, and no worker at all without the rules;
- the kernel's limits, and each container killed;
- the encrypted backup restored on another server;
- the way back (§8): that backup in a new database beside the first, and the app on it.

It restarts the daemon too, as a machine's restart would, only when
`NV_VPS_RESTART_DAEMON="<command>"` names a command that does it. Name one for a daemon
that runs nothing else. Without it the record says `not run` for that part.

It does not show a real reboot, the provider's firewall, SSH, a public certificate, copies
kept off the host, or how the machine that is bought performs. Check those there.
`test/vps-deployment.test.js` holds the files themselves, in every run of the unit gate.

## What runs

| Service | What it is | Reachable from | Grants beyond none | Limits |
| --- | --- | --- | --- | --- |
| `proxy` | Caddy: TLS, the only published ports (80, 443) | the internet | `NET_BIND_SERVICE` | 0.5 CPU, 256 MiB |
| `app-net` | holds the app's network namespace and loads `worker-egress.nft` into it | nothing | `NET_ADMIN` | 0.1 CPU, 32 MiB |
| `app` | the genesis image (`deploy/genesis/Dockerfile`): plane, server and worker | the proxy, on `edge` | `SETUID`, `SETGID`, `CHOWN`, `KILL` | 2 CPU, 4 GiB |
| `postgres` | PostgreSQL 17, TLS 1.3 and SCRAM for every TCP client | the app, on `data` (internal) | none | 1 CPU, 4 GiB |

Every container drops all capabilities and adds only those listed. None is privileged,
none mounts the Docker socket or any path of the VPS, every root filesystem is read-only
(writable `tmpfs` where a process needs one), and `no-new-privileges` is set. Inside
`app` the host runs as root only to supervise. It runs the plane, the server and the
worker as 10001, 10002 and 10003, and gives each a 0400 copy of its own secrets
([NX6 §5.1](../architecture/mission/NX6_GENESIS.md)). `worker-egress.nft` lets uid 10003
reach the plane's broker on `127.0.0.1:7810` and refuses every other packet that user
sends. The three processes still share one kernel.

**Sizing.** The limits come from the measured envelope
([NX6 §13.2](../architecture/mission/NX6_GENESIS.md)). A full trace of the reference
repository needs 560–594 MiB for the whole host, and 1 CPU with 1 GiB analysed it fully.
The app gets four times that memory, for heavier repositories and the server's own
load. The PostgreSQL figures are a plan, not a measurement. Together the services take
3.6 of 4 vCPU and about 8.3 of 16 GB, which leaves the host its page cache, SSH and backups.
The app's `/tmp` is a 256 MiB `tmpfs`, and its pages count against the app's 4 GiB.

**One failure domain.** One machine, one database and one app instance. There is no high
availability and no failover. A host reboot, a Docker upgrade, an app deploy or a
PostgreSQL update is an outage, short when planned. Recovery point: the last off-host
backup (daily, so up to 24 hours). Recovery time: a new VPS, this bootstrap and a
restore, measured in hours. If either must be smaller, this profile does not meet it.

## 1. Secure bootstrap

1. Provision Debian 12 or Ubuntu 24.04 LTS with 4 vCPU and 16 GB. Use the provider's
   SSH key injection, not a root password. Note the provider's console access, for when
   SSH is shut out.
2. Create one administrative user with sudo and an Ed25519 key. Apply §2 (SSH) and §3
   (firewall) before anything else listens.
3. Install Docker Engine and the Compose plugin from Docker's apt repository. Check the
   repository key's fingerprint against Docker's documentation. Then run
   `docker compose version`.
4. Clone the repository to `/srv/nebulavisory` at the reviewed commit, and record
   `git rev-parse HEAD`.
5. **Images.** `postgres:17` and `caddy:2` are named by tag. Resolve each to a digest
   (`docker buildx imagetools inspect postgres:17`), and write `image: postgres:17@sha256:…`
   and `image: caddy:2@sha256:…` into `compose.yaml` with the date and the reason, as
   `deploy/genesis/Dockerfile` does for its bases. Check the postgres user's uid with
   `docker run --rm --entrypoint id postgres:17@sha256:… -u postgres`. 999 is assumed below.
6. Make the secrets (next section), then copy `deploy/vps/app.env.example` to
   `deploy/vps/app.env` and fill it in. Put `NV_SITE_ADDRESS=<domain>` in
   `deploy/vps/.env`, and `NV_IMAGE_TAG=<commit>`, the commit checked out in step 4: every
   compose command reads that file, so an image is always built and started under the
   commit it is of. Point the domain's A record at the VPS, and leave AAAA out: the profile's
   network is IPv4 only, and what address the app would see for a visitor over IPv6 has not
   been tested. That network is 172.30.250.0/24; on a host that uses this range already,
   change it in both places `compose.yaml` names it.
7. Start the database alone (`docker compose up -d postgres`) and create the roles and
   the database (§8, "First install"). Then migrate with the gate and grant (§8), and
   start everything: `docker compose up -d --build`.
8. Check: `https://<domain>/healthz` answers 200. While `NV_STAGING_ACCESS` keeps the site
   closed, every other path answers 401 without an operator's credential, `/readyz` too.
   Issue one and set its entry as [DEPLOY_RENDER_NEON.md](DEPLOY_RENDER_NEON.md) says
   ("Staging access boundary"), then read `/readyz` with the `x-nv-staging-token` header:
   it answers 200, with the database `connected` and the latest migration's name (a 503 names
   it too). `docker compose ps` shows every service healthy.
   `docker compose exec app-net nft list table inet nv_worker_egress` shows the rules.
   `ss -tlnp` on the VPS shows only 22, 80 and 443 listening beyond loopback.

### Secrets

Every secret is a file under `deploy/vps/secrets/`. Git ignores that directory, and
compose mounts the files as secrets. A file under `secrets/env/` becomes the variable it
is named after, read by root alone in the app's entrypoint, and an empty file leaves its
variable unset. Keep every secret out of `compose.yaml`, `app.env` and `.env`. The test
fails if `compose.yaml` or `app.env.example` gives a secret name a value. It cannot see
your `app.env` and `.env`, which git ignores. The app is built from the repository root,
so `.dockerignore` leaves `secrets/`, `app.env` and `.env` out of its build context.

```bash
cd /srv/nebulavisory/deploy/vps
umask 077
mkdir -p secrets/env secrets/github secrets/scan
openssl rand -hex 32 > secrets/env/SESSION_SECRET
# The scans' credential fingerprints are made under it (ADR-120). Make it once. It lies
# unused until the owner approves the pass: then app.env gets the line
# NV_SCAN_SECRET_KEY_FILE=/run/secrets/scan/secret-key, once a copy of the key is offline.
openssl rand -hex 32 > secrets/scan/secret-key
openssl rand -hex 32 > secrets/pg_superuser_password
# Empty is accounts only. The first is for either half of the connected assets; the
# three GitHub files are for repositories alone (NX0_RECONCILIATION.md 12.6).
touch secrets/env/NV_NATIVE_ASSETS_DATABASE_URL secrets/github/client-secret \
  secrets/github/private-key.pem secrets/github/webhook-secret
```

The database URLs are written once their roles exist (§8). Each one is
`postgresql://<role>:<password>@postgres:5432/nebulavisory?sslmode=verify-full&sslrootcert=/etc/nv/pg-ca.crt`,
in `secrets/env/DATABASE_URL` (runtime role), `secrets/env/NV_NATIVE_AUTHORITY_DATABASE_URL`
(native reader) and, to serve connected assets, `secrets/env/NV_NATIVE_ASSETS_DATABASE_URL`
(native writer).

**What is served.** With no writer URL the deployment serves accounts and workspaces only.
With one, `NV_NATIVE_ASSETS_SERVES` in `app.env` says which halves of the connected assets
it serves:

| Value | Serves | Needs |
|---|---|---|
| `sites` | Domains and sites | No GitHub App; the GitHub files are neither read nor copied, and no scan worker runs |
| `repositories` | Repositories and code security | The GitHub App's settings and its three files |
| `repositories,sites`, or unset | Both | As for repositories |

Any other value, or a value without the writer URL, stops the start. A missing GitHub App
never turns repositories off by itself: the plane refuses to start and says what is missing.
Before turning repositories off on a deployment that had them, disconnect the
installations in the workspace or at GitHub: the grants stay in the database, no route here
can remove them while that half is off, and they are served again when it is back.

**PostgreSQL TLS.** Make the CA on the operator's workstation. Its key never reaches the
VPS and is kept offline, encrypted.

```bash
openssl req -x509 -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1825 \
  -subj "/CN=Nebulavisory PostgreSQL CA" -keyout pg-ca.key -out pg-ca.crt \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -subj "/CN=postgres" -keyout pg_server_key -out pg-server.csr
printf 'subjectAltName=DNS:postgres,DNS:localhost\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n' > pg-server.ext
openssl x509 -req -in pg-server.csr -CA pg-ca.crt -CAkey pg-ca.key -CAcreateserial \
  -days 397 -extfile pg-server.ext -out pg-server.crt
```

Copy `pg_server_key`, `pg-server.crt` and `pg-ca.crt` into `secrets/`. `postgres` is the
name the app connects to. `localhost` serves the operator's tunnel (§8). Then set owners
and modes, now and after any secret written later. The containers see each file with its
owner and mode on the VPS, and the app refuses to start while anybody but root may open a
file under `secrets/env/`.

```bash
chown -R root:root secrets && chmod -R go-rwx secrets
chown 999:999 secrets/pg_superuser_password secrets/pg_server_key
chmod 0644 secrets/pg-server.crt secrets/pg-ca.crt
```

Renew the server certificate before its 397 days end. The date is in
`openssl x509 -enddate -noout -in secrets/pg-server.crt`. Back up the secrets directory
encrypted and offline, apart from the database backups. `secrets/scan/secret-key` must
come back with the database it was used with: under another key every committed credential
is a new finding, and each decision about one is asked again. Nothing else is lost.

## 2. Key-only SSH

Put this in `/etc/ssh/sshd_config.d/10-nebulavisory.conf`:

```
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
PubkeyAuthentication yes
AuthenticationMethods publickey
AllowUsers <admin>
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding local
```

`AllowTcpForwarding local` keeps the operator's database tunnel (§8) and nothing more.
Run `sshd -t` and reload `ssh`. Keep the current session open, and prove a new login from
a second terminal before you close it.

## 3. Firewall

The host's own rules admit SSH from the operator's addresses and nothing else. Docker
handles published ports through its own forwarding rules, so the proxy's 80 and 443 do
not pass the host's input chain. Only the proxy publishes, and the test fails if another
service is given a port. Do not start the host file with `flush ruleset`: reloading it
would delete Docker's tables and cut every container off. Use a table of the host's own,
in `/etc/nftables.conf`, with `nftables.service` enabled:

```
table inet nv_host
delete table inet nv_host
table inet nv_host {
  set admin_v4 { type ipv4_addr; elements = { 203.0.113.10 } }
  chain input {
    type filter hook input priority filter; policy drop;
    ct state established,related accept
    ct state invalid drop
    iif "lo" accept
    meta l4proto { icmp, ipv6-icmp } accept
    tcp dport 22 ip saddr @admin_v4 accept
  }
}
```

The worker's egress is a separate matter: `worker-egress.nft` lives in the app's own
namespace. `app-net` loads it, and the app starts only once `app-net` is healthy.

## 4. Patching

- **Host.** `unattended-upgrades` for security updates. Reboot in a stated window when
  `/var/run/reboot-required` appears. A Docker Engine update restarts every container,
  which is an outage.
- **Images.** Every base is pinned by digest. Once a month, and on any advisory that
  touches Node, Rust, Debian, PostgreSQL or Caddy, resolve the digests again. Record why,
  rebuild, and deploy as in §7. The self-audit asks about Node, the npm packages and the
  Rust crates, and lists the others as unknown: read their advisories
  ([SELF_AUDIT.md](SELF_AUDIT.md)).
- **PostgreSQL.** A 17.x update is a new digest: back up (§5), then
  `docker compose up -d postgres`. A major version is a dump and restore into a new
  volume, planned on its own.
- **The application.** Deploy only a commit that passed the repository's CI.

## 5. Backups: encrypted, off-host, tested

Every day, a root systemd timer runs the dump inside the database container, through its
socket with peer authentication. It encrypts the dump to a public key on its way to disk:
the VPS can write backups but cannot read them. The private key is kept offline.

The script is [`deploy/vps/nv-backup.sh`](../../deploy/vps/nv-backup.sh). Install it as
root's, with the public key it encrypts to:

```bash
install -d -m 0700 -o root -g root /var/backups/nebulavisory /etc/nebulavisory
install -m 0750 -o root -g root deploy/vps/nv-backup.sh /usr/local/sbin/nv-backup
install -m 0644 -o root -g root backup-recipients.txt /etc/nebulavisory/backup-recipients.txt
```

It prints the file, its size and its digest. It gives the file its name only once the
dump and the encryption have both ended well and its bytes are on the disk, so a run cut
short leaves no backup rather than half of one, and exits non-zero: have the timer's
failure reach you. It backs up the database `nebulavisory`. If the service has been moved
to another (§8, "Going back"), give the timer's command that name as its fourth argument.

Copy each file off the host the same day, to storage in another provider or region that
keeps versions and refuses deletion for the retention period (an append-only credential
on the VPS). Keep 7 daily, 4 weekly and 12 monthly copies. A backup holds no privileges:
after a restore, run the grants again (§8).

**Restore test, monthly.** Restore the newest off-host copy on a machine other than the
VPS, into a throwaway PostgreSQL of the same digest:

```bash
docker run --rm -d --name nv-restore-test -e POSTGRES_PASSWORD=throwaway postgres:17@sha256:…
docker exec nv-restore-test sh -c 'until pg_isready -U postgres; do sleep 1; done; createdb -U postgres nebulavisory'
age -d -i backup-identity.txt nv-<stamp>.dump.age \
  | docker exec -i nv-restore-test pg_restore -U postgres -d nebulavisory --no-owner --exit-on-error
docker exec nv-restore-test psql -U postgres -d nebulavisory -Atc \
  "SELECT migration_id FROM nv_schema_migrations ORDER BY migration_id DESC LIMIT 1"
docker stop nv-restore-test
```

Record the date, the file, its size, the newest migration, and the row counts of a few
tables next to production's. A backup not restored in the last 35 days counts as unproven.
These are a test's commands and not the way back (§8): they leave every table owned by the
superuser.

## 6. Monitoring

- `https://<domain>/healthz` checked every minute from outside the VPS, with an alert
  after three failures. Read `/readyz` after every deploy.
- Container health: alert when `docker compose ps` shows a service unhealthy or
  restarting.
- Host: disk at 80% (the `pg_data` volume, `/var/lib/docker`, the backup spool), memory,
  and OOM kills (`journalctl -k | grep -i oom`, and `.State.OOMKilled` on each container).
- App: `NV_HOST_MEASURE_MS=60000` in `app.env` logs each process's memory, and the peaks
  when it stops. Compare them with the 4 GiB limit. Scans that report
  `analysis_memory_limit` mean the envelope is too small.
- Worker egress: `docker compose exec app-net nft list table inet nv_worker_egress`. A
  rising counter on the reject rule means the worker tried to reach something other than
  the plane: investigate.
- Certificates: Caddy renews its own. Alert at 14 days before expiry, and on the
  PostgreSQL server certificate's date (§1).
- Backups: alert when the newest off-host copy is older than 26 hours, or under half the
  size of the one before it.
- Logs rotate at 10–20 MB times five per service (`logging` in `compose.yaml`). They belong
  to the container. A deploy, a way back and `--force-recreate` make a new one, and the log
  goes with the old one: save it first (§7). Ship logs off the host if they must outlive it.
- What the logs answer (`docker compose logs app`). No request's line holds a body, a
  query, a header, a cookie or a secret.
  - Which release wrote this? The server's line `"event":"release"`, at each start, has the
    commit that `NV_IMAGE_TAG` names, as `image`, and the two digests that `/api/version`
    gives. The plane's `nv-control-plane listening` has its database schema.
  - What became of this person's request? They quote a support reference: `nvx-` and
    sixteen characters. The server's line has it as `correlationId`, the plane's as
    `reference`, each with the route, the status and the time taken. `"cut":true` means that
    it ended before the whole answer was out. The plane leaves out the reads that went well;
    `RUST_LOG=info,nv_control_plane=debug` in `app.env` adds them. If the server itself
    failed, `"event":"request-failed"` has the same reference, the kind of error and where in
    the source it was.
  - Who was refused before they were counted has no line of their own, so that a flood does
    not push the rest out: not past the staging boundary, sent by another site, over the
    limit, or while nothing could be counted. `staging-access-refusals` and
    `requests-refused` say once a minute how many, by reason and by status.
  - How did a connection at GitHub end? The plane's `a connection came back from GitHub` has
    the outcome. The browser is sent to the same page whatever that was.
  - Did GitHub's delivery arrive? `a delivery was taken` has the id that GitHub lists it by,
    and what became of it. A refused one has its request's line, with the path
    `/integrations/github/webhook`. Status 401 there means that the signature did not hold:
    compare the webhook secret on both sides. `"cut":true` without a status means that it
    took too long, or that too much arrived at once: have GitHub send it again. No line at
    all means that nothing came to that address: compare the webhook URL at GitHub to the
    letter, and check that this deployment serves repositories.

### Stop reads of a site

This matters only where the deployment reads sites (`NV_SITE_PROBE`), which none does by
default. After a complaint, or when in doubt, stop the reads first and look into it next
(ADR-122). As the tables' owner, through the tunnel of §8:

```sql
-- One name, whoever registered it. Leave target out for all names; name a
-- workspace_id as well, or instead, for one workspace only.
INSERT INTO nv_asset_site_suspensions(target, reason)
VALUES ('www.example.com', 'complaint of 2027-01-05, ticket 12')
RETURNING suspension_id;

-- What stands now.
SELECT * FROM nv_asset_site_suspensions WHERE lifted_at IS NULL;

-- Lift it.
UPDATE nv_asset_site_suspensions SET lifted_at = now() WHERE suspension_id = '<id>';
```

It holds from the next read on, with no restart: verifications, observations, scheduled
reads and renewals of a proof. Changing or removing the approval file (ADR-121) does not:
that file is read when the app starts, so it needs a restart, and until then only its own
end date stops reads. Three in ten of an approval's reads, and at least one, are kept for
proofs: with nothing else read that day, a check of one read or the renewal of a proof needs
an approval of two reads a day, and an email check, which is two reads, one of three. A read already under way ends within a few seconds. The
site's owner is told that reads are suspended, and not why.

### Give the deployment a feed of advisories

This matters only where the deployment serves repositories. Without a feed nothing is known
of an advisory that came after a scan, and the pages say so. The app never fetches one. You
make the file with the app's own program, and the plane reads it again whenever it changes
(ADR-125). No committed file turns this on. The program was tried by itself on made
archives, and `test:vps-compose` runs the first two of these steps in the containers, and the
way in for a file that was made elsewhere, with a made record in the place of the source's
archives. The source itself was never asked.

**Approve the source first.** OSV.dev's export gathers the records of other databases, each
under its own licence. OSV.dev's page names Creative Commons Attribution 4.0 for GitHub's,
PyPI's and Go's, CC0 1.0 for RustSec's, and Apache 2.0 or MIT for most others. The
Dependencies page names the source and these terms. Nobody here has read the licence file of
every database, or the terms of the host that serves the export.

1. **A place that the app may read and root alone may write.** Write
   `compose.advisories.yaml` beside `compose.yaml`, and keep it out of Git:

   ```yaml
   services:
     app:
       environment:
         NV_ADVISORY_FEED_FILE: /var/lib/nv-advisories/feed.json
       volumes:
         - advisories:/var/lib/nv-advisories
   volumes:
     advisories: {}
   ```

   Put `COMPOSE_FILE=compose.yaml:compose.advisories.yaml` into `.env`, and run
   `docker compose up -d app`. Mount the folder and never the file alone. A new feed takes
   the place of the old one by its name, and a mounted file would go on being the old one.

   Then close the folder, once and before the first feed is made. A feed lists the packages
   of all workspaces. The plane (10001) has to read it. The server and the scan worker have
   not, and so cannot:

   ```bash
   docker compose exec app sh -c '
     chown root:10001 /var/lib/nv-advisories && chmod 0750 /var/lib/nv-advisories'
   ```

2. **Make the first feed,** for the ecosystems that the repositories use:

   ```bash
   docker compose exec app sh -c '
     export NV_NATIVE_ASSETS_DATABASE_URL="$(cat /run/secrets/env/NV_NATIVE_ASSETS_DATABASE_URL)"
     exec bin/nv-control-plane advisories import --first \
       --from https://storage.googleapis.com/osv-vulnerabilities \
       --ecosystem npm --ecosystem pypi \
       --out /var/lib/nv-advisories/feed.json'
   ```

   It asks the database which packages are named, fetches the whole archive of each
   ecosystem and the list of its records that the source publishes beside it
   (`modified_id.csv`), and keeps what names one of the packages. So the other side learns
   nothing of what is used here. The archive lies in the volume while it is read. It ends
   with 0, or with 1 and the old feed as it was.

   Each ecosystem that you name is fetched whole in every run, also one that nobody here uses
   by now: a record may be about packages of two of them, and read for some alone it would
   tell one workspace what another uses. An archive that is not right ends the run for all.
   So name those that the repositories use, and no more.

   **A 0 does not say that everything is covered. Read what the program prints.** It says of
   each archive whether that has all that its list has. One that lacks records of long ago is
   refused. One without a list, or with records that its list does not have, covers nothing:
   what it has is told, and its packages are told as not compared. The program names what else
   it left out and why: a record that it cannot read, an ecosystem that you did not ask for,
   or no room. One that does not say which packages it is about leaves its whole ecosystem not
   compared. A feed holds 10,000 advisories, 8 MiB and 50,000 packages. The packages are
   taken in turns, one of each workspace at a time, and the last ones are left out. A package
   that three workspaces use counts three times, with its advisories: so a feed is full sooner
   than its size says.

   The list has when a record was changed last, and not whether it is new. So the program
   also says how many records are listed and not in an archive as they are listed, and names the
   first. They may be new, or lost. Whoever was told of a later text of one than is there now is
   told of it still, and that what it names is not compared. To everybody else the archive is
   all that there is. A feed names 20,000 of them at the most, and of more it makes none.
   Where a folder is given and the latest change in its list is more than a
   week older than `--as-of`, the program says so too: then look whether the copy stood still.

   Each workspace is told of its own packages alone, as they were when the feed was made. What
   it names later waits for the next feed. Where a feed had no room for all, an owner can tell
   from where it ends how much is named here in all, and not what or by whom.

   Node.js itself is never covered, since this source has some of its advisories and not all.
   So by this feed no result holds that rests on the runtime. To have it told which security
   releases a runtime lacks, hand in a copy of <https://nodejs.org/dist/index.json> that you
   made, with `--node <file> --as-of <when you made it>`. That covers the runtime no more than
   before: the list does not mark every release that mended something, and 26.15.1 of
   17 December 2026 is one that it does not.
3. **Do it again** every few days, and when a repository with other packages is connected,
   without `--first`. Nothing passes by a feed that is more than a week old, and a package
   that the feed does not cover is told as not compared. The timer is yours to make. Alert
   when it does not end with 0.

   - Leave the last feed where it is. Each archive is compared with the one that it was made
     from. One that is older is refused, and so is one with fewer records by more than one in a
     hundred: what an archive and its list lost alike would read as taken back. Where you know
     that so few are right, say `--fewer npm` in that run. The copy of Node's list is held to
     the same. None of them may be dated ahead of the clock.
   - A feed is as old as the oldest of its archives that is whole, and none that is older than
     the last one is taken. Each owner is told the date of what their own repositories were
     compared with, and only results that rest on an old archive are held back by it. A new ecosystem is taken once its archive is later than the
     feed that is there, so where the program says that it is not, wait for the next one.
   - A feed that was made before migration 060 is of an earlier form, and is not read any more:
     nothing is covered until you make a new one, with `--first`.

**From a host that may not reach out,** run the same with `advisories packages` in the place
of `advisories import` and its options, and keep all that it prints in `packages.txt`. Its
first line names the list, and the deployment knows whose each package in it is. It keeps its
last 20 lists, each for 30 days, and takes no feed for another. Take the feed that is there
with you, for the comparison above:

```bash
docker compose exec -T app cat /var/lib/nv-advisories/feed.json > feed.json
```

Put it at `--out` where the new one is made, with the same program and
`--packages packages.txt`. Then carry the new one back:

```bash
docker compose exec -T app sh -c '
  umask 022 && cat > /var/lib/nv-advisories/feed.new &&
  mv /var/lib/nv-advisories/feed.new /var/lib/nv-advisories/feed.json' < feed.json
```

The `umask` is not to be left out: the shell of a container may let everybody write what it
makes, and the plane judges by this file.

Both files say what all workspaces use. Keep them as you keep a backup, and remove them
afterwards from both hosts.

`--from` takes a folder too, with a copy of the archives as `<Ecosystem>/all.zip`, or with
`--loose` the records as files of their own, `<Ecosystem>/<id>.json`; and in either case with
the list `<Ecosystem>/modified_id.csv` beside them, without which nothing is covered. A file's
own date proves nothing, so `--as-of` then says when they were made. The digests that the
program prints are of what arrived. They do not prove who made it: the export is not signed.

### Name the builders whose signature counts

This matters only where owners add records of their builds. Without it every record is told as
its author's word, and one in the envelope of a signature is refused. No committed file turns
it on. It was shown on local processes with keys made for a test, and never on a deployment
(ADR-127, second addendum).

Whoever may write this file decides whose word is told as a trusted builder's, for every
workspace. So root alone writes it. The owner who adds a record does not.

1. **Get the builder's public key.** The private one is made and stays where the build runs,
   or in whatever keeps keys there. Making one for production is the owner's decision. Nothing
   in this repository makes one or asks for it. Three kinds are read: Ed25519, and ECDSA on
   P-256 and on P-384. The public half and the id by which the service tells it:

   ```bash
   openssl pkey -in <private key> -pubout -out builder.pub.pem
   openssl pkey -pubin -in builder.pub.pem -outform DER | sha256sum
   ```

   Compare the id with whoever has the key, by another way than the one the file came by.
2. **Write the file.** Keep it on the host, outside of the checkout:

   ```json
   {
     "schema": "nebulavisory.provenance-trust/1",
     "signers": [
       {
         "name": "Release builder",
         "key": "-----BEGIN PUBLIC KEY-----\n<base64>\n-----END PUBLIC KEY-----\n",
         "repositories": [123456789],
         "from": "2027-01-01T00:00:00Z",
         "until": "2028-01-01T00:00:00Z"
       }
     ]
   }
   ```

   `name` is what people read beside a result, 80 characters at the most. `repositories` are
   GitHub's numbers, `id` in its answer to `GET /repos/<owner>/<name>`: a name can be another
   repository's tomorrow. Name only those that the key is for. Whoever has the key can speak
   for all of them.

   ```bash
   install -d -o root -g 10001 -m 0750 /etc/nebulavisory/provenance
   install -o root -g 10001 -m 0640 trust.json /etc/nebulavisory/provenance/trust.new
   mv /etc/nebulavisory/provenance/trust.new /etc/nebulavisory/provenance/trust.json
   ```

   The plane (10001) reads it. A file that its group or everybody may write is not taken. Two
   things are not looked at, and nobody will tell you of them: who owns the file, and who may
   write to the folders above it. The owner can write it, and whoever may write to one of those
   folders can put another file in its place. So see to it that all of them belong to root and
   that nobody else may write there:

   ```bash
   namei -l /etc/nebulavisory/provenance/trust.json
   ```
3. **Give it to the plane.** Write `compose.provenance.yaml` beside `compose.yaml`, keep it out
   of Git, add it to `COMPOSE_FILE` in `.env`, and run `docker compose up -d app`. Mount the
   folder and never the file alone, for the reason that a feed has:

   ```yaml
   services:
     app:
       environment:
         NV_PROVENANCE_TRUST_FILE: /etc/nv-provenance/trust.json
       volumes:
         - /etc/nebulavisory/provenance:/etc/nv-provenance:ro
   ```
4. **Read the plane's log.** It says that the file of trusted builders was taken, or was not,
   and then why: `trust_missing`, `trust_writable`, `trust_private_key`, `trust_unreadable` (with
   the line, or the signer's place in the list) or `trust_too_large`. It is read whole or not at
   all. Until a right one is there, the signers of the last one stay for five minutes, and then no
   signature counts: every pass by one is told as not known. Alert on that line.

   Alert as well on "another file of trusted builders was in force". Once, after a database was
   restored or put back, it is what you expect. At every look it means that another plane on
   this database has another file: give both the same one.

**To take a key back,** give its signer when that is so from and why, and put the file in place
as in step 2:

```json
"revoked": { "since": "2027-03-04T09:00:00Z", "why": "The machine that held it was taken over." }
```

`since` is the moment from which you do not trust it: when the key was lost, and not when you
heard of it. Owners read `why`. The file is read again within fifteen seconds, and a few seconds
later whatever was received since that moment is told as not known, with the reason. What was
received before stays. Leave the signer in the file: one that is only removed has all of its
signatures count no more, also those from before.

A key that was taken back stays taken back. A later file that does not say so, or names a later
moment, is taken but for that, and the log says "a key that was taken back stays so" with the
key's id. An earlier moment is taken. **If you took a key back by mistake,** have the builder make
a new one and add it as below. What the old key signed since that moment is signed again by the
new one.

**To give a builder another key,** add a second signer and let the old one's `until` pass. What
was received in its time goes on counting.

**To stop using signatures,** do not only take the setting away: the checks that were signed
could then neither be signed nor stated again as passed. First put a file in place that names
nobody:

```json
{ "schema": "nebulavisory.provenance-trust/1", "signers": [] }
```

Wait until the plane's log says that the file of trusted builders was taken. Then take the
setting and the mount out, and run `docker compose up -d app`. What was signed is told as not
known, and an owner may state those checks again.

A build is signed with `node scripts/qualification-record.js --archive <zip> --out <record>
--repository <GitHub's number>:<owner>/<name> --sign <private key>`, which writes the envelope
beside the record. An owner adds that on the Assurance page. A signature says who wrote it, and
that nobody changed it since. It does not say that it is so, how the archive was built, or what
is deployed.

## 7. Upgrades and their limits

There is one app instance, so there is no rolling or blue-green upgrade. Every app deploy
is a short outage: the proxy answers 502 while the host starts the plane, the server and
the worker in turn.

Every command below that starts `app` anew also ends its log, which Docker keeps with the
container. **Save it first**, each time, for root alone:

```bash
(umask 077; docker compose logs --no-color --timestamps app > "/root/app-$(date -u +%Y%m%dT%H%M%SZ).log")
```

- **No migration.** Check out the commit in `/srv/nebulavisory`, put it in `.env` as
  `NV_IMAGE_TAG`, run `docker compose build app` and then `docker compose up -d app`, and
  check `/healthz` and `/readyz`. To go back, do the same with the previous commit. Its
  image is still there, so the build has nothing to do.
- **With a migration**, use §8. An application cannot be rolled back across a migration
  ([runbook 06](runbooks/06-failed-deploy-rollback.md)). The way back is the backup taken
  in §8.
- **If `app-net` ends**, Docker starts it again, but the app keeps the namespace that is
  gone, so the site answers 502 until you run
  `docker compose up -d --force-recreate app-net app`. The failure is closed: the worker
  still reaches the plane alone. Nothing recovers this by itself, so the alert on `/healthz` (§6) is
  what finds it. Any other container that ends comes back by itself.
- **After a reboot**, Docker restarts the containers by itself, without compose's order.
  The app does not trust that order. `NV_HOST_REQUIRE_WORKER_EGRESS` makes the host ask,
  as the worker's user, whether it can reach more than the plane. It waits up to ten
  seconds for the rules, and then stops rather than start a worker without them. That is
  how things stand at start. After it, the rules' own counter shows them at work (§6).

## 8. Migration and grant procedure

You need the operator's workstation, at the same commit, with the Node that `.nvmrc` names
and the PostgreSQL 17 client. The owner's credential and `NV_BACKUP_KEY_BASE64` stay on that workstation and
are never written to the VPS ([DEPLOY_RENDER_NEON.md](DEPLOY_RENDER_NEON.md), "The role
the service runs as").

`<database>` below is the one the URL files name: `nebulavisory`, until the service has
been moved to another ("Going back").

1. **Build the release, then stop the plane.** Keep a copy of `app.env`. Check out the new
   commit in `/srv/nebulavisory`, put it in `.env` as `NV_IMAGE_TAG`, and run
   `docker compose build app` while the old release still serves. If the digest in
   `apps/api/src/modules/uranus/domain/uranus-ruleset.ts` is not the one in `app.env`,
   put it there as `NV_SCAN_RULESET_DIGEST`, or every scan is refused. The old image keeps the
   old commit as its name. Then `docker compose stop app` stops the plane, the server and
   the worker together (the host stops them in reverse order). The proxy answers 502.
   A migration such as 043 must be applied with the plane stopped, and only a plane built
   at it or later may start afterwards
   ([NX0 12.6](../architecture/mission/NX0_RECONCILIATION.md)).
2. **Open a tunnel.** Read the database's address on the data network with
   `docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' nebulavisory-postgres-1`,
   then run `ssh -N -L 127.0.0.1:55432:<address>:5432 <admin>@<vps>`. Set
   `DATABASE_URL='postgresql://<owner>:<password>@localhost:55432/<database>?sslmode=verify-full'`
   and `PGSSLROOTCERT=<absolute path of pg-ca.crt>`. `localhost` is in the server
   certificate, so the name is still verified.
3. **Back up, twice.** Both are taken now, with the plane stopped.
   - On the VPS,
     `nv-backup /srv/nebulavisory/deploy/vps /var/backups/nebulavisory /etc/nebulavisory/backup-recipients.txt <database>`.
     It prints the database it took. This one is the way back ("Going back", below), so
     prove it now: copy the file to where the offline key is, compare its `sha256sum` with
     the one printed, and open it there with the PostgreSQL 17 client:

     ```bash
     set -euo pipefail
     age -d -i backup-identity.txt nv-<stamp>.dump.age | pg_restore --list > /dev/null
     ```

     If either fails, do not migrate.
   - On the workstation, `node scripts/alpha-db.js backup --output-dir <dir>`, then
     `verify`, as in [runbook 07](runbooks/07-database-backup-restore.md). This one opens
     the gate of step 4. It is no way back here: `alpha-db.js restore` restores to Neon
     alone.

   Record each table's row count too, with the query of
   [runbook 06](runbooks/06-failed-deploy-rollback.md).
4. **Migrate with the gate.** First, as the owner,
   `GRANT SELECT ON nv_schema_migrations TO <reader>, <writer>;`: a plane built before the
   schema gate cannot connect while they hold it. Then
   `node scripts/alpha-db.js migrate --backup-manifest "$NV_BACKUP_MANIFEST"`. It refuses,
   and applies nothing:
   - without a fresh backup that decrypts, taken through this same address (host, port and
     database name): one of a copy, or of the database it was copied from, opens nothing. Two
     machines behind the same tunnel port look alike to it, so after you point the tunnel at
     another one, take a new backup;
   - when the database's record of migrations is not this release's own, or when it has no
     record and is not empty. A new database's record begins with `055_baseline`, and one
     that was there before with `001_sessions`: both are right, and neither becomes the
     other;
   - when a default privilege would give another role the tables it is about to make: run
     the statements it prints;
   - when a role that writes scans lacks the grant above;
   - while the plane is at work. A scan's lease outlives a stopped plane by up to a
     minute, and then it says to run it again.

   It applies the migrations and verifies them, and prints what it applied and the latest
   migration. If it is cut off, run it again: it goes on from the last one it finished.
5. **Re-run the grants**, after the migration and never before it: they are of the new
   schema. A new table gives the runtime role nothing until they run, and what this
   release no longer needs is taken back by them.
   `node scripts/db-role-grants.js sql <runtime> <owner> <database> > grants.sql`. Read
   the file: it holds statements and no secret. Its last statements set the runtime role's
   own settings, which needs `CREATEROLE`, and the owner here has none. So the superuser
   runs it, through the container's own socket, and it applies whole or not at all:
   `ssh <admin>@<vps> 'docker exec -i nebulavisory-postgres-1 psql -U postgres -d <database> -v ON_ERROR_STOP=1 --single-transaction' < grants.sql`.
   Then, as the owner through the tunnel, the plane's two roles:
   `node scripts/db-role-grants.js native <reader> <writer> > native-grants.sql`, run the
   same way. They take back what this release does not name.
6. **Check the runtime role**, with the service's own credential:
   `docker compose run --rm --no-deps --entrypoint sh app -c 'DATABASE_URL="$(cat /run/secrets/env/DATABASE_URL)" exec node scripts/db-role-grants.js check'`
   must exit 0.
7. **Start.** Save the old release's log (§7), then `docker compose up -d app`. `/healthz` answers 200, `/readyz` answers 200 with
   the database `connected` and the new migration's name (with the operator's credential while the
   site is closed; a 503 names the migration too, and proves nothing), and the plane's log shows that it verified its roles: it refuses a role that
   holds more than its grants.
8. Close the tunnel, and unset the owner's credential and the backup key.

**The upgrade that passes migration 062.** The 57 tables of the earlier product stay in the
database with every row. From here on no role that runs holds a right on them. The steps are
the ones above, in that order: migrate, grant, check, start. What you see when one is out of
place:

- **The grants before the migration.** The release that is running still reads those tables
  when somebody signs in for the first time. Whoever has an account goes on, and everybody
  new gets a 500. `/readyz` stays at 200 and the check of step 6 passes, so neither tells
  you. Go on with step 4, or run the grants of the release that is running.
- **No grants after it.** The new server starts, `/healthz` answers 200, and `/readyz`
  answers 503 with `role-excess`. Every API request is refused. The log's
  `database-role-privileges` line names each right that is one too many, such as
  `SELECT on nv_sessions`. Run step 5: the same process is ready in about 15 seconds.
- **The release before, still running.** Within a minute its `/readyz` says
  `migration-mismatch`. Do not run its grants again either: they give the rights back, and
  within a minute the new server says `role-excess`.

The server no longer deletes old events and sessions of the earlier product by their age: it
may not touch them. Take `NV_EVENT_RETENTION_DAYS` and `NV_SESSION_RETENTION_DAYS` out of
`app.env` if they are there. Nothing reads those rows. `nv_sessions` can hold sealed tokens
of a provider. On the owner's word, and with the backup of step 3 at hand, they go with
`DELETE FROM nv_sessions;`, run as the owner. What becomes of the other tables is the
owner's decision, and no migration makes it: [what there is to decide, and how to export
them first](../../db/candidates/README.md).

**What a scan said before this upgrade** left out what the repository itself waives, without a
word. So Assurance relies on no result from before it, and says that the rules changed. The
other pages and every export call such a result not current, and say why. What changed between
two of them is told as not comparable, in the figures of the days before the upgrade too. That
such a result lacks a finding says nothing: the finding is not told as gone, and what the next
scan lists besides is told as reported for the first time, never as new or as back again.
A repository whose owner has pushes followed is scanned again by itself, within the bounds of a
watch. One that is followed on a schedule is scanned at its next time. Every other one waits
until somebody asks for a scan, and so does a commit whose last scan somebody cancelled.

**Going back.** When the release fails after its migration, follow
[runbook 06](runbooks/06-failed-deploy-rollback.md), "Back across a migration". It has the
order, and what is lost. Its steps that are this machine's own:

1. On the VPS, stop the app and make the new database. The migrated one stays as it is.

   ```bash
   docker compose stop app
   docker compose exec -T postgres psql -U postgres -c 'CREATE DATABASE nebulavisory_back OWNER <owner>'
   ```
2. Where the offline key is, restore step 3's `nv-backup` file into it, as the owner and in
   one transaction. Nothing is in the clear on either disk:

   ```bash
   age -d -i backup-identity.txt nv-<stamp>.dump.age \
     | ssh <admin>@<vps> 'docker exec -i nebulavisory-postgres-1 pg_restore -U postgres --role=<owner> -d nebulavisory_back --no-owner --no-privileges --single-transaction --exit-on-error'
   ```
3. Make the release before the one this machine runs, **before** any grant is checked:
   - its commit checked out in `/srv/nebulavisory`, with your digests in `compose.yaml`;
   - the `app.env` you kept in step 1, and `NV_IMAGE_TAG=<previous commit>` in `.env`;
   - `nebulavisory_back` in place of the old name in the three URL files under
     `secrets/env/`.

   `docker image inspect nebulavisory-genesis:<previous commit>` must find its image. If
   it does not, `docker compose build app` makes it, from that checkout and no other. Where
   the deployment has a feed of advisories, keep its `feed.json` from before the upgrade and
   put it back here: the release before may not read the one that this release made.
4. Compare, grant, check (step 6) and end the sessions as the runbook says, on
   `nebulavisory_back`, with the grants of the release you go back to.
5. Save the failed release's log (§7), which says why it failed. Then
   `docker compose up -d --no-build app`, and check as in step 7. `/readyz` must answer 200 and
   name the backup's migration.
6. Run `nv-backup` as in step 3 with `nebulavisory_back` as its database, and put that name
   in the timer's command. Without it the timer goes on backing up the database that was
   left.

**First install.** In `docker compose exec postgres psql -U postgres`, create the owner,
runtime, reader and writer roles, each
`LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`. Set each password
with `\password <role>` so that it never appears on a command line. Then run
`CREATE DATABASE nebulavisory OWNER <owner>`. Write the URL files (§1, "Secrets"), then run
the block that sets owners and modes at the end of §1 again, as after any secret written
later: the app's entrypoint refuses to start while anybody but root may open a file under
`secrets/env/`. Run `docker compose up -d app-net`: step 6 runs the app in `app-net`'s
network namespace, and `--no-deps` does not start it. Then follow steps 2 to 8, without the
`GRANT` that begins step 4: there is no older plane to keep out, and the table it names is
only made by the migration (step 5 grants it). Of step 3 take the `alpha-db.js` backup
alone: `nv-backup` comes with §5, and there is nothing to go back to yet. The backup
is of the empty database, and the gate asks for it all the same: its schema
version reads `000_empty`. A database that holds anything but what an extension brought, and
no recorded migration, is refused, and the first names of what it holds are said.

## 9. Moving from Neon and Render

1. **Prepare.** Bootstrap the VPS (§1 to §3) with accounts only, and of §1's step 7 only the
   start of the database (`docker compose up -d postgres`): do not migrate, do not start the
   app. The copy of step 4 brings the tables, and stops at the first one that is there already.
   Lower the domain's DNS TTL to 300 seconds a day ahead. Choose the window.
2. **Role parity.** On the VPS, create the same four roles as on Neon (read them with
   `\du` there), with the attributes and in the way of §8, "First install", and new passwords.
   Then `CREATE DATABASE nebulavisory OWNER <owner>`: a database is made for an owner that is
   there. Under `secrets/env/` write `DATABASE_URL` and `NV_NATIVE_AUTHORITY_DATABASE_URL`, and
   leave `NV_NATIVE_ASSETS_DATABASE_URL` empty until connected assets are turned on, after
   step 6: with it the plane asks for the GitHub App's settings as well, and does not start
   without them (§1, "What is served"). Then run the block that sets owners and modes at the
   end of §1 again. No Neon password moves.
   Ownership is checked by role, not by name (`pg_has_role(current_user, relowner, …)`
   in the migrations), and the grant statements take the names, so keeping the names keeps
   the procedure the same. The grants wait for the tables (step 5).
3. **Freeze.** Suspend the service on Render, so that nothing more is written to Neon.
   `NV_MAINTENANCE_MODE=1` is not enough: it refuses requests, and the retention sweep and
   the plane still write.
4. **Export.** From the workstation, take a backup of Neon on its direct host
   (`alpha-db.js backup`, then `verify`). Keep it as the way back. It does not open the migration
   of the copy on the VPS, which needs a backup of its own (§8 step 3). Then copy the data
   with no plaintext on disk:
   `pg_dump --format=custom --no-owner --no-privileges "$NEON_OWNER_URL" | pg_restore --no-owner --no-privileges --role=<owner> --exit-on-error -d "$VPS_OWNER_URL"`,
   with the VPS reached through the tunnel of §8.
5. **Verify.** On both sides, `nv_schema_migrations` must hold the same rows and
   checksums, and the row counts of every `nv_` table must match. Where this release has a
   migration that the copy lacks, apply it now, with a backup of the copy (§8 steps 3 and 4).
   Of step 3 that is the `alpha-db.js` backup through the tunnel, which opens the migration
   here. Then run the grants (§8 step 5). Run `docker compose up -d app-net`, whose network the
   next step needs, and then the runtime role's check (§8 step 6).
6. **Cut over.** Start the app on the VPS. Check `/healthz` and `/readyz`, and sign in
   with a test user. Then move DNS. If the origin changes, update the Clerk authorized
   parties and `NV_PUBLIC_ORIGIN`, and, once connected assets are on, the GitHub App's
   callback and webhook URLs.
7. **Rollback, before the VPS takes writes:** stop the VPS app, set DNS back, and resume
   Render. Neon is unchanged since the freeze.
   **Roll forward, after:** the VPS is the truth. Going back to Neon means another freeze
   and a dump of the VPS into a new Neon branch. Fix forward unless data is at risk.
   Never run Render and the VPS against their databases at the same time.
8. **Retire, on the owner's word only.** Keep Render suspended and Neon read-only for 14
   days, then delete them. Keep the last Neon backup per the retention of §5.
