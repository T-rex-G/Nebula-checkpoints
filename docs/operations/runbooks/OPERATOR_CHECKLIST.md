# Operator checklist

Use sanitized outputs only. Never paste database URLs, cookies, staging credentials, provider credentials, application secrets, or backup keys into evidence.

## Daily

- Check Render service state, active deploy, cold starts, and recent restarts.
- Check Neon storage, compute state, wake delays, and quota warnings.
- Review safe error/correlation counts and provider 429/5xx counts.
- Look at the identity key monitor's page: it is a check only while its runs appear.
- Confirm `/healthz`, `/readyz` and `/api/version`.

```bash
set -euo pipefail
curl --proto '=https' --fail --silent --show-error --max-time 10 --write-out '%{http_code}\n' --output /dev/null "$NV_ALPHA_BASE_URL/healthz" | grep -qx '200'
curl --proto '=https' --fail --silent --show-error --max-time 10 --write-out '%{http_code}\n' --output /dev/null "$NV_ALPHA_BASE_URL/readyz" | grep -qx '200'
curl --proto '=https' --fail --silent --show-error --max-time 10 "$NV_ALPHA_BASE_URL/api/version"
date -u +%Y-%m-%dT%H:%M:%SZ
```

A closed site wants its credential for the last two: [runbook 01](01-service-cold-start-outage.md).

## Weekly

- Create an encrypted external backup from the trusted workstation.
- Verify the backup and rehearse restore into an isolated Neon branch. Copy the
  cohort and restore project/branch IDs from the Neon console, confirm the
  branch identities differ, and approve the exact sanitized target fingerprint
  before supplying `NV_RESTORE_TARGET_FINGERPRINT`.
- Review the limits against what the host measured; they may decrease only.

```bash
set -euo pipefail
NV_BACKUP_RESULT="$(node scripts/alpha-db.js backup --output-dir "$NV_BACKUP_OUTPUT_DIR")"
NV_BACKUP_FILE="$(node -e 'const r=JSON.parse(process.argv[1]); if(typeof r.backupPath!=="string"||!r.backupPath)process.exit(2); process.stdout.write(r.backupPath)' "$NV_BACKUP_RESULT")"
NV_BACKUP_MANIFEST="$(node -e 'const r=JSON.parse(process.argv[1]); if(typeof r.manifestPath!=="string"||!r.manifestPath)process.exit(2); process.stdout.write(r.manifestPath)' "$NV_BACKUP_RESULT")"
readonly NV_BACKUP_FILE NV_BACKUP_MANIFEST
node scripts/alpha-db.js verify --backup "$NV_BACKUP_FILE" --manifest "$NV_BACKUP_MANIFEST"
unset NV_RESTORE_TARGET_FINGERPRINT
node scripts/alpha-db.js restore-target
```

Stop after the sanitized `restore-target` preview. Confirm the cohort and
restore project/branch identities differ, review the exact fingerprint, and set
`NV_RESTORE_TARGET_FINGERPRINT` to that reviewed value. Continue in the same
shell so the readonly backup paths remain bound to the just-created backup.
Only then run the destructive restore block:

```bash
set -euo pipefail
test -n "${NV_RESTORE_TARGET_FINGERPRINT:-}"
node scripts/alpha-db.js restore --backup "$NV_BACKUP_FILE" --manifest "$NV_BACKUP_MANIFEST"
```

## Before any deploy or migration

- Confirm the exact clean source commit and the Node version `.nvmrc` names.
- Verify the target environment is completely configured before deploying, not
  after. `npm run doctor` evaluates the environment against
  `src/config-registry.js`, which names every variable this project reads, and
  exits non-zero when something the selected profile requires is absent. It
  calls the server's own configuration loaders rather than repeating their
  rules, so a pass is the answer the server will give at startup. It reports
  only whether a value is set, never the value. It is run from a checkout and
  judges the Node server alone: the host of the image asks for more. The log
  says who refused: the host itself in `host-refused`, the plane or the server
  in its own line, marked `[plane]` or `[server]`, before `host-process-exited`.
- Create and verify a fresh encrypted backup.
- Record migration compatibility and rollback decision.
- Tell nobody that it is open until the candidate-bound readiness gate passes.
  Obtain the expected digests from the reviewed frozen archive and not from the
  running service. Unpack it and run `npm ci --include=dev && npm run build:web`
  there. The
  second command below then prints `NV_EXPECTED_RELEASE_TREE_SHA256` and
  `NV_EXPECTED_SERVED_ASSETS_SHA256` for a deployment of the image, which is what
  both guides make. One that runs from a checkout has other digests: the third
  command gives them, and for the compiled server, after `npm run build:server`,
  its `NV_EXPECTED_SERVER_BUILD_SHA256` too. Run
  `npm run check:deployment` with `NV_ALPHA_BASE_URL` and those values. Its default `open` purpose requires
  the candidate's digests, its latest migration, a live database, no
  maintenance, and an account route that asks who has no session to sign in.
  On a site that `NV_STAGING_ACCESS` closes it needs the operator's `full`
  credential, read from its file into that one command:
  `NV_DEPLOYMENT_CHECK_STAGING_CREDENTIAL="$(cat <file>)" npm run check:deployment`.
  It sends it to that site alone and never prints it. What refused is in each
  check's `reason`.
- A release deployed behind the maintenance switch is held to its candidate
  before the switch is lifted, using `NV_DEPLOYMENT_CHECK_PURPOSE=maintenance`
  with the same values. It requires the candidate's digests, maintenance in
  `/healthz` and `/readyz`, and a closed API. It does not read the database's
  migration, which the deploy's log and the check after the switch give.
- A green `/healthz` says that the process is up, and nothing else.
- Set `NV_TRUSTED_PROXIES` only to verified ingress IP/CIDR ranges and prevent
  untrusted routes to the application that impersonate those proxies. An
  explicit list always wins. Unset on Render (`RENDER=true`, set by the
  platform), exactly one hop is trusted: Render's ingress is the only route to
  a web service and appends the address it accepted, so clients keep their own
  rate-limit buckets and cannot choose them. Unset anywhere else, forwarding
  headers are ignored; never configure more hops than the ingress really adds.

```bash
set -euo pipefail
git status --short
git rev-parse HEAD
node --version
npm run doctor                 # exits non-zero if the profile is incomplete
sha256sum "$NV_BACKUP_FILE" "$NV_BACKUP_MANIFEST"
```

```bash
set -euo pipefail
cd "$NV_CANDIDATE_CHECKOUT"
node scripts/image-tree.js
```

```bash
set -euo pipefail
cd "$NV_CANDIDATE_CHECKOUT"
node -p "require('./apps/api/src/platform/release/deployment-identity.ts').candidateIdentity('.')"
```

`NV_MAINTENANCE_MODE=1` closes the API with `503` while keeping `/healthz`
green and draining `/readyz`. Use it to hold traffic during a migration; unset
it or set `0` to return to service. It is read at startup, so changing it on
Render redeploys the service, which is what applies it.
