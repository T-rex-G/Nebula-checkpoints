'use strict';

/*
 * Every environment variable this project reads, and what each one means.
 *
 * Written because the only way to find out what a deployment needed was to
 * start it and watch which throw came first, and nothing named the variables
 * in one place -- so "what do I have to set" had no answer short of reading
 * the source.
 *
 * This is data, not documentation: scripts/doctor.js evaluates a live
 * environment against it, and test/config-registry.test.js checks it against
 * the source in both directions, so an entry cannot quietly outlive the code
 * that read it and a new read cannot appear without an entry. A list that can
 * drift is worth very little, and this list is large enough that it would.
 *
 * requirement:
 *   'always'       -- the process will not run correctly without it
 *   'production'   -- required once NODE_ENV=production
 *   'hosted-alpha' -- required when NV_DEPLOYMENT_PROFILE=hosted-alpha
 *   'optional'     -- has a working default, or enables something that is off
 *
 * fallback is the value the code uses when the variable is absent, written
 * exactly as the code computes it, or null where absence is not defaulted.
 */

const GROUPS = Object.freeze({
  server: 'Process and session',
  database: 'PostgreSQL',
  accounts: 'Accounts signed in with an identity provider',
  limits: 'Bounded runtime limits',
  scanning: 'Code security worker',
  operator: 'Operator scripts',
  ci: 'Continuous integration',
  tooling: 'Local tooling'
});

const ENTRIES = Object.freeze([
  /* ---------------- Process and session ---------------- */
  { name: 'PORT', group: 'server', requirement: 'optional', fallback: '10000',
    format: 'TCP port number',
    summary: 'Port the HTTP server binds. Hosting platforms usually set this for you.' },
  { name: 'NV_TRUSTED_PROXIES', group: 'server', requirement: 'optional', fallback: "one hop when RENDER is 'true'; otherwise none (direct connections)",
    format: 'comma-separated proxy IP addresses or CIDR ranges; hop counts and universal ranges are rejected',
    summary: 'Only these immediate proxy addresses may supply forwarding headers, and an explicit list always wins. Leave unset for a directly reachable Node server. Hosted operators must verify proxy source ranges and block bypass paths before enabling trust.' },
  { name: 'NODE_ENV', group: 'server', requirement: 'production', fallback: null,
    format: "'production', exactly, enables the production posture; a value that differs only in case or spacing is refused",
    summary: 'Turns on HSTS, Secure cookies, TLS enforcement on the database URL, and every production-only requirement in this table.' },
  { name: 'SESSION_SECRET', group: 'server', requirement: 'production', fallback: "'dev-secret-change-me'",
    format: 'at least 32 bytes in production',
    summary: 'The secret every keyed construction of the server derives its own key from: the tag of a session value, the staging access cookie and the keys the rate limits count under. Production refuses to start on the development default or on anything shorter than 32 bytes.' },
  { name: 'NV_DEPLOYMENT_PROFILE', group: 'server', requirement: 'optional', fallback: "'local'",
    format: "'local' or 'hosted-alpha'",
    summary: 'Selects the deployment posture. hosted-alpha applies the hosted limit ceilings and requires migrations to be verified rather than applied.' },
  { name: 'PUBLIC_BASE_URL', group: 'server', requirement: 'optional', fallback: null,
    format: 'absolute URL',
    summary: 'The externally reachable origin. A browser\'s request may name it as its Origin beside the address it arrived at, and /.well-known/security.txt gives it as its canonical address.' },
  { name: 'RENDER_EXTERNAL_URL', group: 'server', requirement: 'optional', fallback: null,
    format: 'absolute URL',
    summary: 'Accepted in place of PUBLIC_BASE_URL. Render sets it automatically.' },
  { name: 'RENDER', group: 'server', requirement: 'optional', fallback: null,
    format: "'true' on a Render service",
    summary: 'Set by Render itself. With no NV_TRUSTED_PROXIES list, exactly one forwarding hop is trusted: Render ingress, the only route to a web service, which appends the address it accepted. It also makes the deployment a hosted one, which requires NV_STAGING_ACCESS.' },
  { name: 'NV_IMAGE_TAG', group: 'server', requirement: 'optional', fallback: null,
    format: 'the tag the running image was built under, a commit in deploy/vps',
    summary: 'Written into the log when the server starts, beside the digests of its release, so that a log read later leads to a commit. It is the operator\'s word: nothing is checked by it.' },
  { name: 'NV_SECURITY_CONTACT', group: 'server', requirement: 'optional', fallback: "the repository's private advisory form",
    format: 'an email address, or a mailto: or https: URI',
    summary: 'The Contact line of /.well-known/security.txt (RFC 9116): where a researcher reports a vulnerability in this deployment.' },
  { name: 'NV_MAINTENANCE_MODE', group: 'server', requirement: 'optional', fallback: 'off',
    format: "'1', 'true', 'on' or 'yes' to enable",
    summary: 'Closes the API with 503 and drains readiness while keeping the health check green, so the host does not recycle the instance during a maintenance window. The page and its files still load.' },

  /* ---------------- PostgreSQL ---------------- */
  { name: 'DATABASE_URL', group: 'database', requirement: 'always', fallback: null,
    format: 'postgres:// or postgresql:// URL',
    summary: 'Primary database. TLS is normalised to verify-full unless explicitly disabled, and production rejects sslmode=disable.' },
  { name: 'NV_DB_INSECURE', group: 'database', requirement: 'optional', fallback: null,
    format: "'1' to allow",
    summary: 'Permits a database URL that disables TLS. For local work against a non-TLS PostgreSQL; never set this in production.' },
  { name: 'NV_DATABASE_MIGRATION_MODE', group: 'database', requirement: 'hosted-alpha', fallback: "'apply'",
    format: "'apply' or 'verify'",
    summary: 'Whether startup applies migrations or only checks that they match. hosted-alpha in production must be verify, so a deploy cannot silently migrate.' },
  { name: 'NV_DATABASE_MIGRATION_ALLOW_ACTIVE_WRITERS', group: 'database', requirement: 'optional', fallback: null,
    format: "'1' to allow",
    summary: 'Applies pending migrations even while the native plane is at work (a scan holding a live lease, or a plane session), which the migration runner otherwise refuses. Refused in hosted-alpha production: stop the plane before migrating.' },
  { name: 'NV_RESTORE_DATABASE_URL', group: 'database', requirement: 'optional', fallback: null,
    format: 'postgres:// URL',
    summary: 'Target database for a restore drill, kept separate so a restore cannot be aimed at the live one by omission.' },

  /* ---------------- Accounts signed in with an identity provider (ADR-102) ---------------- */
  { name: 'NV_IDENTITY_PROVIDER', group: 'accounts', requirement: 'always', fallback: null,
    format: "'clerk'",
    summary: 'Who signs accounts in. The server runs the account workspace and nothing else, so any other value, or none, is refused at start.' },
  { name: 'NV_ALPHA_ACCESS_MODE', group: 'accounts', requirement: 'optional', fallback: "'off'",
    format: "'off', or unset",
    summary: 'The invitation gate this server no longer has. A deployment that still asks for it is refused at start rather than opened to everyone Clerk signs in; who may sign in is decided in Clerk.' },
  { name: 'NV_CLERK_ISSUER', group: 'accounts', requirement: 'always', fallback: null,
    format: 'https://<instance>.clerk.accounts.dev',
    summary: 'The development instance whose session tokens are accepted, exactly as their issuer names it.' },
  { name: 'NV_CLERK_AUTHORIZED_PARTIES', group: 'accounts', requirement: 'always', fallback: null,
    format: 'comma-separated origins',
    summary: 'The deployment\'s own origins: a token minted for any other site is refused.' },
  { name: 'NV_CLERK_JWKS', group: 'accounts', requirement: 'always', fallback: null,
    format: 'JSON Web Key Set',
    summary: 'The instance\'s public signing keys. Nothing is fetched; a key rotation is a change of this value.' },
  { name: 'NV_CLERK_PUBLISHABLE_KEY', group: 'accounts', requirement: 'optional', fallback: null,
    format: 'pk_test_…',
    summary: 'The instance\'s publishable key, for the sign-in page. Public by design; it must name the same instance.' },
  { name: 'NV_NATIVE_ASSETS_URL', group: 'accounts', requirement: 'optional', fallback: null,
    format: 'http://127.0.0.1:<port> or http://localhost:<port>',
    summary: 'The native control plane\'s loopback origin. The server bridges the connected-asset and code-security routes and GitHub\'s deliveries for them (/integrations/github/webhook) to it, and the workspace offers assets, integrations and code security. Any other address is refused at start. Where NV_STAGING_ACCESS is on, that delivery path alone passes it, for POST only, held to a per-sender delivery rate before its body is read, and admitted by the plane only with the webhook secret\'s signature, checked before the body is parsed.' },
  { name: 'NV_STAGING_ACCESS', group: 'accounts', requirement: 'optional', fallback: "'' (off where the deployment is not hosted)",
    format: "'closed', or up to four comma-separated <key id>/<full|monitor>/<sha-256 hex>/<YYYY-MM-DDTHH:MM:SSZ>",
    summary: 'The staging access boundary (ADR-103): every request needs an operator-issued credential except GET/HEAD /healthz. Required, or startup is refused, on a hosted deployment; closed admits no one. Holds digests only, never a credential; scripts/staging-access.js issues entries.' },

  /* ---------------- Bounded runtime limits ---------------- */
  { name: 'NV_LIVE_CLIENTS_PER_REPO', group: 'limits', requirement: 'optional', fallback: '5',
    format: 'integer, 1 to 20; a hosted deployment refuses more and defaults to 2',
    summary: 'Live activity streams open for one account at a time.' },
  { name: 'NV_LIVE_CLIENTS_TOTAL', group: 'limits', requirement: 'optional', fallback: '100',
    format: 'integer, 10 to 500; a hosted deployment refuses more and defaults to 10',
    summary: 'Live activity streams open across the deployment.' },

  /* ---------------- Code security worker ---------------- */
  { name: 'NV_SCAN_BROKER_URL', group: 'scanning', requirement: 'optional', fallback: null,
    format: 'http://127.0.0.1:<port>, http://localhost:<port> or http://[::1]:<port>',
    summary: 'For the code security worker (scan-worker.ts, ADR-113) only, which does not start without it: the native control plane\'s loopback origin, whose broker serves the claimed scan\'s source. Any other address is refused at start.' },
  { name: 'NV_SCAN_WORKER_SECRET_FILE', group: 'scanning', requirement: 'optional', fallback: null,
    format: 'path to a file holding at least 32 characters',
    summary: 'For the code security worker only, which does not start without it: the file the operator\'s secret store mounts with the secret the control plane\'s NV_SCAN_WORKER_SECRET_FILE also holds. The value is never logged or passed on the command line.' },
  { name: 'NV_SCAN_SECRET_KEY_FILE', group: 'scanning', requirement: 'optional', fallback: "'' (no credential pass)",
    format: 'path to a file holding at least 32 characters, not the worker secret\'s',
    summary: 'For the native control plane only: the key every scan\'s credential fingerprints are made under (ADR-120). Set, a scan names each committed credential by a keyed fingerprint and reads key files too; unset, it publishes what the engine finds. Back the file up with the database: another key makes every credential another finding and its decisions are asked again.' },
  { name: 'NV_SCAN_MEMORY_BYTES', group: 'scanning', requirement: 'optional', fallback: "'' (not small)",
    format: 'bytes, a positive integer',
    summary: 'For the code security worker only, passed on by scripts/genesis-host.js: the smaller of its cgroup\'s memory limit and the machine\'s memory, or the operator\'s value when smaller still. A host of 640 MiB or less traces a smaller share of the analysis heap.' },
  { name: 'NV_SCAN_WORKER_NAME', group: 'scanning', requirement: 'optional', fallback: "'worker-<pid>'",
    format: 'up to 64 of A-Z a-z 0-9 . _ : -',
    summary: 'For the code security worker only: the name it claims scans under, recorded with each claim.' },

  /* ---------------- Operator scripts ---------------- */
  { name: 'NV_NATIVE_AUTHORITY_DATABASE_URL', group: 'operator', requirement: 'optional', fallback: null,
    format: 'postgresql:// URL for the control plane\'s authority role',
    summary: 'For scripts/genesis-host.js, which refuses to start without it: passed to the native control plane only, never to the server or the worker.' },
  { name: 'NV_NATIVE_ASSETS_DATABASE_URL', group: 'operator', requirement: 'optional', fallback: null,
    format: 'postgresql:// URL for the control plane\'s asset role',
    summary: 'For scripts/genesis-host.js, which runs accounts only without it: passed to the native control plane only, never to the server or the worker.' },
  { name: 'NV_NATIVE_ASSETS_SERVES', group: 'operator', requirement: 'optional', fallback: "'repositories,sites'",
    format: "'sites', 'repositories' or 'repositories,sites'",
    summary: 'Which halves of the connected assets this deployment serves. Repositories need the GitHub App and the scan worker; domains and sites need neither. Any other value, or one without NV_NATIVE_ASSETS_DATABASE_URL, is refused at start by the host, the server and the control plane alike.' },
  { name: 'NV_HOST_PLANE_BINARY', group: 'operator', requirement: 'optional', fallback: "'bin/nv-control-plane'",
    format: 'path to the built nv-control-plane executable',
    summary: 'The control plane scripts/genesis-host.js starts. Read by the host only; no child process receives it.' },
  { name: 'NV_HOST_PROBER_BINARY', group: 'operator', requirement: 'optional', fallback: "'bin/nv-site-probe'",
    format: 'path to the built nv-site-probe executable',
    summary: 'The public site prober scripts/genesis-host.js starts when NV_SITE_PROBE is public. No image here contains one.' },
  { name: 'NV_SITE_PROBE', group: 'operator', requirement: 'optional', fallback: "'disabled'",
    format: "'disabled', 'fixture' or 'loopback' (a local lab's, refused in production), or 'public'",
    summary: 'How the control plane reads what a site publishes. Public reads only the exact names an operator approved, through the site prober (ADR-121), and starts nothing unless its approval, resolver, root host and prober are all there.' },
  { name: 'NV_SITE_PUBLIC_APPROVAL_FILE', group: 'operator', requirement: 'optional', fallback: null,
    format: 'path to a JSON approval that root alone may write: origin, targets, purposes, dates, dailyReads, approvedBy, reference',
    summary: 'With NV_SITE_PROBE=public, which public sites may be read, for what and until when. At most ten exact names and thirty days; the plane and the prober each hold every read to it.' },
  { name: 'NV_SITE_RESOLVER', group: 'operator', requirement: 'optional', fallback: null,
    format: 'IP address',
    summary: 'With NV_SITE_PROBE=public, the DNS resolver the site prober asks, on port 53 over TCP. It has no default because it learns every name that is read. Given to the prober only.' },
  { name: 'NV_HOST_PLANE_PORT', group: 'operator', requirement: 'optional', fallback: 'a free loopback port',
    format: 'TCP port number',
    summary: 'The loopback port scripts/genesis-host.js gives the control plane; the server and the worker are pointed at it.' },
  { name: 'NV_HOST_REQUIRE_WORKER_EGRESS', group: 'operator', requirement: 'optional', fallback: "'' (off)",
    format: "'1'",
    summary: 'Before scripts/genesis-host.js starts the scan worker, a process of the worker\'s user must reach the control plane and be refused the server, or the host stops. For a deployment that loads the worker\'s egress rules (deploy/vps); Render has none to load.' },
  { name: 'NV_HOST_SERVER_ENTRY', group: 'operator', requirement: 'optional', fallback: "'apps/api/src/main.ts'",
    format: 'path to the server entry, as written or as compiled by scripts/build-server.js',
    summary: 'The server scripts/genesis-host.js starts.' },
  { name: 'NV_HOST_MEASURE_MS', group: 'operator', requirement: 'optional', fallback: "'' (off)",
    format: 'milliseconds, a positive integer',
    summary: 'How often scripts/genesis-host.js reads each process\'s resident memory; the peaks are logged once, when the host stops.' },
  { name: 'NV_ALPHA_BASE_URL', group: 'operator', requirement: 'optional', fallback: null,
    format: 'absolute URL',
    summary: 'The deployment check-deployment-readiness asks, by its origin: https, or http on this machine.' },
  { name: 'NV_EXPECTED_RELEASE_TREE_SHA256', group: 'operator', requirement: 'optional', fallback: null,
    format: '64 lowercase hexadecimal characters',
    summary: 'Frozen candidate fingerprint required by check-deployment-readiness. Obtain it from the reviewed release archive, never by copying the deployed value.' },
  { name: 'NV_EXPECTED_SERVED_ASSETS_SHA256', group: 'operator', requirement: 'optional', fallback: null,
    format: '64 lowercase hexadecimal characters',
    summary: 'The served-assets digest the frozen candidate builds, required by check-deployment-readiness beside its fingerprint. npm run build:web prints it when run in the reviewed release archive; never copy the deployed value.' },
  { name: 'NV_EXPECTED_SERVER_BUILD_SHA256', group: 'operator', requirement: 'optional', fallback: null,
    format: '64 lowercase hexadecimal characters',
    summary: 'The compiled server digest the frozen candidate builds (npm run build:server prints it). check-deployment-readiness requires it of a deployment that runs the compiled server, and refuses a compiled deployment when it is unset.' },
  { name: 'NV_DEPLOYMENT_CHECK_PURPOSE', group: 'operator', requirement: 'optional', fallback: "'open'",
    format: "'open' or 'maintenance'",
    summary: 'What check-deployment-readiness holds a deployment to beside its candidate. Open: its database is ready and it asks who has no session to sign in. Maintenance: it is behind the maintenance switch and serves no account; the check made before the switch is lifted.' },
  { name: 'NV_DEPLOYMENT_CHECK_STAGING_CREDENTIAL', group: 'operator', requirement: 'optional', fallback: null,
    format: 'nvst.<key id>.<43 base64url>, full scope',
    summary: 'The operator\'s staging access credential (ADR-103), which check-deployment-readiness presents in x-nv-staging-token where NV_STAGING_ACCESS keeps the deployment closed. It is sent to NV_ALPHA_BASE_URL only and never printed. Read it from its file into the environment of that one command.' },
  { name: 'NV_KEY_MONITOR_TARGET', group: 'operator', requirement: 'optional', fallback: null,
    format: 'https://<deployment origin>',
    summary: 'The deployment whose trust set clerk-keys.js monitor compares, daily, with the keys NV_CLERK_ISSUER serves. The scheduled workflow reads it from a repository secret so the public log never names it; it is not a credential.' },
  { name: 'NV_KEY_MONITOR_STAGING_CREDENTIAL', group: 'operator', requirement: 'optional', fallback: null,
    format: 'nvst.<key id>.<43 base64url>, monitor scope',
    summary: 'The monitor-scoped staging access credential (ADR-103) clerk-keys.js monitor presents to NV_KEY_MONITOR_TARGET in x-nv-staging-token. It reaches only the trust set, is sent to the target only and never printed; a repository secret in the scheduled workflow.' },
  { name: 'NV_KEY_MONITOR_SUSPENDED_UNTIL', group: 'operator', requirement: 'optional', fallback: "'' (no suspension)",
    format: 'ISO 8601 time, at most 35 days ahead',
    summary: 'A planned suspension of the monitored deployment. Until it ends, a deployment that does not answer passes with a warning while the provider is still checked, and one that answers fails; afterwards, silence fails again.' },
  { name: 'NEON_API_KEY', group: 'operator', requirement: 'optional', fallback: null,
    format: 'Neon API key',
    summary: 'Lets scripts/alpha-db.js drive Neon branches directly. Only needed for hosted database work.' },
  { name: 'NV_BACKUP_KEY_BASE64', group: 'operator', requirement: 'optional', fallback: null,
    format: 'base64 key material',
    summary: 'Encrypts and decrypts database backups. Without it a backup cannot be read back.' },
  { name: 'NV_RETIRED_KEYS_JSON', group: 'operator', requirement: 'optional', fallback: "'' (what was signed is counted and not verified)",
    format: 'JSON object of strings, under the names the earlier product\'s settings had',
    summary: 'The secrets that the earlier product signed its records under, for scripts/alpha-db.js retired and retired-verify. Given on the operator\'s machine alone, and never to a server.' },
  { name: 'NV_COHORT_NEON_PROJECT_ID', group: 'operator', requirement: 'optional', fallback: null,
    format: 'Neon project id',
    summary: 'The project the backup was taken in. scripts/alpha-db.js restores only into a branch the Neon API shows is another one.' },
  { name: 'NV_COHORT_NEON_BRANCH_ID', group: 'operator', requirement: 'optional', fallback: null,
    format: 'Neon branch id', summary: 'The branch the backup was taken from, which a restore must never be aimed at.' },
  { name: 'NV_RESTORE_NEON_PROJECT_ID', group: 'operator', requirement: 'optional', fallback: null,
    format: 'Neon project id', summary: 'The project scripts/alpha-db.js restores into, as the operator reviewed it.' },
  { name: 'NV_RESTORE_NEON_BRANCH_ID', group: 'operator', requirement: 'optional', fallback: null,
    format: 'Neon branch id', summary: 'The branch scripts/alpha-db.js restores into, as the operator reviewed it.' },
  { name: 'NV_RESTORE_TARGET_KIND', group: 'operator', requirement: 'optional', fallback: null,
    format: 'target kind', summary: 'What kind of thing the restore writes into, part of the fingerprint the operator reviews.' },
  { name: 'NV_RESTORE_TARGET_FINGERPRINT', group: 'operator', requirement: 'optional', fallback: null,
    format: 'fingerprint string',
    summary: 'Identifies the intended restore target, so a restore refuses to run against anything else.' },
  { name: 'PGHOST', group: 'operator', requirement: 'optional', fallback: null,
    format: 'hostname', summary: 'Standard libpq setting, used by the database scripts when no URL is supplied.' },
  { name: 'PGPORT', group: 'operator', requirement: 'optional', fallback: null,
    format: 'port', summary: 'Standard libpq setting.' },
  { name: 'PGUSER', group: 'operator', requirement: 'optional', fallback: null,
    format: 'role name', summary: 'Standard libpq setting.' },
  { name: 'PGPASSWORD', group: 'operator', requirement: 'optional', fallback: null,
    format: 'password', summary: 'Standard libpq setting.' },
  { name: 'PGDATABASE', group: 'operator', requirement: 'optional', fallback: null,
    format: 'database name', summary: 'Standard libpq setting.' },
  { name: 'PGSSLMODE', group: 'operator', requirement: 'optional', fallback: null,
    format: 'libpq sslmode', summary: 'Standard libpq setting. Prefer verify-full.' },
  { name: 'PGSSLROOTCERT', group: 'operator', requirement: 'optional', fallback: null,
    format: 'path to a CA bundle', summary: 'Standard libpq setting, needed for verify-full against a private CA.' },
  /*
   * The production dependency gate's retry budget. It retries because the step
   * failed on runs where the dependencies had not changed: npm exhausted its
   * attempts against the bulk advisory endpoint, fell back to the retiring
   * quick endpoint, and that answered 400. Retrying is the mitigation; the
   * gate still fails when no audit can be obtained, because an unknown is not
   * a clean tree.
   */
  { name: 'NV_AUDIT_ATTEMPTS', group: 'operator', requirement: 'optional', fallback: '3',
    format: 'integer from 1 to 5', summary: 'How many times a dependency audit is attempted before the build fails as unavailable.' },
  { name: 'NV_AUDIT_BACKOFF_MS', group: 'operator', requirement: 'optional', fallback: '5000',
    format: 'integer milliseconds from 0 to 60000', summary: 'Base backoff between dependency audit attempts; it grows with each attempt.' },
  { name: 'NV_AUDIT_ATTEMPT_TIMEOUT_MS', group: 'operator', requirement: 'optional', fallback: '75000',
    format: 'integer milliseconds from 1 to 240000',
    summary: 'Maximum runtime of one dependency audit attempt; the complete retry budget is capped below the candidate qualifier timeout.' },
  { name: 'NV_STAGING_SUBJECT_SHA256', group: 'operator', requirement: 'optional', fallback: null,
    format: 'hex sha256',
    summary: 'The archive the test matrix is being run against, so its report cannot be attributed to a different build.' },
  { name: 'GITHUB_RUN_ID', group: 'operator', requirement: 'optional', fallback: null,
    format: 'number, set by GitHub Actions',
    summary: 'The CI run that the statement beside a qualification record says it was made by. Without it, it says a local build.' },
  { name: 'GITHUB_RUN_ATTEMPT', group: 'operator', requirement: 'optional', fallback: null,
    format: 'number, set by GitHub Actions', summary: 'Which attempt of that CI run; the run is named only with it.' },
  { name: 'GITHUB_REPOSITORY_ID', group: 'operator', requirement: 'optional', fallback: null,
    format: 'number, set by GitHub Actions',
    summary: 'The repository that a signed record is for, by the number that no other repository will ever have. Outside of CI it is given as an argument.' },
  { name: 'GITHUB_REPOSITORY', group: 'operator', requirement: 'optional', fallback: null,
    format: 'owner/name, set by GitHub Actions', summary: 'The name of that repository, which a signed record has beside its number.' },

  /* ----------- A workflow run's verdict -----------
   *
   * What the last job of each workflow gives ci/aggregate-gate.js. The
   * workflow sets them from the run itself; nobody sets them by hand, and the
   * gate fails without the first two.
   */
  { name: 'NV_GATE_NEEDS', group: 'ci', requirement: 'optional', fallback: null,
    format: 'JSON object', summary: "Each job's result, as the workflow's needs context has it. The gate passes only when each ended as owed." },
  { name: 'NV_GATE_EVENT', group: 'ci', requirement: 'optional', fallback: null,
    format: 'workflow event', summary: 'The event that started the run. An event the gate does not know fails it.' },
  { name: 'GITHUB_STEP_SUMMARY', group: 'ci', requirement: 'optional', fallback: null,
    format: 'file path', summary: "Set by the runner: the file the gate's verdict is appended to. Without it the verdict is only printed." },

  /* ---------------- Local tooling ---------------- */
  { name: 'PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH', group: 'tooling', requirement: 'optional', fallback: "'' (Playwright default)",
    format: 'path to a Chromium binary',
    summary: 'Uses a preinstalled Chromium instead of downloading one.' }
]);

module.exports = { GROUPS, ENTRIES };
