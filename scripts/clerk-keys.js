'use strict';

/*
 * The identity provider's signing keys, for the operator (ADR-102).
 *
 * The server verifies session tokens only against the keys NV_CLERK_JWKS
 * configures and never fetches any. When the provider rotates its key, the
 * configuration has to follow. This reads what the instance serves -- its
 * public key set, at its Frontend API URL -- from the operator's side.
 *
 * Keys are compared by their RFC 7638 thumbprints, never by kid alone: the
 * same kid with other key material is a different key.
 *
 *   node scripts/clerk-keys.js print
 *     Fetches the key set NV_CLERK_ISSUER serves, checks it as the server
 *     would, and writes the value for NV_CLERK_JWKS on one line. Public data:
 *     it holds no secret.
 *
 *   node scripts/clerk-keys.js check [--overlap-until <ISO 8601 time>]
 *     Compares NV_CLERK_JWKS with what the instance serves and prints a
 *     report naming keys by kid and thumbprint. Status, worst first:
 *       invalid / unreachable  the served set could not be read      exit 2
 *       mismatch   a configured kid holds other key material         exit 1
 *       missing    the instance signs with a key not configured      exit 1
 *       retired    a configured key is no longer served              exit 1
 *       overlap-expired  as retired, after the approved overlap ended exit 1
 *       overlap    retired keys inside an owner-approved overlap      exit 0
 *       current    configured and served are the same keys           exit 0
 *     An overlap is approved per rotation, ends at the time given, and is at
 *     most 30 days long. Emergency retirement does not wait for it: removing
 *     a key from NV_CLERK_JWKS and redeploying refuses every token it signed.
 *
 *   node scripts/clerk-keys.js monitor [--overlap-until <time>] [--public]
 *     The daily monitor. Compares the trust set the deployment at
 *     NV_KEY_MONITOR_TARGET actually runs with (its GET /api/account/keys:
 *     kids and thumbprints, no key material) with what NV_CLERK_ISSUER
 *     serves, with the statuses above, and two more of its own:
 *       unconfigured            the target or the issuer is not given   exit 2
 *       deployment-unreachable  the deployment did not answer with a set exit 2
 *       issuer-mismatch         the deployment trusts keys for another   exit 1
 *                               instance than the one the monitor names
 *       deployment-refused      the deployment's staging access boundary exit 2
 *                               refused the monitor's credential: it is
 *                               missing, expired, revoked or of a scope
 *                               that does not reach the trust set
 *       suspended               a planned suspension is declared and the exit 0
 *                               deployment does not answer; the provider's
 *                               set is still read and must be valid
 *       suspension-contradicted the deployment answers with a trust set  exit 1
 *                               while a suspension is declared
 *     Behind the staging access boundary (ADR-103) the deployment is asked
 *     with NV_KEY_MONITOR_STAGING_CREDENTIAL in the x-nv-staging-token
 *     header: a monitor-scoped credential, which reaches the trust set and
 *     nothing else. It is sent to the target only, never to the provider,
 *     never along a redirect, and never printed.
 *     NV_KEY_MONITOR_SUSPENDED_UNTIL (an ISO 8601 time, at most 35 days
 *     ahead) declares a planned suspension of the deployment. Until it ends
 *     a deployment that does not answer is reported as suspended, not as a
 *     failure; once it ends, a deployment that does not answer fails again.
 *     A key rotated meanwhile is caught by the first run after it ends, and
 *     until a redeploy follows, the deployment refuses the new key's tokens.
 *     It reports and never changes anything: a key is trusted only by a
 *     redeploy the operator makes. With --public it prints one line naming
 *     the status and counts only -- no kid, thumbprint, issuer or address --
 *     as a public workflow log may carry.
 */

const crypto = require('node:crypto');
const { clerkKeyset, clerkKeyThumbprint } = require('../apps/api/src/modules/identity-access/domain/clerk-session-token.ts');
const { loadAccountIdentityConfig } = require('../apps/api/src/platform/config/config.ts');

const FETCH_TIMEOUT_MS = 10_000;
/* A deployment on a host that sleeps when idle takes most of a minute to wake. */
const DEPLOYMENT_TIMEOUT_MS = 90_000;
const DEPLOYMENT_RETRY_MS = 15_000;
const KID = /^[A-Za-z0-9_.-]{1,128}$/;
const THUMBPRINT = /^[A-Za-z0-9_-]{43}$/;
const MAX_BYTES = 64 * 1024;
const MAX_OVERLAP_MS = 30 * 24 * 60 * 60 * 1000;
const MAX_SUSPENSION_MS = 35 * 24 * 60 * 60 * 1000;
const STAGING_TOKEN_HEADER = 'x-nv-staging-token';
const ISO_8601 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,3})?)?(?:Z|[+-]\d{2}:\d{2})$/;
const EXIT = Object.freeze({ ok: 0, unhealthy: 1, unknown: 2, usage: 64 });

/* RFC 7638 section 3: the server's own thumbprint, so the monitor and the deployment cannot disagree on how a key is named. */
const keyThumbprint = clerkKeyThumbprint;

function thumbprint(jwk) {
  if (!jwk || jwk.kty !== 'RSA') throw new TypeError('Only RSA keys have a thumbprint here');
  return keyThumbprint(crypto.createPublicKey({ key: { kty: 'RSA', n: String(jwk.n), e: String(jwk.e) }, format: 'jwk' }));
}

const described = keys => [...keys].map(([kid, key]) => ({ kid, thumbprint: keyThumbprint(key) }));

function issuerOf(env) {
  const config = loadAccountIdentityConfig({ ...env, NV_IDENTITY_PROVIDER: 'clerk', NV_CLERK_JWKS: env.NV_CLERK_JWKS || '{}', NV_CLERK_AUTHORIZED_PARTIES: env.NV_CLERK_AUTHORIZED_PARTIES || 'https://operator.invalid' },
    { databaseUrl: 'postgresql://operator.invalid/check', alphaMode: 'off' });
  return config.issuer;
}

/* What the instance serves, or why it is unknown: unreachable when it did not answer with a set, invalid when what it answered is not one. */
async function served(issuer, fetchImpl) {
  let text;
  try {
    const response = await fetchImpl(`${issuer}/.well-known/jwks.json`, { redirect: 'error', signal: AbortSignal.timeout(FETCH_TIMEOUT_MS), headers: { accept: 'application/json' } });
    if (!response.ok) return { status: 'unreachable', reason: `The instance answered ${response.status} for its key set` };
    text = await response.text();
  } catch (error) {
    return { status: 'unreachable', reason: String(error && error.message || error) };
  }
  if (Buffer.byteLength(text, 'utf8') > MAX_BYTES) return { status: 'invalid', reason: 'The instance\'s key set is larger than any key set should be' };
  try {
    const keys = clerkKeyset(text);
    return { status: 'served', keys, text: JSON.stringify(JSON.parse(text)) };
  } catch (error) {
    return { status: 'invalid', reason: String(error && error.message || error) };
  }
}

function parseArgs(argv) {
  const [command, ...rest] = argv;
  if (command !== 'print' && command !== 'check' && command !== 'monitor') throw new TypeError('Command must be print, check or monitor');
  let overlapUntil = null;
  let publicOutput = false;
  for (let index = 0; index < rest.length; index += 1) {
    if (command === 'monitor' && rest[index] === '--public' && !publicOutput) {
      publicOutput = true;
    } else if (command !== 'print' && rest[index] === '--overlap-until' && overlapUntil === null && index + 1 < rest.length) {
      overlapUntil = rest[index += 1];
      if (!ISO_8601.test(overlapUntil) || !Number.isFinite(Date.parse(overlapUntil))) throw new TypeError('--overlap-until takes an ISO 8601 time with its offset');
    } else throw new TypeError(`Unknown argument ${rest[index]}`);
  }
  return { command, overlapUntil, publicOutput };
}

/* The deployment's own HTTPS origin, or a local one for a rehearsal; nothing with a path, credentials or a query. */
function targetOf(value) {
  let url = null;
  try { url = new URL(String(value || '')); } catch { url = null; }
  if (!url || url.origin !== String(value) || url.username || url.password) return null;
  if (url.protocol === 'https:' || (url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname))) return url.origin;
  return null;
}

/* The trust set the deployment runs with, as it says it: kids and thumbprints, checked for shape; or why it is unknown. */
async function deployed(target, fetchImpl, wait, credential) {
  let last = 'no answer';
  const headers = { accept: 'application/json', 'x-nv': '1', ...(credential ? { [STAGING_TOKEN_HEADER]: credential } : {}) };
  for (let attempt = 0; attempt < 2; attempt += 1) {
    if (attempt) await wait(DEPLOYMENT_RETRY_MS);
    try {
      const response = await fetchImpl(`${target}/api/account/keys`, { redirect: 'error', signal: AbortSignal.timeout(DEPLOYMENT_TIMEOUT_MS), headers });
      if (response.status === 404) return { status: 'deployment-unreachable', reason: 'The deployment does not sign accounts in with Clerk (no key route)' };
      if (response.status === 401 || response.status === 403) {
        return { status: 'deployment-refused', reason: credential
          ? 'The deployment refused the monitor\'s staging access credential: it is expired, revoked or not monitor-scoped; issue a new one'
          : 'The deployment is behind a staging access boundary and the monitor has no credential (NV_KEY_MONITOR_STAGING_CREDENTIAL)' };
      }
      if (!response.ok) { last = `The deployment answered ${response.status}`; continue; }
      const text = await response.text();
      if (Buffer.byteLength(text, 'utf8') > MAX_BYTES) return { status: 'deployment-unreachable', reason: 'The deployment\'s answer is larger than any trust set' };
      const answer = JSON.parse(text);
      const keys = answer && answer.keys;
      if (!answer || typeof answer.issuer !== 'string' || answer.issuer.length > 255 || !Array.isArray(keys) || keys.length === 0 || keys.length > 8
        || !keys.every(key => key && KID.test(String(key.kid)) && THUMBPRINT.test(String(key.thumbprint)))
        || new Set(keys.map(key => key.kid)).size !== keys.length) {
        return { status: 'deployment-unreachable', reason: 'The deployment\'s answer is not a trust set' };
      }
      return { status: 'served', issuer: answer.issuer, keys: keys.map(key => ({ kid: String(key.kid), thumbprint: String(key.thumbprint) })) };
    } catch (error) {
      last = String(error && error.message || error);
    }
  }
  return { status: 'deployment-unreachable', reason: last };
}

/* Trusted against served, key for key by thumbprint, worst first. */
function compare(trusted, servedKeys, overlapUntil, now) {
  const trustedBy = new Map(trusted.map(key => [key.kid, key.thumbprint]));
  const servedBy = new Map(servedKeys.map(key => [key.kid, key.thumbprint]));
  const missing = servedKeys.filter(key => !trustedBy.has(key.kid)).map(key => key.kid);
  const mismatched = servedKeys.filter(key => trustedBy.has(key.kid) && trustedBy.get(key.kid) !== key.thumbprint).map(key => key.kid);
  const retired = trusted.filter(key => !servedBy.has(key.kid)).map(key => key.kid);
  const overlapOpen = overlapUntil !== null && now < Date.parse(overlapUntil);
  const status = mismatched.length ? 'mismatch'
    : missing.length ? 'missing'
    : retired.length && overlapUntil === null ? 'retired'
    : retired.length && !overlapOpen ? 'overlap-expired'
    : retired.length ? 'overlap'
    : 'current';
  return { status, ok: status === 'current' || status === 'overlap', missing, mismatched, retired };
}

/* One line a public log may carry: the status and counts, nothing that names a key, an instance or a host. */
function publicLine(result) {
  const counts = ['deployed', 'served', 'missing', 'mismatched', 'retired']
    .filter(name => Array.isArray(result[name]))
    .map(name => `${name} ${result[name].length}`);
  return `identity keys: ${result.status}${counts.length ? ` (${counts.join(', ')})` : ''}`;
}

async function main(argv = process.argv.slice(2), env = process.env, dependencies = {}) {
  const { command, overlapUntil, publicOutput } = parseArgs(argv);
  const fetchImpl = dependencies.fetch || fetch;
  const now = (dependencies.now || Date.now)();
  if (overlapUntil !== null && Date.parse(overlapUntil) - now > MAX_OVERLAP_MS) throw new RangeError('An overlap is at most 30 days long');
  if (command === 'monitor') return monitor(env, { fetchImpl, now, overlapUntil, publicOutput, wait: dependencies.wait || (ms => new Promise(resolve => setTimeout(resolve, ms))) });
  const issuer = issuerOf(env);
  const configuredKeys = command === 'check' ? clerkKeyset(String(env.NV_CLERK_JWKS || '')) : null;
  const instance = await served(issuer, fetchImpl);
  if (command === 'print') {
    if (instance.status !== 'served') throw Object.assign(new Error(instance.reason), { exit: EXIT.unknown });
    const keys = described(instance.keys);
    return { ok: true, exit: EXIT.ok, issuer, kids: keys.map(key => key.kid), thumbprints: Object.fromEntries(keys.map(key => [key.kid, key.thumbprint])), value: instance.text };
  }
  const configured = described(configuredKeys);
  if (instance.status !== 'served') return { ok: false, status: instance.status, exit: EXIT.unknown, issuer, reason: instance.reason, configured };
  const servedKeys = described(instance.keys);
  const { status, ok, missing, mismatched, retired } = compare(configured, servedKeys, overlapUntil, now);
  return {
    ok, status, exit: ok ? EXIT.ok : EXIT.unhealthy, issuer,
    served: servedKeys, configured, missing, mismatched, retired,
    ...(overlapUntil !== null ? { overlapUntil: new Date(Date.parse(overlapUntil)).toISOString() } : {}),
  };
}

/* The deployed trust set against the provider's, read from both sides; reports only. */
async function monitor(env, { fetchImpl, now, overlapUntil, publicOutput, wait }) {
  const finish = result => (publicOutput ? { ...result, line: publicLine(result) } : result);
  const target = targetOf(env.NV_KEY_MONITOR_TARGET);
  let issuer = null;
  try { issuer = issuerOf(env); } catch { issuer = null; }
  if (!target || !issuer) {
    return finish({ ok: false, status: 'unconfigured', exit: EXIT.unknown, reason: !target ? 'NV_KEY_MONITOR_TARGET names no deployment origin' : 'NV_CLERK_ISSUER names no instance' });
  }
  const declared = String(env.NV_KEY_MONITOR_SUSPENDED_UNTIL || '').trim();
  if (declared && (!ISO_8601.test(declared) || !Number.isFinite(Date.parse(declared)) || Date.parse(declared) - now > MAX_SUSPENSION_MS)) {
    return finish({ ok: false, status: 'unconfigured', exit: EXIT.unknown, reason: 'NV_KEY_MONITOR_SUSPENDED_UNTIL is not an ISO 8601 time at most 35 days ahead' });
  }
  const suspendedUntil = declared && now < Date.parse(declared) ? new Date(Date.parse(declared)).toISOString() : null;
  const credential = String(env.NV_KEY_MONITOR_STAGING_CREDENTIAL || '').trim();
  const [trust, instance] = await Promise.all([deployed(target, fetchImpl, wait, credential), served(issuer, fetchImpl)]);
  if (suspendedUntil && trust.status !== 'served') {
    /* Planned: the deployment is not expected to answer. The provider still is, and its set must be one. */
    if (instance.status !== 'served') return finish({ ok: false, status: instance.status, exit: EXIT.unknown, target, issuer, suspendedUntil, reason: instance.reason });
    return finish({ ok: true, status: 'suspended', exit: EXIT.ok, target, issuer, suspendedUntil, served: described(instance.keys), deploymentAnswer: trust.status });
  }
  if (trust.status !== 'served') return finish({ ok: false, status: trust.status, exit: EXIT.unknown, target, issuer, reason: trust.reason });
  /* Keys trusted for another instance cannot be compared with this one's: the deployment, or the monitor, names the wrong instance. */
  if (trust.issuer !== issuer) {
    return finish({ ok: false, status: 'issuer-mismatch', exit: EXIT.unhealthy, target, issuer, deployedIssuer: trust.issuer, reason: 'The deployment trusts keys for another instance than the one the monitor names' });
  }
  if (instance.status !== 'served') return finish({ ok: false, status: instance.status, exit: EXIT.unknown, target, issuer, reason: instance.reason, deployed: trust.keys });
  const servedKeys = described(instance.keys);
  const compared = compare(trust.keys, servedKeys, overlapUntil, now);
  const { missing, mismatched, retired } = compared;
  /* Answering while declared suspended: the declaration is stale or the deployment is running when it should not be. */
  const status = suspendedUntil && compared.ok ? 'suspension-contradicted' : compared.status;
  const ok = compared.ok && !suspendedUntil;
  return finish({
    ok, status, exit: ok ? EXIT.ok : EXIT.unhealthy, target, issuer, ...(suspendedUntil ? { suspendedUntil } : {}),
    deployed: trust.keys, served: servedKeys, missing, mismatched, retired,
    ...(overlapUntil !== null ? { overlapUntil: new Date(Date.parse(overlapUntil)).toISOString() } : {}),
  });
}

if (require.main === module) {
  main().then(result => {
    if (result.value) process.stdout.write(`${result.value}\n`);
    else if (result.line) {
      /* A public log: the one line, and for a failure an annotation that says where the runbook is, not what was found. */
      process.stdout.write(`${result.line}\n`);
      if (!result.ok) process.stdout.write(`::error title=Identity key monitor::${result.status}; run 'node scripts/clerk-keys.js monitor' as the operator and see docs/operations/DEPLOY_RENDER_NEON.md, identity key monitor\n`);
      /* A planned suspension passes, and says so on every run: it is never silence. */
      if (result.status === 'suspended') process.stdout.write('::warning title=Identity key monitor::the deployment is suspended as planned; its trust set is compared again once the declared suspension ends\n');
    } else process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    process.exitCode = result.exit;
  }).catch(error => {
    process.stderr.write(`${String(error && error.message || error)}\n`);
    process.exitCode = error && Number.isInteger(error.exit) ? error.exit : EXIT.usage;
  });
}

module.exports = { main, thumbprint, parseArgs, publicLine, EXIT };
