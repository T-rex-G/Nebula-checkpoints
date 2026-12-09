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
 */

const crypto = require('node:crypto');
const { clerkKeyset } = require('../apps/api/src/modules/identity-access/domain/clerk-session-token.ts');
const { loadAccountIdentityConfig } = require('../apps/api/src/platform/config/config.ts');

const FETCH_TIMEOUT_MS = 10_000;
const MAX_BYTES = 64 * 1024;
const MAX_OVERLAP_MS = 30 * 24 * 60 * 60 * 1000;
const ISO_8601 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,3})?)?(?:Z|[+-]\d{2}:\d{2})$/;
const EXIT = Object.freeze({ ok: 0, unhealthy: 1, unknown: 2, usage: 64 });

/* RFC 7638 section 3: SHA-256 over the required members in lexicographic order, from the key itself so its spelling cannot matter. */
function keyThumbprint(key) {
  const { e, kty, n } = key.export({ format: 'jwk' });
  return crypto.createHash('sha256').update(JSON.stringify({ e, kty, n })).digest('base64url');
}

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
  if (command !== 'print' && command !== 'check') throw new TypeError('Command must be print or check');
  let overlapUntil = null;
  for (let index = 0; index < rest.length; index += 1) {
    if (command === 'check' && rest[index] === '--overlap-until' && overlapUntil === null && index + 1 < rest.length) {
      overlapUntil = rest[index += 1];
      if (!ISO_8601.test(overlapUntil) || !Number.isFinite(Date.parse(overlapUntil))) throw new TypeError('--overlap-until takes an ISO 8601 time with its offset');
    } else throw new TypeError(`Unknown argument ${rest[index]}`);
  }
  return { command, overlapUntil };
}

async function main(argv = process.argv.slice(2), env = process.env, dependencies = {}) {
  const { command, overlapUntil } = parseArgs(argv);
  const fetchImpl = dependencies.fetch || fetch;
  const now = (dependencies.now || Date.now)();
  if (overlapUntil !== null && Date.parse(overlapUntil) - now > MAX_OVERLAP_MS) throw new RangeError('An overlap is at most 30 days long');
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
  const configuredBy = new Map(configured.map(key => [key.kid, key.thumbprint]));
  const servedBy = new Map(servedKeys.map(key => [key.kid, key.thumbprint]));
  const missing = servedKeys.filter(key => !configuredBy.has(key.kid)).map(key => key.kid);
  const mismatched = servedKeys.filter(key => configuredBy.has(key.kid) && configuredBy.get(key.kid) !== key.thumbprint).map(key => key.kid);
  const retired = configured.filter(key => !servedBy.has(key.kid)).map(key => key.kid);
  const overlapOpen = overlapUntil !== null && now < Date.parse(overlapUntil);
  const status = mismatched.length ? 'mismatch'
    : missing.length ? 'missing'
    : retired.length && overlapUntil === null ? 'retired'
    : retired.length && !overlapOpen ? 'overlap-expired'
    : retired.length ? 'overlap'
    : 'current';
  const ok = status === 'current' || status === 'overlap';
  return {
    ok, status, exit: ok ? EXIT.ok : EXIT.unhealthy, issuer,
    served: servedKeys, configured, missing, mismatched, retired,
    ...(overlapUntil !== null ? { overlapUntil: new Date(Date.parse(overlapUntil)).toISOString() } : {}),
  };
}

if (require.main === module) {
  main().then(result => {
    if (result.value) process.stdout.write(`${result.value}\n`);
    else process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    process.exitCode = result.exit;
  }).catch(error => {
    process.stderr.write(`${String(error && error.message || error)}\n`);
    process.exitCode = error && Number.isInteger(error.exit) ? error.exit : EXIT.usage;
  });
}

module.exports = { main, thumbprint, parseArgs, EXIT };
