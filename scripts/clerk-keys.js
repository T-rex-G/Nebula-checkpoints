'use strict';

/*
 * The identity provider's signing keys, for the operator (ADR-102).
 *
 * The server verifies session tokens only against the keys NV_CLERK_JWKS
 * configures and never fetches any. When the provider rotates its key, the
 * configuration has to follow. This reads what the instance serves -- its
 * public key set, at its Frontend API URL -- from the operator's side.
 *
 *   node scripts/clerk-keys.js print
 *     Fetches the key set NV_CLERK_ISSUER serves, checks it as the server
 *     would, and writes the value for NV_CLERK_JWKS on one line. Public data:
 *     it holds no secret.
 *
 *   node scripts/clerk-keys.js check
 *     Compares NV_CLERK_JWKS with what the instance serves. Exits 1 when a key
 *     the instance signs with is not configured -- every sign-in would then be
 *     refused as an unknown key. A configured key the instance no longer
 *     serves is reported, to be removed once the rotation has settled.
 */

const { clerkKeyset } = require('../apps/api/src/modules/identity-access/domain/clerk-session-token.ts');
const { loadAccountIdentityConfig } = require('../apps/api/src/platform/config/config.ts');

const FETCH_TIMEOUT_MS = 10_000;
const MAX_BYTES = 64 * 1024;

function issuerOf(env) {
  const config = loadAccountIdentityConfig({ ...env, NV_IDENTITY_PROVIDER: 'clerk', NV_CLERK_JWKS: env.NV_CLERK_JWKS || '{}', NV_CLERK_AUTHORIZED_PARTIES: env.NV_CLERK_AUTHORIZED_PARTIES || 'https://operator.invalid' },
    { databaseUrl: 'postgresql://operator.invalid/check', alphaMode: 'off' });
  return config.issuer;
}

async function served(issuer, fetchImpl) {
  const response = await fetchImpl(`${issuer}/.well-known/jwks.json`, { redirect: 'error', signal: AbortSignal.timeout(FETCH_TIMEOUT_MS), headers: { accept: 'application/json' } });
  if (!response.ok) throw new Error(`The instance answered ${response.status} for its key set`);
  const text = await response.text();
  if (Buffer.byteLength(text, 'utf8') > MAX_BYTES) throw new Error('The instance\'s key set is larger than any key set should be');
  const keys = clerkKeyset(text);
  return { text: JSON.stringify(JSON.parse(text)), kids: [...keys.keys()] };
}

async function main(argv = process.argv.slice(2), env = process.env, dependencies = {}) {
  const command = argv[0];
  const fetchImpl = dependencies.fetch || fetch;
  if (command !== 'print' && command !== 'check') throw new TypeError('Command must be print or check');
  const issuer = issuerOf(env);
  const now = await served(issuer, fetchImpl);
  if (command === 'print') return { ok: true, issuer, kids: now.kids, value: now.text };
  const configured = [...clerkKeyset(String(env.NV_CLERK_JWKS || '')).keys()];
  const missing = now.kids.filter(kid => !configured.includes(kid));
  const retired = configured.filter(kid => !now.kids.includes(kid));
  return { ok: missing.length === 0, issuer, served: now.kids, configured, missing, retired };
}

if (require.main === module) {
  main().then(result => {
    if (result.value) process.stdout.write(`${result.value}\n`);
    else process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    if (!result.ok) process.exitCode = 1;
  }).catch(error => {
    process.stderr.write(`${String(error && error.message || error)}\n`);
    process.exitCode = 1;
  });
}

module.exports = { main };
