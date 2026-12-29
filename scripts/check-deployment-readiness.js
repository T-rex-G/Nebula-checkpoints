#!/usr/bin/env node
'use strict';

const path = require('path');
const { loadMigrations } = require('../apps/api/src/platform/persistence/migrations.ts');
const { STAGING_TOKEN_HEADER } = require('../apps/api/src/platform/config/staging-access.ts');
const { identityMismatches, isCandidateIdentity } = require('../apps/api/src/platform/release/deployment-identity.ts');

// This read-only gate is run from the frozen candidate against a deployment
// of it. Process liveness alone deliberately stays green during maintenance.
// The candidate is named whole (deployment-identity.ts): its release
// fingerprint, the served-assets digest its build gives and, for a deployment
// that runs the compiled server, that server's digest.
//
// `open` is a deployment that serves accounts: it is the candidate, its
// database answers and holds the candidate's last migration, and it asks who
// has no session to sign in. `maintenance` is the check made behind the
// switch, before it is lifted: the deployment is the candidate, and it serves
// no account. It asks the same identity of /api/version, the one read of the
// API that maintenance leaves open, and requires health to say maintenance,
// readiness to say not-ready for that reason, and the account to be closed.
// Neither can pass on a deployment the other passes on.
//
// Where the staging access boundary keeps a deployment closed (ADR-103), it
// answers nothing but its liveness without a credential. The operator's is
// sent to that deployment alone, in the header the boundary reads, and what
// comes of it is told in fixed words: neither it nor an answer is printed.
const PURPOSES = Object.freeze(['open', 'maintenance']);

function validateBaseUrl(raw) {
  let url;
  try { url = new URL(String(raw || '').trim()); }
  catch { throw new TypeError('NV_ALPHA_BASE_URL must be an absolute URL'); }
  if (url.username || url.password) throw new TypeError('NV_ALPHA_BASE_URL must not contain credentials');
  if (url.hash || url.search || !['', '/'].includes(url.pathname)) {
    throw new TypeError('NV_ALPHA_BASE_URL must be an origin without a path, query, or fragment');
  }
  const loopback = ['127.0.0.1', 'localhost'].includes(url.hostname.toLowerCase());
  if (url.protocol !== 'https:' && !(loopback && url.protocol === 'http:')) {
    throw new TypeError('NV_ALPHA_BASE_URL must use HTTPS except for localhost or 127.0.0.1');
  }
  return url;
}

async function checkDeployment({ baseUrl, expected, purpose = 'open', stagingCredential = '', timeoutMs = 10000 }) {
  const base = validateBaseUrl(baseUrl);
  if (!isCandidateIdentity(expected)) throw new Error('An exact candidate fingerprint and served-assets digest are required');
  if (!PURPOSES.includes(purpose)) throw new Error('Invalid deployment purpose');
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 30000) throw new Error('Invalid request deadline');
  const migration = loadMigrations(path.join(__dirname, '../db/migrations')).at(-1).id;
  const checks = [];
  const headers = stagingCredential ? { [STAGING_TOKEN_HEADER]: stagingCredential } : {};
  async function request(route, predicate, status = 200) {
    let ok = false;
    let reason = 'request failed';
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetch(new URL(route, base), { redirect: 'error', signal: controller.signal, headers });
      const reader = response.body?.getReader();
      if (!reader) throw new Error('empty response');
      const chunks = [];
      let size = 0;
      try {
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          size += value.byteLength;
          if (size > 65536) throw new Error('response too large');
          chunks.push(Buffer.from(value));
        }
      } finally { await reader.cancel().catch(() => {}); }
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      ok = response.status === status && predicate(body) === true;
      const held = [401, 403].includes(response.status) && /^STAGING_ACCESS_/.test(body.code);
      reason = ok ? 'matched' : !held ? 'deployment does not match the required state'
        : stagingCredential ? 'the staging access boundary refuses this credential' : 'the staging access boundary is closed, and no credential was given';
    } catch { /* Report no remote response text, secrets, or supplied URL. */ }
    finally { clearTimeout(timer); }
    checks.push({ route, ok, reason });
  }
  const closed = purpose === 'maintenance';
  await request('/healthz', body => body.ok === true && body.maintenance === closed);
  await (closed
    ? request('/readyz', body => body.ok === false && body.maintenance === true, 503)
    : request('/readyz', body => body.ok === true && body.database === 'connected' && body.migration === migration));
  await request('/api/version', body => identityMismatches(body, expected).length === 0);
  await (closed
    ? request('/api/account', body => body.error === 'SERVICE_IN_MAINTENANCE', 503)
    : request('/api/account', body => body.code === 'ACCOUNT_SIGNED_OUT', 401));
  return { ok: checks.every(check => check.ok), purpose, expected, migration, migrationChecked: !closed,
    releaseQualification: 'requires separate live and manual evidence', checks };
}

async function main(env = process.env) {
  const result = await checkDeployment({ baseUrl: env.NV_ALPHA_BASE_URL,
    expected: {
      releaseTreeSha256: env.NV_EXPECTED_RELEASE_TREE_SHA256,
      servedAssetsSha256: env.NV_EXPECTED_SERVED_ASSETS_SHA256,
      serverBuildSha256: env.NV_EXPECTED_SERVER_BUILD_SHA256 || null
    },
    purpose: env.NV_DEPLOYMENT_CHECK_PURPOSE || 'open',
    stagingCredential: String(env.NV_DEPLOYMENT_CHECK_STAGING_CREDENTIAL || '').trim() });
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  if (!result.ok) process.exitCode = 1;
}
if (require.main === module) main().catch(() => {
  process.stderr.write('Deployment readiness configuration is invalid; check the origin, the fingerprint, the served-assets digest and the purpose.\n');
  process.exitCode = 1;
});
module.exports = { checkDeployment };
