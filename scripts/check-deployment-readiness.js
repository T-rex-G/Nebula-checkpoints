#!/usr/bin/env node
'use strict';

const path = require('path');
const { validateBaseUrl } = require('./alpha-smoke');
const { loadMigrations } = require('../apps/api/src/platform/persistence/migrations.ts');
const { identityMismatches, isCandidateIdentity } = require('../apps/api/src/platform/release/deployment-identity.ts');

// This read-only gate is run from the frozen candidate, before admitting a
// cohort. Process liveness alone deliberately stays green during maintenance.
// The candidate is named whole (deployment-identity.ts): its release
// fingerprint, the served-assets digest its build gives and, for a deployment
// that runs the compiled server, that server's digest.
//
// The purpose `maintenance` is the check made behind the switch, before it is
// lifted: the deployment is the candidate, and it serves no account. It asks
// the same identity of /api/version, the one read of the API that maintenance
// leaves open, and requires health to say maintenance, readiness to say
// not-ready for that reason, and the routes a cohort would use to be closed.
// It cannot pass on a deployment that is open, and the other purposes cannot
// pass on one that is closed.
const PURPOSES = Object.freeze(['cohort', 'operator-verification', 'maintenance']);
const closedForMaintenance = body => body.error === 'SERVICE_IN_MAINTENANCE';
async function checkDeployment({ baseUrl, expected, purpose = 'cohort', timeoutMs = 10000 }) {
  const base = validateBaseUrl(baseUrl);
  if (!isCandidateIdentity(expected)) throw new Error('An exact candidate fingerprint and served-assets digest are required');
  if (!PURPOSES.includes(purpose)) throw new Error('Invalid deployment purpose');
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 30000) throw new Error('Invalid request deadline');
  const migration = loadMigrations(path.join(__dirname, '../db/migrations')).at(-1).id;
  const checks = [];
  async function request(route, predicate, status = 200) {
    let ok = false;
    let reason = 'request failed';
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetch(new URL(route, base), { redirect: 'error', signal: controller.signal });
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
      ok = response.status === status && predicate(JSON.parse(Buffer.concat(chunks).toString('utf8'))) === true;
      reason = ok ? 'matched' : 'deployment does not match the required state';
    } catch { /* Report no remote response text, secrets, or supplied URL. */ }
    finally { clearTimeout(timer); }
    checks.push({ route, ok, reason });
  }
  if (purpose === 'maintenance') {
    await request('/healthz', body => body.ok === true && body.maintenance === true);
    await request('/readyz', body => body.ok === false && body.maintenance === true, 503);
    await request('/api/version', body => identityMismatches(body, expected).length === 0);
    await request('/api/alpha/status', closedForMaintenance, 503);
    await request('/api/config', closedForMaintenance, 503);
    return { ok: checks.every(check => check.ok), purpose, expected, migration, migrationChecked: false,
      cohortAdmissionChecked: false, releaseQualification: 'requires separate live and manual evidence', checks };
  }
  await request('/healthz', body => body.ok === true && body.maintenance === false);
  await request('/readyz', body => body.ok === true && body.database === 'connected' && body.migration === migration);
  await request('/api/version', body => identityMismatches(body, expected).length === 0);
  await request('/api/alpha/status', body => purpose === 'cohort' ? body.mode === 'invite' : ['off', 'invite'].includes(body.mode));
  /* A deployment serving capabilities ahead of their proof is a qualification target, never a cohort's. */
  await request('/api/config', body => purpose !== 'cohort' || !(body.qualification && Array.isArray(body.qualification.capabilities) && body.qualification.capabilities.length));
  return { ok: checks.every(check => check.ok), purpose, expected, migration, migrationChecked: true,
    cohortAdmissionChecked: purpose === 'cohort', releaseQualification: 'requires separate live and manual evidence', checks };
}

async function main(env = process.env) {
  const result = await checkDeployment({ baseUrl: env.NV_ALPHA_BASE_URL,
    expected: {
      releaseTreeSha256: env.NV_EXPECTED_RELEASE_TREE_SHA256,
      servedAssetsSha256: env.NV_EXPECTED_SERVED_ASSETS_SHA256,
      serverBuildSha256: env.NV_EXPECTED_SERVER_BUILD_SHA256 || null
    },
    purpose: env.NV_DEPLOYMENT_CHECK_PURPOSE || 'cohort' });
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  if (!result.ok) process.exitCode = 1;
}
if (require.main === module) main().catch(() => {
  process.stderr.write('Deployment readiness configuration is invalid; check the origin, the fingerprint, the served-assets digest and the purpose.\n');
  process.exitCode = 1;
});
module.exports = { checkDeployment };
