'use strict';
const { serverEntry } = require('./helpers/server-entry');
const { freePort } = require('./helpers/free-port');
const { withLifetime } = require('./fixtures/local-session');

const assert = require('assert');
const { signedIn } = require('./helpers/signed-in-account');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

const root = path.resolve(__dirname, '..');
const fixture = path.join(__dirname, 'fixtures', 'capability-provider-fetch.js');
const port = freePort();
const secret = 'capability-server-test-secret-0123456789abcdef-0123456789abcdef';
const fixtureLog = path.join(os.tmpdir(), `nv-capability-provider-${process.pid}-${port}.log`);
/*
 * The server boots while the modules below load and the source and
 * route-policy checks run. It starts on an empty provider log and is stopped
 * however this program ends.
 */
fs.writeFileSync(fixtureLog, '');
const child = spawn(process.execPath, ['-r', fixture, serverEntry()], {
  cwd: root,
  env: {
    ...process.env,
    PORT: String(port),
    NODE_ENV: 'test',
    SESSION_SECRET: secret,
    DATABASE_URL: '',
    NV_GOVERNANCE_RUNTIME_FAILURE_MODE: 'warn',
    NV_CAPABILITY_FIXTURE_LOG: fixtureLog
  },
  stdio: ['ignore', 'pipe', 'pipe']
});
let logs = '';
child.stdout.on('data', chunk => { logs += chunk.toString(); });
child.stderr.on('data', chunk => { logs += chunk.toString(); });
process.once('exit', () => {
  if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
  try { fs.unlinkSync(fixtureLog); } catch {}
});

const { hashJson } = require('../apps/api/src/platform/values/stable-hash.ts');
const { KEY_PURPOSES, deriveKey, deriveSecret } = require('../apps/api/src/platform/crypto/key-derivation.ts');
const { WITHDRAWN_CAPABILITIES } = require('../apps/api/src/composition/withdrawn-capabilities.ts');
/* The release document as alpha.17 qualified it: what the live-provider harness proved stays recorded there. */
const RELEASE_GITHUB = require('../config/public-alpha-capabilities.json').providers.github['hosted-alpha'];
const { createCsrfToken } = require('../apps/api/src/platform/authorization/security-foundation.ts');

const { locations } = require('./oracles/route-policy');

/* The server derives a purpose-specific key per construction; mirror those
   derivations rather than the single raw secret they replaced. */
const key = deriveKey(secret, KEY_PURPOSES.SESSION_CONTENT);
const csrfSecret = deriveSecret(secret, KEY_PURPOSES.CSRF_TOKEN);
const focus = process.argv[2] || 'all';
const sessionNonce = 'a'.repeat(48);
/* That a GitHub archive redirect releases the authenticated answer before codeload is asked is test/github-rest.test.js's. */
const account = {
  provider: 'gitea',
  authMethod: 'token',
  login: 'fixture-user',
  token: 'fixture-provider-token',
  baseUrl: 'https://gitea.example',
  /* The key it was written under, as an account of a retired provider still carries it. */
  identityKey: hashJson({ provider: 'gitea', baseUrl: 'https://gitea.example', login: 'fixture-user' })
};

/* A route's guard chain, read from the route policy wherever the route is registered. */
const policyRoutes = locations(root).filter(entry => entry.kind === 'route');
function routeRegistration(method, routePath) {
  const entry = policyRoutes.find(candidate => candidate.method === method.toUpperCase() && candidate.path === routePath);
  assert(entry, `missing route registration: ${method.toUpperCase()} ${routePath}`);
  return entry.guards.join(', ');
}

for (const [method, routePath, feature] of [
  ['get', '/api/rate', 'rate.read'],
  ['get', '/api/repo/:owner/:repo/tree', 'tree.read'],
  ['get', '/api/repo/:owner/:repo/files', 'tree.read'],
  ['post', '/api/repo/:owner/:repo/rename', 'file.rename'],
  ['post', '/api/repo/:owner/:repo/batch', 'file.batch'],
  ['get', '/api/repo/:owner/:repo/pulls', 'pulls.read'],
  ['get', '/api/repo/:owner/:repo/pulls/:num', 'pulls.read'],
  ['post', '/api/repo/:owner/:repo/pulls', 'pulls.write'],
  ['put', '/api/repo/:owner/:repo/pulls/:num/merge', 'pulls.write'],
  ['post', '/api/repo/:owner/:repo/pulls/:num/reviews', 'pulls.write'],
  ['get', '/api/repo/:owner/:repo/issues', 'issues.read'],
  ['get', '/api/repo/:owner/:repo/issues/:num', 'issues.read'],
  ['post', '/api/repo/:owner/:repo/issues', 'issues.write'],
  ['post', '/api/repo/:owner/:repo/issues/:num/comments', 'issues.write'],
  ['patch', '/api/repo/:owner/:repo/issues/:num', 'issues.write'],
  ['get', '/api/repo/:owner/:repo/star', 'stars.read'],
  ['put', '/api/repo/:owner/:repo/star', 'stars.write'],
  ['delete', '/api/repo/:owner/:repo/star', 'stars.write'],
  ['get', '/api/repo/:owner/:repo/actions/:runId/jobs', 'workflows.read'],
  ['post', '/api/repo/:owner/:repo/actions/:runId/rerun', 'workflows.rerun'],
  ['get', '/api/repo/:owner/:repo/actions', 'workflows.read'],
  ['get', '/api/repo/:owner/:repo/releases', 'releases.read'],
  ['post', '/api/repo/:owner/:repo/releases', 'releases.write'],
  ['post', '/api/repo/:owner/:repo/move-dir', 'folder.move'],
  ['get', '/api/repo/:owner/:repo/audit-deps', 'dependency-audit']
]) {
  assert(
    routeRegistration(method, routePath).includes(`capabilityAccess('${feature}')`),
    `${method.toUpperCase()} ${routePath} must name ${feature}, with no experimental opt-in`
  );
}

for (const [method, routePath] of [
  ['get', '/api/repo/:owner/:repo/compare'],
  ['get', '/api/repo/:owner/:repo/snapshot'],
  ['get', '/api/repo/:owner/:repo/refs-snapshot'],
  ['post', '/api/repo/:owner/:repo/snapshot-compare'],
  ['post', '/api/repo/:owner/:repo/restore-preview'],
  ['get', '/api/repo/:owner/:repo/signed-snapshots']
]) {
  assert(
    routeRegistration(method, routePath).includes("capabilityAccess('recovery')"),
    `${method.toUpperCase()} ${routePath} must name recovery, with no experimental opt-in`
  );
}
for (const [method, routePath] of [
  ['post', '/api/repo/:owner/:repo/revert'],
  ['post', '/api/repo/:owner/:repo/restore'],
  ['post', '/api/repo/:owner/:repo/restore-paths'],
  ['post', '/api/repo/:owner/:repo/reset'],
  ['post', '/api/repo/:owner/:repo/signed-snapshot'],
  ['post', '/api/repo/:owner/:repo/emergency-manifest'],
  ['post', '/api/repo/:owner/:repo/restore-refs']
]) {
  assert(
    !routeRegistration(method, routePath).includes('allowExperimental: true'),
    `${method.toUpperCase()} ${routePath} must remain blocked for experimental recovery providers`
  );
}

/* The governance routes with their guard chains, as the route policy reads them from the composition root and Kepler's registrations. */
function governanceRegistrations(methods) {
  return policyRoutes.filter(entry => methods.includes(entry.method) && entry.path.startsWith('/api/repo/:owner/:repo/governance/'));
}

const governanceReadRoutes = governanceRegistrations(['GET']);
assert(governanceReadRoutes.length >= 15, 'governance read-route inventory unexpectedly shrank');
const governanceAccessNamed = /^capabilityAccess\(\s*'governance'\s*\)$/;
const experimentalGovernanceAccess = /allowExperimental/;
assert(
  governanceReadRoutes.every(entry => entry.guards.some(guard => governanceAccessNamed.test(guard))
    && !entry.guards.some(guard => experimentalGovernanceAccess.test(guard))),
  'every governance GET route names governance, with no experimental opt-in'
);
const governanceMutationRoutes = governanceRegistrations(['POST', 'PUT', 'PATCH', 'DELETE']);
assert(governanceMutationRoutes.length >= 15, 'governance mutation-route inventory unexpectedly shrank');
assert(
  governanceMutationRoutes.every(entry => !entry.guards.some(guard => experimentalGovernanceAccess.test(guard))),
  'governance mutations must remain blocked for providers with view-only experimental coverage'
);
const activeIdentityKey = account.identityKey;
const csrf = createCsrfToken(csrfSecret, {
  sessionBinding: sessionNonce,
  identityKey: activeIdentityKey
});

function seal(value) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(JSON.stringify(withLifetime(value)), 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), encrypted]).toString('base64url');
}

function sessionCookie(stepUp, selectedAccount = account) {
  return `nv_session=${seal({
    accounts: [selectedAccount],
    active: 0,
    security: { sessionNonce, stepUp: stepUp || null }
  })}`;
}

function fixtureRequests() {
  if (!fs.existsSync(fixtureLog)) return [];
  return fs.readFileSync(fixtureLog, 'utf8').trim().split('\n').filter(Boolean).map(line => JSON.parse(line));
}

function mutationOptions(method, cookie, body, extraHeaders = {}) {
  return {
    method,
    headers: {
      cookie,
      'content-type': 'application/json',
      'x-nv': '1',
      'x-nv-csrf': csrf,
      ...extraHeaders
    },
    body: JSON.stringify(body || {})
  };
}

async function request(pathname, options = {}) {
  return fetch(`http://127.0.0.1:${port}${pathname}`, options);
}

async function waitForServer() {
  const deadline = Date.now() + 10000;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) throw new Error(`Server exited early\n${logs}`);
    try {
      const response = await request('/healthz');
      if (response.ok) return;
    } catch {}
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  throw new Error(`Server did not become ready\n${logs}`);
}

async function expectRetiredSessionRejection(entry, cookie = sessionCookie()) {
  const before = fixtureRequests();
  const response = await request(entry.path, entry.options(cookie));
  const body = await response.json();
  /* A retired route (NX-2 closure) is gone before any session is read; every other one refuses the retired session. Neither reaches a provider. */
  const [status, code] = entry.retired ? [410, 'ROUTE_RETIRED'] : [401, 'AUTH_REQUIRED'];
  assert.strictEqual(response.status, status, `${entry.label}: ${JSON.stringify(body)}`);
  assert.strictEqual(body.code, code);
  assert.deepStrictEqual(
    fixtureRequests(),
    before,
    `${entry.label} must reject before mutation authorization or provider transport`
  );
}

(async () => {
  try {
    await waitForServer();

    if (focus === 'all' || focus === 'routes') {
      const projection = await request('/api/capabilities?provider=gitea&authority=gitea.example');
      assert.strictEqual(projection.status, 400);
      assert.strictEqual((await projection.json()).code, 'PROVIDER_UNSUPPORTED');
      const githubProjection = await request('/api/capabilities?provider=github');
      assert.strictEqual(githubProjection.status, 200);
      const github = await githubProjection.json();
      /* Retired (NX-2 closure): served withdrawn, while the release document keeps the proof it was qualified with. */
      assert.deepStrictEqual([github.features['branches.write'].status, github.features['branches.write'].evidenceState, github.features['branches.write'].reason],
        ['Unavailable', 'Unavailable', WITHDRAWN_CAPABILITIES['branches.write']]);
      assert.deepStrictEqual(RELEASE_GITHUB['branches.write'].slice(0, 2), ['Supported', 'Provider-verified']);
      /*
       * Earned by the live-provider harness, each through the probe that walks
       * its route -- and nothing the harness cannot reach is claimed with them.
       */
      for (const feature of [
        'file.rename', 'folder.move', 'stars.read', 'stars.write', 'issues.write', 'pulls.write',
        'releases.write', 'search', 'global-search', 'workflows.rerun', 'exposure.scan',
        'notifications', 'repository.create', 'repository.delete'
      ]) {
        assert.deepStrictEqual(RELEASE_GITHUB[feature].slice(0, 2), ['Supported', 'Provider-verified'], `${feature} was provider-verified for GitHub`);
        assert.match(RELEASE_GITHUB[feature][2], /live-provider harness/, `${feature} says which proof it rests on`);
        const served = Object.hasOwn(WITHDRAWN_CAPABILITIES, feature) ? ['Unavailable', 'Unavailable', WITHDRAWN_CAPABILITIES[feature]] : RELEASE_GITHUB[feature];
        assert.deepStrictEqual([github.features[feature].status, github.features[feature].evidenceState, github.features[feature].reason], served,
          `${feature} is served as the release has it, unless it is withdrawn`);
      }
      /* Live events are proven where GitHub can reach: the hosted gate, and they say so. */
      assert.deepStrictEqual([github.features['live-events'].status, github.features['live-events'].evidenceState], ['Supported', 'Provider-verified']);
      assert.match(github.features['live-events'].reason, /hosted staging deployment/);
      assert.deepStrictEqual(Object.entries(github.features).filter(([, feature]) => feature.status !== 'Supported').map(([name]) => name).sort(),
        Object.keys(WITHDRAWN_CAPABILITIES).sort(), 'nothing GitHub serves in the hosted alpha is held back but what is withdrawn');

      const routeCases = [
      {
        label: 'Gitea rate-limit read',
        feature: 'rate.read',
        path: '/api/rate',
        options: cookie => ({ headers: { cookie } })
      },
      {
        label: 'Gitea batch mutation',
        retired: true,
        feature: 'file.batch',
        path: '/api/repo/Acme/Demo/batch',
        options: cookie => mutationOptions('POST', cookie, {
          branch: 'main',
          message: 'Attempt unqualified Gitea batch mutation',
          expectedHeadSha: '1'.repeat(40),
          ops: [{ op: 'put', path: 'batch.txt', content: 'blocked' }]
        })
      },
      {
        label: 'branch create',
        retired: true,
        feature: 'branches.write',
        path: '/api/repo/Acme/Demo/branches',
        options: cookie => mutationOptions('POST', cookie, { name: 'topic', from: 'main' })
      },
      {
        label: 'branch delete',
        retired: true,
        feature: 'branches.write',
        path: '/api/repo/Acme/Demo/branches/topic',
        options: cookie => mutationOptions('DELETE', cookie)
      },
      {
        label: 'file rename',
        retired: true,
        feature: 'file.rename',
        path: '/api/repo/Acme/Demo/rename',
        options: cookie => mutationOptions('POST', cookie, { from: 'a.txt', to: 'b.txt', branch: 'main' })
      },
      {
        label: 'commit revert',
        feature: 'recovery.write',
        path: '/api/repo/Acme/Demo/revert',
        options: cookie => mutationOptions('POST', cookie, { sha: '1'.repeat(40), branch: 'main' })
      },
      {
        label: 'star read',
        retired: true,
        feature: 'stars.read',
        path: '/api/repo/Acme/Demo/star',
        options: cookie => ({ headers: { cookie } })
      },
      {
        label: 'star',
        retired: true,
        feature: 'stars.write',
        path: '/api/repo/Acme/Demo/star',
        options: cookie => mutationOptions('PUT', cookie)
      },
      {
        label: 'unstar',
        retired: true,
        feature: 'stars.write',
        path: '/api/repo/Acme/Demo/star',
        options: cookie => mutationOptions('DELETE', cookie)
      }
      ];
      for (const entry of routeCases) await expectRetiredSessionRejection(entry);

      const resetBody = {
        branch: 'main',
        sha: '2'.repeat(40),
        expectedHeadSha: '1'.repeat(40)
      };
      await expectRetiredSessionRejection({
        label: 'branch reset',
        feature: 'recovery.write',
        path: '/api/repo/Acme/Demo/reset',
        options: cookie => mutationOptions('POST', cookie, resetBody, { 'x-nv-step-up': 'retired-session-grant' })
      }, sessionCookie());
    }

    for (const [caseFocus, pathname] of [
      ['activity', '/api/repo/Acme/Demo/activity'],
      ['commits', '/api/repo/Acme/Demo/commits?ref=main'],
      ['commits', `/api/repo/Acme/Demo/commit/${'1'.repeat(40)}`]
    ]) {
      if (focus !== 'all' && focus !== caseFocus) continue;
      await expectRetiredSessionRejection({ label: `retired session ${pathname}`, path: pathname,
        options: cookie => ({ headers: { cookie } }) });
    }

    if (focus === 'all' || focus === 'lfs') {
      const before = fixtureRequests();
      const raw = await request('/api/repo/Acme/Demo/raw?path=large.bin&ref=main', {
        headers: { cookie: sessionCookie() }
      });
      const rawText = await raw.text();
      let rawBody = {};
      try { rawBody = JSON.parse(rawText); } catch {}
      assert.strictEqual(raw.status, 401, rawText);
      assert.strictEqual(rawBody.code, 'AUTH_REQUIRED');
      assert.deepStrictEqual(fixtureRequests(), before, 'retired credentials must not reach any provider, including GitHub LFS');

      const githubAccount = signedIn({
        provider: 'github',
        authMethod: 'token',
        login: 'fixture-user',
        token: 'fixture-github-token',
        baseUrl: ''
      });
      const githubRaw = await request('/api/repo/Acme/Demo/raw?path=large.bin&ref=main', {
        headers: { cookie: sessionCookie(null, githubAccount) }
      });
      assert.strictEqual(githubRaw.status, 200);
      assert.strictEqual(await githubRaw.text(), 'fixture bytes');
    }

    if (focus === 'all' || focus === 'redirects') {
      const before = fixtureRequests();
      const githubAccount = signedIn({
        provider: 'github',
        authMethod: 'token',
        login: 'fixture-user',
        token: 'fixture-github-token',
        baseUrl: ''
      });
      /*
       * The repository archive is retired in every profile (NX-2 closure): it is
       * gone before the session or any provider is read. The credential-free
       * codeload hop it used is held at the transport (test/github-rest.test.js).
       */
      const archive = await request('/api/repo/Acme/Demo/zip?ref=main', {
        headers: { cookie: sessionCookie(null, githubAccount) }
      });
      assert.strictEqual(archive.status, 410);
      assert.strictEqual((await archive.json()).code, 'ROUTE_RETIRED');
      assert.deepStrictEqual(fixtureRequests().slice(before.length), [], 'a retired archive reaches no provider');
    }

    /* That the composed server answers the registry's capabilities, as the registry projects them, and none of its own, is test/composition.test.js's. */
    console.log('capability registry server contract tests passed');
  } finally {
    child.kill('SIGTERM');
    await new Promise(resolve => {
      if (child.exitCode !== null) return resolve();
      child.once('exit', resolve);
      setTimeout(() => { child.kill('SIGKILL'); resolve(); }, 2000).unref();
    });
    try { fs.unlinkSync(fixtureLog); } catch {}
  }
})().catch(error => {
  console.error(error.stack || error);
  console.error(logs);
  process.exitCode = 1;
});
