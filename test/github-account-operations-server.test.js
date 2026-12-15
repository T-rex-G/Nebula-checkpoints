'use strict';
const { serverEntry } = require('./helpers/server-entry');
const { freePort } = require('./helpers/free-port');
const { withLifetime } = require('./fixtures/local-session');

const assert = require('assert');
const { WITHDRAWN_CAPABILITIES } = require('../apps/api/src/composition/withdrawn-capabilities.ts');
const { signedIn } = require('./helpers/signed-in-account');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { spawn } = require('child_process');
const { hashJson } = require('../apps/api/src/platform/values/stable-hash.ts');
const { KEY_PURPOSES, deriveKey, deriveSecret } = require('../apps/api/src/platform/crypto/key-derivation.ts');
const { createCsrfToken, createStepUpGrant, normalizeStepUpRequest, scopeHash } = require('../apps/api/src/platform/authorization/security-foundation.ts');

const root = path.resolve(__dirname, '..');
const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-account-operations-'));
const log = path.join(temp, 'provider.jsonl');
const secret = 'account-operations-fixture-secret-0123456789abcdef';
const key = deriveKey(secret, KEY_PURPOSES.SESSION_CONTENT);
const csrfKey = deriveSecret(secret, KEY_PURPOSES.CSRF_TOKEN);
const stepUpKey = deriveSecret(secret, KEY_PURPOSES.STEP_UP_GRANT);
const port = freePort();
const account = signedIn({ provider: 'github', authMethod: 'token', login: 'alice', providerAccountId: 7, token: 'fixture-admin' });
let logs = '';
const child = spawn(process.execPath, ['-r', path.join(__dirname, 'fixtures/github-account-operations-fetch.js'), serverEntry()], {
  cwd: root, env: { ...process.env, NODE_ENV: 'test', PORT: String(port), SESSION_SECRET: secret,
    DATABASE_URL: '', GITHUB_CLIENT_ID: 'fixture-client', GITHUB_CLIENT_SECRET: 'fixture-client-secret',
    NV_ALPHA_ACCESS_MODE: 'off', NV_GOVERNANCE_RUNTIME_FAILURE_MODE: 'warn', NV_ACCOUNT_OPERATIONS_LOG: log },
  stdio: ['ignore', 'pipe', 'pipe']
});
child.stdout.on('data', chunk => { logs += chunk; });
child.stderr.on('data', chunk => { logs += chunk; });

function session(selected = account, repository = null, safety = {}) {
  const sessionNonce = crypto.randomBytes(24).toString('hex');
  const { identityKey } = selected;
  const security = { sessionNonce, stepUp: null };
  let grant;
  if (repository) {
    const [owner, repo] = repository.split('/');
    const operation = normalizeStepUpRequest('repository.delete', { owner, repo }, { provider: 'github', identityKey });
    const jti = crypto.randomUUID();
    security.stepUp = { jti, action: operation.action, scopeHash: scopeHash(operation.scope), expiresAt: Date.now() + 300000, assurance: 'credential' };
    grant = createStepUpGrant(stepUpKey, { sessionBinding: sessionNonce, identityKey, action: operation.action, scope: operation.scope, assurance: 'credential' }, { jti, ttlMs: 300000 });
  }
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(JSON.stringify(withLifetime({ accounts: [selected], active: 0, security, safety })), 'utf8'), cipher.final()]);
  return {
    cookie: `nv_session=${Buffer.concat([iv, cipher.getAuthTag(), encrypted]).toString('base64url')}`,
    'x-nv': '1', 'content-type': 'application/json',
    'x-nv-csrf': createCsrfToken(csrfKey, { sessionBinding: sessionNonce, identityKey }),
    ...(grant ? { 'x-nv-step-up': grant } : {})
  };
}
const events = () => fs.existsSync(log) ? fs.readFileSync(log, 'utf8').trim().split('\n').filter(Boolean).map(JSON.parse) : [];
const mutations = () => events().filter(event => ['POST', 'DELETE'].includes(event.method));
const request = (route, options) => fetch(`http://127.0.0.1:${port}${route}`, options);
async function check(route, options, expected) {
  const response = await request(route, options);
  const body = await response.json();
  assert.strictEqual(response.status, expected, JSON.stringify(body));
  return { response, body };
}
async function main() {
  try {
    /*
     * Two failures, two messages, both carrying what the server said -- the
     * convention the other server tests already follow.
     *
     * Collapsed into one throw of `logs` alone, a child that dies before it
     * prints anything reports a bare Error with no text at all: the exact
     * shape this failed as, twice in CI, with nothing to diagnose from.
     */
    const deadline = Date.now() + 10000;
    while (Date.now() < deadline) {
      if (child.exitCode !== null) {
        throw new Error(`Server exited early with code ${child.exitCode}\n${logs || '(no output)'}`);
      }
      try { if ((await request('/healthz')).ok) break; } catch {}
      await new Promise(resolve => setTimeout(resolve, 50));
    }
    if (child.exitCode !== null) {
      throw new Error(`Server exited early with code ${child.exitCode}\n${logs || '(no output)'}`);
    }
    if (!(await request('/healthz').then(response => response.ok, () => false))) {
      throw new Error(`Server did not become ready on port ${port}\n${logs || '(no output)'}`);
    }
    await check('/api/account/capabilities', {}, 401);
    const ordinaryOAuth = await request('/api/oauth/login', { redirect: 'manual' });
    assert.strictEqual(new URL(ordinaryOAuth.headers.get('location')).searchParams.get('scope'), 'repo');
    const deletionOAuth = await request('/api/oauth/login?permission=repository-delete', { redirect: 'manual' });
    assert.strictEqual(new URL(deletionOAuth.headers.get('location')).searchParams.get('scope'), 'repo delete_repo');
    const projected = await check('/api/account/capabilities', { headers: session() }, 200);
    assert.match(projected.response.headers.get('cache-control'), /no-store/);
    /* Proven by the live-provider harness, then retired (NX-2 closure): served withdrawn, to an account as to anyone. */
    for (const feature of ['repository.create', 'repository.delete', 'notifications']) {
      assert.deepStrictEqual([projected.body.features[feature].status, projected.body.features[feature].evidenceState, projected.body.features[feature].reason],
        ['Unavailable', 'Unavailable', WITHDRAWN_CAPABILITIES[feature]]);
    }
    assert(!JSON.stringify(projected.body).includes(account.token));
    const fine = await check('/api/account/capabilities', { headers: session({ ...account, token: 'github_pat_fixture' }) }, 200);
    assert.strictEqual(fine.body.features.notifications.status, 'Unavailable');
    assert.strictEqual(fine.body.features['repository.create'].status, 'Unavailable');
    /*
     * Retired in every profile (NX-2 closure): the inbox, creating and deleting
     * a repository are gone before any guard, credential or provider is read,
     * whatever the request carries. Their handlers keep their own tests
     * (test/workbench-repository-routes.test.js registers them directly).
     */
    const beforeRetired = events();
    const csrfMissing = session(); delete csrfMissing['x-nv-csrf'];
    for (const [route, options] of [
      ['/api/notifications', { headers: session({ ...account, token: 'github_pat_fixture' }) }],
      ['/api/notifications', { headers: session() }],
      ['/api/repos', { method: 'POST', headers: session(), body: JSON.stringify({ name: '../other' }) }],
      ['/api/repos', { method: 'POST', headers: csrfMissing, body: JSON.stringify({ name: 'demo' }) }],
      ['/api/repos', { method: 'POST', headers: session(), body: JSON.stringify({ name: 'demo' }) }],
      ['/api/repo/alice/demo', { method: 'DELETE', headers: session(account, 'alice/demo'), body: JSON.stringify({ confirmation: 'alice/demo' }) }],
      ['/api/repo/alice/demo', { method: 'DELETE', headers: session({ ...account, token: 'fixture-read-only' }, 'alice/demo'), body: '{}' }]
    ]) {
      const retired = await check(route, options, 410);
      assert.strictEqual(retired.body.code, 'ROUTE_RETIRED', `${options.method || 'GET'} ${route} is retired`);
    }
    assert.deepStrictEqual(events(), beforeRetired, 'a retired route never reaches GitHub, and mutates nothing');
    const search = await check('/api/search?q=hello', { headers: session() }, 200);
    assert.deepStrictEqual(search.body, [{ repo: 'team/project', path: 'README.md' }]);
    assert.strictEqual(new URLSearchParams(events().find(event => event.path === '/search/code').query).get('q'), 'hello');
    console.log('GitHub account operations server integration tests passed');
  } finally {
    child.kill('SIGTERM');
    await new Promise(resolve => { if (child.exitCode !== null) resolve(); else child.once('exit', resolve); });
    fs.rmSync(temp, { recursive: true, force: true });
  }
}
main().catch(error => { console.error(error); process.exitCode = 1; });
