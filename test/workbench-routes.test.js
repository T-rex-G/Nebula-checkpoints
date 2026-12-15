'use strict';
const { serverEntry } = require('./helpers/server-entry');
const { freePort } = require('./helpers/free-port');
const { withLifetime } = require('./fixtures/local-session');

/*
 * The workbench routes the capability probes earned claims for, run through
 * the server against the transcribed GitHub model.
 *
 *   - Renaming, moving a folder, merging and re-running a workflow are
 *     retired in every profile (NX-2 closure): through the server each is
 *     gone before any guard, and the repository is unchanged. The refusals
 *     they added on top of the provider are held where their routes are
 *     registered (test/workbench-repository-routes.test.js,
 *     test/workbench-collaboration-routes.test.js).
 *   - a pull request's detail still carries the head it shows;
 *   - a code search cannot widen its own scope with a qualifier;
 *   - a workflow run id is a number, not a path segment.
 */

const assert = require('assert');
const { signedIn } = require('./helpers/signed-in-account');
const crypto = require('crypto');
const path = require('path');
const { spawn } = require('child_process');
const { hashJson } = require('../apps/api/src/platform/values/stable-hash.ts');
const { KEY_PURPOSES, deriveKey, deriveSecret } = require('../apps/api/src/platform/crypto/key-derivation.ts');
const { createCsrfToken, createStepUpGrant, normalizeStepUpRequest, scopeHash } = require('../apps/api/src/platform/authorization/security-foundation.ts');

const root = path.resolve(__dirname, '..');
const port = freePort();
const secret = 'workbench-route-test-secret-0123456789abcdef-0123456789abcdef';
const key = deriveKey(secret, KEY_PURPOSES.SESSION_CONTENT);
const csrfSecret = deriveSecret(secret, KEY_PURPOSES.CSRF_TOKEN);
const stepUpSecret = deriveSecret(secret, KEY_PURPOSES.STEP_UP_GRANT);
const sessionNonce = 'c'.repeat(48);
const TOKEN = 'github-model-mutation-credential';
const account = signedIn({ provider: 'github', authMethod: 'token', login: 'fixture-user', token: TOKEN });
const identity = account.identityKey;
const csrf = createCsrfToken(csrfSecret, { sessionBinding: sessionNonce, identityKey: identity });

function seal(value) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(JSON.stringify(withLifetime(value)), 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), encrypted]).toString('base64url');
}
function cookie(stepUp = null) {
  return `nv_session=${seal({ accounts: [account], active: 0, security: { sessionNonce, stepUp } })}`;
}
function mutation(method, body, extra = {}, stepUp = null) {
  return {
    method,
    headers: { cookie: cookie(stepUp), 'content-type': 'application/json', 'x-nv': '1', 'x-nv-csrf': csrf, ...extra },
    body: JSON.stringify(body || {})
  };
}

const child = spawn(process.execPath, ['-r', path.join(__dirname, 'fixtures', 'github-model-fetch.js'), serverEntry()], {
  cwd: root,
  env: {
    ...process.env,
    PORT: String(port),
    NODE_ENV: 'test',
    SESSION_SECRET: secret,
    DATABASE_URL: '',
    NV_GITHUB_MODEL_TOKEN: TOKEN,
    NV_GOVERNANCE_RUNTIME_FAILURE_MODE: 'warn'
  },
  stdio: ['ignore', 'pipe', 'pipe']
});
let logs = '';
child.stdout.on('data', chunk => { logs += chunk; });
child.stderr.on('data', chunk => { logs += chunk; });

const request = (pathname, options = {}) => fetch(`http://127.0.0.1:${port}${pathname}`, options);
const read = pathname => request(pathname, { headers: { cookie: cookie() } });
async function body(response) {
  const text = await response.text();
  try { return JSON.parse(text); } catch { return { text }; }
}
async function files() {
  const response = await read('/api/repo/Acme/Demo/files?ref=main');
  assert.strictEqual(response.status, 200, logs);
  return (await response.json()).files.sort();
}

async function waitForServer() {
  const deadline = Date.now() + 15000;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) throw new Error(`server exited early\n${logs}`);
    try { if ((await request('/healthz')).ok) return; } catch {}
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  throw new Error(`server did not become ready\n${logs}`);
}

function mergeStepUp(pullNumber) {
  const operation = normalizeStepUpRequest('pull.merge', { owner: 'Acme', repo: 'Demo', pullNumber, method: 'merge' },
    { provider: 'github', identityKey: identity });
  const jti = crypto.randomUUID();
  const record = { jti, action: operation.action, scopeHash: scopeHash(operation.scope), expiresAt: Date.now() + 300000, assurance: 'credential' };
  const grant = createStepUpGrant(stepUpSecret, {
    sessionBinding: sessionNonce, identityKey: identity, action: operation.action, scope: operation.scope, assurance: 'credential'
  }, { jti, ttlMs: 300000 });
  return { record, grant };
}

(async () => {
  try {
    await waitForServer();
    const before = await files();
    assert.deepStrictEqual(before, ['a.txt', 'b.txt', 'docs/one.md', 'docs/sub/two.md', 'guides/one.md']);

    /* ---- Retired writes --------------------------------------------------- */
    const pulls = await body(await read('/api/repo/Acme/Demo/pulls?state=open'));
    const pull = pulls.find(item => item.title === 'Route test pull');
    assert(pull, JSON.stringify(pulls));
    const detail = await body(await read(`/api/repo/Acme/Demo/pulls/${pull.number}`));
    assert.match(String(detail.headSha), /^[0-9a-f]{40}$/, 'the pull request detail must carry the head it shows');
    const stepUp = mergeStepUp(pull.number);
    for (const [route, send] of [
      ['rename', () => request('/api/repo/Acme/Demo/rename', mutation('POST', { from: 'a.txt', to: 'archive/a.txt', branch: 'main' }))],
      ['folder move', () => request('/api/repo/Acme/Demo/move-dir', mutation('POST', { from: 'docs', to: 'manuals', branch: 'main' }))],
      ['merge', () => request(`/api/repo/Acme/Demo/pulls/${pull.number}/merge`,
        mutation('PUT', { method: 'merge', expectedHeadSha: detail.headSha }, { 'x-nv-step-up': stepUp.grant }, stepUp.record))],
      ['workflow re-run', () => request('/api/repo/Acme/Demo/actions/1/rerun', mutation('POST', {}))]
    ]) {
      const response = await send();
      const answer = await body(response);
      assert.deepStrictEqual([response.status, answer.code], [410, 'ROUTE_RETIRED'], `a ${route} is retired: ${JSON.stringify(answer)}`);
    }
    assert.deepStrictEqual(await files(), before, 'and the repository is unchanged');

    /* ---- Search scope ---------------------------------------------------- */
    let response;
    let answer;
    for (const widened of ['secret repo:someone/else', 'x user:someone', 'a OR b', 'x org:acme']) {
      response = await read(`/api/repo/Acme/Demo/search?q=${encodeURIComponent(widened)}`);
      answer = await body(response);
      assert.strictEqual(response.status, 400, `${widened}: ${JSON.stringify(answer)}`);
      assert.strictEqual(answer.code, 'SEARCH_QUERY_INVALID');
    }
    response = await read(`/api/repo/Acme/Demo/search?q=${encodeURIComponent('nvx-alpha17-search-fixture')}`);
    answer = await body(response);
    assert.strictEqual(response.status, 200, JSON.stringify(answer));
    assert(Array.isArray(answer));

    /* ---- Workflow run ids ------------------------------------------------ */
    response = await read('/api/repo/Acme/Demo/actions/abc/jobs');
    assert.strictEqual(response.status, 400);

    console.log('workbench route tests passed');
  } catch (error) {
    console.error(error && error.stack || error);
    if (logs) console.error(logs.slice(-4000));
    process.exitCode = 1;
  } finally {
    child.kill();
  }
})();
