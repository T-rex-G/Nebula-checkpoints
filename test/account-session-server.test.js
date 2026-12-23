'use strict';

/*
 * An account's sign-in, session and workspace through the real server (G1a),
 * as the runtime role, with two synthetic accounts and an identity provider
 * whose keys are generated here. Nothing reaches a real provider.
 *
 *   - Without NV_IDENTITY_PROVIDER the routes do not exist.
 *   - A token is verified against the configured keys, for the deployment's
 *     own origin, and exchanged once for an HTTP-only, same-site Strict
 *     session cookie.
 *   - Each account has its own workspace; the other's reads as not found.
 *   - A session whose provider session was not shown alive within the window
 *     asks for a fresh token, and one confirms it in place. Suspension ends
 *     it and refuses the next sign-in; signing out ends it.
 *   - An account session is not a GitHub session, and the API pipeline's
 *     same-origin rule stands in front of the routes.
 *   - Where accounts sign in, GitHub sign-in is closed on the server: no
 *     GitHub session is begun, by a token, GitHub's OAuth app or the GitHub
 *     App, and GitHub is not asked; a GitHub session begun where GitHub
 *     sign-in is the deployment's own opens nothing.
 *   - A value a confirmation replaced opens nothing, and its answer does not
 *     make the browser forget the value that replaced it.
 */
const assert = require('node:assert/strict');
const { NOT_CONNECTED } = require('../apps/api/src/composition/withdrawn-capabilities.ts');
const crypto = require('node:crypto');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { Client, Pool } = require('pg');
const { serverEntry } = require('./helpers/server-entry');
const { freePort } = require('./helpers/free-port');
const { runMigrations } = require('../apps/api/src/platform/persistence/migrations.ts');
const { createIdentityDirectory } = require('../apps/api/src/modules/identity-access/index.ts');
const { loadRelease, loadSettings } = require('../apps/api/src/composition/configuration.ts');
const { composeCore } = require('../apps/api/src/composition/core.ts');
const grantsTool = require('../scripts/db-role-grants.js');

const root = path.join(__dirname, '..');
const ADMIN = process.env.NV_TEST_DATABASE_URL;
assert(ADMIN, 'NV_TEST_DATABASE_URL must name a disposable local PostgreSQL test service');
const tag = crypto.randomBytes(5).toString('hex');
const DATABASE = `nv_account_srv_${tag}`;
const OWNER = `nv_as_owner_${tag}`;
const RUNTIME = `nv_as_runtime_${tag}`;
const ISSUER = 'https://fixture-account.clerk.accounts.dev';
const PUBLISHABLE = `pk_test_${Buffer.from('fixture-account.clerk.accounts.dev$').toString('base64')}`;
const secretOf = () => crypto.randomBytes(18).toString('hex');
const urlAs = (role, password) => { const url = new URL(ADMIN); url.pathname = `/${DATABASE}`; url.username = role; url.password = password; url.searchParams.set('sslmode', 'disable'); return url.toString(); };
const decided = { actor: 'fixture-operator', reason: 'decided in the account session server regression' };
const signing = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const KEYS = JSON.stringify({ keys: [{ ...signing.publicKey.export({ format: 'jwk' }), kid: 'ins_fixture', alg: 'RS256', use: 'sig' }] });
const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');
/* A session cookie as the server sets it: the logical session's lineage, then the value's own secret. */
const SESSION_COOKIE = /^nv_account=[0-9a-f]{64}\.[A-Za-z0-9_-]{43}; HttpOnly; SameSite=Strict; Path=\/; Max-Age=(\d+)$/;
/* The GitHub session's secret, shared by the two deployments below as they share the database. */
const SHARED_SECRET = crypto.randomBytes(40).toString('hex');
let children = [];
let logs = '';

async function onAdmin(work) { const admin = new Client({ connectionString: ADMIN }); await admin.connect(); try { return await work(admin); } finally { await admin.end(); } }

async function startServer(port, env, preload = []) {
  const child = spawn(process.execPath, [...preload.flatMap(file => ['-r', file]), serverEntry()], {
    cwd: root,
    env: {
      ...process.env, NODE_ENV: 'test', PORT: String(port), SESSION_SECRET: crypto.randomBytes(40).toString('hex'), NV_DB_INSECURE: '1',
      NV_ALPHA_ACCESS_MODE: 'off', NV_DATABASE_MIGRATION_MODE: 'verify', NV_DEPLOYMENT_PROFILE: 'local', NV_GOVERNANCE_RUNTIME_FAILURE_MODE: 'warn', ...env
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  children.push(child);
  child.stdout.on('data', chunk => { logs += chunk; });
  child.stderr.on('data', chunk => { logs += chunk; });
  const ask = async (route, { cookie, method = 'GET', body, headers: extra = {} } = {}) => {
    const headers = { 'x-nv': '1', 'content-type': 'application/json', ...extra };
    if (cookie) headers.cookie = cookie;
    const response = await fetch(`http://127.0.0.1:${port}${route}`, { method, headers, body: body ? JSON.stringify(body) : undefined, redirect: 'manual', signal: AbortSignal.timeout(15000) });
    const text = await response.text();
    let parsed = null;
    try { parsed = JSON.parse(text); } catch { parsed = text; }
    const setCookie = response.headers.get('set-cookie') || '';
    return { status: response.status, body: parsed, setCookie, cookie: setCookie.split(';')[0], headers: response.headers };
  };
  const deadline = Date.now() + 20000;
  for (;;) {
    if (child.exitCode !== null) throw new Error(`Server exited: ${logs}`);
    try { if ((await ask('/readyz')).status === 200) break; } catch { /* not listening yet */ }
    if (Date.now() >= deadline) throw new Error(`The server was not ready\n${logs}`);
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  return ask;
}

async function main() {
  const [ownerPassword, runtimePassword] = [secretOf(), secretOf()];
  let owner;
  await onAdmin(async admin => {
    await admin.query(`CREATE ROLE ${OWNER} LOGIN PASSWORD '${ownerPassword}' NOSUPERUSER CREATEROLE`);
    await admin.query(`CREATE DATABASE ${DATABASE} OWNER ${OWNER}`);
  });
  try {
    owner = new Pool({ connectionString: urlAs(OWNER, ownerPassword), max: 3 });
    owner.on('error', () => {});
    const migrator = await owner.connect();
    await runMigrations(migrator, { directory: path.join(root, 'db/migrations'), logger: null });
    migrator.release();
    await owner.query(`CREATE ROLE ${RUNTIME} LOGIN PASSWORD '${runtimePassword}'`);
    for (const statement of (await grantsTool.main(['statements', RUNTIME, OWNER, DATABASE])).statements) await owner.query(statement);
    const operator = createIdentityDirectory({ pool: () => owner });

    /* 1. Without a provider named, none of the routes exists, and GitHub sign-in is the deployment's own. */
    const plain = await startServer(await freePort(), { DATABASE_URL: urlAs(RUNTIME, runtimePassword), SESSION_SECRET: SHARED_SECRET }, ['./test/fixtures/identity-isolation-fetch.js']);
    for (const [method, route] of [['POST', '/api/account/session'], ['GET', '/api/account'], ['DELETE', '/api/account/session'], ['GET', '/api/workspaces/current'], ['GET', '/api/account/keys']]) {
      assert.equal((await plain(route, { method, body: method === 'POST' ? { token: 'x' } : undefined })).status, 404, `${method} ${route} does not exist without a provider`);
    }
    /* Nor does its page: /account is the application's own route there, under the application's policy, and the built file is not served by its name. */
    const plainPage = await plain('/account');
    assert.equal(plainPage.status, 200);
    assert.doesNotMatch(String(plainPage.body), /nv-clerk-publishable-key/, 'without a provider, /account is the application, not the account page');
    assert.doesNotMatch(plainPage.headers.get('content-security-policy'), /clerk/);
    assert.equal((await plain('/account.html')).status, 404);
    assert.doesNotMatch(String((await plain('/sw.js')).body), /registration\.unregister\(\)/, 'without a provider, /sw.js is the application\'s own worker');
    const github = await plain('/api/login', { method: 'POST', body: { provider: 'github', token: 'fixture-third' } });
    assert.equal(github.status, 200, JSON.stringify(github.body));
    assert.match(github.cookie, /^nv_session=/);
    const G = github.cookie;
    assert.equal((await plain('/api/me', { cookie: G })).body.login, 'isolation-third', 'a GitHub session, begun where GitHub sign-in is the deployment\'s own');
    children[0].kill('SIGTERM');
    /* What that profile leaves to be sent: a webhook, and a delivery that is due. Section 9 finds it untouched. */
    await owner.query(`INSERT INTO nv_governance_webhooks(webhook_id, scope_key, provider, authority, owner, repo, name, endpoint_url, event_types, secret_salt, created_by_identity_key, created_by_login)
      VALUES (gen_random_uuid(), 'github:github.com:acme/demo', 'github', 'github.com', 'acme', 'demo', 'left behind', 'https://hooks.fixture.invalid/in', '["policy.created"]', repeat('a', 64), repeat('b', 64), 'isolation-third')`);
    await owner.query(`INSERT INTO nv_governance_event_outbox(source_kind, source_seq, source_id, scope_key, event_type, occurred_at)
      VALUES ('lifecycle', 1, gen_random_uuid(), 'github:github.com:acme/demo', 'policy.created', now())`);

    /* 2. With Clerk named, as the runtime role. */
    const port = await freePort();
    const ORIGIN = `http://127.0.0.1:${port}`;
    const ask = await startServer(port, {
      DATABASE_URL: urlAs(RUNTIME, runtimePassword), NV_IDENTITY_PROVIDER: 'clerk', NV_CLERK_ISSUER: ISSUER,
      NV_CLERK_AUTHORIZED_PARTIES: ORIGIN, NV_CLERK_JWKS: KEYS, NV_CLERK_PUBLISHABLE_KEY: PUBLISHABLE,
      SESSION_SECRET: SHARED_SECRET, GITHUB_CLIENT_ID: 'fixture-oauth-client', GITHUB_CLIENT_SECRET: 'fixture-oauth-secret', NV_FIXTURE_RECORD_PROVIDER: '1'
    }, ['./test/fixtures/identity-isolation-fetch.js']);

    /* How the server's connection reached the database is said once it is ready, with no address, role or secret: here plain, as the test service is. */
    const transports = logs.split('\n').filter(line => line.includes('"event":"database-transport"')).map(line => JSON.parse(line));
    assert(transports.length >= 1, 'the server says how it reached the database');
    for (const said of transports) {
      assert.deepEqual([said.tls, said.protocol, said.cipher, said.verified, said.hostnameChecked], [false, null, null, false, false]);
      assert(['SCRAM-SHA-256', 'md5', 'cleartext', 'none'].includes(said.authentication), said.authentication);
      for (const secret of [runtimePassword, ownerPassword, RUNTIME, DATABASE]) assert(!JSON.stringify(said).includes(secret), 'nothing of the connection string is said');
    }

    /*
     * The trust set the deployment runs with, for the operator's daily monitor: each configured key by kid and RFC 7638
     * thumbprint, to anyone, with no key material, no-store like every account answer.
     */
    const trust = await ask('/api/account/keys');
    const fixtureKey = JSON.parse(KEYS).keys[0];
    const expected = crypto.createHash('sha256').update(JSON.stringify({ e: fixtureKey.e, kty: 'RSA', n: fixtureKey.n })).digest('base64url');
    assert.deepEqual([trust.status, trust.body], [200, { issuer: ISSUER, keys: [{ kid: 'ins_fixture', thumbprint: expected }] }], 'the keys, and the instance they are trusted for');
    assert.equal(trust.headers.get('cache-control'), 'no-store');
    assert(!JSON.stringify(trust.body).includes(fixtureKey.n), 'no key material is served');

    /* The account page: the instance's key written in, and a policy that admits the instance's Frontend API and nothing wider. */
    const page = await ask('/account');
    assert.equal(page.status, 200);
    assert.match(page.headers.get('content-type'), /^text\/html/);
    assert.equal(page.headers.get('cache-control'), 'no-cache');
    assert(String(page.body).includes(`<meta name="nv-clerk-publishable-key" content="${PUBLISHABLE}">`), 'the page carries the instance\'s publishable key');
    assert(!String(page.body).includes('__NV_CLERK_PUBLISHABLE_KEY__'));
    const policy = page.headers.get('content-security-policy');
    assert(policy.includes(`script-src 'self' ${ISSUER} https://challenges.cloudflare.com https://*.protect.clerk.com;`), policy);
    assert(policy.includes(`connect-src 'self' ${ISSUER} https://*.protect.clerk.com:*;`), policy);
    assert.match(policy, /frame-ancestors 'none'/);
    assert.match(policy, /object-src 'none'/);
    assert.doesNotMatch(policy, /unsafe-eval/, 'no evaluation');
    assert.deepEqual([...new Set(policy.match(/[^\s;]*\*[^\s;]*/g))], ['https://*.protect.clerk.com', 'https://*.protect.clerk.com:*'], 'no wildcard beyond Clerk\'s own screening domain');
    assert.doesNotMatch((await ask('/')).headers.get('content-security-policy'), /clerk/, 'the application keeps its own policy');
    for (const spelling of ['/account.html', '//account.html', '/build/../account.html', '/%61ccount.html']) {
      const raw = await ask(spelling);
      assert.notEqual(raw.status, 200, `${spelling} is not served`);
      assert.doesNotMatch(String(raw.body), /nv-clerk-publishable-key/, `${spelling} is not the page`);
    }
    /*
     * The workspace's own addresses (NX-2) are the same page, under the same
     * policy, to anyone: serving it grants nothing, and what it may show is
     * the API's. An address the page's routes could not spell -- a file name,
     * a dot, upper case, an empty segment -- is not the page.
     */
    for (const address of ['/workspace', '/workspace/', '/workspace/findings', '/workspace/management/ai-providers', '/workspace/no-such-page']) {
      const served = await ask(address);
      assert.deepEqual([served.status, served.headers.get('cache-control'), served.headers.get('content-security-policy')], [200, 'no-cache', policy], `${address} is the account page`);
      assert.equal(served.body, page.body, `${address} is the very same page`);
    }
    for (const address of ['/workspace/app.js', '/workspace/.env', '/workspace/Findings', '/WORKSPACE', '/Workspace/findings', '/ACCOUNT', '/workspace//findings', '/workspaces']) {
      const raw = await ask(address);
      assert.doesNotMatch(String(raw.body), /nv-clerk-publishable-key/, `${address} is not the page`);
    }
    /* Dot segments, sent as written -- a fetch would resolve them before sending. */
    const dotted = await new Promise((resolve, reject) => {
      const request = require('node:http').get({ host: '127.0.0.1', port, path: '/workspace/findings/../../account.html', headers: { 'x-nv': '1' } }, response => {
        let text = '';
        response.on('data', chunk => { text += chunk; });
        response.on('end', () => resolve({ status: response.statusCode, text }));
      });
      request.on('error', reject);
    });
    assert.notEqual(dotted.status, 200, 'a workspace path with dot segments is not served');
    assert.doesNotMatch(dotted.text, /nv-clerk-publishable-key/);
    /*
     * A stale client (N2.5): a browser that kept the application's service
     * worker is given one that retires it -- it unregisters, and leaves the
     * commits queued in IndexedDB where they are, unsent -- and GitHub's
     * deliveries to the hooks the application created are refused before
     * their body is read.
     */
    const worker = await ask('/sw.js');
    assert.deepEqual([worker.status, worker.headers.get('content-type')?.split(';')[0], worker.headers.get('cache-control')], [200, 'application/javascript', 'no-cache, no-store, must-revalidate']);
    assert.match(String(worker.body), /registration\.unregister\(\)/, 'the worker served here retires itself');
    assert.doesNotMatch(String(worker.body), /indexedDB|addEventListener\('fetch'/, 'answers no request and leaves the queue alone');
    const delivery = await ask('/hooks/github/hook-fixture', { method: 'POST', body: { zen: 'fixture' }, headers: { 'x-hub-signature-256': `sha256=${'0'.repeat(64)}`, 'x-github-event': 'ping' } });
    assert.deepEqual([delivery.status, delivery.headers.get('content-type')?.split(';')[0], delivery.body.code], [410, 'application/problem+json', 'ROUTE_RETIRED'], 'a delivery is refused as retired');
    const now = () => Math.floor(Date.now() / 1000);
    /* Each token its own, as the page asks the provider for a fresh one for every exchange: an RS256 signature of the same claims in the same second is the same token. */
    const token = (sub, sid, extra = {}) => {
      const head = `${encode({ alg: 'RS256', typ: 'JWT', kid: 'ins_fixture' })}.${encode({ iss: ISSUER, azp: ORIGIN, sub, sid, iat: now() - 1, nbf: now() - 10, exp: now() + 59, v: 2, jti: crypto.randomBytes(8).toString('hex'), ...extra })}`;
      return `${head}.${crypto.sign('sha256', Buffer.from(head), signing.privateKey).toString('base64url')}`;
    };

    assert.deepEqual([(await ask('/api/account')).status, (await ask('/api/account')).body.code], [401, 'ACCOUNT_SIGNED_OUT']);
    assert.deepEqual([(await ask('/api/account/session', { method: 'POST', body: {} })).body.code], ['ACCOUNT_TOKEN_REQUIRED']);
    const forged = await ask('/api/account/session', { method: 'POST', body: { token: `${token('user_fixtureAlpha', 'sess_a1').slice(0, -6)}AAAAAA` } });
    assert.deepEqual([forged.status, forged.body.code], [401, 'ACCOUNT_TOKEN_INVALID']);
    const elsewhere = await ask('/api/account/session', { method: 'POST', body: { token: token('user_fixtureAlpha', 'sess_a1', { azp: 'https://attacker.example' }) } });
    assert.deepEqual([elsewhere.status, elsewhere.body.code], [401, 'ACCOUNT_TOKEN_INVALID'], 'a token minted for another site is refused');
    assert.equal(forged.setCookie, '', 'a refused sign-in sets no cookie');

    /* A sign-in: the cookie is HTTP-only, same-site Strict, the session's own. */
    const alphaToken = token('user_fixtureAlpha', 'sess_a1');
    const alpha = await ask('/api/account/session', { method: 'POST', body: { token: alphaToken } });
    assert.equal(alpha.status, 200, JSON.stringify(alpha.body));
    assert.match(alpha.setCookie, SESSION_COOKIE);
    assert(['43199', '43200'].includes(SESSION_COOKIE.exec(alpha.setCookie)[1]), alpha.setCookie);
    assert.deepEqual([alpha.body.account, alpha.body.workspace.kind, alpha.body.workspace.role], [{ provider: 'clerk', subject: 'user_fixtureAlpha' }, 'personal', 'owner']);
    const replay = await ask('/api/account/session', { method: 'POST', body: { token: alphaToken } });
    assert.deepEqual([replay.status, replay.body.code, replay.setCookie], [409, 'ACCOUNT_TOKEN_USED', ''], 'the same token is not exchanged twice');
    /* Nor is it exchanged again under another spelling of the same signature (a 2048-bit signature has spare bits). */
    const [head, body, signature] = alphaToken.split('.');
    const twin = [...'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'].map(c => signature.slice(0, -1) + c)
      .find(candidate => candidate !== signature && Buffer.from(candidate, 'base64url').equals(Buffer.from(signature, 'base64url')));
    assert(twin, 'the fixture key leaves spare bits in its signature');
    const respelled = await ask('/api/account/session', { method: 'POST', body: { token: `${head}.${body}.${twin}` } });
    assert.deepEqual([respelled.status, respelled.body.code, respelled.setCookie], [401, 'ACCOUNT_TOKEN_INVALID', '']);
    assert(!logs.includes(alphaToken), 'no token is written to the log');
    assert.match(logs, /"event":"account.sign-in.refused","reason":"authorized-party"/, 'a refused sign-in is recorded with its reason');

    const A = alpha.cookie;
    const me = await ask('/api/account', { cookie: A });
    assert.deepEqual([me.status, me.body.account.subject, me.body.workspace.id], [200, 'user_fixtureAlpha', alpha.body.workspace.id]);
    /* Both answers name the provider session the session was verified against, so another tab can tell it is its own. */
    assert.deepEqual([alpha.body.session.providerSession, me.body.session.providerSession], ['sess_a1', 'sess_a1']);
    /* Nothing of an account is kept by the browser or anything between: every answer, a sign-in's and a refusal's included, is no-store. */
    const unsigned = await ask('/api/account');
    for (const answer of [alpha, me, unsigned, replay, await ask('/api/workspaces/current', { cookie: A }), await ask(`/api/workspaces/${alpha.body.workspace.id}`, { cookie: A })]) {
      assert.equal(answer.headers.get('cache-control'), 'no-store', `${answer.status} ${JSON.stringify(answer.body).slice(0, 80)}`);
    }
    assert.equal((await ask('/api/me', { cookie: A })).status, 401, 'an account session is not a GitHub session');

    /*
     * The two sign-ins are two surfaces, and here only the account's is open. GitHub sign-in is closed on the server: no GitHub
     * session is begun -- by a token, GitHub's OAuth app or the GitHub App, though the deployment names an OAuth client -- and
     * GitHub is not asked. A GitHub session begun where GitHub sign-in is the deployment's own, on the same database with the
     * same secret, opens nothing here. An account session opens nothing of GitHub's; each surface reads its own cookie only,
     * with both sent at once, or with one's value under the other's name; and an account sign-out leaves the GitHub cookie alone.
     */
    {
      for (const body of [{ provider: 'github', token: 'fixture-third' }, { provider: 'github', token: 'fixture-first-holder' }, {}, { provider: 'gitlab', token: 'x' }]) {
        const login = await ask('/api/login', { method: 'POST', body });
        assert.deepEqual([login.status, login.body.code, login.setCookie], [403, 'LEGACY_SIGN_IN_CLOSED', ''], `GitHub sign-in begins nothing here: ${JSON.stringify(body)}`);
        assert.deepEqual([login.body.providerChanged, login.body.nextAction], ['no', 'Sign in with your account at /account.'], 'and says so, with the way forward');
      }
      for (const route of ['/api/oauth/login', '/api/github-app/setup?installation_id=1&state=fixture', '/api/github-app/oauth/callback?code=fixture&state=fixture']) {
        const answer = await ask(route, { cookie: 'nv_oauth=fixture' });
        assert.deepEqual([answer.status, answer.setCookie], [404, ''], `${route}: GitHub's OAuth app and the GitHub App sign nobody in here`);
      }
      /* An OAuth callback whose state matches returns to the application saying sign-in is unavailable, and exchanges nothing. */
      const callback = await ask('/api/oauth/callback?code=fixture&state=fixture', { cookie: 'nv_oauth=fixture' });
      assert.deepEqual([callback.status, callback.headers.get('location')], [302, '/?oauth=sign_in_unavailable']);
      assert.match(callback.setCookie, /^nv_oauth=; /, 'and forgets the state');
      assert.doesNotMatch(callback.setCookie, /nv_session=/);
      assert.doesNotMatch(logs, /"event":"fixture.provider.request"/, 'and GitHub was not asked');
      const config = (await ask('/api/config')).body;
      assert.deepEqual([config.oauth, config.githubApp], [false, { enabled: false, webhookConfigured: false }], 'as the configuration says');
      /* The capability document anyone, or an older page, asks for: every GitHub feature withdrawn, none offered (NX-2 closure). */
      const capabilities = await ask('/api/capabilities');
      const described = Object.values(capabilities.body.features);
      assert(described.length >= 30, 'every feature is still described');
      assert(described.every(feature => feature.status === 'Unavailable' && feature.evidenceState === 'Unavailable' && feature.reason === NOT_CONNECTED),
        'and none is offered where accounts sign in');
      for (const route of ['/api/me', '/api/accounts', '/api/repos', '/api/notifications', '/api/safety', '/api/security/sessions', '/api/security/csrf',
        '/api/rate', '/api/workspace/posture', '/api/workspace/findings', '/api/github-app/status']) {
        const answer = await ask(route, { cookie: G });
        /* A retired route answers as retired to everyone (NX-2); every other GitHub route, as signed out. */
        const expected = route === '/api/notifications' ? [410, 'ROUTE_RETIRED'] : [401, 'AUTH_REQUIRED'];
        assert.deepEqual([answer.status, answer.body.code], expected, `a GitHub session begun elsewhere opens nothing here: ${route}`);
      }
      for (const [method, route] of [['POST', '/api/logout'], ['POST', '/api/accounts/switch'], ['POST', '/api/security/step-up'], ['POST', '/api/repos']]) {
        const answer = await ask(route, { method, cookie: G, body: {} });
        const expected = route === '/api/repos' ? [410, 'ROUTE_RETIRED'] : [401, 'AUTH_REQUIRED'];
        assert.deepEqual([answer.status, answer.body.code], expected, `nor changes anything: ${method} ${route}`);
      }
      assert.equal((await owner.query(`SELECT count(*)::int AS n FROM nv_sessions`)).rows[0].n, 1, 'and no GitHub session was begun here');
      for (const [method, route] of [['GET', '/api/account'], ['GET', '/api/workspaces/current'], ['GET', `/api/workspaces/${alpha.body.workspace.id}`]]) {
        const answer = await ask(route, { method, cookie: G });
        assert.deepEqual([answer.status, answer.body.code], [401, 'ACCOUNT_SIGNED_OUT'], `a GitHub session opens nothing of an account: ${route}`);
      }
      const noToken = await ask('/api/account/session', { method: 'POST', cookie: G, body: {} });
      assert.deepEqual([noToken.status, noToken.setCookie], [400, ''], 'nor signs one in without a token');
      for (const route of ['/api/me', '/api/safety', '/api/security/sessions', '/api/security/csrf']) {
        assert.equal((await ask(route, { cookie: A })).status, 401, `an account session opens nothing of GitHub's: ${route}`);
      }
      const both = `${G}; ${A}`;
      assert.equal((await ask('/api/me', { cookie: both })).status, 401, 'each surface reads its own cookie, with both sent');
      assert.equal((await ask('/api/account', { cookie: both })).body.account.subject, 'user_fixtureAlpha');
      const valueOf = cookie => cookie.slice(cookie.indexOf('=') + 1);
      assert.equal((await ask('/api/me', { cookie: `nv_session=${valueOf(A)}` })).status, 401, 'an account value under the GitHub cookie\'s name opens nothing');
      assert.equal((await ask('/api/account', { cookie: `nv_account=${valueOf(G)}` })).status, 401, 'a GitHub value under the account cookie\'s name opens nothing');
      const accountOut = await ask('/api/account/session', { method: 'DELETE', cookie: G });
      assert.equal(accountOut.status, 204);
      assert.doesNotMatch(accountOut.setCookie, /nv_session=/, 'an account sign-out does not touch the GitHub cookie');
      assert.equal((await ask('/api/account', { cookie: A })).status, 200, 'and the account session goes on');
    }

    /*
     * The rate identity (ADR-105): an account session is counted as its principal once the database found it live, one
     * allowance whichever of its values a request carries; a cookie the server did not issue makes no allowance of its own
     * and is counted as the address it came from.
     */
    {
      const keys = async () => (await owner.query(`SELECT bucket_key FROM nv_rate_limit_buckets WHERE bucket_namespace = 'api' ORDER BY bucket_key`)).rows.map(row => row.bucket_key);
      const before = await keys();
      assert(before.length > 0, 'the shared counter holds the allowances this server has drawn on');
      for (const invented of [crypto.randomBytes(32).toString('base64url'), `${crypto.randomBytes(32).toString('hex')}.${crypto.randomBytes(32).toString('base64url')}`]) {
        for (let n = 0; n < 6; n += 1) assert.equal((await ask('/api/account', { cookie: `nv_account=${invented}` })).status, 401);
      }
      assert.deepEqual(await keys(), before, 'no invented account cookie made a bucket of its own');
      assert.equal((await ask('/api/account', { cookie: A })).status, 200);
      const withPrincipal = await keys();
      assert(withPrincipal.length <= before.length + 1, 'a genuine session is counted as its principal, in one bucket');
      assert.equal((await ask('/api/account', { cookie: A })).status, 200);
      assert.deepEqual(await keys(), withPrincipal, 'and the same one on every request');
    }

    /* 3. Two accounts, two workspaces, and neither reads the other's. */
    const beta = await ask('/api/account/session', { method: 'POST', body: { token: token('user_fixtureBeta', 'sess_b1') } });
    const B = beta.cookie;
    assert.notEqual(beta.body.workspace.id, alpha.body.workspace.id);
    assert.deepEqual([(await ask(`/api/workspaces/${alpha.body.workspace.id}`, { cookie: A })).status, (await ask('/api/workspaces/current', { cookie: A })).body.workspace.id],
      [200, alpha.body.workspace.id]);
    for (const [cookie, id] of [[A, beta.body.workspace.id], [B, alpha.body.workspace.id], [A, crypto.randomUUID()], [A, 'not-a-workspace']]) {
      const foreign = await ask(`/api/workspaces/${id}`, { cookie });
      assert.deepEqual([foreign.status, foreign.body.code], [404, 'WORKSPACE_NOT_FOUND'], 'another account\'s workspace reads exactly as one that does not exist');
    }
    assert.equal((await ask(`/api/workspaces/${alpha.body.workspace.id}`)).status, 401);

    /* 4. The API pipeline's same-origin rule stands in front of the sign-in. */
    assert.equal((await ask('/api/account/session', { method: 'POST', body: { token: token('user_fixtureAlpha', 'sess_a1') }, headers: { 'sec-fetch-site': 'cross-site' } })).status, 403);
    assert.equal((await ask('/api/account/session', { method: 'POST', body: { token: token('user_fixtureAlpha', 'sess_a1') }, headers: { origin: 'https://attacker.example' } })).status, 403);
    assert.equal((await ask('/api/account/session', { method: 'DELETE', cookie: A, headers: { 'x-nv': '' } })).status, 403, 'nor is a session ended without the app header');

    /* 5. The provider session not shown alive within the window: confirmed in place with a fresh token. */
    await owner.query(`UPDATE nv_account_sessions SET verified_until = now() - interval '1 second' WHERE principal_id = (SELECT principal_id FROM nv_external_identities WHERE subject = 'user_fixtureAlpha')`);
    const lapsed = await ask('/api/account', { cookie: A });
    assert.deepEqual([lapsed.status, lapsed.body.code], [401, 'ACCOUNT_REVERIFY']);
    const confirmed = await ask('/api/account/session', { method: 'POST', cookie: A, body: { token: token('user_fixtureAlpha', 'sess_a1') } });
    assert.equal(confirmed.status, 200);
    assert.match(confirmed.setCookie, SESSION_COOKIE, 'the session is confirmed under a new value');
    assert(Number(SESSION_COOKIE.exec(confirmed.setCookie)[1]) <= 43200, 'whose cookie lasts no longer than the session');
    assert.notEqual(confirmed.cookie, A);
    /*
     * The old value opens nothing from now on. A request that carried it -- another tab's, sent before this confirmation's answer
     * reached the browser -- is asked to confirm, and its answer does not tell the browser to forget the value that replaced it.
     */
    for (const route of ['/api/account', '/api/workspaces/current']) {
      const stale = await ask(route, { cookie: A });
      assert.deepEqual([stale.status, stale.body.code, stale.setCookie], [401, 'ACCOUNT_REVERIFY', ''], `${route}: the old value opens nothing, and clears nothing`);
    }
    const A2 = confirmed.cookie;
    assert.equal((await ask('/api/account', { cookie: A2 })).status, 200);

    /* 6. Suspension ends the session and refuses the next sign-in; restoring brings the account back to its own workspace. */
    const alphaPrincipal = (await owner.query(`SELECT principal_id FROM nv_external_identities WHERE subject = 'user_fixtureAlpha'`)).rows[0].principal_id;
    await operator.setPrincipalStatus({ principalId: alphaPrincipal, status: 'suspended', ...decided });
    const ended = await ask('/api/account', { cookie: A2 });
    assert.deepEqual([ended.status, ended.body.code], [401, 'ACCOUNT_SIGNED_OUT']);
    assert.match(ended.setCookie, /^nv_account=; HttpOnly; SameSite=Strict; Path=\/; Max-Age=0$/, 'and the browser is told to forget it');
    const refusedSignIn = await ask('/api/account/session', { method: 'POST', body: { token: token('user_fixtureAlpha', 'sess_a2') } });
    assert.deepEqual([refusedSignIn.status, refusedSignIn.body.code], [403, 'ACCOUNT_SUSPENDED']);
    await operator.setPrincipalStatus({ principalId: alphaPrincipal, status: 'active', ...decided });
    const back = await ask('/api/account/session', { method: 'POST', body: { token: token('user_fixtureAlpha', 'sess_a3') } });
    assert.deepEqual([back.status, back.body.workspace.id], [200, alpha.body.workspace.id]);

    /* 7. Signing out ends the session, and again is not an error. */
    const out = await ask('/api/account/session', { method: 'DELETE', cookie: B });
    assert.deepEqual([out.status, /^nv_account=; .*Max-Age=0$/.test(out.setCookie)], [204, true]);
    assert.equal((await ask('/api/account', { cookie: B })).status, 401);
    assert.equal((await ask('/api/account/session', { method: 'DELETE', cookie: B })).status, 204);
    assert.equal((await ask('/api/account', { cookie: back.cookie })).status, 200, 'the other account is still signed in');

    /*
     * 8. Two tabs share the cookie. One confirms the session; the other signs
     * out with the value it sent before that confirmation's answer reached
     * the browser -- or a confirmation's answer arrives only after the
     * sign-out's. Either way the sign-out ends the logical session: the value
     * the confirmation set opens nothing, whenever it lands.
     */
    {
      const gamma = await ask('/api/account/session', { method: 'POST', body: { token: token('user_fixtureGamma', 'sess_g1') } });
      assert.equal(gamma.status, 200);
      const stale = gamma.cookie;
      const otherTab = await ask('/api/account/session', { method: 'POST', cookie: stale, body: { token: token('user_fixtureGamma', 'sess_g1') } });
      assert.equal(otherTab.status, 200);
      assert.equal((await ask('/api/account', { cookie: otherTab.cookie })).status, 200, 'the other tab\'s confirmation is the live value');
      const staleOut = await ask('/api/account/session', { method: 'DELETE', cookie: stale });
      assert.deepEqual([staleOut.status, /^nv_account=; .*Max-Age=0$/.test(staleOut.setCookie)], [204, true]);
      const late = await ask('/api/account', { cookie: otherTab.cookie });
      assert.deepEqual([late.status, late.body.code], [401, 'ACCOUNT_SIGNED_OUT'], 'the value the confirmation set ends with the sign-out');
      const reopened = await ask('/api/account/session', { method: 'POST', cookie: otherTab.cookie, body: { token: token('user_fixtureGamma', 'sess_g1', { iat: now() - 2 }) } });
      assert.deepEqual([reopened.status, reopened.body.code, reopened.setCookie], [401, 'ACCOUNT_SIGNED_OUT', ''], 'and a token issued before the sign-out opens nothing');
      const gammaPrincipal = (await owner.query(`SELECT principal_id FROM nv_external_identities WHERE subject = 'user_fixtureGamma'`)).rows[0].principal_id;
      assert.equal((await owner.query('SELECT count(*)::int AS n FROM nv_account_sessions WHERE principal_id = $1', [gammaPrincipal])).rows[0].n, 0, 'nothing of the session is left');
    }

    /*
     * 9. What the earlier profile left is not taken up where accounts sign in: its webhook deliveries are not claimed,
     * and its queued scans, which would read GitHub with a session it stored, have no worker to claim them.
     */
    assert.deepEqual((await owner.query('SELECT status, attempt_count FROM nv_governance_webhook_deliveries')).rows, [{ status: 'pending', attempt_count: 0 }]);
    const scans = env => {
      const given = { DATABASE_URL: urlAs(RUNTIME, runtimePassword), NV_DB_INSECURE: '1', SESSION_SECRET: SHARED_SECRET, ...env };
      return composeCore(loadRelease(root, given), loadSettings(given), { parallaxJobs: () => null, httpServer: () => null }).exposure.exposureScanningAvailable();
    };
    const accounts = { NV_IDENTITY_PROVIDER: 'clerk', NV_CLERK_ISSUER: ISSUER, NV_CLERK_AUTHORIZED_PARTIES: ORIGIN, NV_CLERK_JWKS: KEYS };
    assert.deepEqual([scans({}), scans(accounts)], [true, false], 'a worker where GitHub signs people in, and none where accounts do');

    console.log('account session server regressions passed');
  } finally {
    for (const child of children) if (child.exitCode === null) { child.kill('SIGTERM'); await new Promise(resolve => child.once('exit', resolve)); }
    if (owner) await owner.end().catch(() => {});
    await onAdmin(async admin => {
      await admin.query(`DROP DATABASE IF EXISTS ${DATABASE} WITH (FORCE)`).catch(() => {});
      await admin.query(`DROP ROLE IF EXISTS ${RUNTIME}`).catch(() => {});
      await admin.query(`DROP ROLE IF EXISTS ${OWNER}`).catch(() => {});
    });
  }
}

main().catch(error => { console.error(error); if (logs) console.error(logs.slice(-3000)); process.exitCode = 1; });
