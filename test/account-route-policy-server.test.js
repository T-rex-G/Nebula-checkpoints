'use strict';

/*
 * Account mode's front door (NX-2 S1) through the real server, as the
 * runtime role, with synthetic accounts and an identity provider whose keys
 * are generated here. Nothing reaches a real provider.
 *
 *   - Pinned answers: every /api route answers, anonymous and with a live
 *     account session, exactly as the route itself answered in account mode
 *     before the policy existed (test/oracles/account-negative-matrix.json).
 *   - Every refused route answers the same whatever cookie it carries: a
 *     forged GitHub cookie, an account value under the GitHub cookie's name,
 *     a signed-out value, a suspended principal's; and the same-origin rule
 *     still stands in front of it.
 *   - Early denial: a refused write declaring a large body is answered at
 *     once, before the body; and while the database is not ready a refused
 *     route answers 401, not 503.
 *   - The workspace a request acts in is the session's own: another
 *     account's, a random or malformed id, another spelling of its own, all
 *     answer alike; a workspace id sent in a header or the query changes
 *     nothing.
 *   - Lifecycle: a lapsed or superseded value is asked to verify again and
 *     keeps its cookie; a signed-out one is refused and its cookie cleared; a
 *     suspended principal is refused at the next request.
 *   - Entry: the application's page answers with /account; deep links too.
 *   - Admission still counts refused traffic: a flood on a refused route
 *     reaches 429.
 *   - Across the whole run GitHub is never asked, no GitHub session row is
 *     written, and no response sets a GitHub session cookie.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const zlib = require('node:zlib');
const { spawn } = require('node:child_process');
const { Client, Pool } = require('pg');
const { serverEntry } = require('./helpers/server-entry');
const { freePort } = require('./helpers/free-port');
const { runMigrations } = require('../apps/api/src/platform/persistence/migrations.ts');
const { createIdentityDirectory } = require('../apps/api/src/modules/identity-access/index.ts');
const { ACCOUNT_ROUTE_TABLE } = require('../apps/api/src/composition/account-route-table.ts');
const grantsTool = require('../scripts/db-role-grants.js');
const MATRIX = require('./oracles/account-negative-matrix.json');
const { INTENDED_CHANGES } = require('./oracles/intended-changes');

const root = path.join(__dirname, '..');
const ADMIN = process.env.NV_TEST_DATABASE_URL;
assert(ADMIN, 'NV_TEST_DATABASE_URL must name a disposable local PostgreSQL test service');
const tag = crypto.randomBytes(5).toString('hex');
const DATABASE = `nv_route_policy_${tag}`;
const PARTIAL = `nv_route_policy_036_${tag}`;
const OWNER = `nv_rp_owner_${tag}`;
const RUNTIME = `nv_rp_runtime_${tag}`;
const ISSUER = 'https://fixture-account.clerk.accounts.dev';
const PUBLISHABLE = `pk_test_${Buffer.from('fixture-account.clerk.accounts.dev$').toString('base64')}`;
const secretOf = () => crypto.randomBytes(18).toString('hex');
const urlFor = (database, role, password) => {
  const url = new URL(ADMIN);
  url.pathname = `/${database}`; url.username = role; url.password = password; url.searchParams.set('sslmode', 'disable');
  return url.toString();
};
const decided = { actor: 'fixture-operator', reason: 'decided in the account route policy server regression' };
const signing = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const KEYS = JSON.stringify({ keys: [{ ...signing.publicKey.export({ format: 'jwk' }), kid: 'ins_fixture', alg: 'RS256', use: 'sig' }] });
const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');
/* Each route's path as the matrix was recorded with. */
const fill = route => route.replace(/:workspaceId/g, '00000000-0000-4000-8000-000000000000').replace(/:owner/g, 'sandbox').replace(/:repo/g, 'demo')
  .replace(/:[A-Za-z]+/g, 'x').replace(/\*/g, 'a');
const UNSAFE = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const children = [];
let logs = '';
const providerCookies = [];

async function onAdmin(work) { const admin = new Client({ connectionString: ADMIN }); await admin.connect(); try { return await work(admin); } finally { await admin.end(); } }

async function startServer(port, env) {
  const child = spawn(process.execPath, ['-r', './test/fixtures/identity-isolation-fetch.js', serverEntry()], {
    cwd: root,
    env: {
      ...process.env, NODE_ENV: 'test', PORT: String(port), SESSION_SECRET: crypto.randomBytes(40).toString('hex'), NV_DB_INSECURE: '1', NV_TRUSTED_PROXIES: '127.0.0.1,::1',
      NV_ALPHA_ACCESS_MODE: 'off', NV_DATABASE_MIGRATION_MODE: 'verify', NV_DEPLOYMENT_PROFILE: 'local', NV_GOVERNANCE_RUNTIME_FAILURE_MODE: 'warn',
      NV_IDENTITY_PROVIDER: 'clerk', NV_CLERK_ISSUER: ISSUER, NV_CLERK_AUTHORIZED_PARTIES: `http://127.0.0.1:${port}`, NV_CLERK_JWKS: KEYS,
      NV_CLERK_PUBLISHABLE_KEY: PUBLISHABLE, GITHUB_CLIENT_ID: 'fixture-oauth-client', GITHUB_CLIENT_SECRET: 'fixture-oauth-value',
      NV_FIXTURE_RECORD_PROVIDER: '1', ...env
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  children.push(child);
  child.stdout.on('data', chunk => { logs += chunk; });
  child.stderr.on('data', chunk => { logs += chunk; });
  const ask = async (route, { cookie, method = 'GET', body, headers: extra = {} } = {}) => {
    const headers = { 'x-nv': '1', 'content-type': 'application/json', ...extra };
    for (const [name, value] of Object.entries(headers)) if (value === null) delete headers[name];
    if (cookie) headers.cookie = cookie;
    const response = await fetch(`http://127.0.0.1:${port}${route}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), redirect: 'manual', signal: AbortSignal.timeout(15000) });
    const text = await response.text();
    let parsed = null;
    try { parsed = JSON.parse(text); } catch { parsed = text; }
    const setCookie = response.headers.get('set-cookie') || '';
    if (/(^|,\s*)(nv_session|nv_oauth)=/.test(setCookie) && route !== '/api/oauth/callback') providerCookies.push(`${method} ${route}: ${setCookie}`);
    const code = parsed && typeof parsed === 'object' ? (parsed.code ?? parsed.error ?? null) : null;
    return { status: response.status, code, body: parsed, setCookie, cookie: setCookie.split(';')[0], location: response.headers.get('location'), headers: response.headers };
  };
  return { ask, port, child };
}

async function waitFor(ask, route, status) {
  const deadline = Date.now() + 20000;
  for (;;) {
    try { if ((await ask(route)).status === status) return; } catch { /* not listening yet */ }
    if (Date.now() >= deadline) throw new Error(`${route} did not answer ${status}\n${logs.slice(-3000)}`);
    await new Promise(resolve => setTimeout(resolve, 50));
  }
}

/* Writes a request head declaring a large body, sends a little of it, and reads what comes back before sending more. */
function stalledWrite(port, route, cookie) {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, '127.0.0.1');
    let answer = '';
    const timer = setTimeout(() => { socket.destroy(); resolve({ answer, elapsed: null }); }, 5000);
    const started = Date.now();
    socket.on('data', chunk => {
      answer += chunk;
      if (answer.includes('\r\n\r\n') && answer.includes('}')) { clearTimeout(timer); socket.destroy(); resolve({ answer, elapsed: Date.now() - started }); }
    });
    socket.on('error', error => { clearTimeout(timer); reject(error); });
    socket.write(`POST ${route} HTTP/1.1\r\nHost: 127.0.0.1\r\nx-nv: 1\r\nContent-Type: application/json\r\nContent-Length: 20971520\r\n${cookie ? `Cookie: ${cookie}\r\n` : ''}\r\n`);
    socket.write(`{"files":"${'a'.repeat(1000)}`);
  });
}

async function main() {
  const [ownerPassword, runtimePassword] = [secretOf(), secretOf()];
  let owner;
  await onAdmin(async admin => {
    await admin.query(`CREATE ROLE ${OWNER} LOGIN PASSWORD '${ownerPassword}' NOSUPERUSER CREATEROLE`);
    await admin.query(`CREATE DATABASE ${DATABASE} OWNER ${OWNER}`);
    await admin.query(`CREATE DATABASE ${PARTIAL} OWNER ${OWNER}`);
  });
  try {
    owner = new Pool({ connectionString: urlFor(DATABASE, OWNER, ownerPassword), max: 3 });
    owner.on('error', () => {});
    const migrator = await owner.connect();
    await runMigrations(migrator, { directory: path.join(root, 'db/migrations'), logger: null });
    migrator.release();
    await owner.query(`CREATE ROLE ${RUNTIME} LOGIN PASSWORD '${runtimePassword}'`);
    for (const statement of (await grantsTool.main(['statements', RUNTIME, OWNER, DATABASE])).statements) await owner.query(statement);
    const operator = createIdentityDirectory({ pool: () => owner });
    const githubSessions = async () => (await owner.query('SELECT count(*)::int AS n FROM nv_sessions')).rows[0].n;

    const server = await startServer(await freePort(), { DATABASE_URL: urlFor(DATABASE, RUNTIME, runtimePassword) });
    const { ask } = server;
    await waitFor(ask, '/readyz', 200);
    const ORIGIN = `http://127.0.0.1:${server.port}`;
    const now = () => Math.floor(Date.now() / 1000);
    const token = (sub, sid) => {
      const head = `${encode({ alg: 'RS256', typ: 'JWT', kid: 'ins_fixture' })}.${encode({ iss: ISSUER, azp: ORIGIN, sub, sid, iat: now() - 1, nbf: now() - 10, exp: now() + 59, v: 2, jti: crypto.randomBytes(8).toString('hex') })}`;
      return `${head}.${crypto.sign('sha256', Buffer.from(head), signing.privateKey).toString('base64url')}`;
    };
    const signIn = async (sub, sid, cookie) => {
      const answer = await ask('/api/account/session', { method: 'POST', cookie, body: { token: token(sub, sid) } });
      assert.equal(answer.status, 200, JSON.stringify(answer.body));
      return answer;
    };
    const principalOf = async subject => (await owner.query('SELECT principal_id FROM nv_external_identities WHERE subject = $1', [subject])).rows[0].principal_id;
    /*
     * The matrix asks some 1,400 times. From one address, admission's allowance for that address runs out and its
     * refusals would have to be waited out for minutes. So each matrix request arrives through the trusted loopback
     * proxy from its own documentation address (RFC 5737), and no address or network is asked more than twice.
     */
    const DOCUMENTATION = ['192.0.2', '198.51.100', '203.0.113'];
    let sent = 0;
    const paced = async (route, options = {}) => {
      const from = `${DOCUMENTATION[sent % 3]}.${Math.floor(sent / 3) % 256}`;
      sent += 1;
      const answer = await ask(route, { ...options, headers: { 'x-forwarded-for': from, ...options.headers } });
      assert.notEqual(answer.status, 429, `${options.method || 'GET'} ${route} from ${from} was not admitted`);
      return answer;
    };

    const alpha = await signIn('user_routeAlpha', 'sess_ra1');
    const beta = await signIn('user_routeBeta', 'sess_rb1');
    const A = alpha.cookie;
    const OWN = alpha.body.workspace.id;
    const FOREIGN = beta.body.workspace.id;
    assert.notEqual(OWN, FOREIGN);

    /*
     * 1. The table and the matrix name the same routes: every route the server registers, decided once and pinned. The
     * routes bridged to the native control plane are not registered here (no NV_NATIVE_ASSETS_URL); their test holds them.
     */
    const pinned = new Set(MATRIX.routes.map(route => `${route.method} ${route.path}`));
    const decidedRoutes = new Set(ACCOUNT_ROUTE_TABLE.map(rule => `${rule.method} ${rule.path}`));
    const bridged = Object.entries(INTENDED_CHANGES.addedRoutes).filter(([route, added]) => route.includes(' /api/') && added.heldBy === 'test/native-assets-bridge.test.js')
      .map(([route]) => route);
    assert.equal(bridged.length, 43, 'the bridged /api routes are the forty-three the native plane serves');
    assert.deepEqual([...decidedRoutes].filter(route => !pinned.has(route)).sort(),
      ['DELETE /api/account/session', 'POST /api/account/session', 'GET /api/assets/v1/activity/stream', ...bridged].sort(),
      'the matrix pins every decided route but the sign-in and sign-out, which the sections below hold, and the bridged routes with the stream beside them');
    assert.deepEqual([...pinned].filter(route => !decidedRoutes.has(route)), [], 'and nothing the table does not decide');

    /* 2. Pinned answers: anonymous and with a live account session, each route as it answered before the policy. */
    const cell = answer => Object.assign({ status: answer.status, code: answer.code }, answer.location ? { location: answer.location } : {});
    for (const route of MATRIX.routes) {
      const at = fill(route.path);
      const body = route.method === 'GET' ? undefined : {};
      assert.deepEqual(cell(await paced(at, { method: route.method, body })), route.anonymous, `${route.method} ${route.path}, anonymous`);
      assert.deepEqual(cell(await paced(at, { method: route.method, body, cookie: A })), route.account, `${route.method} ${route.path}, with an account session`);
    }

    /* 3. Every refused route answers the same whatever cookie it carries; the same-origin rule still stands in front of it. */
    const ended = await signIn('user_routeGamma', 'sess_rg1');
    assert.equal((await ask('/api/account/session', { method: 'DELETE', cookie: ended.cookie })).status, 204);
    const held = await signIn('user_routeDelta', 'sess_rd1');
    await operator.setPrincipalStatus({ principalId: await principalOf('user_routeDelta'), status: 'suspended', ...decided });
    const valueOf = cookie => cookie.slice(cookie.indexOf('=') + 1);
    const contexts = {
      'a forged GitHub cookie': { cookie: `nv_session=${crypto.randomBytes(32).toString('base64url')}` },
      'an account value under the GitHub cookie name': { cookie: `nv_session=${valueOf(A)}` },
      'a signed-out value': { cookie: ended.cookie },
      'a suspended principal\'s value': { cookie: held.cookie }
    };
    const refused = MATRIX.routes.filter(route => ACCOUNT_ROUTE_TABLE.find(rule => rule.method === route.method && rule.path === route.path).decision !== 'allow');
    assert.equal(refused.length, 177);
    for (const route of refused) {
      const at = fill(route.path);
      const body = route.method === 'GET' ? undefined : {};
      for (const [name, context] of Object.entries(contexts)) {
        assert.deepEqual(cell(await paced(at, { method: route.method, body, cookie: context.cookie })), route.anonymous, `${route.method} ${route.path}, with ${name}`);
      }
      const bare = await paced(at, { method: route.method, body, headers: { 'x-nv': null } });
      const crossSite = await paced(at, { method: route.method, body, headers: { 'sec-fetch-site': 'cross-site' } });
      for (const [name, answer] of [['no app header', bare], ['a cross-site request', crossSite]]) {
        if (UNSAFE.has(route.method)) assert.equal(answer.status, 403, `${route.method} ${route.path}, ${name}: the same-origin rule answers first`);
        else assert.deepEqual(cell(answer), route.anonymous, `${route.method} ${route.path}, ${name}`);
      }
    }

    /* 4. Early denial: a refused write declaring 20 MiB, of which 1 KiB is sent, is answered at once. */
    {
      const { answer, elapsed } = await stalledWrite(server.port, '/api/repo/sandbox/demo/batch', A);
      assert.match(answer, /^HTTP\/1\.1 410 /, `a retired write is answered before its body: ${answer.slice(0, 120)}`);
      assert.match(answer, /content-type: application\/problem\+json/i, 'as problem details');
      assert.match(answer, /"code":"ROUTE_RETIRED"/);
      assert(elapsed !== null && elapsed < 3000, `answered in ${elapsed} ms, without waiting for the body`);
      const delivery = await stalledWrite(server.port, '/hooks/github/stalled-hook', null);
      assert.match(delivery.answer, /^HTTP\/1\.1 410 /, `a hook delivery is refused before its body: ${delivery.answer.slice(0, 120)}`);
      assert.match(delivery.answer, /"code":"ROUTE_RETIRED"/);
      assert(delivery.elapsed !== null && delivery.elapsed < 3000, `answered in ${delivery.elapsed} ms, without waiting for the body`);
      const refused = await stalledWrite(server.port, '/api/repo/sandbox/demo/revert', A);
      assert.match(refused.answer, /^HTTP\/1\.1 401 /, `a refused write is answered before its body too: ${refused.answer.slice(0, 120)}`);
      assert.match(refused.answer, /"code":"AUTH_REQUIRED"/);
      const unknown = await stalledWrite(server.port, '/api/never/registered', null);
      assert.match(unknown.answer, /^HTTP\/1\.1 404 /, 'a route the table does not name is answered before its body too');

      /*
       * And no route takes a body larger than an account's requests need. A sign-in is read before anyone is known, so is a
       * path outside /api, which nothing counts; a compressed body is measured as it opens, not as it was sent.
       */
      const post = (route, body, headers = {}) => fetch(`http://127.0.0.1:${server.port}${route}`,
        { method: 'POST', headers: { 'content-type': 'application/json', 'x-nv': '1', ...headers }, body });
      const large = JSON.stringify({ token: 'x'.repeat(40000) });
      const packed = zlib.gzipSync(large);
      assert(packed.length < 1000, 'the compressed one is small on the wire');
      for (const [what, answer] of [
        ['a sign-in', await post('/api/account/session', large)],
        ['a compressed sign-in', await post('/api/account/session', packed, { 'content-encoding': 'gzip' })],
        ['a path nothing serves', await post('/nothing-here', large)]
      ]) assert.equal(answer.status, 413, `${what} of 40,000 bytes is refused as too large`);
      assert.equal((await post('/api/account/session', JSON.stringify({ token: 'x'.repeat(20000) }))).status, 401, 'one within the limit is read, and refused for what it is');
      /* The one route that takes a record in the envelope of its signature reads 64 KiB, and what is beside it does not. */
      const [records, revoke] = [`/api/code-security/v1/assets/${crypto.randomUUID()}/assurance/records`, '/api/code-security/v1/assurance/policies/revoke'];
      const sized = length => JSON.stringify({ payload: 'x'.repeat(length) });
      assert.notEqual((await post(records, sized(60000), { cookie: A })).status, 413, 'a signed record of 60,000 bytes is read');
      assert.equal((await post(records, sized(70000), { cookie: A })).status, 413, 'and one of 70,000 is too large');
      assert.equal((await post(revoke, sized(40000), { cookie: A })).status, 413, 'the limit is raised for that route alone');
    }

    /* 5. The workspace is the session's own: no other spelling, id or hint chooses another. */
    {
      const current = await ask('/api/workspaces/current', { cookie: A });
      assert.deepEqual([current.status, current.body.workspace.id, current.body.workspace.kind, current.body.workspace.role], [200, OWN, 'personal', 'owner']);
      assert.deepEqual([(await ask(`/api/workspaces/${OWN}`, { cookie: A })).status], [200]);
      const strip = body => { const { correlationId, ...rest } = body; return rest; };
      const unknown = await ask(`/api/workspaces/${crypto.randomUUID()}`, { cookie: A });
      assert.deepEqual([unknown.status, unknown.code], [404, 'WORKSPACE_NOT_FOUND']);
      for (const id of [FOREIGN, OWN.toUpperCase(), `%20${OWN}`, `${OWN}%20`, encodeURIComponent(`${OWN}/`), 'not-a-workspace', `${OWN.slice(0, -1)}${OWN.endsWith('0') ? '1' : '0'}`]) {
        const answer = await ask(`/api/workspaces/${id}`, { cookie: A });
        assert.deepEqual([answer.status, strip(answer.body)], [404, strip(unknown.body)], `${id} reads exactly as a workspace that does not exist`);
      }
      assert.deepEqual([(await ask(`/api/workspaces/${FOREIGN}`, { cookie: beta.cookie })).status], [200], 'the other account reads its own');
      for (const hint of [{ headers: { 'x-workspace-id': FOREIGN } }, { query: `?workspaceId=${FOREIGN}` }, { query: `?workspace=${FOREIGN}` }]) {
        const answer = await ask(`/api/workspaces/current${hint.query || ''}`, { cookie: A, headers: hint.headers || {} });
        assert.equal(answer.body.workspace.id, OWN, `a hint chooses nothing: ${JSON.stringify(hint)}`);
      }
      const account = await ask(`/api/account?workspaceId=${FOREIGN}`, { cookie: A });
      assert.equal(account.body.workspace.id, OWN);

      /* The workspace contract (N2.2): the session's own workspace, never cached, and only the overview and the session available here. */
      const contract = await ask('/api/workspaces/current/contract', { cookie: A });
      assert.equal(contract.status, 200);
      assert.equal(contract.headers.get('cache-control'), 'no-store');
      assert.deepEqual([contract.body.version, contract.body.workspace.id, contract.body.workspace.recognised], [2, OWN, true]);
      assert.deepEqual(contract.body.capabilities.filter(capability => capability.state === 'available').map(capability => capability.id),
        ['workspace.overview', 'account.session'], 'this deployment serves nothing more');
      assert(contract.body.capabilities.filter(capability => capability.state !== 'available')
        .every(capability => capability.state === 'unavailable' && capability.reason === 'not_offered'), 'and says so for the rest');
      assert(Date.parse(contract.body.session.verifiedUntil) <= Date.parse(contract.body.session.expiresAt));
      for (const hint of [{ headers: { 'x-workspace-id': FOREIGN } }, { query: `?workspaceId=${FOREIGN}` }, { query: `?workspace=${FOREIGN}` }]) {
        const answer = await ask(`/api/workspaces/current/contract${hint.query || ''}`, { cookie: A, headers: hint.headers || {} });
        assert.equal(answer.body.workspace.id, OWN, `a hint chooses nothing for the contract: ${JSON.stringify(hint)}`);
      }
      assert.equal((await ask('/api/workspaces/current/contract', { cookie: beta.cookie })).body.workspace.id, FOREIGN, 'the other account gets its own');
      for (const id of [OWN, FOREIGN]) {
        const answer = await ask(`/api/workspaces/${id}/contract`, { cookie: A });
        assert.deepEqual([answer.status, answer.body.error], [404, 'Not found'], `no contract is read by workspace id (${id === OWN ? 'own' : 'foreign'})`);
      }
      for (const method of ['POST', 'PUT', 'DELETE']) {
        assert.equal((await ask('/api/workspaces/current/contract', { method, cookie: A, body: {} })).status, 404, `${method} on the contract is the API's 404`);
      }
    }

    /* 6. Lifecycle: lapsed and superseded values are asked to verify again and keep their cookie; signed-out and suspended ones are refused. */
    {
      const lapsedSession = await signIn('user_routeEpsilon', 'sess_re1');
      await owner.query(`UPDATE nv_account_sessions SET verified_until = now() - interval '1 second' WHERE principal_id = $1`, [await principalOf('user_routeEpsilon')]);
      for (const route of ['/api/workspaces/current', `/api/workspaces/${lapsedSession.body.workspace.id}`, '/api/account']) {
        const answer = await ask(route, { cookie: lapsedSession.cookie });
        assert.deepEqual([answer.status, answer.code, answer.setCookie], [401, 'ACCOUNT_REVERIFY', ''], `${route}: a lapsed value is asked to verify again`);
      }
      const confirmed = await signIn('user_routeEpsilon', 'sess_re1', lapsedSession.cookie);
      assert.equal((await ask('/api/workspaces/current', { cookie: confirmed.cookie })).status, 200);
      const superseded = await ask('/api/workspaces/current', { cookie: lapsedSession.cookie });
      assert.deepEqual([superseded.status, superseded.code, superseded.setCookie], [401, 'ACCOUNT_REVERIFY', ''], 'a value a confirmation replaced keeps the cookie');

      const signedOut = await ask('/api/workspaces/current', { cookie: ended.cookie });
      assert.deepEqual([signedOut.status, signedOut.code], [401, 'ACCOUNT_SIGNED_OUT']);
      assert.match(signedOut.setCookie, /^nv_account=; HttpOnly; SameSite=Strict; Path=\/; Max-Age=0$/, 'and the browser is told to forget it');
      const suspended = await ask('/api/workspaces/current', { cookie: held.cookie });
      assert.deepEqual([suspended.status, suspended.code], [401, 'ACCOUNT_SIGNED_OUT'], 'a suspended principal is refused at the next request');
      const anonymous = await ask('/api/workspaces/current');
      assert.deepEqual([anonymous.status, anonymous.code, anonymous.setCookie], [401, 'ACCOUNT_SIGNED_OUT', ''], 'no cookie, nothing to clear');
      const githubCookie = await ask('/api/workspaces/current', { cookie: `nv_session=${valueOf(A)}` });
      assert.deepEqual([githubCookie.status, githubCookie.code], [401, 'ACCOUNT_SIGNED_OUT'], 'a GitHub cookie opens nothing of an account');
    }

    /* 7. Entry: the application's page, a deep link or its old address lead to /account; files stay files. */
    {
      for (const route of ['/', '/index.html', '/repo/sandbox/demo', '/workspaces/overview', '/Workspace/overview']) {
        const answer = await ask(route, { headers: { accept: 'text/html' } });
        assert.deepEqual([answer.status, answer.location, answer.headers.get('cache-control')], [302, '/account', 'no-store'], `${route} leads to the account page`);
      }
      const page = await ask('/account');
      assert.equal(page.status, 200);
      assert.match(String(page.body), /nv-clerk-publishable-key/, '/account is the account page');
      /*
       * An address under /workspace -- the application's old /workspace/overview among them -- is the workspace's own
       * (NX-2): the same account page, which grants nothing; the page's own table says whether it names a page, and a
       * signed-out page moves it to /account itself.
       */
      for (const route of ['/workspace', '/workspace/overview', '/workspace/findings']) {
        const answer = await ask(route, { headers: { accept: 'text/html' } });
        assert.deepEqual([answer.status, answer.headers.get('cache-control'), answer.body], [200, 'no-cache', page.body], `${route} is the account page`);
      }
      assert.equal((await ask('/missing-file.js')).status, 404, 'a file that does not exist is still not found');
      /* No other spelling of the application's page serves it: the static step treats it as a routed page (review finding). */
      for (const spelling of ['//index.html', '/./index.html', '/index%2ehtml', '/%69ndex.html', '/x/../index.html', '/assets/../index.html', '/INDEX.HTML', '/index.html/']) {
        const answer = await ask(spelling, { headers: { accept: 'text/html' } });
        assert(answer.status !== 200 || !/id="screen-|<div id="app"|data-screen=/.test(String(answer.body)), `${spelling} does not serve the application (${answer.status})`);
        assert.notEqual(answer.headers.get('content-type')?.startsWith('text/html') && answer.status === 200, true, `${spelling} answers no page at 200`);
      }
    }

    /* 8. Admission counts refused traffic: a flood on a refused route, by one account, reaches 429. */
    {
      const flooder = await signIn('user_routeZeta', 'sess_rz1');
      let limited = null;
      for (let n = 0; n < 320 && limited === null; n += 1) {
        const answer = await ask('/api/me', { cookie: flooder.cookie });
        if (answer.status === 429) limited = n;
        else assert.deepEqual([answer.status, answer.code], [401, 'AUTH_REQUIRED']);
      }
      assert(limited !== null, `admission refused the flood on the refused route (at request ${limited})`);
    }

    /* 9. Nothing of GitHub: never asked, no session row, no session cookie. */
    assert.doesNotMatch(logs, /"event":"fixture.provider.request"/, 'GitHub was never asked');
    assert.equal(await githubSessions(), 0, 'no GitHub session was written');
    assert.deepEqual(providerCookies, [], 'no response set a GitHub session or OAuth cookie');

    /* 10. While the database is not ready, a refused route still answers 401; an allowed one answers the readiness refusal. */
    {
      const partial = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-route-policy-'));
      for (const file of fs.readdirSync(path.join(root, 'db/migrations'))) if (file.endsWith('.sql') && !file.startsWith('037_')) fs.copyFileSync(path.join(root, 'db/migrations', file), path.join(partial, file));
      const older = new Client({ connectionString: urlFor(PARTIAL, OWNER, ownerPassword) });
      await older.connect();
      try { await runMigrations(older, { directory: partial, logger: null }); } finally { await older.end(); fs.rmSync(partial, { recursive: true, force: true }); }
      const behind = await startServer(await freePort(), { DATABASE_URL: urlFor(PARTIAL, OWNER, ownerPassword) });
      await waitFor(behind.ask, '/healthz', 200);
      assert.equal((await behind.ask('/readyz')).status, 503, 'the database is behind the release');
      const denied = await behind.ask('/api/me');
      assert.deepEqual([denied.status, denied.code], [401, 'AUTH_REQUIRED'], 'a refused route answers before readiness is asked');
      const allowed = await behind.ask('/api/config');
      assert.deepEqual([allowed.status, allowed.code], [503, 'DATABASE_SCHEMA_MISMATCH'], 'an allowed route still meets the readiness boundary');
    }

    console.log(`account route policy server regressions passed (${MATRIX.routes.length} routes pinned, ${refused.length} refused under ${Object.keys(contexts).length + 2} more contexts)`);
  } finally {
    for (const child of children) if (child.exitCode === null) { child.kill('SIGTERM'); await new Promise(resolve => child.once('exit', resolve)); }
    if (owner) await owner.end().catch(() => {});
    await onAdmin(async admin => {
      for (const database of [DATABASE, PARTIAL]) await admin.query(`DROP DATABASE IF EXISTS ${database} WITH (FORCE)`).catch(() => {});
      await admin.query(`DROP ROLE IF EXISTS ${RUNTIME}`).catch(() => {});
      await admin.query(`DROP ROLE IF EXISTS ${OWNER}`).catch(() => {});
    });
  }
}

main().catch(error => { console.error(error); if (logs) console.error(logs.slice(-3000)); process.exitCode = 1; });
