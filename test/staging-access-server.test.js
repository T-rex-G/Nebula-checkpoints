'use strict';

/*
 * The staging access boundary on the running server (ADR-103).
 *
 *   - Every route the route policy records, under every method it is
 *     registered for, every page, static file, public file, probe, webhook
 *     and unknown path, and the methods no route uses, is refused 401
 *     without a credential -- except GET and HEAD /healthz. Nothing is
 *     reachable by a path that differs from liveness by case, a trailing
 *     slash, a doubled slash or an encoded character.
 *   - The monitor credential reaches GET /api/account/keys and nothing else;
 *     the full credential and the unlocked cookie reach everything the
 *     boundary guards, and the boundary refuses none of it.
 *   - A credential in the query string, an Authorization header or a cookie
 *     of its own name is never read.
 *   - Where accounts run on a hosted deployment the server refuses to start
 *     without the variable, and with a malformed or too long-lived one;
 *     `closed` starts and admits only liveness.
 *   - Nothing the server writes to its output holds a credential, a digest
 *     or a cookie MAC.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http = require('node:http');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { serverEntry } = require('./helpers/server-entry');
const { freePort } = require('./helpers/free-port');
const { currentRoutePolicy } = require('./oracles/current-route-policy');
const { issueStagingCredential } = require('../apps/api/src/platform/config/staging-access.ts');

const root = path.join(__dirname, '..');
const DAY = 24 * 60 * 60 * 1000;
const full = issueStagingCredential({ keyId: 'q1full', scope: 'full', expiresAt: Date.now() + 2 * DAY });
const monitor = issueStagingCredential({ keyId: 'q1mon', scope: 'monitor', expiresAt: Date.now() + 2 * DAY });
const expired = issueStagingCredential({ keyId: 'q1old', scope: 'full', expiresAt: Date.now() - 60 * 1000 });
const ISSUER = 'https://fixture-staging.clerk.accounts.dev';
const signing = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const KEYS = JSON.stringify({ keys: [{ ...signing.publicKey.export({ format: 'jwk' }), kid: 'ins_fixture', alg: 'RS256', use: 'sig' }] });
const ACCOUNTS = Object.freeze({
  DATABASE_URL: 'postgresql://nobody:nothing@127.0.0.1:9/none?sslmode=disable', NV_DB_INSECURE: '1', NV_IDENTITY_PROVIDER: 'clerk', NV_CLERK_ISSUER: ISSUER,
  NV_CLERK_AUTHORIZED_PARTIES: 'https://staging.example', NV_CLERK_JWKS: KEYS,
  NV_CLERK_PUBLISHABLE_KEY: `pk_test_${Buffer.from('fixture-staging.clerk.accounts.dev$').toString('base64')}`
});
const children = [];
let output = '';

function launch(port, env) {
  const child = spawn(process.execPath, [serverEntry()], {
    cwd: root,
    env: {
      PATH: process.env.PATH, NODE_ENV: 'test', PORT: String(port), SESSION_SECRET: crypto.randomBytes(40).toString('hex'),
      NV_ALPHA_ACCESS_MODE: 'off', NV_DEPLOYMENT_PROFILE: 'local', NV_GOVERNANCE_RUNTIME_FAILURE_MODE: 'warn', ...env
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  children.push(child);
  let mine = '';
  const record = chunk => { output += chunk; mine += chunk; };
  child.stdout.on('data', record);
  child.stderr.on('data', record);
  const exited = new Promise(resolve => child.once('exit', code => resolve(code)));
  return { child, exited, text: () => mine };
}

async function start(env) {
  const port = await freePort();
  const server = launch(port, env);
  const deadline = Date.now() + 30000;
  while (!server.text().includes(`:${port}`)) {
    if (server.child.exitCode !== null) throw new Error(`the server exited: ${server.text().slice(-400)}`);
    if (Date.now() > deadline) throw new Error('the server did not start');
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  /* Raw HTTP, so the path reaches the server exactly as written: no client resolves dot segments or decodes anything first. */
  const ask = (route, { method = 'GET', headers = {}, body } = {}) => new Promise((resolve, reject) => {
    const request = http.request({ host: '127.0.0.1', port, path: route, method, headers: body ? { ...headers, 'content-length': Buffer.byteLength(body) } : headers, timeout: 15000 }, response => {
      const type = String(response.headers['content-type'] || '');
      const readable = method !== 'HEAD' && ([401, 403, 503].includes(response.statusCode) || /json/.test(type));
      const done = text => {
        let parsed = null;
        if (text !== null) { try { parsed = JSON.parse(text); } catch { parsed = text; } }
        const setCookie = response.headers['set-cookie'] ? response.headers['set-cookie'].join(', ') : '';
        resolve({ status: response.statusCode, body: parsed, setCookie, headers: { get: name => response.headers[name.toLowerCase()] ?? null } });
      };
      if (!readable) { response.destroy(); done(null); return; }
      const chunks = [];
      response.on('data', chunk => chunks.push(chunk));
      response.on('end', () => done(Buffer.concat(chunks).toString('utf8')));
      response.on('error', reject);
    });
    request.on('timeout', () => request.destroy(new Error(`${method} ${route} timed out`)));
    request.on('error', reject);
    request.end(body);
  });
  return { ask, port, ...server };
}

/* A request path for a recorded route: each parameter and wildcard filled with a plain segment. */
function concrete(route) {
  const filled = route.replace(/:[A-Za-z_]+\??/g, 'x1').replace(/\*/g, 'x1');
  return filled.startsWith('/') ? filled : `/${filled}`;
}

const gateCode = answer => (answer.body && typeof answer.body === 'object' ? String(answer.body.code || '') : '');

process.exitCode = 1;
(async () => {
  const policy = currentRoutePolicy(root);
  const routes = policy.sequence.filter(entry => entry.kind === 'route');
  assert(routes.length > 150, `the route policy is read (${routes.length} routes)`);
  const extra = [
    '/', '/index.html', '/account', '/sw.js', '/manifest.webmanifest', '/assets/app.js', '/robots.txt', '/.well-known/security.txt',
    '/favicon.ico', '/does-not-exist', '/readyz', '/api', '/api/', '/api/nothing', '/hooks/github/x1', '/__staging', '/__staging/unlockx',
    '/healthz/', '/HEALTHZ', '//healthz', '/healthz%2F', '/healthz;x', '/%2e%2e/healthz', '/api/../healthz'
  ];
  const requests = [
    ...routes.map(entry => [entry.method, concrete(entry.path)]),
    ...extra.flatMap(route => ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'].map(method => [method, route]))
  ];

  const gated = await start({ NV_STAGING_ACCESS: [full.entry, monitor.entry, expired.entry].join(',') });

  /* No credential, or a credential in any channel but its own: the same 401, everywhere but liveness. */
  let refused = 0;
  for (const [method, route] of requests) {
    const answer = await gated.ask(route, { method });
    if (route === '/healthz' && (method === 'GET' || method === 'HEAD')) continue;
    assert.equal(answer.status, 401, `${method} ${route} without a credential`);
    if (method !== 'HEAD') assert.equal(gateCode(answer), 'STAGING_ACCESS_REQUIRED', `${method} ${route} is refused by the boundary`);
    refused += 1;
  }
  assert.equal((await gated.ask('/healthz')).status, 200);
  assert.equal((await gated.ask('/healthz', { method: 'HEAD' })).status, 200);
  console.log(`  ok  ${refused} requests over ${routes.length} recorded routes and ${extra.length} other paths refused 401; only GET/HEAD /healthz open`);

  for (const headers of [
    { authorization: `Bearer ${full.token}` }, { cookie: `x-nv-staging-token=${full.token}` }, { cookie: `nv_staging=${full.token}` },
    { 'x-nv-staging-token': expired.token }, { 'x-nv-staging-token': `${full.token}, ${full.token}` }, { 'x-staging-token': full.token },
    { 'x-nv-staging-token': issueStagingCredential({ keyId: 'q1full', scope: 'full', expiresAt: Date.now() + DAY }).token }
  ]) {
    const answer = await gated.ask('/api/version', { headers });
    assert.equal(answer.status, 401, `refused: ${Object.keys(headers)[0]}`);
  }
  for (const query of [`x-nv-staging-token=${full.token}`, `token=${full.token}`, `nv_staging=${full.token}`]) {
    assert.equal((await gated.ask(`/api/version?${query}`)).status, 401);
    assert.equal((await gated.ask(`/__staging/unlock?${query}`, { method: 'POST' })).status, 401);
  }
  console.log('  ok  a credential that expired, is repeated, is another value, or arrives by URL, Authorization or cookie is refused');

  /* The monitor credential: the trust set only. */
  let scoped = 0;
  for (const [method, route] of requests) {
    if (route === '/healthz' || (route === '/api/account/keys' && (method === 'GET' || method === 'HEAD'))) continue;
    const answer = await gated.ask(route, { method, headers: { 'x-nv-staging-token': monitor.token } });
    assert.equal(answer.status, 403, `${method} ${route} with the monitor credential`);
    scoped += 1;
  }
  const trustSet = await gated.ask('/api/account/keys', { headers: { 'x-nv-staging-token': monitor.token, 'x-nv': '1' } });
  assert.notEqual(trustSet.status, 401);
  assert.notEqual(trustSet.status, 403);
  console.log(`  ok  the monitor credential is refused 403 on ${scoped} requests and passes the boundary for GET /api/account/keys`);

  /* The full credential and the unlocked cookie pass the boundary everywhere; what the routes then answer is theirs. */
  const unlock = await gated.ask('/__staging/unlock', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', origin: `http://127.0.0.1:${gated.port}` }, body: `token=${encodeURIComponent(full.token)}`
  });
  assert.equal(unlock.status, 303);
  const cookie = unlock.setCookie.split(';')[0];
  assert.match(cookie, /^nv_staging=v1\.q1full\.\d{10}\.[A-Za-z0-9_-]{43}$/);
  let passed = 0;
  for (const [method, route] of requests) {
    for (const headers of [{ 'x-nv-staging-token': full.token }, { cookie }]) {
      const answer = await gated.ask(route, { method, headers });
      assert(!/^STAGING_ACCESS/.test(gateCode(answer)), `${method} ${route} passes the boundary (${answer.status} ${gateCode(answer)})`);
      passed += 1;
    }
  }
  const page = await gated.ask('/', { headers: { cookie, accept: 'text/html' } });
  assert.equal(page.status, 200, 'the page is served to an unlocked browser');
  assert.equal((await gated.ask('/api/version', { headers: { cookie } })).status, 200);
  console.log(`  ok  ${passed} requests with the full credential or the unlocked cookie pass the boundary`);

  /* The variable is required where accounts run hosted, and read strictly wherever it is present. */
  for (const [name, env, pattern] of [
    ['accounts on the hosting platform without the variable', { ...ACCOUNTS, RENDER: 'true' }, /NV_STAGING_ACCESS is required/],
    ['accounts on the hosting platform with an empty variable', { ...ACCOUNTS, RENDER: 'true', NV_STAGING_ACCESS: ' ' }, /NV_STAGING_ACCESS is required/],
    ['a malformed variable', { NV_STAGING_ACCESS: 'q1full:full' }, /NV_STAGING_ACCESS entry 1/],
    ['a credential beyond its ceiling', { NV_STAGING_ACCESS: issueStagingCredential({ keyId: 'long', scope: 'full', expiresAt: Date.now() + 20 * DAY }).entry }, /more than 14 days ahead/]
  ]) {
    const server = launch(await freePort(), env);
    const code = await Promise.race([server.exited, new Promise(resolve => setTimeout(() => resolve('running'), 20000))]);
    assert.notEqual(code, 'running', `${name}: the server must not start`);
    assert.notEqual(code, 0, name);
    assert.match(server.text(), pattern, name);
  }
  console.log('  ok  the server refuses to start without the variable where accounts run hosted, and with a malformed or too long-lived one');

  const closed = await start({ ...ACCOUNTS, RENDER: 'true', NV_STAGING_ACCESS: 'closed' });
  assert.equal((await closed.ask('/healthz')).status, 200);
  for (const [method, route] of [['GET', '/'], ['GET', '/account'], ['POST', '/api/account/session'], ['GET', '/api/account/keys'], ['GET', '/readyz']]) {
    assert.equal((await closed.ask(route, { method, headers: { 'x-nv-staging-token': full.token } })).status, 401, `closed: ${method} ${route}`);
  }
  assert.equal((await closed.ask('/__staging/unlock', { method: 'POST', headers: { 'x-nv-staging-token': full.token } })).status, 401);
  assert.match(closed.text(), /"event":"staging-access","mode":"closed"/);
  console.log('  ok  closed starts where accounts run hosted and admits only liveness');

  for (const child of children) child.kill('SIGTERM');
  for (const secret of [full.token, monitor.token, expired.token, ...[full, monitor, expired].map(each => each.entry.split('/')[2]), cookie.split('.').pop()]) {
    assert(!output.includes(secret), 'the server never writes a credential, a digest or a cookie MAC');
  }
  assert.match(output, /"event":"staging-access","mode":"on","credentials":\[\{"keyId":"q1full","scope":"full"/);
  assert.match(output, /"event":"staging-access-unlocked","keyId":"q1full"/);
  console.log('  ok  the server output names key ids, scopes and expiries, never a credential, digest or cookie MAC');
  process.exitCode = 0;
})().catch(error => {
  console.error(error);
  console.error(output.slice(-2000));
  process.exitCode = 1;
}).finally(() => { for (const child of children) if (child.exitCode === null) child.kill('SIGKILL'); });
