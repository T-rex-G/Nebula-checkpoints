'use strict';

/*
 * The account routes over HTTP with the store and the verifier scripted:
 * the cookie they write in production and in development, which cookie they
 * read, and that a refused token reaches no store.
 */
const assert = require('node:assert/strict');
const http = require('node:http');
const express = require('express');
const { registerAccountSessionRoutes, ACCOUNT_COOKIE, ACCOUNT_COOKIE_SECURE, accountPageHtml, accountPagePolicy } = require('../apps/api/src/modules/identity-access/index.ts');
const { readCookie } = require('../apps/api/src/platform/authorization/session-cookie.ts');
const { sendFailure } = require('../apps/api/src/http/errors.ts');

const VALUE = 'v'.repeat(43);
const NEXT = 'n'.repeat(43);
const expiresAt = new Date(Date.now() + 3600 * 1000).toISOString();
const workspace = { workspaceId: '11111111-1111-4111-8111-111111111111', kind: 'personal', role: 'owner', createdAt: '2026-12-09T00:00:00.000Z' };
const account = { principalId: '22222222-2222-4222-8222-222222222222', provider: 'clerk', authority: 'fixture.clerk.accounts.dev', subject: 'user_fixture', workspace };

function server(production, extra = {}) {
  const calls = [];
  const app = express();
  app.use(express.json());
  registerAccountSessionRoutes(app, {
    verifier: { verify: token => { if (token !== 'good') throw Object.assign(new Error('nope'), { status: 401, code: 'ACCOUNT_TOKEN_INVALID', reason: 'signature' }); return { authority: account.authority, subject: account.subject, providerSession: 'sess_fixture', tokenExpiresAt: 1, issuedAt: 1, authorizedParty: 'https://x.test' }; } },
    sessions: {
      sessionSeconds: 43200,
      async signIn(input) { calls.push(['signIn', input.presented]); return { account, sessionValue: input.presented ? NEXT : VALUE, expiresAt, verifiedUntil: expiresAt }; },
      async session(value) { calls.push(['session', value]); return value === VALUE ? { principalId: account.principalId, workspaceId: workspace.workspaceId, providerSession: 'sess_fixture', verified: true, expiresAt, verifiedUntil: expiresAt } : null; },
      async signOut(value) { calls.push(['signOut', value]); return true; },
      async account() { return account; },
      async workspace() { return workspace; }
    },
    fail: sendFailure, readCookie, production: () => production, record: () => {},
    /* The rate limit's turn, admitting every sign-in, where a check is not about it. */
    admitSignIn: async () => true,
    ...(typeof extra === 'function' ? extra(calls) : extra)
  });
  return new Promise(resolve => {
    const listening = app.listen(0, '127.0.0.1', () => resolve({ calls, port: listening.address().port, close: () => new Promise(done => listening.close(done)) }));
  });
}

function ask(port, method, path, { cookie, body } = {}) {
  return new Promise((resolve, reject) => {
    const request = http.request({ host: '127.0.0.1', port, method, path, headers: { 'content-type': 'application/json', ...(cookie ? { cookie } : {}) } }, response => {
      let text = '';
      response.on('data', chunk => { text += chunk; });
      response.on('end', () => resolve({ status: response.statusCode, setCookie: response.headers['set-cookie'] || [], body: text ? JSON.parse(text) : null }));
    });
    request.on('error', reject);
    request.end(body ? JSON.stringify(body) : undefined);
  });
}

process.exitCode = 1;
(async () => {
  /* Production: the __Host- cookie, Secure, sized to the session's end; a cookie without the prefix is not read. */
  const live = await server(true);
  try {
    const signedIn = await ask(live.port, 'POST', '/api/account/session', { body: { token: 'good' } });
    assert.equal(signedIn.status, 200);
    assert.equal(signedIn.setCookie.length, 1);
    assert.match(signedIn.setCookie[0], new RegExp(`^${ACCOUNT_COOKIE_SECURE}=${VALUE}; HttpOnly; SameSite=Strict; Path=/; Max-Age=(359\\d|3600); Secure$`));
    assert.equal((await ask(live.port, 'GET', '/api/account', { cookie: `${ACCOUNT_COOKIE_SECURE}=${VALUE}` })).status, 200);
    const planted = await ask(live.port, 'GET', '/api/account', { cookie: `${ACCOUNT_COOKIE}=${VALUE}` });
    assert.deepEqual([planted.status, planted.body.code], [401, 'ACCOUNT_SIGNED_OUT'], 'a cookie without the prefix, which another subdomain could plant, is not read');
    const confirmed = await ask(live.port, 'POST', '/api/account/session', { cookie: `${ACCOUNT_COOKIE_SECURE}=${VALUE}`, body: { token: 'good' } });
    assert.match(confirmed.setCookie[0], new RegExp(`^${ACCOUNT_COOKIE_SECURE}=${NEXT};`));
    assert.deepEqual(live.calls.filter(call => call[0] === 'signIn').map(call => call[1]), [null, VALUE], 'the presented session is the prefixed cookie');
    const out = await ask(live.port, 'DELETE', '/api/account/session', { cookie: `${ACCOUNT_COOKIE_SECURE}=${VALUE}` });
    assert.equal(out.status, 204);
    assert.equal(out.setCookie[0], `${ACCOUNT_COOKIE_SECURE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0; Secure`);
    /* A refused token reaches no store, and the person is told only that it did not verify. */
    const before = live.calls.length;
    const refused = await ask(live.port, 'POST', '/api/account/session', { body: { token: 'forged' } });
    assert.deepEqual([refused.status, refused.body.code, refused.setCookie], [401, 'ACCOUNT_TOKEN_INVALID', []]);
    assert.equal(live.calls.length, before);
    assert.deepEqual((await ask(live.port, 'POST', '/api/account/session', { body: { token: 42 } })).body.code, 'ACCOUNT_TOKEN_REQUIRED');
  } finally { await live.close(); }

  /* Development over plain HTTP: the plain name, without Secure, which a browser would refuse to keep. */
  const local = await server(false);
  try {
    const signedIn = await ask(local.port, 'POST', '/api/account/session', { body: { token: 'good' } });
    assert.match(signedIn.setCookie[0], new RegExp(`^${ACCOUNT_COOKIE}=${VALUE}; HttpOnly; SameSite=Strict; Path=/; Max-Age=(359\\d|3600)$`));
    assert.equal((await ask(local.port, 'GET', '/api/account', { cookie: `${ACCOUNT_COOKIE}=${VALUE}` })).status, 200);
  } finally { await local.close(); }

  /*
   * With the rate limit composed in (ADR-105): the guard asks the lookup the rate limit asked first, so a request's session
   * is read once; and a sign-in takes its turn once its token verified -- never before, and nothing reaches the store when
   * the turn is refused.
   */
  const admitted = [];
  let admit = true;
  const limited = await server(false, calls => ({
    sessionFor: async (req, value) => { calls.push(['sessionFor', value]); return value === VALUE ? { principalId: account.principalId, workspaceId: workspace.workspaceId, providerSession: 'sess_fixture', verified: true, expiresAt, verifiedUntil: expiresAt } : null; },
    admitSignIn: async (req, res, verified) => {
      admitted.push(verified.subject);
      if (admit) return true;
      res.status(429).json({ error: 'Rate limit: slow down a little' });
      return false;
    }
  }));
  try {
    assert.equal((await ask(limited.port, 'GET', '/api/account', { cookie: `${ACCOUNT_COOKIE}=${VALUE}` })).status, 200);
    assert.deepEqual(limited.calls.filter(call => call[0] === 'sessionFor' || call[0] === 'session'), [['sessionFor', VALUE]], 'the guard reads the session through the shared lookup');
    assert.equal((await ask(limited.port, 'POST', '/api/account/session', { body: { token: 'forged' } })).status, 401);
    assert.equal((await ask(limited.port, 'POST', '/api/account/session', { body: {} })).status, 400);
    assert.deepEqual(admitted, [], 'a token that did not verify takes no turn');
    assert.equal((await ask(limited.port, 'POST', '/api/account/session', { body: { token: 'good' } })).status, 200);
    assert.deepEqual(admitted, [account.subject], 'a verified sign-in takes its turn as the subject its token names');
    admit = false;
    const before = limited.calls.length;
    const refusedTurn = await ask(limited.port, 'POST', '/api/account/session', { body: { token: 'good' } });
    assert.deepEqual([refusedTurn.status, refusedTurn.body, refusedTurn.setCookie], [429, { error: 'Rate limit: slow down a little' }, []]);
    assert.equal(limited.calls.length, before, 'a refused turn reaches no store');
  } finally { await limited.close(); }
  /* A sign-in route with no turn to take under the rate limit is never registered: it would sign in whoever asked, as often as they asked. */
  assert.throws(() => registerAccountSessionRoutes(express(), { verifier: {}, sessions: {}, fail: sendFailure, readCookie, production: () => false }),
    /turn under the rate limit/);

  /* The account page: its key written in once and escaped, its policy the instance's Frontend API and nothing wider. */
  const template = '<meta name="nv-clerk-publishable-key" content="__NV_CLERK_PUBLISHABLE_KEY__">';
  assert.equal(accountPageHtml(template, 'pk_test_abc='), '<meta name="nv-clerk-publishable-key" content="pk_test_abc=">');
  assert.equal(accountPageHtml(template, '"><script>x</script>'), '<meta name="nv-clerk-publishable-key" content="&quot;&gt;&lt;script&gt;x&lt;/script&gt;">');
  assert.equal(accountPageHtml(template, ''), '<meta name="nv-clerk-publishable-key" content="">', 'without a key the page says sign-in is not set up');
  assert.throws(() => accountPageHtml('<p>no key</p>', 'pk_test_abc'), /exactly once/);
  assert.throws(() => accountPageHtml(template + template, 'pk_test_abc'), /exactly once/);
  const policy = accountPagePolicy('https://fixture.clerk.accounts.dev', true);
  for (const directive of ["script-src 'self' https://fixture.clerk.accounts.dev https://challenges.cloudflare.com https://*.protect.clerk.com",
    "connect-src 'self' https://fixture.clerk.accounts.dev https://*.protect.clerk.com:*", "img-src 'self' data: https://img.clerk.com",
    "frame-src https://challenges.cloudflare.com https://*.protect.clerk.com", "frame-ancestors 'none'", "base-uri 'none'", "object-src 'none'",
    "form-action 'self'", "worker-src 'self' blob:", "style-src 'self' 'unsafe-inline'", 'upgrade-insecure-requests']) {
    assert(policy.split('; ').includes(directive), directive);
  }
  assert(!accountPagePolicy('https://fixture.clerk.accounts.dev', false).includes('upgrade-insecure-requests'), 'local development is plain HTTP');
  assert.doesNotMatch(policy, /unsafe-eval/);
  assert.doesNotMatch(policy.split('; ').find(directive => directive.startsWith('script-src')), /unsafe-inline/, 'no inline script');
  assert.deepEqual([...new Set(policy.match(/[^\s;]*\*[^\s;]*/g))], ['https://*.protect.clerk.com', 'https://*.protect.clerk.com:*'], 'the only wildcard is Clerk\'s own screening domain');

  console.log('account session route checks passed');
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exitCode = 1; });
