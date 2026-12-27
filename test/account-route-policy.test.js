'use strict';

/*
 * Account mode's route policy (NX-2 S1), without a database.
 *
 *   - Totality: every /api route the server registers has exactly one
 *     decision in the table, and the table decides no route that is gone.
 *     Dropping a decision or inventing one is caught (a mutation of each).
 *   - The step matches as the routes do: letter case and a trailing slash
 *     reach the same rule; an encoded spelling, another method or a path the
 *     table does not name is the API's 404.
 *   - An allowed route runs; a refused one never reaches its handler or a
 *     body parser; where accounts are off only the table's retirements
 *     apply, by the same ordering; the hook intake is retired only there.
 *   - A table that decides a route twice, names a path outside /api or a
 *     refusal no answer is written for is refused at start.
 */
const assert = require('node:assert/strict');
const http = require('node:http');
const path = require('node:path');
const express = require('express');
const { accountRoutePolicy, retiredHookIntake } = require('../apps/api/src/http/pipeline/index.ts');
const { ACCOUNT_ROUTE_TABLE } = require('../apps/api/src/composition/account-route-table.ts');
const { currentRoutePolicy } = require('./oracles/current-route-policy');

const root = path.join(__dirname, '..');
const key = rule => `${rule.method} ${rule.path}`;

/* What the table leaves undecided, decides twice, or decides for a route the server does not have. */
function totality(inventory, table) {
  const routes = new Set(inventory.map(key));
  const decided = table.map(key);
  return {
    undecided: [...routes].filter(route => !decided.includes(route)),
    twice: decided.filter((route, at) => decided.indexOf(route) !== at),
    stale: decided.filter(route => !routes.has(route))
  };
}

const inventory = currentRoutePolicy(root).sequence.filter(entry => entry.kind === 'route' && entry.path.startsWith('/api'));
assert(inventory.length >= 189, `the inventory holds every /api route (${inventory.length})`);
assert.deepEqual(totality(inventory, ACCOUNT_ROUTE_TABLE), { undecided: [], twice: [], stale: [] }, 'every /api route has exactly one decision');

/* The table is in the order the server registers the routes, so the rule a request meets first is the route the server would run. */
assert.deepEqual(ACCOUNT_ROUTE_TABLE.map(key), inventory.map(key), 'the table follows the registration order');

/* Mutations: a decision dropped, one invented, one repeated. */
{
  const dropped = ACCOUNT_ROUTE_TABLE.filter(rule => key(rule) !== 'GET /api/me');
  assert.deepEqual(totality(inventory, dropped).undecided, ['GET /api/me'], 'a route left without a decision is caught');
  const invented = [...ACCOUNT_ROUTE_TABLE, { method: 'GET', path: '/api/retired-long-ago', decision: 'allow' }];
  assert.deepEqual(totality(inventory, invented).stale, ['GET /api/retired-long-ago'], 'a decision for a route that is gone is caught');
  const repeated = [...ACCOUNT_ROUTE_TABLE, ACCOUNT_ROUTE_TABLE[0]];
  assert.deepEqual(totality(inventory, repeated).twice, [key(ACCOUNT_ROUTE_TABLE[0])], 'a route decided twice is caught');
}

/*
 * What the table allows is the account's own surface, what any page reads, and the routes bridged to the native control
 * plane, which decides them itself (NX-4, NX-5); nothing behind a GitHub session.
 */
{
  const allowed = ACCOUNT_ROUTE_TABLE.filter(rule => rule.decision === 'allow').map(key).sort();
  assert.deepEqual(allowed, [
    'DELETE /api/account/session', 'DELETE /api/assets/v1/sites/:assetId', 'DELETE /api/assets/v1/sites/:assetId/policy',
    'DELETE /api/code-security/v1/assets/:assetId/dependencies/consent', 'DELETE /api/code-security/v1/assets/:assetId/watch',
    'GET /api/account', 'GET /api/account/keys',
    'GET /api/alpha/status', 'GET /api/assets/v1/activity', 'GET /api/assets/v1/activity/stream', 'GET /api/assets/v1/connections/github/callback',
    'GET /api/assets/v1/connections/github/setup', 'GET /api/assets/v1/overview', 'GET /api/assets/v1/sites',
    'GET /api/assets/v1/sites/:assetId', 'GET /api/assets/v1/sites/:assetId/observations', 'GET /api/capabilities',
    'GET /api/code-security/v1/assets/:assetId/assurance',
    'GET /api/code-security/v1/assets/:assetId/changes', 'GET /api/code-security/v1/assets/:assetId/dependencies', 'GET /api/code-security/v1/assets/:assetId/dependencies/sbom',
    'GET /api/code-security/v1/assets/:assetId/findings/:findingId/decisions', 'GET /api/code-security/v1/assets/:assetId/relationships',
    'GET /api/code-security/v1/assets/:assetId/watch', 'GET /api/code-security/v1/assurance', 'GET /api/code-security/v1/findings', 'GET /api/code-security/v1/investigation', 'GET /api/code-security/v1/posture', 'GET /api/code-security/v1/scans',
    'GET /api/code-security/v1/scans/:scanId', 'GET /api/code-security/v1/watches', 'GET /api/config', 'GET /api/oauth/callback', 'GET /api/version', 'GET /api/workspaces/:workspaceId',
    'GET /api/workspaces/current', 'GET /api/workspaces/current/contract', 'POST /api/account/session', 'POST /api/alpha/end',
    'POST /api/assets/v1/connections/:connectionId/disconnect', 'POST /api/assets/v1/connections/:connectionId/verify',
    'POST /api/assets/v1/connections/github/start', 'POST /api/assets/v1/repositories/:assetId/deselect',
    'POST /api/assets/v1/repositories/:assetId/select', 'POST /api/assets/v1/sites', 'POST /api/assets/v1/sites/:assetId/challenge',
    'POST /api/assets/v1/sites/:assetId/observe', 'POST /api/assets/v1/sites/:assetId/policy', 'POST /api/assets/v1/sites/:assetId/verify',
    'POST /api/code-security/v1/assets/:assetId/assurance/records',
    'POST /api/code-security/v1/assets/:assetId/dependencies/consent',
    'POST /api/code-security/v1/assets/:assetId/findings/:findingId/decisions', 'POST /api/code-security/v1/assets/:assetId/head',
    'POST /api/code-security/v1/assets/:assetId/watch', 'POST /api/code-security/v1/assurance/policies/revoke', 'POST /api/code-security/v1/scans',
    'POST /api/code-security/v1/scans/:scanId/cancel'
  ]);
  const guarded = new Map(inventory.map(route => [key(route), route.guards]));
  for (const rule of ACCOUNT_ROUTE_TABLE.filter(one => one.decision === 'allow')) {
    const guards = guarded.get(key(rule));
    assert(!guards.some(guard => /^(auth|accountAuth|providerSessionAccess|requireGithubAppFeature)$/.test(guard)), `${key(rule)} is behind no GitHub guard`);
  }
  /* The routes the NX-0 ledger retires from the workbench and Pulsar are retired, and only those (NX-2). */
  const ledger = require('../docs/architecture/mission/NX0_LEDGER.json');
  const retiring = new Set(ledger.surfaces.filter(row => row.disposition === 'retire' && row.surface === 'route' && ['workbench', 'pulsar'].includes(row.owner)).map(row => row.id));
  assert.equal(retiring.size, 25);
  assert.deepEqual(ACCOUNT_ROUTE_TABLE.filter(rule => rule.decision === 'retired').map(key).sort(), [...retiring].sort(), 'the retired routes are the ledger\'s');
  for (const route of inventory.filter(one => /^(auth|accountAuth|providerSessionAccess)$/.test(one.guards[0] || ''))) {
    const expected = retiring.has(key(route)) ? 'retired' : 'provider-session';
    assert.equal(ACCOUNT_ROUTE_TABLE.find(rule => key(rule) === key(route)).decision, expected, `${key(route)} is refused as ${expected === 'retired' ? 'a retired route' : 'a GitHub session route'}`);
  }
}

/* The step itself, in front of a few stand-in routes. */
const ANSWERS = {
  'provider-session': res => res.status(401).json({ code: 'AUTH_REQUIRED' }),
  'github-sign-in': res => res.status(403).json({ code: 'LEGACY_SIGN_IN_CLOSED' }),
  'github-app': res => res.status(404).json({ code: 'GITHUB_APP_DISABLED' }),
  oauth: res => res.status(404).json({ error: 'OAuth not configured' }),
  'not-found': res => res.status(404).json({ error: 'Not found' }),
  retired: res => res.status(410).json({ code: 'ROUTE_RETIRED' })
};

async function serve(rules, scope) {
  const ran = [];
  const app = express();
  app.use('/api', accountRoutePolicy(rules, ANSWERS, scope));
  app.use(express.json());
  app.get('/api/config', (req, res) => { ran.push('config'); res.json({ ok: true }); });
  app.get('/api/unlisted', (req, res) => { ran.push('unlisted'); res.json({ ok: true }); });
  app.options('/api/config', (req, res) => { ran.push('options'); res.json({ ok: true }); });
  app.put('/api/repo/:owner/:repo/file', (req, res) => { ran.push(`file:${JSON.stringify(req.body)}`); res.json({ ok: true }); });
  app.get('/api/workspaces/:workspaceId', (req, res) => { ran.push(`workspace:${req.params.workspaceId}`); res.json({ ok: true }); });
  app.post('/api/repo/:owner/:repo/batch', (req, res) => { ran.push(`batch:${JSON.stringify(req.body)}`); res.json({ ok: true }); });
  app.get('/api/repo/:owner/:repo/contents/*', (req, res) => { ran.push('contents'); res.json({ ok: true }); });
  app.use('/api', (req, res) => res.status(404).json({ error: 'Not found' }));
  const server = http.createServer(app);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  const ask = async (route, method = 'GET', body) => {
    const response = await fetch(`${base}${route}`, { method, headers: { 'content-type': 'application/json' }, body });
    return [response.status, await response.json().catch(() => null)];
  };
  return { ask, ran, close: () => new Promise(resolve => server.close(resolve)) };
}

const RULES = [
  { method: 'GET', path: '/api/config', decision: 'allow' },
  { method: 'GET', path: '/api/workspaces/:workspaceId', decision: 'allow' },
  { method: 'POST', path: '/api/repo/:owner/:repo/batch', decision: 'provider-session' },
  { method: 'GET', path: '/api/repo/:owner/:repo/contents/*', decision: 'provider-session' }
];

(async () => {
  const policy = await serve(RULES);
  try {
    assert.deepEqual(await policy.ask('/api/config'), [200, { ok: true }], 'an allowed route runs');
    assert.deepEqual(await policy.ask('/api/CONFIG'), [200, { ok: true }], 'letter case reaches the rule the route has');
    assert.deepEqual(await policy.ask('/api/config/'), [200, { ok: true }], 'and so does a trailing slash');
    assert.deepEqual(await policy.ask('/api/%63onfig'), [404, { error: 'Not found' }], 'an encoded spelling is no route, as it is to the routes');
    assert.deepEqual(await policy.ask('/api/config', 'PUT', '{}'), [404, { error: 'Not found' }], 'another method is no route');
    assert.deepEqual(await policy.ask('/api/config', 'OPTIONS'), [404, { error: 'Not found' }], 'an OPTIONS request is no route either');
    assert.deepEqual(await policy.ask('/api/never-registered'), [404, { error: 'Not found' }], 'a path the table does not name is the API 404');
    assert.deepEqual(await policy.ask('/api/workspaces/W1'), [200, { ok: true }], 'a path parameter reaches the allowed route');
    assert.deepEqual(await policy.ask('/api/repo/a/b/batch', 'POST', JSON.stringify({ commit: 'x' })), [401, { code: 'AUTH_REQUIRED' }], 'a refused write answers before its body');
    assert.deepEqual(await policy.ask('/api/repo/a/b/contents/deep/file.txt'), [401, { code: 'AUTH_REQUIRED' }], 'a wildcard route is refused at any depth');
    assert.deepEqual(policy.ran, ['config', 'config', 'config', 'workspace:W1'], 'a refused route reaches neither the body parser nor its handler');
  } finally {
    await policy.close();
  }

  const open = await serve(null);
  try {
    assert.deepEqual(await open.ask('/api/repo/a/b/batch', 'POST', JSON.stringify({ commit: 'x' })), [200, { ok: true }], 'where accounts are off the step decides nothing');
    assert.deepEqual(open.ran, ['batch:{"commit":"x"}']);
  } finally {
    await open.close();
  }

  /*
   * Where accounts are off (the GitHub profile, NX-2 closure): only the
   * table's retirements apply. A retired route answers 410 before its body is
   * read; every other decision lets its route through to the guards it has
   * always met; a path the table does not name goes on to the routes.
   */
  const RETIRED_RULES = [...RULES, { method: 'PUT', path: '/api/repo/:owner/:repo/file', decision: 'retired' }];
  const github = await serve(RETIRED_RULES, 'retired-only');
  try {
    assert.deepEqual(await github.ask('/api/repo/a/b/file', 'PUT', JSON.stringify({ content: 'x' })), [410, { code: 'ROUTE_RETIRED' }], 'a retired route is gone in the GitHub profile too, before its body');
    assert.deepEqual(await github.ask('/api/REPO/a/b/FILE/', 'PUT', '{}'), [410, { code: 'ROUTE_RETIRED' }], 'however it is spelled');
    assert.deepEqual(await github.ask('/api/repo/a/b/batch', 'POST', JSON.stringify({ commit: 'x' })), [200, { ok: true }], 'a route refused only where accounts sign in runs');
    assert.deepEqual(await github.ask('/api/unlisted'), [200, { ok: true }], 'a route the table does not name goes on to the routes');
    assert.deepEqual(await github.ask('/api/never-registered'), [404, { error: 'Not found' }], 'and a path no route has is still the API 404');
    assert.deepEqual(await github.ask('/api/config', 'OPTIONS'), [200, { ok: true }], 'OPTIONS meets what it met before, not an answer the step writes');
    assert.deepEqual(await github.ask('/api/repo/a/b/file', 'OPTIONS'), [404, { error: 'Not found' }], 'even for a retired path');
    assert.deepEqual(github.ran, ['batch:{"commit":"x"}', 'unlisted', 'options'], 'the retired route reached neither the body parser nor its handler');
  } finally {
    await github.close();
  }
  const account = await serve(RETIRED_RULES, 'account');
  try {
    assert.deepEqual(await account.ask('/api/unlisted'), [404, { error: 'Not found' }], 'where accounts sign in an unnamed route is still the 404');
    assert.deepEqual(await account.ask('/api/repo/a/b/file', 'PUT', '{}'), [410, { code: 'ROUTE_RETIRED' }], 'and a retired one 410');
    assert.deepEqual(account.ran, []);
  } finally {
    await account.close();
  }

  /* Where accounts sign in the hook intake is retired, for every method and path under it; elsewhere it is open. */
  for (const accountsSignIn of [true, false]) {
    const app = express();
    app.use('/hooks', retiredHookIntake(accountsSignIn));
    app.post('/hooks/github/:hookId', express.raw({ type: 'application/json' }), (req, res) => res.json({ read: true }));
    const server = http.createServer(app);
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const base = `http://127.0.0.1:${server.address().port}`;
    try {
      for (const [method, route] of [['POST', '/hooks/github/1'], ['GET', '/hooks/github/1'], ['POST', '/hooks/anything']]) {
        const response = await fetch(`${base}${route}`, { method, headers: { 'content-type': 'application/json' }, body: method === 'POST' ? '{"zen":"x"}' : undefined });
        if (accountsSignIn) {
          assert.equal(response.status, 410, `${method} ${route} is retired where accounts sign in`);
          assert.equal((await response.json()).code, 'ROUTE_RETIRED');
        } else {
          assert.equal(response.status, method === 'POST' && route === '/hooks/github/1' ? 200 : 404, `${method} ${route} goes on to the intake elsewhere`);
        }
      }
    } finally {
      await new Promise(resolve => server.close(resolve));
    }
  }

  /*
   * A pattern never stands in for a route registered before it: an allowed
   * workspace id after a refused literal leaves the literal refused (the
   * review's case), whichever kind each is.
   */
  const shadow = await serve([
    { method: 'GET', path: '/api/workspaces/export', decision: 'provider-session' },
    { method: 'GET', path: '/api/workspaces/:workspaceId', decision: 'allow' }
  ]);
  try {
    assert.deepEqual(await shadow.ask('/api/workspaces/export'), [401, { code: 'AUTH_REQUIRED' }], 'the literal registered first keeps its refusal');
    assert.deepEqual(await shadow.ask('/api/workspaces/W2'), [200, { ok: true }], 'and the pattern after it still allows its own');
  } finally {
    await shadow.close();
  }

  /*
   * Over the real table: for every route, a request spelled for it meets the
   * decision of the route the server would actually run -- found by a stand-in
   * server registering every route in the same order, without the policy.
   */
  {
    const fillFor = route => route.path.replace(/:[A-Za-z]+/g, 'p').replace(/\*/g, 'a');
    const verbs = { GET: 'get', POST: 'post', PUT: 'put', PATCH: 'patch', DELETE: 'delete' };
    const mirror = (withPolicy, scope) => {
      const app = express();
      if (withPolicy) app.use('/api', accountRoutePolicy(ACCOUNT_ROUTE_TABLE, Object.fromEntries(Object.keys(ANSWERS).map(name => [name, res => res.status(418).json({ refused: name })])), scope));
      for (const route of inventory) app[verbs[route.method]](route.path, (req, res) => res.json({ ran: key(route) }));
      app.use((req, res) => res.status(404).json({ ran: null }));
      return app;
    };
    const listen = async app => {
      const server = http.createServer(app);
      await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
      return { base: `http://127.0.0.1:${server.address().port}`, close: () => new Promise(resolve => server.close(resolve)) };
    };
    const [plain, guarded, github] = [await listen(mirror(false)), await listen(mirror(true)), await listen(mirror(true, 'retired-only'))];
    try {
      const decisionOf = new Map(ACCOUNT_ROUTE_TABLE.map(rule => [key(rule), rule.decision]));
      let retiredEverywhere = 0;
      for (const route of inventory) {
        const ask = async base => (await fetch(`${base}${fillFor(route)}`, { method: route.method })).json();
        const ran = (await ask(plain.base)).ran;
        const answer = await ask(guarded.base);
        const decision = decisionOf.get(ran);
        assert.deepEqual(answer, decision === 'allow' ? { ran } : { refused: decision }, `${key(route)} meets the decision of ${ran}, the route the server would run`);
        /* The GitHub profile: the same route retired, and every other one run, by the same ordering. */
        assert.deepEqual(await ask(github.base), decision === 'retired' ? { refused: 'retired' } : { ran }, `${key(route)} in the GitHub profile`);
        if (decision === 'retired') retiredEverywhere += 1;
      }
      assert.equal(retiredEverywhere, ACCOUNT_ROUTE_TABLE.filter(rule => rule.decision === 'retired').length, 'every retired route is retired in the GitHub profile too');
    } finally {
      await plain.close();
      await guarded.close();
      await github.close();
    }
  }

  /* An empty table decides nothing open: every route is the API 404, and totality names every route as undecided. */
  const empty = await serve([]);
  try {
    assert.deepEqual(await empty.ask('/api/config'), [404, { error: 'Not found' }], 'an empty table allows nothing');
    assert.deepEqual(empty.ran, [], 'and runs no handler');
  } finally {
    await empty.close();
  }
  assert.equal(totality(inventory, []).undecided.length, inventory.length, 'an empty table leaves every route undecided');

  assert.throws(() => accountRoutePolicy([RULES[0], RULES[0]], ANSWERS), /decided twice/);
  assert.throws(() => accountRoutePolicy([{ method: 'GET', path: '/healthz', decision: 'allow' }], ANSWERS), /an \/api route/);
  assert.throws(() => accountRoutePolicy([{ method: 'GET', path: '/api/x', decision: 'refused-somehow' }], ANSWERS), /No answer is written/);
  assert.throws(() => accountRoutePolicy([{ method: 'TRACE', path: '/api/x', decision: 'allow' }], ANSWERS), /names no method/);

  console.log(`account route policy tests passed (${ACCOUNT_ROUTE_TABLE.length} decisions over ${inventory.length} routes)`);
})().catch(error => { console.error(error); process.exit(1); });
