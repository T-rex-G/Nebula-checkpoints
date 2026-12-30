'use strict';

/*
 * The API's addresses (apps/api/src/composition/account-route-table.ts and the
 * two steps of http/pipeline/account-route-policy.ts), without a database.
 *
 *   - Totality: the table names every /api route the server registers, once,
 *     and none that is gone. Dropping a row or inventing one is caught (a
 *     mutation of each).
 *   - Every route the earlier product had, as the NX-0 ledger recorded them,
 *     is still a route of this server or lies under exactly one retired
 *     prefix, and no route of this server lies under one.
 *   - A retired address answers 410 by every method and however it is spelled;
 *     an unknown one, another method or an encoded spelling is the API's 404.
 *     Neither reaches a handler or a body parser, and a retired one is answered
 *     before admission.
 *   - A table that names a route twice, a path outside /api or a method no
 *     route uses is refused at start.
 */
const assert = require('node:assert/strict');
const http = require('node:http');
const path = require('node:path');
const express = require('express');
const { ROUTE_RETIRED, accountRoutePolicy, retiredRoute } = require('../apps/api/src/http/pipeline/index.ts');
const { ACCOUNT_ROUTE_TABLE, RETIRED_PREFIXES } = require('../apps/api/src/composition/account-route-table.ts');
const { routePolicy } = require('./oracles/route-policy');

const root = path.join(__dirname, '..');

/* What the table leaves out, names twice, or names although the server does not have it. */
function totality(registered, table) {
  return {
    missing: registered.filter(route => !table.includes(route)),
    twice: table.filter((route, at) => table.indexOf(route) !== at),
    stale: table.filter(route => !registered.includes(route))
  };
}
const registered = routePolicy(root).sequence.filter(entry => entry.kind === 'route' && entry.path.startsWith('/api')).map(route => `${route.method} ${route.path}`);
const table = ACCOUNT_ROUTE_TABLE.map(([method, route]) => `${method} ${route}`);
assert.equal(registered.length, 54, 'the account\'s own routes, the native plane\'s and the build\'s identity');
assert.deepEqual(totality(registered, table), { missing: [], twice: [], stale: [] }, 'every /api route is named once');
assert.deepEqual(totality(registered, table.filter(route => route !== 'GET /api/account')).missing, ['GET /api/account'], 'a route left out is caught');
assert.deepEqual(totality(registered, [...table, 'GET /api/gone']).stale, ['GET /api/gone'], 'a row for a route that is gone is caught');
assert.deepEqual(totality(registered, [...table, table[0]]).twice, [table[0]], 'a route named twice is caught');

/* ---- What the earlier product answered ---- */
{
  const under = address => RETIRED_PREFIXES.filter(prefix => address === prefix || address.startsWith(`${prefix}/`));
  for (const [, route] of ACCOUNT_ROUTE_TABLE) assert.deepEqual(under(route), [], `${route} is not retired`);
  const ledger = require('../docs/architecture/mission/NX0_LEDGER.json');
  const old = ledger.surfaces.filter(row => row.surface === 'route' && /^\/(?:api|hooks)(?:\/|$)/.test(row.path));
  assert.equal(old.length, 190, 'the ledger records the earlier product\'s API and hook routes');
  const gone = old.filter(row => !table.includes(row.id));
  assert.equal(gone.length, 183, 'all but seven of them are gone');
  for (const row of gone) assert.equal(under(row.path).length, 1, `${row.id} is answered as retired`);
  for (const prefix of RETIRED_PREFIXES) {
    assert(gone.some(row => under(row.path).includes(prefix)), `${prefix} stands for a route the earlier product had`);
    assert.match(prefix, /^\/[a-z-]+(?:\/[a-z-]+)*$/, `${prefix} is an address, never a pattern`);
  }
}

/* ---- The two steps, in front of stand-ins for everything they keep a request from ---- */
async function serve(routes, prefixes) {
  const ran = [];
  const app = express();
  app.use([...prefixes], retiredRoute());
  app.use('/api', (req, res, next) => { ran.push('admission'); next(); });
  app.use('/api', accountRoutePolicy(routes));
  app.use((req, res, next) => { ran.push('body'); next(); }, express.json());
  app.all('/{*page}', (req, res) => { ran.push(`${req.method} ${req.path}`); res.json({ ok: true }); });
  const server = http.createServer(app);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const ask = (route, method = 'GET', body) => new Promise((resolve, reject) => {
    ran.length = 0;
    /* Not fetch: it would write the path its own way before sending it. */
    const request = http.request({ host: '127.0.0.1', port, path: route, method, headers: { 'content-type': 'application/json' } }, response => {
      let text = '';
      response.on('data', chunk => { text += chunk; });
      response.on('end', () => resolve({ status: response.statusCode, type: response.headers['content-type'], cache: response.headers['cache-control'], text, ran: [...ran] }));
    });
    request.on('error', reject);
    request.end(body);
  });
  return { ask, close: () => new Promise(resolve => { server.closeAllConnections(); server.close(resolve); }) };
}

(async () => {
  const policy = await serve([['GET', '/api/version'], ['GET', '/api/workspaces/:workspaceId'], ['POST', '/api/account/session']], ['/hooks', '/api/repo']);
  try {
    for (const route of ['/api/version', '/api/VERSION', '/api/version/', '/api/version?x=1', '/api/workspaces/W1']) {
      const answer = await policy.ask(route);
      assert.deepEqual([answer.status, answer.ran.length], [200, 3], `${route} goes on, past admission and the body, to its handler`);
    }
    assert.deepEqual((await policy.ask('/api/account/session', 'POST', '{}')).ran, ['admission', 'body', 'POST /api/account/session']);
    for (const [route, method] of [
      ['/api/%76ersion', 'GET'], ['/api/version', 'PUT'], ['/api/version', 'OPTIONS'], ['/api/version/more', 'GET'], ['/api/never-registered', 'GET'],
      ['/api/workspaces', 'GET'], ['/api/workspaces/W1/export', 'GET'], ['/api/repository', 'GET'], ['/api', 'GET'], ['/api/%72epo/a/b', 'POST']
    ]) {
      const answer = await policy.ask(route, method, method === 'GET' ? undefined : '{"x":1}');
      assert.deepEqual([answer.status, answer.text, answer.ran], [404, '{"error":"Not found"}', ['admission']], `${method} ${route} is no route: counted, then refused before its body`);
    }
    for (const route of ['/api/repo', '/api/repo/', '/api/REPO/a/b/contents/deep/file.txt', '/api/repo/a/b?ref=main', '/hooks', '/hooks/github/1', '/HOOKS/github/1/']) {
      for (const method of ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']) {
        const answer = await policy.ask(route, method, method === 'GET' ? undefined : '{"x":1}');
        assert.deepEqual([answer.status, answer.text, answer.cache, answer.ran], [410, JSON.stringify(ROUTE_RETIRED), 'no-store', []],
          `${method} ${route} is gone, before admission and before its body`);
        assert.match(answer.type, /^application\/problem\+json/);
      }
    }
    const head = await policy.ask('/api/repo/a/b', 'HEAD');
    assert.deepEqual([head.status, head.text, head.ran], [410, '', []]);
    assert.deepEqual((await policy.ask('/account')).ran, ['body', 'GET /account'], 'neither step touches an address outside the API and the prefixes');
  } finally {
    await policy.close();
  }

  for (const [routes, refused] of [
    [[['GET', '/api/version'], ['GET', '/api/version']], /named twice: GET \/api\/version/],
    [[['GET', '/account']], /is an \/api route: GET \/account/],
    [[['HEAD', '/api/version']], /no method the routes use: HEAD/],
    [[['constructor', '/api/version']], /no method the routes use: constructor/]
  ]) assert.throws(() => accountRoutePolicy(routes), refused);

  console.log(`account route policy tests passed (${table.length} routes, ${RETIRED_PREFIXES.length} retired prefixes)`);
})().catch(error => { console.error(error); process.exitCode = 1; });
