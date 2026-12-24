'use strict';

/*
 * The database readiness boundary in process (ADR-103), with a fake
 * lifecycle: open where no database is configured; the build and the trust
 * set always readable; a ready database passes; a mismatch refuses 503
 * DATABASE_SCHEMA_MISMATCH and anything else not ready 503 DATABASE_NOT_READY,
 * both no-store with their retry hint; a readiness check that never settles
 * or fails is refused once the bounded wait ends; nothing behind a refusal
 * runs. test/database-readiness-server.test.js holds it on the running
 * server against PostgreSQL.
 */
const assert = require('node:assert/strict');
const http = require('node:http');
const express = require('express');
const { apiDatabaseReadiness } = require('../apps/api/src/http/pipeline/database-readiness.ts');

/* A failed check closes every server it opened, so the process ends with the failure instead of waiting on them. */
const openServers = new Set();
function closeAll() { for (const server of openServers) { server.closeAllConnections(); server.close(); } openServers.clear(); }

process.exitCode = 1;
(async () => {
  async function serve(options) {
    let reached = 0;
    const app = express();
    app.use('/api', apiDatabaseReadiness(options));
    app.all('*', (req, res) => { reached += 1; res.json({ reached: true }); });
    const server = http.createServer(app);
    openServers.add(server);
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const ask = async (route, method = 'GET') => {
      const response = await fetch(`http://127.0.0.1:${server.address().port}${route}`, { method, signal: AbortSignal.timeout(10000) });
      const text = await response.text();
      let body = text;
      try { body = JSON.parse(text); } catch {}
      return { status: response.status, body, retryAfter: response.headers.get('retry-after'), cacheControl: response.headers.get('cache-control') };
    };
    return { ask, reached: () => reached, close: () => new Promise(resolve => server.close(resolve)) };
  }

  const never = () => new Promise(() => {});
  const cases = [
    ['no database configured', { configured: false, ready: never, state: () => 'unavailable' }, 200, null],
    ['ready', { configured: true, ready: async () => true, state: () => 'connected' }, 200, null],
    ['schema mismatch', { configured: true, ready: async () => false, state: () => 'migration-mismatch' }, 503, ['DATABASE_SCHEMA_MISMATCH', '60']],
    ['a role that may do too much', { configured: true, ready: async () => false, state: () => 'role-excess' }, 503, ['DATABASE_ROLE_EXCESS', '60']],
    ['waking', { configured: true, ready: async () => false, state: () => 'waking' }, 503, ['DATABASE_NOT_READY', '15']],
    ['unavailable', { configured: true, ready: async () => false, state: () => 'unavailable' }, 503, ['DATABASE_NOT_READY', '15']],
    ['a check that never settles', { configured: true, ready: never, state: () => 'waking', waitMs: 50 }, 503, ['DATABASE_NOT_READY', '15']],
    ['a check that fails', { configured: true, ready: async () => { throw new Error('boom'); }, state: () => 'unavailable' }, 503, ['DATABASE_NOT_READY', '15']]
  ];
  for (const [name, options, status, refusal] of cases) {
    const server = await serve(options);
    for (const [method, route] of [['GET', '/api/config'], ['POST', '/api/account/session'], ['DELETE', '/api/account/session'], ['GET', '/api/version/x'], ['POST', '/api/version']]) {
      const answer = await server.ask(route, method);
      assert.equal(answer.status, status, `${name}: ${method} ${route}`);
      if (refusal) {
        assert.equal(answer.body.code, refusal[0], `${name}: ${method} ${route}`);
        assert.equal(answer.retryAfter, refusal[1]);
        assert.equal(answer.cacheControl, 'no-store');
      }
    }
    for (const [method, route] of [['GET', '/api/version'], ['HEAD', '/api/version'], ['GET', '/api/account/keys'], ['HEAD', '/api/account/keys']]) {
      assert.equal((await server.ask(route, method)).status, 200, `${name}: ${method} ${route} stays readable`);
    }
    assert.equal(server.reached(), refusal ? 4 : 9, `${name}: nothing behind a refusal runs`);
    await server.close();
  }
  const started = Date.now();
  const slow = await serve({ configured: true, ready: never, state: () => 'waking', waitMs: 300 });
  assert.equal((await slow.ask('/api/config')).status, 503);
  assert(Date.now() - started < 2000, 'the wait ends at its bound');
  await slow.close();
  console.log(`  ok  ${cases.length} lifecycle states: open without a database, passes when ready, 503 by cause otherwise, bounded wait, version and trust set always readable`);
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exitCode = 1; closeAll(); });
