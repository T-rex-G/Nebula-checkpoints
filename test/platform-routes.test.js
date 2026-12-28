'use strict';
/*
 * The platform's own routes, over HTTP (D12), on their registrations in
 * apps/api/src/http/routes: the probes, the public files, the addresses of the
 * earlier application, the build's identity and the fallback.
 *
 * What each must hold: health that names no release, and readiness that drains
 * for maintenance and for a database that does not answer; a security.txt
 * whose canonical origin is the configured HTTPS one and whose expiry never
 * lapses; every page of the earlier application leading to /account, and the
 * worker that retires its own; and a 404, not a way in, for an API path or a
 * file that is not there. Where they stand among the pipeline's steps is
 * test/architecture-oracles.test.js's.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const express = require('express');
const routes = require('../apps/api/src/http/routes/index.ts');

const files = fs.mkdtempSync(path.join(os.tmpdir(), 'platform-routes-'));
/* Under a folder with a dot before its name, as a checkout may be: that hides no file which is served. */
const webRoot = path.join(files, '.work', 'web');
fs.mkdirSync(path.join(webRoot, 'assets'), { recursive: true });
fs.writeFileSync(path.join(webRoot, 'assets', 'apple-touch-icon.png'), Buffer.from('PNGicon'));

function harness(settings = {}) {
  const calls = [];
  const state = { ready: true, readiness: { ok: true, state: 'connected' }, poolFails: false };
  const app = express();
  routes.registerProbeRoutes(app, {
    maintenance: !!settings.maintenance, bootId: 'boot-1',
    databaseReady: async () => { calls.push(['ready']); return state.ready; },
    selectOne: async () => { calls.push(['select']); if (state.poolFails) throw new Error('connection reset'); },
    readiness: () => state.readiness, migration: () => '20261026_latest',
    invalidateDatabaseReady: reason => { calls.push(['invalidate', reason]); state.readiness = { ok: false, state: reason }; }
  });
  routes.registerPublicFileRoutes(app, {
    securityContact: () => 'mailto:security@nebula.example', configuredOrigin: () => settings.origin || '', webRoot
  });
  routes.registerWebShellRoutes(app);
  app.get('/account', (req, res) => res.send('the account page'));
  routes.registerVersionRoute(app, { product: 'Nebulavisory', releaseTreeSha256: 'a'.repeat(64), servedAssetsSha256: 'f'.repeat(64), serverRuntime: settings.runtime || { mode: 'native-ts' } });
  routes.registerShellFallback(app);
  return { app, calls, state };
}

async function serve(app, run) {
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  const port = server.address().port;
  /* Not fetch: it would write the path its own way, and follow what is answered. */
  const call = (method, route, { host } = {}) => new Promise((resolve, reject) => {
    const outgoing = http.request({ host: '127.0.0.1', port, method, path: route, headers: { host: host || `127.0.0.1:${port}` } }, response => {
      const chunks = [];
      response.on('data', chunk => chunks.push(chunk));
      response.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try { json = JSON.parse(text); } catch {}
        resolve({ status: response.statusCode, headers: response.headers, text, json });
      });
    });
    outgoing.on('error', reject);
    outgoing.end();
  });
  try { await run(call); } finally { await new Promise(resolve => server.close(resolve)); }
}

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  /* ---- Health and readiness ---- */
  {
    const { app, calls, state } = harness();
    await serve(app, async call => {
      assert.deepEqual((await call('GET', '/healthz')).json, { ok: true, service: 'alive', maintenance: false, bootId: 'boot-1' }, 'health names no release');
      assert.deepEqual(calls, [], 'and asks the database nothing');
      assert.deepEqual((await call('GET', '/readyz')).json, { ok: true, database: 'connected', migration: '20261026_latest' });
      state.ready = false;
      state.readiness = { ok: false, state: 'migration-mismatch' };
      const behind = await call('GET', '/readyz');
      assert.deepEqual([behind.status, behind.json], [503, { ok: false, database: 'migration-mismatch', migration: '20261026_latest' }]);
      assert.equal(calls.filter(entry => entry[0] === 'select').length, 1, 'a database not ready is not asked again');
      state.ready = true;
      state.poolFails = true;
      const failed = await call('GET', '/readyz');
      assert.deepEqual([failed.status, failed.json.database], [503, 'unavailable']);
      assert.deepEqual(calls.at(-1), ['invalidate', 'unavailable'], 'a failed round trip sends readiness back to be checked');
    });
  }
  {
    const { app, calls } = harness({ maintenance: true });
    await serve(app, async call => {
      assert.equal((await call('GET', '/healthz')).json.service, 'maintenance', 'health stays green in maintenance');
      const ready = await call('GET', '/readyz');
      assert.deepEqual([ready.status, ready.headers['retry-after'], calls], [503, '120', []], 'maintenance drains, without a question to the database');
    });
  }

  /* ---- The public files ---- */
  {
    const { app } = harness({ origin: 'https://nebula.example///' });
    await serve(app, async call => {
      const security = await call('GET', '/.well-known/security.txt', { host: 'evil.example' });
      assert.match(security.text, /^Contact: mailto:security@nebula\.example\nExpires: \d{4}-\d{2}-\d{2}T00:00:00\.000Z\nPreferred-Languages: en\nCanonical: https:\/\/nebula\.example\/\.well-known\/security\.txt\n$/);
      const expires = Date.parse(/Expires: (\S+)/.exec(security.text)[1]);
      assert(expires > Date.now() + 181 * 86400000 && expires < Date.now() + 183 * 86400000, 'security.txt expires six months out');
      assert.equal((await call('GET', '/robots.txt')).text, 'User-agent: *\nAllow: /$\nDisallow: /api/\n');
      for (const icon of ['/apple-touch-icon.png', '/apple-touch-icon-precomposed.png']) assert.equal((await call('GET', icon)).text, 'PNGicon');
    });
  }
  {
    const { app } = harness({ origin: 'http://plain.example' });
    await serve(app, async call => {
      assert.match((await call('GET', '/.well-known/security.txt', { host: 'nebula.example' })).text, /Canonical: http:\/\/nebula\.example\//, 'an origin not over HTTPS is not trusted as canonical');
    });
  }

  /* ---- The addresses of the earlier application ---- */
  {
    const { app } = harness();
    await serve(app, async call => {
      for (const address of ['/', '/index.html', '/INDEX.html', '/settings/profile', '/repo/owner/name', '/workspaces/overview']) {
        const answer = await call('GET', address);
        assert.deepEqual([answer.status, answer.headers.location, answer.headers['cache-control']], [302, '/account', 'no-store'], `${address} leads to the account page`);
      }
      assert.equal((await call('GET', '/account')).text, 'the account page', 'which is no address of its own to be led from');
      const worker = await call('GET', '/sw.js');
      assert.deepEqual([worker.status, worker.headers['cache-control'], worker.headers['service-worker-allowed'], worker.headers['content-type'].split(';')[0]],
        [200, 'no-cache, no-store, must-revalidate', '/', 'application/javascript']);
      assert.match(worker.text, /registration\.unregister\(\)/, 'the earlier application\'s worker is replaced by one that retires itself');
      /* What the vendor route once served from disk or a CDN (ADR-091), a file that never was, and an API path: nothing leads anywhere. */
      for (const missing of ['/.env', '/.git/HEAD', '/package.json', '/vendor/marked/15.0.12/marked.min.js', '/build/app-old.js', '/manifest.webmanifest']) {
        const answer = await call('GET', missing);
        assert.deepEqual([answer.status, answer.text, answer.headers['cache-control']], [404, 'Not found\n', 'no-store'], `${missing} is not there`);
      }
      const api = await call('GET', '/api/nope');
      assert.deepEqual([api.status, api.json], [404, { error: 'Not found' }]);
    });
  }

  /* ---- The build ---- */
  {
    const { app } = harness({ runtime: { mode: 'compiled', buildSha256: 'b'.repeat(64) } });
    await serve(app, async call => {
      assert.deepEqual((await call('GET', '/api/version')).json, {
        product: 'Nebulavisory', releaseTreeSha256: 'a'.repeat(64), servedAssetsSha256: 'f'.repeat(64), serverRuntime: 'compiled', serverBuildSha256: 'b'.repeat(64)
      }, 'the build is named by digest, never by version');
    });
  }

  fs.rmSync(files, { recursive: true, force: true });
  console.log('platform routes passed');
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exit(1); });
