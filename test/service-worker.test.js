'use strict';

/*
 * The service worker as it is served, asked what it does: the built
 * /sw.js (scripts/build-web.js, from apps/web/src/offline/sw.ts) run with a
 * worker's globals stood in, its events dispatched, and what it asked of the
 * network and the caches recorded.
 *
 * Installing keeps the shell the build listed under its version and warms
 * the faces it names, a face that cannot be had leaving the rest; activating
 * lets go of the shells of other versions and of the shared API caches that
 * came before the private ones; a purge lets go of every private cache and of
 * nothing else. A request that is not a read, or is another origin's, is left
 * to the browser. An API read is asked of the network, never of the
 * browser's own HTTP cache: a live-only one refuses in its own words when the
 * network is gone; a private one is kept only for the account and the
 * repository it was asked for, fresh, small and of a kind worth keeping, and
 * given back offline only while it is fresh, the private cache held to its
 * count. A page is asked of the network, the shell standing in offline; the
 * shell's files come from the cache, a file not held fetched and kept.
 *
 * NV_SW names another built worker to ask the same questions of.
 */

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const POLICY = require('../packages/contracts/src/offline-cache-policy.ts');

const WORKER = process.env.NV_SW || path.join(__dirname, '..', 'dist', 'web', 'sw.js');
const source = fs.readFileSync(WORKER, 'utf8');
const ORIGIN = 'https://nebulavisory.test';
const SCOPE = 'scope_0123456789abcdef';
const REPO = 'github:octo/repo';
const CACHE = POLICY.cacheNameForScope(SCOPE);

const checks = [];
const check = (name, run) => checks.push([name, run]);

/* Cache storage, in memory, and every change made to it. */
function storage() {
  const named = new Map();
  const log = [];
  const href = request => (typeof request === 'string' ? new URL(request, ORIGIN).href : request.url);
  function cacheOf(name) {
    if (!named.has(name)) named.set(name, new Map());
    const entries = named.get(name);
    return {
      async addAll(list) { log.push(['addAll', name, [...list]]); for (const url of list) entries.set(href(url), new Response(`shell ${url}`)); },
      async put(request, response) { log.push(['put', name, href(request)]); entries.set(href(request), response); },
      async match(request) { const hit = entries.get(href(request)); return hit ? hit.clone() : undefined; },
      async keys() { return [...entries.keys()].map(url => new Request(url)); },
      async delete(request) { log.push(['deleteEntry', name, href(request)]); return entries.delete(href(request)); }
    };
  }
  const caches = {
    async keys() { return [...named.keys()]; },
    async open(name) { return cacheOf(name); },
    async delete(name) { log.push(['delete', name]); return named.delete(name); },
    async match(request) {
      for (const name of named.keys()) { const hit = await cacheOf(name).match(request); if (hit) return hit; }
      return undefined;
    }
  };
  return { caches, log, named, cacheOf };
}

/* The worker loaded over a stand-in network; its listeners, and what it asked. */
function worker({ network = async () => new Response('{}', { headers: { 'content-type': 'application/json' } }) } = {}) {
  const listeners = new Map();
  const store = storage();
  const asked = [];
  const life = [];
  const self = {
    addEventListener(type, handler) { listeners.set(type, handler); },
    location: { origin: ORIGIN },
    skipWaiting() { life.push('skipWaiting'); return Promise.resolve(); },
    clients: { claim() { life.push('claim'); return Promise.resolve(); } }
  };
  self.self = self;
  const fetch = async (request, init) => {
    /* Recorded as plain data: what the worker builds belongs to its own realm. */
    asked.push([typeof request === 'string' ? request : request.url, init === undefined ? null : JSON.parse(JSON.stringify(init))]);
    return network(request, init);
  };
  const context = vm.createContext({ self, caches: store.caches, fetch, Response, Request, Headers, URL, console, Date, Promise });
  vm.runInContext(source, context);
  /* An extendable event: what it waits on, and what it answers with. */
  async function dispatch(type, fields = {}) {
    const waits = [];
    let answer;
    let answered = false;
    listeners.get(type)({ ...fields, waitUntil: promise => waits.push(promise), respondWith: value => { answered = true; answer = value; } });
    await Promise.all(waits);
    return { answered, answer: answered ? await answer : undefined, waited: waits.length };
  }
  return { listeners, store, asked, life, dispatch };
}

const apiRead = (pathname, headers = { [POLICY.OFFLINE_SCOPE_HEADER]: SCOPE, [POLICY.OFFLINE_REPO_HEADER]: REPO }) =>
  new Request(`${ORIGIN}${pathname}`, { headers });
const kept = (body, { scope = SCOPE, repo = REPO, type = 'application/json', status = 200, length = null } = {}) => new Response(body, {
  status, headers: { 'content-type': type, [POLICY.OFFLINE_SCOPE_HEADER]: scope, [POLICY.OFFLINE_REPO_HEADER]: repo, ...(length === null ? {} : { 'content-length': String(length) }) }
});
const offline = async () => { throw new TypeError('Failed to fetch'); };
const settle = () => new Promise(resolve => setTimeout(resolve, 0));

/* The shell the build wrote in, read from the worker as served: its version's cache, and the lists. */
function shellOf() {
  const precache = [];
  const w = worker();
  return w.dispatch('install').then(() => {
    const added = w.store.log.find(entry => entry[0] === 'addAll');
    assert.ok(added, 'installing keeps a shell');
    precache.push(...added[2]);
    return { name: added[1], precache, warm: w.asked.map(([url]) => url) };
  });
}

check('installing keeps the shell the build listed under its version, warms the faces, and takes over', async () => {
  const failing = new Set();
  const w = worker({ network: async request => {
    const url = String(request);
    if (failing.has(url)) throw new TypeError('Failed to fetch');
    return new Response(`face ${url}`, { status: url.endsWith('missing.woff2') ? 404 : 200 });
  } });
  const done = await w.dispatch('install');
  assert.strictEqual(done.waited, 1, 'installing waits for the shell');
  const added = w.store.log.filter(entry => entry[0] === 'addAll');
  assert.strictEqual(added.length, 1);
  const [, name, list] = added[0];
  assert.match(name, /^nv-static-[0-9a-f]{16}$/, 'one cache, named for the shell\'s version');
  assert.ok(list.includes('/') && list.some(url => /^\/build\/index-[\w-]+\.js$/.test(url)) && list.some(url => /^\/build\/index-[\w-]+\.css$/.test(url)), 'the page, its script and its styles are in the shell');
  assert.ok(list.every(url => url.startsWith('/')), 'only this origin\'s files');
  for (const [url, init] of w.asked) assert.deepStrictEqual(init, { cache: 'no-store' }, `${url}: a face is warmed past the browser's HTTP cache`);
  const warmed = w.asked.map(([url]) => url);
  assert.ok(warmed.length > 0 && warmed.every(url => /\.woff2$/.test(url)), 'the faces are warmed');
  assert.deepStrictEqual(w.store.log.filter(entry => entry[0] === 'put').map(entry => entry[2]).sort(), warmed.map(url => new URL(url, ORIGIN).href).sort());
  assert.deepStrictEqual(w.life, ['skipWaiting'], 'and it takes over without waiting for the last page to close');
  /* A face that cannot be had leaves the shell installed. */
  const shell = await shellOf();
  const lost = worker({ network: async request => { if (String(request) === shell.warm[0]) throw new TypeError('Failed to fetch'); return new Response('face'); } });
  await lost.dispatch('install');
  assert.deepStrictEqual(lost.life, ['skipWaiting']);
  assert.strictEqual(lost.store.log.filter(entry => entry[0] === 'put').length, shell.warm.length - 1);
  const notFound = worker({ network: async () => new Response('', { status: 404 }) });
  await notFound.dispatch('install');
  assert.deepStrictEqual(notFound.store.log.filter(entry => entry[0] === 'put'), [], 'a face not found is not kept');
});

check('activating lets go of other versions\' shells and the shared API caches, keeping this shell and the private ones', async () => {
  const shell = await shellOf();
  const w = worker();
  for (const name of ['nv-static-0000000000000000', shell.name, 'nv-api-perm', 'nv-api', CACHE, 'third-party']) await w.store.caches.open(name);
  await w.dispatch('activate');
  assert.deepStrictEqual(w.store.log.filter(entry => entry[0] === 'delete').map(entry => entry[1]).sort(), ['nv-api', 'nv-api-perm', 'nv-static-0000000000000000']);
  assert.deepStrictEqual([...w.store.named.keys()].sort(), [CACHE, shell.name, 'third-party'].sort());
  assert.deepStrictEqual(w.life, ['claim'], 'and it serves the pages already open');
});

check('a purge lets go of every private cache and of nothing else; any other message changes nothing', async () => {
  const shell = await shellOf();
  const w = worker();
  for (const name of [shell.name, CACHE, POLICY.cacheNameForScope('another_scope_000000'), 'nv-api', 'third-party']) await w.store.caches.open(name);
  for (const data of [null, undefined, {}, { type: 'NV_PURGE' }, 'NV_PURGE_PRIVATE_DATA']) {
    const quiet = await w.dispatch('message', { data });
    assert.strictEqual(quiet.waited, 0, `${JSON.stringify(data)}: nothing to wait for`);
  }
  assert.deepStrictEqual(w.store.log, []);
  const purged = await w.dispatch('message', { data: { type: 'NV_PURGE_PRIVATE_DATA' } });
  assert.strictEqual(purged.waited, 1);
  assert.deepStrictEqual([...w.store.named.keys()].sort(), [shell.name, 'nv-api', 'third-party'].sort());
});

check('a request that is not a read, or is another origin\'s, is left to the browser', async () => {
  const w = worker();
  for (const request of [new Request(`${ORIGIN}/api/repo/o/r/tree`, { method: 'POST' }), new Request(`${ORIGIN}/build/index.js`, { method: 'POST' }), new Request(`${ORIGIN}/sandbox/demo`, { method: 'PUT' }), new Request('https://elsewhere.test/api/repos'), new Request('https://elsewhere.test/app.js')]) {
    const done = await w.dispatch('fetch', { request });
    assert.strictEqual(done.answered, false, request.url);
  }
  assert.deepStrictEqual(w.asked, []);
});

check('a live-only API read is asked of the network past the HTTP cache, and refused in its own words offline', async () => {
  for (const request of [apiRead('/api/repo/o/r/governance/digital-twin'), apiRead('/api/me'), apiRead('/api/repo/o/r/tree', {}), apiRead('/api/repo/o/r/unknown-route')]) {
    const online = worker({ network: async () => new Response('{"ok":true}', { headers: { 'content-type': 'application/json' } }) });
    const done = await online.dispatch('fetch', { request });
    assert.deepStrictEqual(await done.answer.json(), { ok: true }, request.url);
    assert.deepStrictEqual(online.asked.map(([, init]) => init), [{ cache: 'no-store' }]);
    await settle();
    assert.deepStrictEqual(online.store.log, [], `${request.url}: nothing kept`);
    const away = worker({ network: offline });
    const refused = await away.dispatch('fetch', { request });
    assert.strictEqual(refused.answer.status, 503);
    assert.strictEqual(refused.answer.headers.get('cache-control'), 'no-store');
    assert.deepStrictEqual(await refused.answer.json(), { error: 'This view requires a live connection' });
  }
});

check('a private API read is kept only for its account and repository, fresh, small and of a kind worth keeping', async () => {
  const request = () => apiRead('/api/repo/o/r/tree');
  const cases = [
    ['bound and JSON', kept('[1]'), true],
    ['text', kept('a', { type: 'text/plain' }), true],
    ['another account', kept('[1]', { scope: 'another_scope_000000' }), false],
    ['another repository', kept('[1]', { repo: 'github:octo/other' }), false],
    ['unbound', new Response('[1]', { headers: { 'content-type': 'application/json' } }), false],
    ['an image', kept('x', { type: 'image/png' }), false],
    ['said to be too large', kept('[1]', { length: POLICY.MAX_RESPONSE_BYTES + 1 }), false],
    ['too large', kept('x'.repeat(POLICY.MAX_RESPONSE_BYTES + 1), { type: 'text/plain' }), false],
    ['not found', kept('[]', { status: 404 }), false],
    ['partial', kept('[]', { status: 206 }), false]
  ];
  for (const [name, response, keep] of cases) {
    const w = worker({ network: async () => response });
    const done = await w.dispatch('fetch', { request: request() });
    assert.strictEqual(done.answer.status, response.status, `${name}: the network's answer is given back`);
    assert.deepStrictEqual(w.asked.map(([, init]) => init), [{ cache: 'no-store' }]);
    await settle(); await settle();
    const puts = w.store.log.filter(entry => entry[0] === 'put');
    assert.deepStrictEqual(puts.map(([, cache]) => cache), keep ? [CACHE] : [], `${name}: kept ${keep}`);
    if (keep) {
      const stored = await w.store.cacheOf(CACHE).match(request());
      assert.ok(Number(stored.headers.get('x-nv-cached-at')) > 0);
      assert.strictEqual(stored.headers.get('x-nv-cache-bytes'), String((await response.clone().arrayBuffer()).byteLength));
      assert.strictEqual(stored.headers.get('cache-control'), 'private, max-age=0, must-revalidate');
    }
  }
});

check('offline, a private read is given back while it is fresh, let go of once stale, and refused when never kept', async () => {
  const w = worker({ network: offline });
  const cache = w.store.cacheOf(CACHE);
  const fresh = new Response('[1]', { headers: { 'x-nv-cached-at': String(Date.now() - 1000) } });
  await cache.put(apiRead('/api/repo/o/r/tree'), fresh);
  const served = await w.dispatch('fetch', { request: apiRead('/api/repo/o/r/tree') });
  assert.deepStrictEqual(await served.answer.json(), [1]);
  await cache.put(apiRead('/api/repo/o/r/commits'), new Response('[2]', { headers: { 'x-nv-cached-at': String(Date.now() - POLICY.TTL_MS - 1) } }));
  const stale = await w.dispatch('fetch', { request: apiRead('/api/repo/o/r/commits') });
  assert.strictEqual(stale.answer.status, 503);
  assert.deepStrictEqual(await stale.answer.json(), { error: 'You are offline and this repository view is not cached' });
  assert.strictEqual(await cache.match(apiRead('/api/repo/o/r/commits')), undefined, 'the stale reading is let go of');
  const never = await w.dispatch('fetch', { request: apiRead('/api/repo/o/r/issues') });
  assert.strictEqual(never.answer.status, 503);
});

check('the private cache is held to its count, the oldest let go of first, and stale readings with them', async () => {
  const w = worker({ network: async () => kept('[0]') });
  const cache = w.store.cacheOf(CACHE);
  const now = Date.now();
  for (let i = 0; i < POLICY.MAX_ENTRIES; i += 1) {
    await cache.put(apiRead(`/api/repo/o/r/commit/${i}`), new Response('x', { headers: { 'x-nv-cached-at': String(now - 100000 + i), 'x-nv-cache-bytes': '1' } }));
  }
  await cache.put(apiRead('/api/repo/o/r/commit/stale'), new Response('x', { headers: { 'x-nv-cached-at': String(now - POLICY.TTL_MS - 5), 'x-nv-cache-bytes': '1' } }));
  await w.dispatch('fetch', { request: apiRead('/api/repo/o/r/tree') });
  for (let i = 0; i < 20; i += 1) await settle();
  const keys = (await cache.keys()).map(request => new URL(request.url).pathname);
  assert.strictEqual(keys.length, POLICY.MAX_ENTRIES);
  assert.ok(!keys.includes('/api/repo/o/r/commit/stale'), 'a stale reading is let go of');
  assert.ok(!keys.includes('/api/repo/o/r/commit/0'), 'the oldest is let go of');
  assert.ok(keys.includes('/api/repo/o/r/tree') && keys.includes('/api/repo/o/r/commit/1'));
  /* Well under its count, a stale reading is let go of all the same, and a fresh one kept. */
  const few = worker({ network: async () => kept('[0]') });
  const small = few.store.cacheOf(CACHE);
  await small.put(apiRead('/api/repo/o/r/commit/old'), new Response('x', { headers: { 'x-nv-cached-at': String(now - POLICY.TTL_MS - 5), 'x-nv-cache-bytes': '1' } }));
  await small.put(apiRead('/api/repo/o/r/commit/new'), new Response('x', { headers: { 'x-nv-cached-at': String(now - 5), 'x-nv-cache-bytes': '1' } }));
  await few.dispatch('fetch', { request: apiRead('/api/repo/o/r/tree') });
  for (let i = 0; i < 20; i += 1) await settle();
  assert.deepStrictEqual((await small.keys()).map(request => new URL(request.url).pathname).sort(), ['/api/repo/o/r/commit/new', '/api/repo/o/r/tree']);
});

check('a page is asked of the network past the HTTP cache; offline the shell stands in, and with none it fails as a network error', async () => {
  /* A browser's navigation, which only a browser may make: the fields the worker reads. */
  const navigation = () => ({ url: `${ORIGIN}/sandbox/demo`, method: 'GET', mode: 'navigate', headers: new Headers() });
  const online = worker({ network: async () => new Response('<!doctype html>page') });
  const page = await online.dispatch('fetch', { request: navigation() });
  assert.strictEqual(await page.answer.text(), '<!doctype html>page');
  assert.deepStrictEqual(online.asked.map(([, init]) => init), [{ cache: 'no-store' }]);
  const away = worker({ network: offline });
  await away.store.cacheOf('nv-static-x').put('/', new Response('<!doctype html>shell'));
  const shell = await away.dispatch('fetch', { request: navigation() });
  assert.strictEqual(await shell.answer.text(), '<!doctype html>shell');
  const none = worker({ network: offline });
  const failed = await none.dispatch('fetch', { request: navigation() });
  assert.ok(failed.answer === undefined || failed.answer.type === 'error', 'a network error, as the browser would have');
});

check('a shell file comes from the cache; one not held is fetched and kept, unless the network refuses it', async () => {
  const shell = await shellOf();
  const w = worker({ network: async request => new Response(`net ${request.url}`, { status: request.url.endsWith('/gone.js') ? 404 : 200 }) });
  await w.store.cacheOf(shell.name).put('/build/held.js', new Response('held'));
  const held = await w.dispatch('fetch', { request: new Request(`${ORIGIN}/build/held.js`) });
  assert.strictEqual(await held.answer.text(), 'held');
  assert.deepStrictEqual(w.asked, [], 'a file held is not asked for');
  const fetched = await w.dispatch('fetch', { request: new Request(`${ORIGIN}/build/three.js`) });
  assert.strictEqual(await fetched.answer.text(), `net ${ORIGIN}/build/three.js`);
  await settle();
  assert.strictEqual(await (await w.store.cacheOf(shell.name).match('/build/three.js')).text(), `net ${ORIGIN}/build/three.js`, 'kept under this shell');
  const gone = await w.dispatch('fetch', { request: new Request(`${ORIGIN}/build/gone.js`) });
  assert.strictEqual(gone.answer.status, 404);
  await settle();
  assert.strictEqual(await w.store.cacheOf(shell.name).match('/build/gone.js'), undefined, 'a refusal is not kept');
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  for (const [name, run] of checks) {
    await run();
    console.log(`ok - ${name}`);
  }
  console.log(`service worker: ${checks.length} checks passed`);
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exit(1); });
