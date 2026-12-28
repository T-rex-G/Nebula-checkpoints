'use strict';
/*
 * The bridge to the native control plane's connected-asset and code-security
 * routes (apps/api/src/http/routes/native-assets.ts; NX-4, NX-5, ADR-112),
 * against a stand-in plane that records what reaches it.
 *
 *   - Each route reaches the plane with its method, path and query as
 *     received, and with nothing but the cookie line, a correlation id and,
 *     for the one JSON body, its type: never authorization, never a header
 *     the browser added.
 *   - Back come the status, the body and a fixed few headers: a 303 and its
 *     location pass, a cookie the plane sets does not.
 *   - A delivery is read raw and whole: one over 1 MiB is refused 413 before
 *     it travels; one within reaches the plane's webhook path as the same
 *     bytes, with only the four headers the plane reads.
 *   - A plane that is down, slow to answer, slow to finish or too long in its
 *     answer is 503 ASSETS_UNAVAILABLE, in bounded time.
 *   - The plane's address is a loopback origin, or the server does not start.
 */
const assert = require('node:assert/strict');
const http = require('node:http');
const net = require('node:net');
const express = require('express');
const { NATIVE_ASSET_WEBHOOK_PATH, nativeDeliveryBucket, registerNativeAssetRoutes, registerNativeAssetWebhook } = require('../apps/api/src/http/routes/index.ts');
const { loadNativeAssetsUrl } = require('../apps/api/src/platform/config/config.ts');
const { loadServerSettings } = require('../apps/api/src/platform/config/server-settings.ts');
const { CORRELATION_HEADER } = require('../packages/contracts/src/api-envelope.ts');
const { isCorrelationId } = require('../packages/contracts/src/ids.ts');

const ID = '6f1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f90';
const PLANE_CORRELATION = 'nvx-00112233aabbccdd';
const LANDING = '/workspace/management/integrations?connection=connected';
/* What fetch writes on every request of its own accord; anything else that reaches the plane the bridge chose to send. */
const FETCH_OWN = new Set(['host', 'connection', 'content-length', 'transfer-encoding', 'user-agent', 'accept', 'accept-encoding', 'accept-language', 'sec-fetch-mode']);
const chosen = headers => Object.keys(headers).filter(name => !FETCH_OWN.has(name)).sort();
const MIB = 1024 * 1024;

const listen = async handler => {
  const server = http.createServer(handler);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  return { server, origin: `http://127.0.0.1:${server.address().port}`, close: () => new Promise(resolve => { server.closeAllConnections(); server.close(resolve); }) };
};

/* The stand-in plane: records each request and answers as the real one would, setting a cookie the bridge must not pass on. */
async function plane() {
  const seen = [];
  const served = await listen((req, res) => {
    const chunks = [];
    req.on('data', chunk => chunks.push(chunk));
    req.on('end', () => {
      seen.push({ method: req.method, url: req.url, headers: req.headers, body: Buffer.concat(chunks) });
      const head = { 'cache-control': 'no-store', [CORRELATION_HEADER]: PLANE_CORRELATION, 'set-cookie': 'nv_account=planted; Path=/', 'x-plane-internal': 'yes' };
      if (req.url.startsWith('/api/assets/v1/connections/github/setup')) {
        res.writeHead(303, { ...head, location: LANDING });
        res.end();
      } else if (req.url === '/api/assets/v1/webhooks/github') {
        res.writeHead(202, head);
        res.end();
      } else if (req.url === '/api/code-security/v1/scans/oversized') {
        res.writeHead(200, { ...head, 'content-type': 'application/octet-stream' });
        res.end(Buffer.alloc(4 * MIB + 1));
      } else {
        res.writeHead(200, { ...head, 'content-type': 'application/json' });
        res.end(JSON.stringify({ answered: `${req.method} ${req.url}` }));
      }
    });
  });
  return { ...served, seen };
}

/* The bridge as the server mounts it: the delivery before the JSON parser, the browser's routes after it. */
async function bridgeTo(target, deps = {}) {
  const app = express();
  registerNativeAssetWebhook(app, { target: new URL(target), ...deps });
  app.use(express.json({ limit: '1mb' }));
  /* The stream of activity is no single answer to relay: it is Pulsar's (test/activity-stream.test.js), and only its place is held here. */
  const follow = async (req, res) => { res.json({ followed: req.originalUrl }); };
  registerNativeAssetRoutes(app, { target: new URL(target), serves: { repositories: true, sites: true }, follow, ...deps });
  const served = await listen(app);
  const ask = async (route, { method = 'GET', headers = {}, body } = {}) => {
    const response = await fetch(`${served.origin}${route}`, { method, headers, body, redirect: 'manual' });
    const text = await response.text();
    let parsed = text;
    try { parsed = JSON.parse(text); } catch { /* not JSON */ }
    return { status: response.status, headers: response.headers, body: parsed };
  };
  return { ...served, ask };
}

const ROUTES = [
  ['GET', '/api/assets/v1/overview'],
  ['GET', '/api/assets/v1/activity'],
  ['GET', '/api/assets/v1/activity/days?zone=Europe%2FParis&q=ab'],
  ['POST', '/api/assets/v1/connections/github/start'],
  ['GET', '/api/assets/v1/connections/github/callback?state=abc_-1&code=xyz'],
  ['POST', `/api/assets/v1/connections/${ID}/verify`],
  ['POST', `/api/assets/v1/connections/${ID}/disconnect`],
  ['POST', `/api/assets/v1/repositories/${ID}/select`],
  ['POST', `/api/assets/v1/repositories/${ID}/deselect`],
  ['GET', `/api/code-security/v1/scans?assetId=${ID}&assetId=twice`],
  ['GET', `/api/code-security/v1/scans/${ID}`],
  ['POST', `/api/code-security/v1/scans/${ID}/cancel`],
  ['GET', `/api/code-security/v1/posture?days=7&assetId=${ID}`],
  ['GET', `/api/code-security/v1/trends?from=2026-12-01&to=2026-12-20&zone=Europe%2FParis&assetId=${ID}`],
  ['GET', `/api/code-security/v1/investigation?advisory=CVE-2026-0000001&assetId=${ID}`],
  ['GET', `/api/code-security/v1/investigation?assetId=${ID}&claimId=${ID}`],
  ['GET', `/api/code-security/v1/assets/${ID}/dependencies`],
  ['GET', `/api/code-security/v1/assets/${ID}/dependencies/sbom`],
  ['DELETE', `/api/code-security/v1/assets/${ID}/dependencies/consent`],
  ['GET', `/api/code-security/v1/assets/${ID}/changes`],
  ['GET', `/api/code-security/v1/assets/${ID}/relationships`],
  ['GET', '/api/code-security/v1/assurance'],
  ['GET', `/api/code-security/v1/assets/${ID}/assurance`],
  ['GET', '/api/code-security/v1/watches'],
  ['GET', `/api/code-security/v1/assets/${ID}/watch`],
  ['DELETE', `/api/code-security/v1/assets/${ID}/watch`],
  ['GET', '/api/assets/v1/sites'],
  ['GET', `/api/assets/v1/sites/${ID}`],
  ['DELETE', `/api/assets/v1/sites/${ID}`],
  ['POST', `/api/assets/v1/sites/${ID}/verify`],
  ['DELETE', `/api/assets/v1/sites/${ID}/policy`],
  ['GET', `/api/assets/v1/sites/${ID}/observations?class=tls_certificate&limit=20`],
  /* Spelt otherwise, it still goes on as received: the plane, not the bridge, decides what a path names. */
  ['GET', '/API/assets/v1/OVERVIEW?x=%2F']
];
const BROWSER = {
  cookie: 'nv_account=session-value; nv_staging=other', authorization: 'Bearer not-for-the-plane', 'x-forwarded-for': '203.0.113.9',
  'x-nv': '1', origin: 'http://127.0.0.1', 'x-custom': 'dropped'
};

(async () => {
  /* ---- The address ---- */
  assert.equal(loadNativeAssetsUrl({}), null, 'unset, there is no bridge');
  assert.equal(loadNativeAssetsUrl({ NV_NATIVE_ASSETS_URL: 'http://127.0.0.1:7410' }).origin, 'http://127.0.0.1:7410');
  assert.equal(loadNativeAssetsUrl({ NV_NATIVE_ASSETS_URL: 'http://localhost:7410' }).origin, 'http://localhost:7410');
  for (const refused of ['http://10.0.0.5:7410', 'https://127.0.0.1:7410', 'http://127.0.0.1', 'http://127.0.0.1:80', 'http://127.0.0.1:7410/',
    'http://127.0.0.1:7410/api', 'http://plane.example:7410', 'http://127.0.0.1.plane.example:7410', 'http://user:pw@127.0.0.1:7410', 'http://[::1]:7410',
    'http://0.0.0.0:7410', 'not a url']) {
    assert.throws(() => loadNativeAssetsUrl({ NV_NATIVE_ASSETS_URL: refused }), /NV_NATIVE_ASSETS_URL must be the native control plane's loopback origin/, refused);
  }
  const accounts = {
    DATABASE_URL: 'postgresql://fixture@localhost/fixture', NV_IDENTITY_PROVIDER: 'clerk', NV_CLERK_ISSUER: 'https://fixture-instance-12.clerk.accounts.dev',
    NV_CLERK_AUTHORIZED_PARTIES: 'http://localhost:3000', NV_CLERK_JWKS: '{"keys":[]}'
  };
  const settingsOf = env => loadServerSettings({ ...accounts, ...env }, { hostingProfile: 'local' });
  assert.throws(() => settingsOf({ NV_NATIVE_ASSETS_URL: 'http://plane.example:7410' }), /NV_NATIVE_ASSETS_URL/, 'the server refuses it at start');
  assert.equal(settingsOf({ NV_NATIVE_ASSETS_URL: 'http://127.0.0.1:7410' }).nativeAssets.origin, 'http://127.0.0.1:7410');
  /* Which halves are served is the server's to know too: both unless named, and any other word stops it at start. */
  const halvesOf = env => settingsOf(env).nativeAssetHalves;
  const connected = { NV_NATIVE_ASSETS_URL: 'http://127.0.0.1:7410' };
  assert.deepEqual([halvesOf({}), halvesOf(connected), halvesOf({ ...connected, NV_NATIVE_ASSETS_SERVES: 'sites' }), halvesOf({ ...connected, NV_NATIVE_ASSETS_SERVES: 'repositories' })],
    [{ repositories: false, sites: false }, { repositories: true, sites: true }, { repositories: false, sites: true }, { repositories: true, sites: false }]);
  assert.throws(() => halvesOf({ ...connected, NV_NATIVE_ASSETS_SERVES: 'everything' }), /NV_NATIVE_ASSETS_SERVES must be/);
  assert.throws(() => halvesOf({ NV_NATIVE_ASSETS_SERVES: 'sites' }), /none are connected/);

  const native = await plane();
  const neither = await bridgeTo(native.origin, { serves: { repositories: false, sites: false } });
  assert.equal((await neither.ask('/api/assets/v1/activity/stream')).status, 404, 'and with neither there is nothing to follow');
  await neither.close();
  /* A half that is not served has no route here: the plane is asked nothing of it, whatever the path or its spelling. */
  for (const [serves, absent, present] of [
    [{ repositories: false, sites: true }, /connections|repositories|overview|code-security/i, /sites|activity/],
    [{ repositories: true, sites: false }, /sites/, /connections|repositories|overview|code-security|activity/i]
  ]) {
    const half = await bridgeTo(native.origin, { serves });
    try {
      for (const [method, route] of ROUTES) {
        const asked = native.seen.length;
        const { status } = await half.ask(route, { method, headers: BROWSER });
        const reached = native.seen.length - asked;
        assert.deepEqual([status, reached], absent.test(route) ? [404, 0] : [200, 1], `${method} ${route} under ${JSON.stringify(serves)}`);
        assert(absent.test(route) !== present.test(route), `${route} is of one half or the other`);
      }
      assert.deepEqual((await half.ask('/api/assets/v1/activity/stream?after=1')).body, { followed: '/api/assets/v1/activity/stream?after=1' }, 'activity is followed with either half');
    } finally {
      await half.close();
    }
  }
  const optionsSeen = [];
  const bridge = await bridgeTo(native.origin, { fetch: (url, options) => { optionsSeen.push(options); return fetch(url, options); } });
  try {
    /* ---- Each route, as received, with nothing but the cookie and a correlation id ---- */
    for (const [method, route] of ROUTES) {
      const answer = await bridge.ask(route, { method, headers: BROWSER });
      const reached = native.seen.at(-1);
      assert.deepEqual([reached.method, reached.url], [method, route], `${method} ${route} reaches the plane as received`);
      assert.deepEqual(chosen(reached.headers), ['cookie', CORRELATION_HEADER], `${method} ${route} carries only the cookie and a correlation id`);
      assert.equal(reached.headers.cookie, BROWSER.cookie, 'the cookie line goes on as the browser sent it');
      assert(isCorrelationId(reached.headers[CORRELATION_HEADER]), 'with a correlation id');
      assert.equal(reached.body.length, 0, 'and no body');
      assert.equal(answer.status, 200);
      assert.deepEqual(answer.body, { answered: `${method} ${route}` }, 'the answer comes back as the plane gave it');
      assert.equal(answer.headers.get('set-cookie'), null, 'a cookie the plane sets is never passed on');
      assert.equal(answer.headers.get('x-plane-internal'), null, 'nor any header outside the fixed few');
      assert.equal(answer.headers.get('cache-control'), 'no-store');
      assert.equal(answer.headers.get(CORRELATION_HEADER), PLANE_CORRELATION, 'the plane\'s correlation id comes back with its answer');
      assert.match(answer.headers.get('content-type'), /^application\/json/);
    }
    assert(optionsSeen.length >= ROUTES.length && optionsSeen.every(options => options.redirect === 'manual' && options.signal instanceof AbortSignal),
      'every request leaves without following redirects, and with a deadline');

    /* The scan request's JSON goes on as JSON, with its type. */
    const started = await bridge.ask('/api/code-security/v1/scans', { method: 'POST', headers: { ...BROWSER, 'content-type': 'application/json' }, body: JSON.stringify({ assetId: ID }) });
    assert.equal(started.status, 200);
    const scan = native.seen.at(-1);
    assert.deepEqual([scan.method, scan.url], ['POST', '/api/code-security/v1/scans']);
    assert.deepEqual(chosen(scan.headers), ['content-type', 'cookie', CORRELATION_HEADER], 'a JSON body adds its type and nothing else');
    assert.equal(scan.headers['content-type'], 'application/json');
    assert.deepEqual(JSON.parse(scan.body.toString('utf8')), { assetId: ID });
    /* An owner's consent goes on as JSON too; the plane, not the bridge, decides which sources it may name. */
    const consent = { sources: ['osv'], registry: false };
    await bridge.ask(`/api/code-security/v1/assets/${ID}/dependencies/consent`, { method: 'POST', headers: { ...BROWSER, 'content-type': 'application/json' }, body: JSON.stringify(consent) });
    const consented = native.seen.at(-1);
    assert.deepEqual([consented.method, consented.url, chosen(consented.headers)], ['POST', `/api/code-security/v1/assets/${ID}/dependencies/consent`, ['content-type', 'cookie', CORRELATION_HEADER]]);
    assert.deepEqual(JSON.parse(consented.body.toString('utf8')), consent);
    /* So do what an owner has followed, and a site's registration, challenge, scope and observation; the plane decides what each may be. */
    for (const [route, body] of [
      [`/api/code-security/v1/assets/${ID}/watch`, { onPush: true, every: 'week' }],
      ['/api/assets/v1/sites', { domain: 'example.test' }],
      [`/api/assets/v1/sites/${ID}/challenge`, { method: 'dns_txt' }],
      [`/api/assets/v1/sites/${ID}/policy`, { paths: ['/'] }],
      [`/api/assets/v1/sites/${ID}/observe`, {}]
    ]) {
      await bridge.ask(route, { method: 'POST', headers: { ...BROWSER, 'content-type': 'application/json' }, body: JSON.stringify(body) });
      const relayed = native.seen.at(-1);
      assert.deepEqual([relayed.method, relayed.url, chosen(relayed.headers)], ['POST', route, ['content-type', 'cookie', CORRELATION_HEADER]], route);
      assert.deepEqual(JSON.parse(relayed.body.toString('utf8')), body, route);
    }
    /* A client's retry key goes on with it, as it came: the plane decides whether it is well formed. */
    await bridge.ask('/api/code-security/v1/scans', { method: 'POST', headers: { ...BROWSER, 'content-type': 'application/json', 'idempotency-key': 'retry-key-0001' }, body: JSON.stringify({ assetId: ID }) });
    const keyed = native.seen.at(-1);
    assert.deepEqual(chosen(keyed.headers), ['content-type', 'cookie', 'idempotency-key', CORRELATION_HEADER].sort());
    assert.equal(keyed.headers['idempotency-key'], 'retry-key-0001');
    const before = native.seen.length;
    const crowded = await bridge.ask('/api/code-security/v1/scans', { method: 'POST', headers: { ...BROWSER, 'content-type': 'application/json' }, body: JSON.stringify({ assetId: 'a'.repeat(4096) }) });
    assert.deepEqual([crowded.status, crowded.body.code], [413, 'ASSETS_BODY_TOO_LARGE'], 'a scan request over 4 KiB is refused');
    /* A qualification record may be longer, in the envelope that its builder signed up to 64 KiB as it goes on, and a policy taken back may not. */
    const posted = (path, length) => bridge.ask(path, {
      method: 'POST', headers: { ...BROWSER, 'content-type': 'application/json' }, body: JSON.stringify({ record: 'a'.repeat(length - '{"record":""}'.length) })
    });
    const records = `/api/code-security/v1/assets/${ID}/assurance/records`;
    const revoke = '/api/code-security/v1/assurance/policies/revoke';
    for (const [path, length, status] of [[records, 65_536, 200], [records, 65_537, 413], [revoke, 4096, 200], [revoke, 4097, 413]]) {
      assert.equal((await posted(path, length)).status, status, `${length} bytes to ${path}`);
    }
    assert.equal(native.seen.length, before + 2, 'what is refused is refused before it reaches the plane');

    /* ---- A redirect is the browser's to follow ---- */
    const setup = await bridge.ask(`/api/assets/v1/connections/github/setup?state=s1&installation_id=7&setup_action=install`, { headers: BROWSER });
    assert.equal(native.seen.at(-1).url, '/api/assets/v1/connections/github/setup?state=s1&installation_id=7&setup_action=install');
    assert.deepEqual([setup.status, setup.headers.get('location')], [303, LANDING], 'a 303 and its location pass through');
    assert.equal(setup.headers.get('set-cookie'), null);

    /* ---- GitHub's deliveries ---- */
    const delivery = Buffer.from(JSON.stringify({ action: 'deleted', installation: { id: 7 } }));
    const GITHUB = {
      'x-github-event': 'installation', 'x-github-delivery': '72d3162e-cc78-11e3-81ab-4c9367dc0958', 'x-hub-signature-256': `sha256=${'a'.repeat(64)}`,
      'content-type': 'application/json', 'user-agent': 'GitHub-Hookshot/abc', 'x-github-hook-id': '1', cookie: 'nv_account=x', authorization: 'Bearer y'
    };
    const heard = await bridge.ask('/integrations/github/webhook?ignored=1', { method: 'POST', headers: GITHUB, body: delivery });
    const forwarded = native.seen.at(-1);
    assert.deepEqual([forwarded.method, forwarded.url], ['POST', '/api/assets/v1/webhooks/github'], 'a delivery reaches the plane\'s webhook path');
    assert.deepEqual(chosen(forwarded.headers), ['content-type', 'x-github-delivery', 'x-github-event', 'x-hub-signature-256'], 'with only the four headers the plane reads');
    for (const name of ['content-type', 'x-github-delivery', 'x-github-event', 'x-hub-signature-256']) assert.equal(forwarded.headers[name], GITHUB[name], name);
    assert.notEqual(forwarded.headers['user-agent'], GITHUB['user-agent'], 'the sender\'s own agent is not passed on');
    assert(forwarded.body.equals(delivery), 'as the exact bytes GitHub sent');
    assert.equal(heard.status, 202, 'and the plane\'s answer comes back');
    assert.equal(heard.headers.get('set-cookie'), null);

    const whole = Buffer.alloc(MIB, 0x20);
    assert.equal((await bridge.ask('/integrations/github/webhook', { method: 'POST', headers: GITHUB, body: whole })).status, 202, 'a delivery of 1 MiB is heard');
    assert.equal(native.seen.at(-1).body.length, MIB);
    const count = native.seen.length;
    const tooLarge = await bridge.ask('/integrations/github/webhook', { method: 'POST', headers: GITHUB, body: Buffer.alloc(MIB + 1, 0x20) });
    assert.deepEqual([tooLarge.status, tooLarge.body.code], [413, 'ASSETS_BODY_TOO_LARGE'], 'one byte more is refused');
    assert.equal(native.seen.length, count, 'without reaching the plane');

    /* ---- An answer longer than the bridge relays ---- */
    const oversized = await bridge.ask('/api/code-security/v1/scans/oversized', { headers: BROWSER });
    assert.deepEqual([oversized.status, oversized.body.code], [503, 'ASSETS_UNAVAILABLE'], 'an answer over 4 MiB is not relayed');
  } finally {
    await bridge.close();
    await native.close();
  }

  /* ---- A sender over its delivery rate is refused before its body is read; an unanswerable rate refuses too ---- */
  assert.equal(NATIVE_ASSET_WEBHOOK_PATH, '/integrations/github/webhook', 'the staging boundary names the path the route serves');
  /* Counted by the hook GitHub says sent it, so another repository's webhook pointed here is counted apart. */
  assert.equal(nativeDeliveryBucket({ 'x-github-hook-id': '421337' }), 'native-assets:421337');
  /* A push is counted apart from what ends an access, and by its own hook. */
  assert.equal(nativeDeliveryBucket({ 'x-github-hook-id': '421337', 'x-github-event': 'push' }), 'native-assets:push:421337');
  assert.equal(nativeDeliveryBucket({ 'x-github-hook-id': '421337', 'x-github-event': 'installation' }), 'native-assets:421337');
  for (const hook of [undefined, '', 'abc', '1'.repeat(21), ['1', '2'], '12 34']) {
    assert.equal(nativeDeliveryBucket({ 'x-github-hook-id': hook }), 'native-assets:unidentified', `${JSON.stringify(hook)} is not a hook id`);
  }
  let reached = 0;
  const counted = await listen((req, res) => { reached += 1; res.writeHead(202); res.end(); });
  try {
    let asked = 0;
    for (const allow of [async () => false, async () => { throw new Error('counter down'); }]) {
      const limited = await bridgeTo(counted.origin, { allow: async req => { asked += 1; assert(req.ip, 'the sender is known to the limiter'); return allow(); } });
      try {
        const refused = await limited.ask('/integrations/github/webhook', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
        assert.deepEqual([refused.status, refused.body.code], [429, 'ASSETS_WEBHOOK_RATE_LIMITED']);
        assert(isCorrelationId(refused.body.correlationId), 'in the server\'s error envelope');
      } finally {
        await limited.close();
      }
    }
    assert.equal(asked, 2);
    assert.equal(reached, 0, 'nothing reaches the plane');
  } finally {
    await counted.close();
  }

  /*
   * ---- What unsigned senders may hold ----
   * A delivery is in memory before anyone knows who sent it. A network has thirty-two under way at most: one more is
   * answered at once, neither counted nor read. One whose body does not come is dropped, and its place is free again. One
   * whose sender hangs up keeps its place until the work on it ends. All together hold 64 MiB of what was sent, so those
   * that only wait keep nobody else out. Each address of 127/8 is a network of its own here.
   */
  let waiting = null;
  const answering = await listen((req, res) => { req.resume(); req.on('end', () => { const answer = () => { res.writeHead(202); res.end(); }; if (waiting) waiting.push(answer); else answer(); }); });
  try {
    let admitted = 0;
    const held = await bridgeTo(answering.origin, { allow: async () => { admitted += 1; return true; }, deliveryMs: 2500 });
    const port = Number(new URL(held.origin).port);
    const deliver = (from, { sent, said = sent, leaves, event = 'installation' }) => new Promise(resolve => {
      const began = Date.now();
      const socket = net.connect({ port, host: '127.0.0.1', localAddress: from });
      let answer = '';
      const done = () => { socket.destroy(); resolve({ status: Number(/^HTTP\/1\.1 (\d{3})/.exec(answer)?.[1] ?? 0), ms: Date.now() - began }); };
      socket.on('data', chunk => { answer += chunk; done(); }).on('close', done).on('error', () => {}).setTimeout(8000, done);
      socket.write(`POST /integrations/github/webhook HTTP/1.1\r\nHost: bridge\r\nX-GitHub-Event: ${event}\r\nContent-Type: application/json\r\nContent-Length: ${said}\r\n\r\n${'x'.repeat(sent)}`);
      if (leaves) leaves.then(done);
    });
    const many = (from, n, delivery) => Array.from({ length: n }, () => deliver(from, delivery));
    const until = async (reached, what) => { for (let i = 0; !reached() && i < 200; i += 1) await new Promise(resolve => setTimeout(resolve, 10)); assert(reached(), what); };
    const idle = { sent: 100, said: MIB };
    try {
      const stalled = many('127.0.0.2', 32, idle);
      await until(() => admitted === 32, 'thirty-two are waited for');
      const past = await deliver('127.0.0.2', idle);
      assert.equal(past.status, 429, 'the thirty-third is refused');
      assert(past.ms < 1000, `and at once, not after ${past.ms} ms`);
      assert.equal(admitted, 32, 'without asking the counter');
      stalled.push(...['127.0.0.3', '127.0.0.4', '127.0.0.5', '127.0.0.6'].flatMap(from => many(from, 32, idle)));
      await until(() => admitted === 160, 'as are thirty-two each from four more');
      assert.equal((await deliver('127.0.0.7', { sent: 20 })).status, 202, 'and none of them keeps another network\'s out');
      const dropped = await Promise.all(stalled);
      assert(dropped.every(({ status, ms }) => status === 0 && ms >= 2000 && ms < 6000), `each is dropped unanswered: ${JSON.stringify(dropped.slice(0, 3))}`);
      assert.equal((await deliver('127.0.0.2', { sent: 20 })).status, 202, 'and its place is free');

      /* Pushes take half of a network's places at most: a removal still finds one, and each push that ends frees its own. */
      waiting = [];
      const pushes = many('127.0.0.12', 16, { sent: 20, event: 'push' });
      await until(() => waiting.length === 16, 'sixteen pushes are with the plane');
      assert.equal((await deliver('127.0.0.12', { sent: 20, event: 'push' })).status, 429, 'the seventeenth is refused');
      const removal = deliver('127.0.0.12', { sent: 20 });
      await until(() => waiting.length === 17, 'and a removal is not');
      const heldPushes = waiting;
      waiting = null;
      for (const answer of heldPushes) answer();
      assert((await Promise.all([...pushes, removal])).every(({ status }) => status === 202));
      assert.equal((await deliver('127.0.0.12', { sent: 20, event: 'push' })).status, 202, 'until they are answered');

      /* Whole deliveries whose senders leave while the plane has not answered. */
      waiting = [];
      const [leaves, leave] = (() => { let go; return [new Promise(resolve => { go = resolve; }), go]; })();
      const left = many('127.0.0.8', 32, { sent: 2000, leaves });
      await until(() => waiting.length === 32, 'thirty-two are with the plane');
      leave();
      await Promise.all(left);
      await new Promise(resolve => setTimeout(resolve, 100));
      assert.equal((await deliver('127.0.0.8', { sent: 20 })).status, 429, 'a sender that has left holds what it left behind');
      const answers = waiting;
      waiting = null;
      for (const answer of answers) answer();
      await new Promise(resolve => setTimeout(resolve, 100));
      assert.equal((await deliver('127.0.0.8', { sent: 20 })).status, 202, 'until the plane has answered');

      /* Seventy that send all but a byte: what would pass 64 MiB is dropped at once, the rest when their time is up. */
      const heavy = await Promise.all(['127.0.0.9', '127.0.0.10', '127.0.0.11'].flatMap((from, n) => many(from, n < 2 ? 32 : 6, { sent: MIB - 1, said: MIB })));
      const early = heavy.filter(({ ms }) => ms < 2000).length;
      assert(early >= 5 && early < 40 && heavy.every(({ status }) => status === 0), `${early} of 70 were dropped before their time`);
      assert.equal((await deliver('127.0.0.9', { sent: MIB })).status, 202, 'and all that memory is free again');
    } finally {
      await held.close();
    }
  } finally {
    await answering.close();
  }

  /* ---- A plane that is down ---- */
  const gone = await listen(() => {});
  await gone.close();
  const orphan = await bridgeTo(gone.origin);
  /* Why there was no answer is one line of the server's own, with nothing of the request (its reference is the pipeline's, which is not here). */
  const said = [];
  const { error: write } = console;
  console.error = line => said.push(JSON.parse(line));
  try {
    for (const [method, route] of [['GET', '/api/assets/v1/overview'], ['POST', '/integrations/github/webhook']]) {
      const answer = await orphan.ask(route, { method, headers: { 'content-type': 'application/json' }, body: method === 'POST' ? '{}' : undefined });
      assert.deepEqual([answer.status, answer.body.code], [503, 'ASSETS_UNAVAILABLE'], `${method} ${route} with the plane down`);
      assert(isCorrelationId(answer.body.correlationId), 'in the server\'s error envelope');
      const { t, ...line } = said.pop();
      assert(Date.parse(t) > 0);
      assert.deepEqual(line, { warn: 'the native plane gave no answer', why: 'ECONNREFUSED' });
    }
  } finally {
    console.error = write;
    await orphan.close();
  }

  /* ---- A plane that never answers, or never finishes, is cut off at the deadline ---- */
  const silent = await listen(() => {});
  const stalled = await listen((req, res) => { res.writeHead(200, { 'content-type': 'application/json' }); res.write('{"partial":'); });
  try {
    for (const target of [silent, stalled]) {
      const waiting = await bridgeTo(target.origin, { timeoutMs: 300 });
      try {
        const from = Date.now();
        const answer = await waiting.ask('/api/assets/v1/overview');
        assert.deepEqual([answer.status, answer.body.code], [503, 'ASSETS_UNAVAILABLE'], 'a plane past its deadline is unavailable');
        assert(Date.now() - from < 5000, 'and the wait is bounded');
      } finally {
        await waiting.close();
      }
    }
  } finally {
    await silent.close();
    await stalled.close();
  }

  console.log(`native assets bridge tests passed (${ROUTES.length + 3} browser requests and 2 deliveries forwarded; 9 refusals)`);
})().catch(error => { console.error(error); process.exit(1); });
