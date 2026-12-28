'use strict';

/*
 * The server whole, as a deployment starts it: apps/api/src/main.ts on an empty
 * database of its own, beside a stand-in for the native control plane that
 * records what reaches it.
 *
 *   - Nobody asks anything: the database is migrated and ready, and the log
 *     says so. A page nobody opens still has its rows swept.
 *   - An account signs in, and its workspace's contract offers what the plane
 *     serves.
 *   - A route of the plane's is relayed with the account's cookie and nothing
 *     else the browser sent; live activity is followed for as long as the
 *     session lasts; a delivery reaches the plane as the bytes GitHub signed,
 *     without anything of an account.
 *   - On SIGTERM a stream is told why it ends, and the process exits clean.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { accountSettings, accountToken } = require('./helpers/account-settings');
const { disposableDatabase } = require('./helpers/disposable-database');
const { freePort } = require('./helpers/free-port');
const { serverEntry } = require('./helpers/server-entry');

const root = path.join(__dirname, '..');
const HEAD = fs.readdirSync(path.join(root, 'db', 'migrations')).filter(name => name.endsWith('.sql')).sort().at(-1).replace(/\.sql$/, '');
const wait = ms => new Promise(resolve => setTimeout(resolve, ms));
async function until(check, what) {
  const deadline = Date.now() + 30000;
  for (;;) {
    const found = await check();
    if (found) return found;
    if (Date.now() > deadline) throw new Error(`${what} did not happen within 30 seconds`);
    await wait(50);
  }
}

/* The stand-in plane: what reached it, and an answer for the page's first question and each after it. */
async function standInPlane() {
  const seen = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', chunk => chunks.push(chunk));
    req.on('end', () => {
      seen.push({ method: req.method, url: req.url, headers: req.headers, body: Buffer.concat(chunks) });
      const json = (status, body) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)); };
      if (req.url === '/api/assets/v1/webhooks/github') json(202, {});
      /* Whose session it is, and whether it still is one, is the plane's to say. */
      else if (!req.headers.cookie) json(401, { code: 'ACCOUNT_SIGNED_OUT' });
      else if (req.url.startsWith('/api/assets/v1/activity')) json(200, req.url.includes('after=') ? { events: [{ eventId: 'event-1' }], cursor: 'cursor-2', truncated: false } : { events: [], liveCursor: 'cursor-1' });
      else json(200, { answered: req.url });
    });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  return { seen, origin: `http://127.0.0.1:${server.address().port}`, close: () => new Promise(resolve => { server.closeAllConnections(); server.close(resolve); }) };
}

process.exitCode = 1;
(async () => {
  const database = await disposableDatabase('composition');
  const plane = await standInPlane();
  const port = freePort();
  const child = spawn(process.execPath, [serverEntry()], {
    cwd: root, env: { PATH: process.env.PATH, ...accountSettings({ port, databaseUrl: database.url }), NV_NATIVE_ASSETS_URL: plane.origin }, stdio: ['ignore', 'pipe', 'pipe']
  });
  let logs = '';
  child.stdout.on('data', chunk => { logs += chunk; });
  child.stderr.on('data', chunk => { logs += chunk; });
  const exited = new Promise(resolve => child.once('exit', (code, signal) => resolve([code, signal])));
  const ask = (route, { method = 'GET', cookie, body, headers = {} } = {}) => fetch(`http://127.0.0.1:${port}${route}`, {
    method, redirect: 'manual', signal: AbortSignal.timeout(15000),
    headers: { 'x-nv': '1', 'content-type': 'application/json', ...(cookie ? { cookie } : {}), ...headers }, body: body && JSON.stringify(body)
  });
  try {
    /* ---- Ready with nobody asking: no request is made until the database says so itself ---- */
    const admin = await database.client();
    try {
      await until(async () => {
        assert.equal(child.exitCode, null, logs);
        const { rows } = await admin.query("SELECT to_regclass('nv_schema_migrations') IS NOT NULL AS there");
        return rows[0].there && (await admin.query('SELECT 1 FROM nv_schema_migrations WHERE migration_id = $1', [HEAD])).rowCount === 1;
      }, 'the database\'s last migration, though nothing was asked of the server');
    } finally {
      await admin.end();
    }
    await until(() => logs.includes('store ready'), 'the word that the store is ready');
    assert(!/"p":"/.test(logs), 'and no request was made');
    const ready = await ask('/readyz');
    assert.deepEqual([ready.status, await ready.json()], [200, { ok: true, database: 'connected', migration: HEAD }]);

    /* ---- An account, its workspace and what is offered there ---- */
    const signedIn = await ask('/api/account/session', { method: 'POST', body: { token: accountToken({ port, sub: 'user_composed', sid: 'sess_composed' }) } });
    assert.equal(signedIn.status, 200);
    const cookie = signedIn.headers.get('set-cookie').split(';')[0];
    const { workspace } = await signedIn.json();
    const contract = await (await ask('/api/workspaces/current/contract', { cookie })).json();
    assert.equal(contract.workspace.id, workspace.id);
    const offered = contract.capabilities.filter(capability => capability.state === 'available').map(capability => capability.id);
    assert(offered.length > 2, `the contract offers what the plane serves: ${offered.join(', ')}`);
    assert((await (await ask('/account')).text()).includes('nv-clerk-publishable-key'), 'the page is served');

    /* ---- A route of the plane's: the account's cookie goes on, and nothing else the browser sent ---- */
    const relayed = await ask('/api/assets/v1/overview?days=7', { cookie, headers: { authorization: 'Bearer kept-here', 'x-forwarded-for': '203.0.113.9' } });
    assert.deepEqual([relayed.status, relayed.headers.get('cache-control'), await relayed.json()], [200, 'no-store', { answered: '/api/assets/v1/overview?days=7' }]);
    const reached = plane.seen.at(-1);
    assert.equal(reached.headers.cookie, cookie);
    for (const name of ['authorization', 'x-forwarded-for', 'x-nv']) assert.equal(reached.headers[name], undefined, `${name} does not reach the plane`);

    /* ---- A delivery: the bytes as GitHub signed them, and nothing of an account ---- */
    const signed = '{"zen": "Keep it logically awesome.",  "hook_id": 7}';
    const delivery = await fetch(`http://127.0.0.1:${port}/integrations/github/webhook`, {
      method: 'POST', body: signed, headers: { 'content-type': 'application/json', 'x-github-event': 'ping', 'x-github-hook-id': '7', 'x-hub-signature-256': `sha256=${'0'.repeat(64)}`, cookie }
    });
    assert.equal(delivery.status, 202);
    const handed = plane.seen.at(-1);
    assert.deepEqual([handed.url, handed.body.toString(), handed.headers['x-hub-signature-256'], handed.headers.cookie], ['/api/assets/v1/webhooks/github', signed, `sha256=${'0'.repeat(64)}`, undefined]);

    /* ---- Live activity, followed until the server stops ---- */
    const stream = `/api/assets/v1/activity/stream?workspace=${workspace.id}`;
    assert.equal((await ask(stream)).status, 401, 'nobody\'s activity is followed');
    const followed = await fetch(`http://127.0.0.1:${port}${stream}`, { headers: { cookie } });
    assert.deepEqual([followed.status, followed.headers.get('content-type').split(';')[0], followed.headers.get('cache-control')], [200, 'text/event-stream', 'no-store, no-transform']);
    let streamed = '';
    const reading = (async () => { for await (const chunk of followed.body) streamed += Buffer.from(chunk).toString(); })().catch(() => {});
    await until(() => streamed.includes('event-1'), 'the first recorded event');

    /* ---- Stopped: the stream is told why, and the process exits clean and in time ---- */
    const stopping = Date.now();
    child.kill('SIGTERM');
    assert.deepEqual(await exited, [0, null], logs.slice(-2000));
    assert(Date.now() - stopping < 10000, 'within its own bound');
    await reading;
    assert.match(streamed, /event: shutdown\ndata: \{"signal":"SIGTERM"/, 'the stream is told why it ends');
    assert.match(logs, /"event":"shutdown","signal":"SIGTERM"/);
    for (const kept of [cookie.split('=')[1], 'kept-here', signed]) assert(!logs.includes(kept), 'nothing of a request is in the log but its line');

    console.log('composition tests passed');
    process.exitCode = 0;
  } finally {
    if (child.exitCode === null && child.signalCode === null) { child.kill('SIGKILL'); await exited; }
    await plane.close();
    await database.drop();
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
