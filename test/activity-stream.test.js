'use strict';
/*
 * Following a workspace's activity (NX-7, ADR-124): Pulsar's stream, mounted
 * as the server mounts it, against a stand-in plane that keeps one record per
 * session and answers as the real one does.
 *
 *   - What is recorded comes once each, in order, with where to go on from;
 *     what is young comes from the plane again and again, and is written once.
 *   - A browser that connects again says where it was, and misses nothing.
 *   - The session is judged at every step: one that ends is told and closed,
 *     and each stream asks with its own cookie and nothing else.
 *   - A plane that does not answer is waited for, and said so once.
 *   - A page too far behind is told to read afresh; one that stops reading is
 *     dropped; an account and a process hold only so many streams.
 */
const assert = require('node:assert/strict');
const http = require('node:http');
const net = require('node:net');
const express = require('express');
const { createActivityStream, createLiveHub } = require('../apps/api/src/modules/pulsar/index.ts');
const { sendFailure } = require('../apps/api/src/http/errors.ts');

const PATH = '/api/assets/v1/activity';
const TICK_MS = 20;
const PAGE = 200;
const NOTHING = '0000000';
const listen = async handler => {
  const server = http.createServer(handler);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  return { origin: `http://127.0.0.1:${server.address().port}`, port: server.address().port, close: () => new Promise(resolve => { server.closeAllConnections(); server.close(resolve); }) };
};
const until = async (reached, what) => {
  for (let i = 0; !reached() && i < 400; i += 1) await new Promise(resolve => setTimeout(resolve, 5));
  assert(reached(), what);
};

/* The record of each session, by position; the last `young` of them are after the cursor still, as on the real plane. */
async function plane() {
  const asked = [];
  const records = new Map([['alice', []], ['bob', []]]);
  const state = { young: 0, refuse: null, down: false };
  const served = await listen((req, res) => {
    asked.push({ url: req.url, headers: req.headers });
    const answer = (status, body) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)); };
    if (state.down) return answer(503, { code: 'ASSETS_UNAVAILABLE' });
    const mine = records.get(/account=(\w+)/.exec(req.headers.cookie ?? '')?.[1]);
    if (!mine || state.refuse) return answer(401, { code: 'ACCOUNT_SIGNED_OUT', error: 'Sign in to continue.' });
    const settled = Math.max(mine.length - state.young, 0);
    const place = n => String(n).padStart(NOTHING.length, '0');
    const query = new URL(req.url, 'http://plane').searchParams;
    if (!query.has('after')) return answer(200, { events: mine.slice(-1), truncated: mine.length > 1, liveCursor: place(settled) });
    if (!/^\d{7}$/.test(query.get('after'))) return answer(400, { code: 'ACTIVITY_REQUEST_INVALID' });
    const from = Number(query.get('after'));
    const events = mine.slice(from, from + PAGE);
    return answer(200, { events, truncated: from + PAGE < mine.length, cursor: place(Math.max(from, Math.min(from + events.length, settled))) });
  });
  const record = (who, n = 1, extra = {}) => {
    const mine = records.get(who);
    for (let i = 0; i < n; i += 1) mine.push({ eventId: `${who}-${mine.length}`, reason: 'verified', ...extra });
  };
  return { ...served, asked, records, record, state };
}

async function server(target, { hub = createLiveHub({ maxTotal: 100, maxPerKey: 5 }), ...times } = {}) {
  const app = express();
  app.get(`${PATH}/stream`, createActivityStream({
    target: new URL(target), hub, fail: sendFailure, tickMs: TICK_MS, ...times,
    accountOf: async req => /account=(\w+)/.exec(req.headers.cookie ?? '')?.[1] ?? null
  }));
  return { ...await listen(app), hub };
}

/* A page that follows: what it was told, as a browser reads it. */
function follow(origin, { who = 'alice', after, last } = {}) {
  const told = [];
  const seen = {
    status: 0, headers: {}, told, ended: false, lastId: last ?? '', text: '',
    ids: () => told.filter(one => one.event === 'activity').flatMap(one => one.data.events.map(event => event.eventId))
  };
  const request = http.get(`${origin}${PATH}/stream${after === undefined ? '' : `?after=${after}`}`, {
    headers: { cookie: `account=${who}; other=kept`, authorization: 'Bearer not-for-the-plane', ...(last === undefined ? {} : { 'last-event-id': last }) }
  }, res => {
    Object.assign(seen, { status: res.statusCode, headers: res.headers });
    let held = '';
    res.setEncoding('utf8');
    res.on('data', chunk => {
      seen.text += chunk;
      held += chunk;
      const blocks = held.split('\n\n');
      held = blocks.pop();
      for (const block of blocks) {
        const field = name => block.split('\n').find(line => line.startsWith(`${name}: `))?.slice(name.length + 2);
        if (field('id') !== undefined) seen.lastId = field('id');
        if (field('data') !== undefined) told.push({ event: field('event'), data: JSON.parse(field('data')) });
      }
    });
    res.on('close', () => { seen.ended = true; });
    res.on('error', () => {});
  });
  request.on('error', () => { seen.ended = true; });
  return Object.assign(seen, { leave: () => request.destroy() });
}
const names = (who, from, to) => Array.from({ length: to - from }, (_, i) => `${who}-${from + i}`);

(async () => {
  const native = await plane();
  const served = await server(native.origin);
  try {
    /* ---- Followed from a cursor: what came after it, once each and in order, and then what comes ---- */
    native.record('alice', 3);
    native.record('bob', 2);
    const page = follow(served.origin, { after: '0000001' });
    await until(() => page.ids().length === 2, 'what is after the cursor');
    assert.deepEqual([page.status, page.headers['content-type'], page.headers['cache-control'], page.headers['x-accel-buffering']],
      [200, 'text/event-stream', 'no-cache, no-transform', 'no']);
    assert.match(page.text, /^retry: 3000\n\n/, 'the browser is told how soon to connect again');
    native.state.young = 2;
    native.record('alice', 2);
    await until(() => page.ids().length === 4, 'and what is recorded then');
    await new Promise(resolve => setTimeout(resolve, TICK_MS * 6));
    assert.deepEqual(page.ids(), names('alice', 1, 5), 'the young ones, answered at every step, are written once');
    assert.equal(page.lastId, '0000003', 'and the cursor waits where they can still be seen from');

    /* ---- Each step asks with the page's cookie, and nothing else it sent ---- */
    assert(native.asked.length > 5);
    for (const { url, headers } of native.asked) {
      assert.match(url, /^\/api\/assets\/v1\/activity\?after=\d{7}$/);
      assert.equal(headers.cookie, 'account=alice; other=kept');
      assert.equal(headers.authorization, undefined);
    }

    /* ---- Gone, and back with where it was: nothing is missed, and the young ones may come again ---- */
    page.leave();
    await until(() => served.hub.count() === 0, 'its place is free');
    const steps = native.asked.length;
    await new Promise(resolve => setTimeout(resolve, TICK_MS * 4));
    assert(native.asked.length <= steps + 1, 'the plane is asked nothing more for a page that has gone');
    native.state.young = 0;
    native.record('alice', 4);
    const back = follow(served.origin, { after: '0000001', last: page.lastId });
    await until(() => back.ids().length === 6, 'what it had not settled, and what it missed');
    assert.deepEqual([...new Set([...page.ids(), ...back.ids()])], names('alice', 1, 9), 'the two together lose nothing');

    /* ---- Another account, beside it, sees its own record alone; with no cursor, from now on ---- */
    const bob = follow(served.origin, { who: 'bob' });
    await until(() => bob.status === 200, 'bob follows');
    native.record('bob', 1);
    native.record('alice', 1);
    await until(() => bob.ids().length === 1 && back.ids().length === 7, 'each its own');
    assert.deepEqual(bob.ids(), ['bob-2'], 'nothing from before, and nothing of alice\'s');

    /* ---- The plane is silent: said once, waited for, and nothing is lost ---- */
    native.state.down = true;
    await until(() => back.told.some(one => one.event === 'waiting'), 'it is said');
    native.record('alice', 2);
    await new Promise(resolve => setTimeout(resolve, TICK_MS * 8));
    native.state.down = false;
    await until(() => back.ids().length === 9, 'and it goes on');
    assert.deepEqual(back.told.map(one => one.event).filter(event => event !== 'activity'), ['waiting', 'resumed']);

    /* ---- The session ends: told within a step, and closed ---- */
    native.state.refuse = true;
    await until(() => back.ended && bob.ended, 'both are closed');
    assert.equal(back.told.at(-1).event, 'ended');
    assert.equal(served.hub.count(), 0);
    /* And no stream opens on the plane's refusal: its answer is the answer. */
    const signedOut = follow(served.origin, { last: '0000003' });
    await until(() => signedOut.ended, 'refused');
    assert.deepEqual([signedOut.status, JSON.parse(signedOut.text).code], [401, 'ACCOUNT_SIGNED_OUT']);
    native.state.refuse = null;
    const nonsense = follow(served.origin, { after: '0&limit=2' });
    await until(() => nonsense.ended, 'refused');
    assert.deepEqual([nonsense.status, JSON.parse(nonsense.text).code], [400, 'ACTIVITY_REQUEST_INVALID']);
    const smuggled = follow(served.origin, { last: '0000003&stage=scan' });
    await until(() => smuggled.ended, 'refused');
    assert.equal(native.asked.at(-1).url, `${PATH}?after=0000003%26stage%3Dscan`, 'a cursor goes on as one value, whatever it holds');
    native.state.down = true;
    const unanswered = follow(served.origin);
    await until(() => unanswered.ended, 'refused');
    assert.deepEqual([unanswered.status, JSON.parse(unanswered.text).code], [503, 'ACTIVITY_UNAVAILABLE']);
    native.state.down = false;
  } finally {
    await served.close();
  }

  /* ---- Too far behind: caught up over a few answers, or told to read afresh ---- */
  const deep = await server(native.origin);
  try {
    native.records.get('alice').length = 0;
    native.record('alice', PAGE * 4 + 1);
    const near = follow(deep.origin, { after: NOTHING });
    await until(() => near.ids().length === PAGE * 4 + 1, 'five answers in a row');
    assert.deepEqual(near.ids(), names('alice', 0, PAGE * 4 + 1));
    assert(!near.ended && near.told.every(one => one.event === 'activity'));
    native.record('alice', PAGE * 4);
    const far = follow(deep.origin, { after: NOTHING });
    await until(() => far.ended, 'it is closed');
    assert.equal(far.told.at(-1).event, 'reset');
    near.leave();
  } finally {
    await deep.close();
  }

  /* ---- An account holds so many and a process so many; one that goes frees its place ---- */
  const narrow = await server(native.origin, { hub: createLiveHub({ maxTotal: 3, maxPerKey: 2 }) });
  try {
    const open = [follow(narrow.origin), follow(narrow.origin)];
    await until(() => open.every(one => one.status === 200), 'two of alice\'s');
    const third = follow(narrow.origin);
    await until(() => third.ended, 'the third');
    assert.deepEqual([third.status, JSON.parse(third.text).code], [429, 'ACTIVITY_STREAMS_FULL']);
    const other = follow(narrow.origin, { who: 'bob' });
    await until(() => other.status === 200, 'bob\'s place is bob\'s');
    open[0].leave();
    await until(() => narrow.hub.count() === 2, 'one goes');
    const again = follow(narrow.origin);
    await until(() => again.status === 200, 'and another may come');
    /* The process stops: every page is told, and nothing is left open. */
    narrow.hub.shutdown('SIGTERM');
    await until(() => [open[1], other, again].every(one => one.ended), 'all are closed');
    assert(again.told.some(one => one.event === 'shutdown'));
  } finally {
    await narrow.close();
  }

  /* ---- A quiet stream still speaks, moves its cursor on, and ends in its time ---- */
  const brief = await server(native.origin, { lifeMs: TICK_MS * 12, keepaliveMs: TICK_MS * 2 });
  try {
    const quiet = follow(brief.origin, { who: 'bob' });
    await until(() => quiet.ended, 'it ends');
    assert.match(quiet.text, /: nothing new\nid: \d{7}\n\n/);
    assert.deepEqual([quiet.told, brief.hub.count()], [[], 0], 'with nothing to say for it: the browser connects again');
  } finally {
    await brief.close();
  }

  /* ---- A page that stops reading is dropped, and what waits for it is let go of ---- */
  const slow = await server(native.origin);
  const socket = net.connect({ port: slow.port, host: '127.0.0.1' });
  try {
    socket.on('error', () => {});
    socket.write(`GET ${PATH}/stream HTTP/1.1\r\nHost: s\r\nCookie: account=alice\r\n\r\n`);
    await until(() => slow.hub.count() === 1, 'it follows');
    socket.pause();
    const padding = { padding: 'x'.repeat(2000) };
    for (let i = 0; i < 200 && slow.hub.count(); i += 1) {
      native.record('alice', 100, padding);
      await new Promise(resolve => setTimeout(resolve, TICK_MS));
    }
    assert.equal(slow.hub.count(), 0, 'it is dropped');
  } finally {
    socket.destroy();
    await slow.close();
  }
  await native.close();
  console.log('activity stream tests passed');
})().catch(error => { console.error(error); process.exit(1); });
