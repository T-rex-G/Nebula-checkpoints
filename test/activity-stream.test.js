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
 *     one confirmed since goes on under its new value, and each stream asks
 *     with its own cookie and nothing else, for the workspace its page shows.
 *   - Whatever a request holds is answered, and none ends the process.
 *   - A plane that does not answer is waited for, and that is said.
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
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
const until = async (reached, what) => {
  for (let i = 0; !reached() && i < 2000; i += 1) await pause(5);
  assert(reached(), what);
};
const who = cookie => /account=(\w+)/.exec(cookie ?? '')?.[1];

/* The record of each session, by position; the last `young` of them are after the cursor still, as on the real plane. */
async function plane() {
  const asked = [];
  const records = new Map([['alice', []], ['bob', []]]);
  const state = { young: 0, refuse: null, down: false, replaced: null, held: null };
  const served = await listen(async (req, res) => {
    asked.push({ url: req.url, headers: req.headers });
    await state.held;
    const answer = (status, body) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)); };
    if (state.down) return answer(503, { code: 'ASSETS_UNAVAILABLE' });
    const mine = records.get(who(req.headers.cookie));
    if (!mine || state.refuse) return answer(401, { code: 'ACCOUNT_SIGNED_OUT', error: 'Sign in to continue.' });
    if (state.replaced && req.headers.cookie.includes(state.replaced)) return answer(401, { code: 'ACCOUNT_REVERIFY', error: 'Confirm your sign-in to continue.' });
    const settled = Math.max(mine.length - state.young, 0);
    const place = n => String(n).padStart(NOTHING.length, '0');
    const query = new URL(req.url, 'http://plane').searchParams;
    if (!query.has('after')) return answer(200, { events: mine.slice(-1), truncated: mine.length > 1, liveCursor: place(settled) });
    if (!/^\d{7}$/.test(query.get('after'))) return answer(400, { code: 'ACTIVITY_REQUEST_INVALID' });
    const from = Number(query.get('after'));
    const events = mine.slice(from, from + PAGE);
    return answer(200, { events, truncated: from + PAGE < mine.length, cursor: place(Math.max(from, Math.min(from + events.length, settled))) });
  });
  const record = (name, n = 1, extra = {}) => {
    const mine = records.get(name);
    for (let i = 0; i < n; i += 1) mine.push({ eventId: `${name}-${mine.length}`, reason: 'verified', ...extra });
  };
  return { ...served, asked, records, record, state };
}

const spaceOf = name => `${name}-space`;
async function server(target, { hub = createLiveHub({ maxTotal: 100, maxPerKey: 5 }), ...times } = {}) {
  const app = express();
  /* Not as the server has it, which reads "after[a]" as a name like any other: what comes as an object is to be refused by the route itself. */
  app.set('query parser', 'extended');
  app.get(`${PATH}/stream`, createActivityStream({
    target: new URL(target), hub, fail: sendFailure, tickMs: TICK_MS, ...times,
    accountOf: async req => { const name = who(req.headers.cookie); return name ? { principalId: name, workspaceId: spaceOf(name) } : null; }
  }));
  return { ...await listen(app), hub };
}

/* A page that follows: what it was told, as a browser reads it. */
function follow(origin, { name = 'alice', value = 'one', after, last, query, method = 'GET' } = {}) {
  const told = [];
  const seen = {
    status: 0, headers: {}, told, ended: false, lastId: last ?? '', text: '',
    ids: () => told.filter(one => one.event === 'activity').flatMap(one => one.data.events.map(event => event.eventId)),
    events: () => told.map(one => one.event)
  };
  const asks = query ?? `workspace=${spaceOf(name)}${after === undefined ? '' : `&after=${after}`}`;
  const request = http.request(`${origin}${PATH}/stream?${asks}`, {
    method, headers: { cookie: `account=${name}; value=${value}`, authorization: 'Bearer not-for-the-plane', ...(last === undefined ? {} : { 'last-event-id': last }) }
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
        const field = one => block.split('\n').find(line => line.startsWith(`${one}: `))?.slice(one.length + 2);
        if (field('id') !== undefined) seen.lastId = field('id');
        if (field('data') !== undefined) told.push({ event: field('event'), data: JSON.parse(field('data')) });
      }
    });
    res.on('close', () => { seen.ended = true; });
    res.on('error', () => {});
  });
  request.on('error', () => { seen.ended = true; });
  request.end();
  return Object.assign(seen, { leave: () => request.destroy() });
}
const names = (name, from, to) => Array.from({ length: to - from }, (_, i) => `${name}-${from + i}`);
const refused = async (page, status, code) => {
  await until(() => page.ended, `answered ${status}`);
  assert.deepEqual([page.status, JSON.parse(page.text).code], [status, code]);
};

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
      [200, 'text/event-stream', 'no-store, no-transform', 'no']);
    assert.match(page.text, /^retry: 3000\n\nid: 0000003\nevent: activity\n/, 'told how soon to connect again; and where from with the records themselves, never ahead of them');
    native.state.young = 2;
    native.record('alice', 2);
    await until(() => page.ids().length === 4, 'and what is recorded then');
    const before = native.asked.length;
    await until(() => native.asked.length > before + 4, 'and the plane is asked again and again');
    assert.deepEqual(page.ids(), names('alice', 1, 5), 'the young ones, answered at every step, are written once');
    assert.equal(page.lastId, '0000003', 'and the cursor waits where they can still be seen from');

    /* ---- Each step asks with the page's cookie, and nothing else it sent ---- */
    assert(native.asked.length > 5);
    for (const { url, headers } of native.asked) {
      assert.match(url, /^\/api\/assets\/v1\/activity\?after=\d{7}$/);
      assert.equal(headers.cookie, 'account=alice; value=one');
      assert.equal(headers.authorization, undefined);
    }

    /* ---- Gone, and back with where it was: nothing is missed, and the young ones may come again ---- */
    page.leave();
    await until(() => served.hub.count() === 0, 'its place is free');
    const steps = native.asked.length;
    await pause(TICK_MS * 4);
    assert(native.asked.length <= steps + 1, 'the plane is asked nothing more for a page that has gone');
    native.state.young = 0;
    native.record('alice', 4);
    const back = follow(served.origin, { after: '0000001', last: page.lastId });
    await until(() => back.ids().length === 6, 'what it had not settled, and what it missed');
    assert.deepEqual([...new Set([...page.ids(), ...back.ids()])], names('alice', 1, 9), 'the two together lose nothing');

    /* ---- Another account, beside it, sees its own record alone; with no cursor, from now on ---- */
    const bob = follow(served.origin, { name: 'bob' });
    await until(() => bob.lastId === '0000002', 'bob follows, and knows at once where from');
    native.record('bob', 1);
    native.record('alice', 1);
    await until(() => bob.ids().length === 1 && back.ids().length === 7, 'each its own');
    assert.deepEqual(bob.ids(), ['bob-2'], 'nothing from before, and nothing of alice\'s');

    /* ---- The plane is silent: said, waited for, and nothing is lost ---- */
    native.state.down = true;
    await until(() => back.events().includes('waiting'), 'it is said');
    native.record('alice', 2);
    await pause(TICK_MS * 8);
    native.state.down = false;
    await until(() => back.ids().length === 9, 'and it goes on');
    assert.deepEqual(back.events().filter(event => event !== 'activity'), ['waiting', 'resumed']);

    /*
     * ---- The session is confirmed: it goes on under another value, and this one is refused ----
     * The stream ends and nothing is said of an end, so the browser connects again, with the value it holds by then.
     */
    native.state.replaced = 'value=one';
    await until(() => back.ended && bob.ended, 'both are closed');
    assert(![...back.events(), ...bob.events()].includes('ended'), 'no session has ended');
    native.record('alice', 1);
    const confirmed = follow(served.origin, { value: 'two', last: back.lastId });
    await until(() => confirmed.ids().length === 1, 'it goes on where it was');
    assert.deepEqual(confirmed.ids(), ['alice-12']);
    await refused(follow(served.origin), 401, 'ACCOUNT_REVERIFY');

    /* ---- The session ends: told within a step, and closed ---- */
    native.state.refuse = true;
    await until(() => confirmed.ended && served.hub.count() === 0, 'it is closed');
    assert.equal(confirmed.events().at(-1), 'ended');
    /* And no stream opens on the plane's refusal: its answer is the answer. */
    await refused(follow(served.origin, { last: '0000003' }), 401, 'ACCOUNT_SIGNED_OUT');
    Object.assign(native.state, { refuse: null, replaced: null });

    /* ---- What a request may hold: each is answered, and the process that answers goes on for everyone ---- */
    const nonsense = `workspace=${spaceOf('alice')}`;
    await refused(follow(served.origin, { after: '0&limit=2' }), 400, 'ACTIVITY_REQUEST_INVALID');
    for (const query of [`${nonsense}&after[toString]=x`, `${nonsense}&after[a]=1`, `${nonsense}&after=0000001&after=0000002`, 'after=0000001', 'workspace[toString]=x', '']) {
      const asked = native.asked.length;
      await refused(follow(served.origin, { query }), 400, 'ACTIVITY_REQUEST_INVALID');
      assert.equal(native.asked.length, asked, `${query}: the plane is asked nothing`);
    }
    const smuggled = follow(served.origin, { last: '0000003&stage=scan' });
    await until(() => smuggled.ended, 'refused');
    assert.equal(native.asked.at(-1).url, `${PATH}?after=0000003%26stage%3Dscan`, 'a cursor goes on as one value, whatever it holds');
    /* A page that shows alice's activity, in a browser where bob has signed in since. */
    const other = follow(served.origin, { name: 'bob', query: `workspace=${spaceOf('alice')}&after=0000001` });
    await refused(other, 409, 'ACTIVITY_OTHER_WORKSPACE');
    /* A HEAD is answered and over: a stream with no body would hold its connection, which a proxy gives to others. */
    const head = follow(served.origin, { method: 'HEAD' });
    await until(() => head.ended, 'it is over');
    assert.deepEqual([head.status, head.headers.allow, served.hub.count()], [405, 'GET', 0]);
    native.state.down = true;
    await refused(follow(served.origin), 503, 'ACTIVITY_UNAVAILABLE');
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

  /* ---- One that is told so and does not take the last of it keeps its place until it is dropped, so that a place is what a connection costs ---- */
  const held = createLiveHub({ maxTotal: 100, maxPerKey: 5 });
  const untaken = await server(native.origin, {
    stuckMs: TICK_MS * 10, hub: { ...held, add: (key, res, session) => { res.end = () => res; held.add(key, res, session); } }
  });
  try {
    const far = follow(untaken.origin, { after: NOTHING });
    await until(() => far.events().at(-1) === 'reset', 'it is told');
    assert.deepEqual([far.ended, held.count()], [false, 1]);
    await until(() => far.ended && held.count() === 0, 'and dropped');
  } finally {
    await untaken.close();
  }

  /* ---- An account holds so many and a process so many; one that goes frees its place ---- */
  const narrow = await server(native.origin, { hub: createLiveHub({ maxTotal: 3, maxPerKey: 2 }) });
  try {
    const open = [follow(narrow.origin), follow(narrow.origin)];
    await until(() => open.every(one => one.status === 200), 'two of alice\'s');
    await refused(follow(narrow.origin), 429, 'ACTIVITY_STREAMS_FULL');
    const other = follow(narrow.origin, { name: 'bob' });
    await until(() => other.status === 200, 'bob\'s place is bob\'s');
    open[0].leave();
    await until(() => narrow.hub.count() === 2, 'one goes');
    /* One is still being opened when the process stops: every page is told, nothing is left open, and that one is not let in. */
    let release;
    native.state.held = new Promise(resolve => { release = resolve; });
    const before = native.asked.length;
    const late = follow(narrow.origin);
    await until(() => native.asked.slice(before).some(({ url }) => url.includes('limit=1')), 'its first question is out');
    narrow.hub.shutdown('SIGTERM');
    release();
    await until(() => [open[1], other, late].every(one => one.ended), 'all are closed');
    assert(open[1].events().includes('shutdown'));
    assert.deepEqual([late.status, narrow.hub.count()], [429, 0]);
  } finally {
    native.state.held = null;
    await narrow.close();
  }

  /* ---- A quiet stream still speaks, whether the plane answers or not, and moves its cursor on ---- */
  const calm = await server(native.origin, { quietMs: TICK_MS * 2 });
  try {
    const quiet = follow(calm.origin, { name: 'bob' });
    await until(() => quiet.events().filter(event => event === 'quiet').length > 1, 'it speaks again and again');
    assert.equal(quiet.lastId, '0000003');
    native.state.down = true;
    await until(() => quiet.events().filter(event => event === 'waiting').length > 1, 'and while nobody answers');
    native.state.down = false;
    await until(() => quiet.events().includes('resumed'), 'and once somebody does again');
    assert.deepEqual([...new Set(quiet.events())].sort(), ['quiet', 'resumed', 'waiting']);
    quiet.leave();
  } finally {
    native.state.down = false;
    await calm.close();
  }

  /* ---- And it ends in its time. That is another stream's: on a slow machine the time of one that has all of the above to say is over first ---- */
  const brief = await server(native.origin, { lifeMs: TICK_MS * 5, quietMs: TICK_MS * 2 });
  try {
    const short = follow(brief.origin, { name: 'bob' });
    await until(() => short.ended, 'it ends');
    assert.equal(short.status, 200);
    assert(short.events().every(event => event === 'quiet'), 'with nothing to say for it: the browser connects again');
    await until(() => brief.hub.count() === 0, 'its place is free');
  } finally {
    await brief.close();
  }

  /*
   * ---- A page that stops reading is dropped, and what waits for it is let go of ----
   * Beside it, one that reads is told all of the same: it is the reading that differs, and not how much there is.
   */
  native.records.get('alice').length = 0;
  const places = createLiveHub({ maxTotal: 100, maxPerKey: 5 });
  let unasked = 0;
  const add = (key, res, session) => {
    const write = res.write.bind(res);
    res.write = (...sent) => { unasked += Number(res.writableNeedDrain); return write(...sent); };
    places.add(key, res, session);
  };
  const slow = await server(native.origin, { stuckMs: TICK_MS * 10, hub: { ...places, add } });
  const socket = net.connect({ port: slow.port, host: '127.0.0.1' });
  try {
    const reads = follow(slow.origin);
    socket.on('error', () => {});
    socket.write(`GET ${PATH}/stream?workspace=${spaceOf('alice')} HTTP/1.1\r\nHost: s\r\nCookie: account=alice\r\n\r\n`);
    await until(() => slow.hub.count() === 2, 'both follow');
    socket.pause();
    const padding = { padding: 'x'.repeat(2000) };
    for (let i = 0; i < 600 && slow.hub.count() === 2; i += 1) {
      native.record('alice', 40, padding);
      await pause(TICK_MS);
    }
    assert.equal(slow.hub.count(), 1, 'the one that does not read is dropped');
    assert.equal(unasked, 0, 'and nothing was written to either before it had taken the last');
    const all = native.records.get('alice').length;
    await until(() => reads.ids().length === all, 'the one that does has every record');
    assert(!reads.ended);
    reads.leave();
  } finally {
    socket.destroy();
    await slow.close();
  }
  await native.close();
  console.log('activity stream tests passed');
})().catch(error => { console.error(error); process.exit(1); });
