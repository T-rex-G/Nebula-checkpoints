'use strict';

/*
 * The neural map's reading, asked directly (features/neural/neural-reading.ts):
 * the twelve readings asked together for the repository and branch open, a
 * partial reading kept with what it could not read; an answer for a
 * repository left dropped; the event history caught up from its cursor, five
 * pages at a time, the cursor accepted only with its events, retried with
 * growing pauses and given up after three; a Refresh during a failing
 * catch-up read as soon as it fails; and the live stream, opened only while
 * the map is shown and the repository connected, said live only once ready,
 * and obeyed only while it is the stream open.
 */

const assert = require('assert');
const { createNeuralReading } = require('../apps/web/src/features/neural/neural-reading.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);
const settle = async () => { for (let i = 0; i < 10; i += 1) await new Promise(setImmediate); };

function map(extra = {}) {
  return {
    active: true, paused: false, userCamera: false, loadedKey: '', loading: false, loadingKey: '', data: null, nodes: [],
    intelligenceCursor: '', catchUpBusy: false, catchUpPending: false, reloadPending: false, catchUpError: '', catchUpRetries: 0,
    loadController: null, catchUpController: null, eventSource: null, eventSourceKey: '', liveStatus: 'disconnected', liveReloadTimer: 0, ...extra
  };
}

/*
 * A page: the map's state, the repository open, and a server whose answers the
 * check chooses (or holds); every request, stream, timer and turn of the view recorded.
 */
function page({ answers = {}, work = { owner: 'o w', repo: 'r&d', branch: 'feat/x' }, state: extra = {}, stored = null, streams: streaming = true } = {}) {
  const log = [];
  const NVN = map(extra);
  const state = { work };
  const held = [];
  const timers = new Map(); let ids = 0;
  const streams = [];
  const reading = createNeuralReading({
    map: NVN,
    state,
    api: (url, init) => {
      log.push(['api', url]);
      const key = Object.keys(answers).find(name => url.includes(name));
      let answer = key ? answers[key] : {};
      if (typeof answer === 'function') answer = answer(url);
      if (answer === 'hold') return new Promise((resolve, reject) => {
        held.push({ url, resolve, reject });
        if (init && init.signal) init.signal.addEventListener('abort', () => reject(Object.assign(new Error('aborted'), { name: 'AbortError' })));
      });
      if (answer instanceof Error) return Promise.reject(answer);
      return Promise.resolve(answer);
    },
    stream: url => {
      if (!streaming) return null;
      const stream = { url, handlers: {}, onerror: null, closed: false, addEventListener(name, run) { this.handlers[name] = run; }, close() { this.closed = true; log.push(['close', url]); } };
      streams.push(stream);
      log.push(['stream', url]);
      return stream;
    },
    later: (run, ms) => { timers.set(++ids, [run, ms]); return ids; },
    cancelLater: id => timers.delete(id),
    storage: () => ({ getItem: key => (stored instanceof Error ? (() => { throw stored; })() : key === 'nv_snap_o w/r&d' ? stored : null) }),
    purge: async full => log.push(['purge', full]),
    reload: () => log.push(['reload']),
    toast: (message, kind) => log.push(['toast', message, kind]),
    log: { error: (...args) => log.push(['error', String(args[0])]), warn: (...args) => log.push(['warn', ...args.map(String)]) },
    clock: () => '10:00',
    view: {
      forget: () => log.push(['view', 'forget']),
      reading: refreshing => log.push(['view', 'reading', refreshing]),
      resumed: () => log.push(['view', 'resumed']),
      recount: () => log.push(['view', 'recount']),
      built: () => { log.push(['view', 'built']); NVN.nodes = [1, 2]; },
      drawn: refreshing => log.push(['view', 'drawn', refreshing]),
      settled: () => log.push(['view', 'settled']),
      caughtUp: () => log.push(['view', 'caughtUp']),
      behind: () => log.push(['view', 'behind']),
      setStream: (label, live) => log.push(['setStream', label, live]),
      streamLabel: () => 'LABEL',
      gaps: data => data.unavailable,
      synced: text => log.push(['synced', text])
    }
  });
  const fire = async ms => { for (const [id, [run, at]] of [...timers]) if (ms === undefined || at === ms) { timers.delete(id); run(); } await settle(); };
  const of = kind => log.filter(entry => entry[0] === kind);
  return { reading, NVN, state, log, of, held, timers, streams, fire };
}

const HISTORY = { available: true, events: [{ id: 'b', createdAt: '2026-01-02T00:00:00Z' }, { id: 'a', createdAt: '2026-01-01T00:00:00Z' }], cursor: 'c0', hasMore: false };

check('the twelve readings are asked together, for the branch open, and drawn', async () => {
  const p = page({ answers: { 'intelligence/events': HISTORY, 'live-events/status': { available: true, connected: false } }, stored: '{"refs":[1]}' });
  await p.reading.load(true);
  assert.deepStrictEqual(p.of('api').map(entry => entry[1]), [
    '/api/safety', '/api/repo/o%20w/r%26d/refs-snapshot', '/api/repo/o%20w/r%26d/activity?days=30&ref=feat%2Fx',
    '/api/repo/o%20w/r%26d/audit-deps?ref=feat%2Fx', '/api/repo/o%20w/r%26d/actions?branch=feat%2Fx', '/api/security/sessions',
    '/api/repo/o%20w/r%26d/live-events/status', '/api/repo/o%20w/r%26d/intelligence/events?limit=500', '/api/repo/o%20w/r%26d/signed-snapshots',
    '/api/repo/o%20w/r%26d/access-surface', '/api/security/scanner-status', '/api/repo/o%20w/r%26d/exposure/findings?limit=60']);
  assert.deepStrictEqual(p.log.filter(entry => entry[0] !== 'api'), [['view', 'reading', false], ['setStream', 'SYNCING', false], ['view', 'built'], ['view', 'drawn', false],
    ['setStream', 'LABEL', true], ['synced', 'Polled \u00b7 10:00'], ['view', 'settled']]);
  assert.strictEqual(p.NVN.loadedKey, 'o w/r&d@feat/x');
  assert.strictEqual(p.NVN.intelligenceCursor, 'c0');
  assert.deepStrictEqual(p.NVN.data.storedSnapshot, { refs: [1] });
  assert.deepStrictEqual([p.NVN.loading, p.NVN.loadController], [false, null]);
  /* Without a branch chosen, every read is for the default branch rather than an empty name. */
  const plain = page({ work: { owner: 'o', repo: 'r', branch: '' } });
  await plain.reading.load(true);
  assert.ok(plain.of('api').some(([, url]) => url === '/api/repo/o/r/activity?days=30') && plain.of('api').some(([, url]) => url === '/api/repo/o/r/actions'));
  /* Nothing open, nothing read. */
  const closed = page({ work: null });
  await closed.reading.load(true);
  assert.deepStrictEqual(closed.log, []);
});

check('a partial reading is kept with what it could not read, said as such and not live', async () => {
  const p = page({ answers: { 'refs-snapshot': new Error('refs down'), 'access-surface': new Error('access down'), 'live-events/status': { available: true, connected: false } }, stored: '{broken' });
  await p.reading.load(true);
  assert.deepStrictEqual(p.NVN.data.unavailable, ['References', 'Access']);
  assert.deepStrictEqual(p.NVN.data.errors, ['refs down', 'access down']);
  assert.deepStrictEqual(p.NVN.data.refs, { refs: [], tags: [], defaultBranch: 'feat/x' }, 'a reading that failed stands in empty, for the branch open');
  assert.strictEqual(p.NVN.data.storedSnapshot, null, 'a snapshot kept unreadably is no snapshot');
  assert.deepStrictEqual(p.of('setStream').at(-1), ['setStream', 'LABEL', false]);
  assert.deepStrictEqual(p.of('synced'), [['synced', 'Partial read \u00b7 10:00']]);
  const paused = page({ state: { paused: true } });
  await paused.reading.load(true);
  assert.deepStrictEqual(paused.of('setStream').at(-1), ['setStream', 'LABEL', true], 'a whole reading is said whole, paused or not: the pause is the view\'s to show');
});

check('a map kept from before is shown again rather than read; a refresh keeps it up while it is read', async () => {
  const p = page({ answers: { 'intelligence/events': HISTORY } });
  await p.reading.load(true);
  p.log.length = 0;
  await p.reading.load(false);
  await settle();
  assert.deepStrictEqual(p.log.slice(0, 2), [['view', 'resumed'], ['api', '/api/repo/o%20w/r%26d/intelligence/events?limit=500&after=c0']]);
  assert.deepStrictEqual(p.log[2], ['view', 'recount'], 'counted once the stream and the catch-up are under way');
  p.log.length = 0;
  await p.reading.load(true);
  assert.deepStrictEqual(p.log.find(entry => entry[1] === 'reading'), ['view', 'reading', true]);
  assert.deepStrictEqual(p.log.find(entry => entry[1] === 'drawn'), ['view', 'drawn', true]);
});

check('an answer for a repository or branch left lands on nothing, and the one open is read', async () => {
  const p = page({ answers: { activity: url => (url.includes('ref=feat') ? 'hold' : { commits: [] }) } });
  const first = p.reading.load(true);
  await settle();
  p.state.work = { owner: 'o w', repo: 'r&d', branch: 'main' };
  const second = p.reading.load(true);
  assert.deepStrictEqual(p.log.filter(entry => entry[0] === 'view' && entry[1] === 'forget'), [['view', 'forget']], 'the last reading is let go of');
  p.held[0].resolve({ commits: [] });
  await Promise.all([first, second]);
  assert.strictEqual(p.NVN.loadedKey, 'o w/r&d@main');
  assert.ok(p.of('api').some(([, url]) => url.endsWith('activity?days=30&ref=main')));
  /* The same branch asked twice at once is read once. */
  const twice = page({ answers: { activity: 'hold' } });
  const one = twice.reading.load(true);
  await settle();
  await twice.reading.load(true);
  assert.strictEqual(twice.of('api').filter(([, url]) => url.includes('/activity')).length, 1);
  twice.held[0].resolve({});
  await one;
  /* Reset while a reading is on its way: it is cancelled, and its late answer draws nothing. */
  const late = page({ answers: { activity: 'hold' } });
  const pending = late.reading.load(true);
  await settle();
  late.reading.reset();
  await pending;
  await settle();
  assert.deepStrictEqual(late.log.filter(entry => entry[1] === 'built' || entry[1] === 'drawn'), []);
  assert.deepStrictEqual([late.NVN.loading, late.NVN.loadedKey, late.NVN.data], [false, '', null]);
});

check('a reading that fails says so and leaves the map as it was', async () => {
  /* The graph failing as it is built stands for anything that throws inside the reading. */
  const log = [];
  const NVN = map();
  const reading = createNeuralReading({
    map: NVN, state: { work: { owner: 'o', repo: 'r', branch: 'main' } },
    api: async () => ({}), stream: () => null, later: () => 0, cancelLater: () => {}, storage: () => ({ getItem: () => null }),
    purge: async () => {}, reload: () => {}, toast: (message, kind) => log.push(['toast', message, kind]),
    log: { error: (...args) => log.push(['error', String(args[0])]), warn: () => {} }, clock: () => '10:00',
    view: { forget() {}, reading() {}, resumed() {}, recount() {}, built() { throw new Error('graph <b>broke</b>'); }, drawn() {}, settled: () => log.push(['settled']),
      caughtUp() {}, behind() {}, setStream: (label, live) => log.push(['setStream', label, live]), streamLabel: () => 'L', gaps: () => [], synced() {} }
  });
  await reading.load(true);
  assert.deepStrictEqual(log, [['setStream', 'SYNCING', false], ['error', 'Neural graph load failed'], ['toast', 'Neural map: graph <b>broke</b>', 'err'], ['setStream', 'MAP UNAVAILABLE', false], ['settled']]);
  assert.deepStrictEqual([NVN.loadedKey, NVN.loading], ['', false], 'a map that failed to draw is not taken as read');
});

check('the event history is caught up from its cursor, merged, ordered and kept with the cursor that acknowledges it', async () => {
  const pages = { c0: { available: true, events: [{ id: 'c', createdAt: '2026-01-03T00:00:00Z' }, { id: 'a', createdAt: '2026-01-01T00:00:00Z' }], cursor: 'c1', hasMore: true },
    c1: { available: true, events: [{ id: 'd', createdAt: 'not a date' }], cursor: 'c2', hasMore: false, truncatedBefore: true } };
  const p = page({ answers: { 'intelligence/events?limit=500&after=': url => pages[decodeURIComponent(/after=([^&]+)/.exec(url)[1])], 'intelligence/events': HISTORY } });
  await p.reading.load(true);
  await p.reading.catchUp();
  assert.deepStrictEqual(p.NVN.data.intelligence.events.map(event => event.id), ['a', 'b', 'c', 'd'], 'oldest first; an undated event placed by its id');
  assert.deepStrictEqual([p.NVN.intelligenceCursor, p.NVN.data.intelligence.cursor, p.NVN.data.intelligence.hasMore, p.NVN.data.intelligence.truncatedBefore], ['c2', 'c2', false, true]);
  assert.deepStrictEqual(p.of('view').at(-1), ['view', 'caughtUp']);
  assert.deepStrictEqual([p.NVN.catchUpBusy, p.NVN.catchUpError, p.timers.size], [false, '', 0]);
  /* An event without an id is not kept; the history keeps its latest 1,500, and says it was cut. */
  const long = page({ answers: { 'after=': { available: true, events: [{ summary: 'no id' }, ...Array.from({ length: 1501 }, (_, i) => ({ id: `n${String(i).padStart(4, '0')}`, createdAt: new Date(Date.UTC(2026, 0, 1, 0, 0, i)).toISOString() }))], cursor: 'z', hasMore: false }, 'intelligence/events': { available: true, events: [], cursor: 'c0' } } });
  await long.reading.load(true);
  await long.reading.catchUp();
  const kept = long.NVN.data.intelligence.events;
  assert.deepStrictEqual([kept.length, kept[0].id, kept.at(-1).id, long.NVN.data.intelligence.truncatedBefore], [1500, 'n0001', 'n1500', true]);
  assert.ok(kept.every(event => event.id), 'an event without an id is not kept');
  const idless = page({ answers: { 'after=': { available: true, events: [{ id: 'k', createdAt: '2026-01-01T00:00:00Z' }], cursor: 'c1', hasMore: false },
    'intelligence/events': { available: true, events: [{ summary: 'no id', createdAt: '2027-01-01T00:00:00Z' }], cursor: 'c0' } } });
  await idless.reading.load(true);
  await idless.reading.catchUp();
  assert.deepStrictEqual(idless.NVN.data.intelligence.events.map(event => event.id), ['k'], 'nor one read before without an id');
  /* Inactive, or nothing read yet: nothing is caught up. */
  const idle = page({ state: { active: false } });
  await idle.reading.load(true);
  idle.log.length = 0;
  await idle.reading.catchUp();
  assert.deepStrictEqual(idle.log, []);
});

check('a catch-up reads at most five pages and continues later; a cursor that does not advance is not accepted', async () => {
  let n = 0;
  const p = page({ answers: { 'after=': () => ({ available: true, events: [{ id: `e${++n}` }], cursor: `k${n}`, hasMore: true }), 'intelligence/events': HISTORY } });
  await p.reading.load(true);
  await p.reading.catchUp();
  assert.strictEqual(n, 5);
  assert.deepStrictEqual([...p.timers.values()].map(([, ms]) => ms), [250], 'more to read, read soon');
  assert.strictEqual(p.NVN.intelligenceCursor, 'k5');
  const stuck = page({ answers: { 'after=': { available: true, events: [{ id: 'x' }], cursor: 'c0', hasMore: true }, 'intelligence/events': HISTORY } });
  await stuck.reading.load(true);
  await stuck.reading.catchUp();
  assert.strictEqual(stuck.NVN.catchUpError, 'Event history cursor did not advance');
  assert.strictEqual(stuck.NVN.intelligenceCursor, 'c0', 'nothing acknowledged');
  assert.ok(!stuck.NVN.data.intelligence.events.some(event => event.id === 'x'));
  const gone = page({ answers: { 'after=': { available: false }, 'intelligence/events': HISTORY } });
  await gone.reading.load(true);
  await gone.reading.catchUp();
  assert.strictEqual(gone.NVN.catchUpError, 'Persisted event history is unavailable');
  assert.deepStrictEqual(gone.of('warn')[0], ['warn', 'Neural intelligence catch-up failed', 'Persisted event history is unavailable']);
  assert.deepStrictEqual(gone.of('view').at(-1), ['view', 'behind']);
});

check('a failing catch-up is retried after 2, 4 and 8 seconds, then given up; a Refresh reads the map again', async () => {
  const p = page({ answers: { 'after=': new Error('history unavailable'), 'intelligence/events': HISTORY } });
  await p.reading.load(true);
  await p.reading.catchUp();
  const waits = [];
  for (let i = 0; i < 6 && p.timers.size; i += 1) { waits.push([...p.timers.values()][0][1]); await p.fire(); }
  assert.deepStrictEqual(waits, [2000, 4000, 8000]);
  assert.deepStrictEqual([p.NVN.catchUpRetries, p.timers.size], [4, 0]);
  const before = p.of('api').filter(([, url]) => url.includes('refs-snapshot')).length;
  await p.reading.load(true);
  assert.strictEqual(p.of('api').filter(([, url]) => url.includes('refs-snapshot')).length, before + 1, 'a failed history does not hold back a Refresh');
  assert.strictEqual(p.NVN.catchUpError, '', 'a fresh reading clears the failure');
  /* Even with more history said to be waiting. */
  const more = page({ answers: { 'after=': new Error('history unavailable'), 'intelligence/events': { ...HISTORY, hasMore: true } } });
  await more.reading.load(true);
  await more.reading.catchUp();
  const was = more.of('api').filter(([, url]) => url.includes('refs-snapshot')).length;
  await more.reading.load(true);
  assert.deepStrictEqual([more.of('api').filter(([, url]) => url.includes('refs-snapshot')).length, more.NVN.reloadPending], [was + 1, false]);
});

check('a Refresh pressed while a catch-up is on its way waits for it, and is read as soon as it fails', async () => {
  const p = page({ answers: { 'after=': 'hold', 'intelligence/events': HISTORY } });
  await p.reading.load(true);
  void p.reading.catchUp();
  await settle();
  const snapshots = () => p.of('api').filter(([, url]) => url.includes('refs-snapshot')).length;
  const before = snapshots();
  await p.reading.load(true);
  assert.deepStrictEqual([snapshots(), p.NVN.reloadPending], [before, true]);
  p.held[0].reject(new Error('history unavailable'));
  await settle();
  assert.strictEqual(snapshots(), before + 1);
  assert.strictEqual(p.timers.size, 0, 'no retry left behind it');
  /* One that succeeds finishes catching up first, then reads the map. */
  const q = page({ answers: { 'after=': 'hold', 'intelligence/events': HISTORY } });
  await q.reading.load(true);
  void q.reading.catchUp();
  await settle();
  await q.reading.load(true);
  q.held[0].resolve({ available: true, events: [], cursor: 'c9', hasMore: false });
  await settle();
  assert.strictEqual(q.of('api').filter(([, url]) => url.includes('refs-snapshot')).length, 2);
  /* A catch-up asked while the map is being read waits for the reading. */
  const r = page({ answers: { activity: 'hold', 'intelligence/events': HISTORY } });
  r.NVN.data = { intelligence: HISTORY, live: null };
  const reading = r.reading.load(true);
  await settle();
  await r.reading.catchUp();
  assert.strictEqual(r.NVN.catchUpPending, true);
  r.held[0].resolve({});
  await reading;
  await settle();
  assert.ok(r.of('api').some(([, url]) => url.includes('after=c0')), 'and runs once it is read');
});

check('the live stream is opened only while the map is shown and the repository connected, and said live only once ready', async () => {
  const p = page({ answers: { 'live-events/status': { available: true, connected: true }, 'intelligence/events': HISTORY } });
  await p.reading.load(true);
  assert.deepStrictEqual(p.of('stream'), [['stream', '/api/repo/o%20w/r%26d/live-events/stream']]);
  assert.deepStrictEqual([p.NVN.liveStatus, p.NVN.eventSourceKey], ['connecting', 'o%20w/r%26d:true']);
  p.reading.ensureStream();
  assert.strictEqual(p.streams.length, 1, 'the stream open is kept');
  p.log.length = 0;
  p.streams[0].handlers.ready();
  await settle();
  assert.deepStrictEqual(p.log.slice(0, 2), [['setStream', 'LABEL', true], ['api', '/api/repo/o%20w/r%26d/intelligence/events?limit=500&after=c0']]);
  assert.strictEqual(p.NVN.liveStatus, 'live');
  const hidden = page({ state: { active: false }, answers: { 'live-events/status': { available: true, connected: true } } });
  await hidden.reading.load(true);
  assert.deepStrictEqual(hidden.of('stream'), []);
  const off = page({ answers: { 'live-events/status': { available: true, connected: false } } });
  await off.reading.load(true);
  assert.deepStrictEqual(off.of('stream'), []);
  const unsupported = page({ streams: false, answers: { 'live-events/status': { available: true, connected: true } } });
  await unsupported.reading.load(true);
  assert.deepStrictEqual([unsupported.NVN.eventSource, unsupported.NVN.liveStatus], [null, 'disconnected']);
});

check('a stream\'s events ask for the history; an error reconnects; a revoked session purges and reloads', async () => {
  const p = page({ answers: { 'live-events/status': { available: true, connected: true }, 'intelligence/events': HISTORY } });
  await p.reading.load(true);
  const [stream] = p.streams;
  stream.handlers.intelligence({ data: JSON.stringify({ severity: 'critical', summary: 'Force-push to <b>main</b>' }) });
  assert.deepStrictEqual(p.of('toast'), [['toast', 'Critical verified event: Force-push to <b>main</b>', 'err']]);
  assert.deepStrictEqual([...p.timers.values()].map(([, ms]) => ms), [250]);
  stream.handlers.intelligence({ data: '{not json' });
  stream.handlers.intelligence({ data: JSON.stringify({ severity: 'normal' }) });
  assert.strictEqual(p.of('toast').length, 1, 'only a critical event is said');
  stream.onerror();
  assert.deepStrictEqual([p.NVN.liveStatus, p.of('setStream').at(-1)], ['reconnecting', ['setStream', 'LIVE RECONNECTING', false]]);
  assert.deepStrictEqual([...p.timers.values()].map(([, ms]) => ms), [1200]);
  await stream.handlers['session-revoked']();
  assert.deepStrictEqual(p.log.slice(-3), [['purge', true], ['close', '/api/repo/o%20w/r%26d/live-events/stream'], ['reload']]);
});

check('a stream let go of is obeyed no more, and leaving or resetting lets go of everything on its way', async () => {
  const p = page({ answers: { 'after=': 'hold', 'live-events/status': { available: true, connected: true }, 'intelligence/events': HISTORY } });
  await p.reading.load(true);
  const [old] = p.streams;
  p.reading.closeStream();
  assert.deepStrictEqual([old.closed, p.NVN.eventSource, p.NVN.liveStatus], [true, null, 'disconnected']);
  p.log.length = 0;
  old.handlers.ready(); old.handlers.intelligence({ data: '{}' }); old.onerror(); await old.handlers['session-revoked']();
  assert.deepStrictEqual(p.log, [], 'a closed stream changes nothing');
  void p.reading.catchUp();
  await settle();
  const controller = p.NVN.catchUpController;
  p.reading.cancel();
  assert.ok(controller.signal.aborted);
  assert.deepStrictEqual([p.NVN.catchUpBusy, p.NVN.catchUpController, p.NVN.reloadPending, p.NVN.catchUpRetries], [false, null, false, 0]);
  await settle();
  assert.strictEqual(p.NVN.catchUpError, '', 'a cancelled catch-up is not a failed one');
  const live = page({ answers: { 'live-events/status': { available: true, connected: true }, 'intelligence/events': HISTORY } });
  await live.reading.load(true);
  live.reading.reset();
  assert.deepStrictEqual([live.streams[0].closed, live.NVN.eventSource, live.NVN.liveStatus], [true, null, 'disconnected'], 'reset lets go of the stream');
  const deferred = page({ answers: { 'after=': 'hold', 'intelligence/events': HISTORY } });
  await deferred.reading.load(true);
  void deferred.reading.catchUp();
  await settle();
  await deferred.reading.load(true);
  assert.strictEqual(deferred.NVN.reloadPending, true);
  deferred.reading.cancel();
  assert.strictEqual(deferred.NVN.reloadPending, false, 'a Refresh waiting on a cancelled catch-up is let go of');
  /* Nothing is scheduled while the map is not shown. */
  const hidden = page({ answers: { 'after=': 'hold', 'intelligence/events': HISTORY } });
  await hidden.reading.load(true);
  void hidden.reading.catchUp();
  await settle();
  hidden.NVN.active = false;
  hidden.held[0].reject(new Error('history unavailable'));
  await settle();
  assert.deepStrictEqual([hidden.NVN.catchUpError, hidden.timers.size], ['history unavailable', 0], 'a failure while hidden is not retried');
  p.reading.reset();
  assert.deepStrictEqual([p.NVN.loadedKey, p.NVN.data, p.NVN.intelligenceCursor], ['', null, '']);
  assert.deepStrictEqual(p.log.at(-1), ['view', 'forget']);
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  for (const [name, run] of checks) {
    await run();
    console.log(`ok - ${name}`);
  }
  console.log(`page neural reading: ${checks.length} checks passed`);
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exit(1); });
