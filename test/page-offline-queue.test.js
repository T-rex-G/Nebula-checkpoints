'use strict';

/*
 * The offline commit queue, asked directly (features/workbench/offline-queue.ts
 * and the store it keeps, features/workbench/commit-queue-store.ts), on an
 * IndexedDB small enough to read: a commit refused for want of a connection
 * queued and said, and nothing else; the bar drawn for the queue as it
 * stands; the queue sent in order, once, each commit as it was made, one
 * discarded meanwhile not sent, one refused kept and marked, the sync
 * stopping when offline or signed out; safeguards holding back every sync
 * but the reader's; and the queue shown, each commit discardable.
 */

const assert = require('assert');
const { createDocument } = require('./helpers/markup-dom');
const { createFakeIndexedDB } = require('./helpers/fake-indexeddb');
const { QUEUE_DATABASE, QUEUE_STORE, createQueueStore, openQueueDatabase } = require('../apps/web/src/features/workbench/commit-queue-store.ts');
const { createOfflineQueue, describe, offlineError } = require('../apps/web/src/features/workbench/offline-queue.ts');
const { ROUTE_RETIRED } = require('../apps/api/src/http/pipeline/account-route-policy.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);
const settle = async (n = 12) => { for (let i = 0; i < n; i += 1) await new Promise(resolve => setImmediate(resolve)); };
const holder = () => { const h = {}; h.promise = new Promise((resolve, reject) => { h.resolve = resolve; h.reject = reject; }); return h; };
const offline = () => new Error('Failed to fetch');

const PUT = (path, extra = {}) => ({ kind: 'put', owner: 'sandbox', repo: 'demo', branch: 'main', message: `m ${path}`, path, content: `c ${path}`, sha: 's', expectedHeadSha: 'h', ...extra });
const BATCH = (n, extra = {}) => ({ kind: 'batch', owner: 'sandbox', repo: 'other', branch: 'dev', message: 'batch', ops: Array.from({ length: n }, (_, i) => ({ path: `f${i}` })), ...extra });

function page({ online = true, frozen = false, answer = () => ({ commit: 'c'.repeat(40) }), wrap = store => store } = {}) {
  const doc = createDocument();
  const make = id => { const el = doc.createElement(id === 'netBar' ? 'div' : 'span'); el.setAttribute('id', id); doc.body.appendChild(el); return el; };
  const bar = { root: make('netBar'), text: make('netBarText'), open: make('queueOpenBtn'), count: make('queueCount') };
  const body = make('modalBody');
  const idb = createFakeIndexedDB();
  const store = wrap(createQueueStore(() => openQueueDatabase(idb)));
  const log = [];
  const at = { online, frozen, now: 1000 };
  const queue = createOfflineQueue({
    document: doc,
    store,
    online: () => at.online,
    frozen: () => at.frozen,
    now: () => at.now,
    api: (path, options) => { log.push(['api', path, options.method, options.body]); return Promise.resolve().then(() => answer(path, options)).then(value => { if (value instanceof Error) throw value; return value; }); },
    committed: (commit, answered) => log.push(['committed', commit.path || commit.message, answered && answered.commit]),
    synced: () => log.push(['synced']),
    toast: (message, kind) => log.push(['toast', String(message), kind]),
    bar: () => bar,
    modal: async request => { log.push(['modal', request.title, request.okText, request.bodyHTML]); },
    modalBody: () => body,
    closeModal: () => log.push(['close'])
  });
  const of = kind => log.filter(entry => entry[0] === kind);
  const rows = () => idb.rows(QUEUE_DATABASE, QUEUE_STORE);
  return { doc, bar, body, idb, store, queue, log, at, of, rows };
}

check('the store keeps each commit under an id of its own, and refuses what IndexedDB refuses', async () => {
  /* The name commits were queued under before this page changed: another would strand them. */
  assert.deepStrictEqual([QUEUE_DATABASE, QUEUE_STORE], ['nebulaverse', 'queue']);
  const idb = createFakeIndexedDB();
  const store = createQueueStore(() => openQueueDatabase(idb));
  assert.deepStrictEqual(await store.all(), [], 'made empty the first time');
  await store.add({ kind: 'put', path: 'a' });
  await store.add({ kind: 'put', path: 'b' });
  assert.deepStrictEqual((await store.all()).map(c => [c.id, c.path]), [[1, 'a'], [2, 'b']]);
  assert.deepStrictEqual(await store.get(2), { kind: 'put', path: 'b', id: 2 });
  assert.strictEqual(await store.get(9), undefined);
  await store.put({ id: 1, kind: 'put', path: 'a', err: 'no' });
  assert.strictEqual((await store.get(1)).err, 'no');
  await store.remove(1);
  assert.deepStrictEqual((await store.all()).map(c => c.id), [2]);
  for (const [kind, act] of [['request', () => store.all()], ['request', () => store.get(2)], ['transaction', () => store.add({})],
    ['transaction', () => store.put({ id: 2 })], ['transaction', () => store.remove(2)], ['open', () => store.all()]]) {
    idb.failNext(kind);
    await assert.rejects(act(), /refused|would not open/, kind);
  }
  assert.deepStrictEqual(idb.rows(QUEUE_DATABASE, QUEUE_STORE).map(c => c.id), [2], 'nothing changed by what was refused');
});

check('what it says: the connection gone, and each commit as its row says it', () => {
  assert.strictEqual(offlineError(new Error('anything'), false), true, 'offline, whatever the error');
  for (const words of ['Failed to fetch', 'NetworkError when attempting', 'Load failed', 'You are offline']) assert.strictEqual(offlineError(new Error(words), true), true, words);
  for (const other of [new Error('Conflict'), null, undefined, 'Failed to fetch', {}]) assert.strictEqual(offlineError(other, true), false);
  assert.strictEqual(describe(PUT('src/a.js')), 'src/a.js \u2192 main');
  assert.strictEqual(describe(BATCH(3)), '3 files \u2192 sandbox/other@dev');
  assert.strictEqual(describe({ kind: 'batch', owner: 'o', repo: 'r', branch: 'b' }), '0 files \u2192 o/r@b');
});

check('a commit refused for want of a connection is queued and said; any other refusal is not', async () => {
  const p = page();
  assert.strictEqual(await p.queue.queue(PUT('a'), new Error('Conflict')), false);
  assert.deepStrictEqual([p.rows(), p.of('toast')], [[], []]);
  assert.strictEqual(await p.queue.queue(PUT('a'), offline()), true);
  await settle();
  assert.deepStrictEqual(p.rows(), [{ ...PUT('a'), ts: 1000, id: 1 }], 'as it was made, with when');
  assert.deepStrictEqual(p.of('toast'), [['toast', 'No connection \u2014 commit saved to the offline queue \u2726', 'ok']]);
  assert.deepStrictEqual([p.bar.root.hidden, p.bar.text.textContent, p.bar.open.hidden, p.bar.count.textContent], [false, '1 queued commit pending', false, '1']);
  p.at.online = false;
  assert.strictEqual(await p.queue.queue(PUT('b'), new Error('Conflict')), true, 'offline, any refusal is the connection');
});

check('the bar says how the queue stands: hidden when online and empty, offline, syncing, and how many wait', async () => {
  const p = page();
  await p.queue.paint();
  assert.deepStrictEqual([p.bar.root.hidden, p.bar.open.hidden, p.bar.count.textContent], [true, true, '0']);
  p.at.online = false;
  await p.queue.paint();
  assert.deepStrictEqual([p.bar.root.hidden, p.bar.text.textContent], [false, 'Offline \u2014 commits will be queued \u2726']);
  p.at.online = true;
  await p.store.add(PUT('a'));
  await p.store.add(PUT('b'));
  await p.queue.paint('sync');
  assert.deepStrictEqual([p.bar.root.classList.contains('sync'), p.bar.text.textContent], [true, 'Back online \u2014 syncing queue\u2026']);
  await p.queue.paint();
  assert.deepStrictEqual([p.bar.root.classList.contains('sync'), p.bar.text.textContent, p.bar.count.textContent], [false, '2 queued commits pending', '2']);
  /* Only the latest look is drawn, whichever answers last. */
  const looks = [];
  const late = page({ wrap: store => ({ ...store, all: () => new Promise(resolve => looks.push(resolve)) }) });
  const first = late.queue.paint('sync');
  const second = late.queue.paint();
  looks[1]([PUT('a'), PUT('b')]);
  await second;
  looks[0]([]);
  await first;
  assert.deepStrictEqual([late.bar.root.classList.contains('sync'), late.bar.text.textContent, late.bar.count.textContent], [false, '2 queued commits pending', '2']);
  p.idb.failNext('request');
  await p.queue.paint();
  assert.deepStrictEqual([p.bar.root.hidden, p.bar.count.textContent], [true, '0'], 'a queue that cannot be read is drawn as none');
});

check('the queue is sent in order, each commit as it was made, and said', async () => {
  const p = page({ answer: path => ({ commit: path.endsWith('/batch') ? 'b'.repeat(40) : 'a'.repeat(40) }) });
  await p.store.add(PUT('a', { expectedHeadSha: undefined }));
  await p.store.add(BATCH(2));
  await p.queue.sync();
  await settle();
  assert.deepStrictEqual(p.of('api'), [
    ['api', '/api/repo/sandbox/demo/file', 'PUT', { path: 'a', content: 'c a', message: 'm a', branch: 'main', sha: 's', expectedHeadSha: '' }],
    ['api', '/api/repo/sandbox/other/batch', 'POST', { branch: 'dev', message: 'batch', ops: [{ path: 'f0' }, { path: 'f1' }], expectedHeadSha: '' }]
  ]);
  assert.deepStrictEqual(p.of('committed'), [['committed', 'a', 'a'.repeat(40)], ['committed', 'batch', 'b'.repeat(40)]]);
  assert.deepStrictEqual([p.rows(), p.of('toast'), p.of('synced')], [[], [['toast', '\u2726 Synced 2 queued commits', 'ok']], [['synced']]]);
  assert.deepStrictEqual([p.bar.root.hidden, p.bar.root.classList.contains('sync')], [true, false]);
  const one = page();
  await one.store.add(PUT('x'));
  await one.queue.sync();
  assert.deepStrictEqual(one.of('toast'), [['toast', '\u2726 Synced 1 queued commit', 'ok']]);
  const none = page();
  await none.queue.sync();
  assert.deepStrictEqual([none.of('api'), none.of('toast'), none.of('synced')], [[], [], []], 'nothing queued, nothing said');
});

check('while the queue is sent, the bar says so and its count follows the commits as they land', async () => {
  const held = [holder(), holder()];
  const p = page({ answer: () => held[p.of('api').length - 1].promise });
  await p.store.add(PUT('a'));
  await p.store.add(PUT('b'));
  const syncing = p.queue.sync();
  await settle();
  const seen = () => [p.bar.root.classList.contains('sync'), p.bar.text.textContent, p.bar.count.textContent];
  assert.deepStrictEqual(seen(), [true, 'Back online \u2014 syncing queue\u2026', '2']);
  held[0].resolve({ commit: 'c'.repeat(40) });
  await settle();
  assert.deepStrictEqual(seen(), [true, 'Back online \u2014 syncing queue\u2026', '1']);
  held[1].resolve({ commit: 'c'.repeat(40) });
  await syncing;
  await settle();
  assert.deepStrictEqual([...seen(), p.bar.root.hidden], [false, '0 queued commit pending', '0', true]);
});

check('a sync with nothing it can send sends nothing, says nothing, and draws the bar as the queue stands', async () => {
  let looked = 0;
  const p = page({ wrap: store => ({ ...store, get: () => { looked += 1; return new Promise(() => {}); } }) });
  p.at.online = false;
  await p.queue.paint();
  p.at.online = true;
  await p.queue.sync();
  await settle();
  assert.deepStrictEqual([p.bar.root.hidden, p.bar.text.textContent], [true, '0 queued commit pending'], 'an empty queue, back online');
  await p.store.add({ ...PUT('a'), err: 'Head moved' });
  await p.queue.sync();
  await settle();
  assert.deepStrictEqual([looked, p.of('api'), p.of('toast'), p.bar.root.hidden, p.bar.root.classList.contains('sync'), p.bar.text.textContent],
    [0, [], [], false, false, '1 queued commit pending'], 'only a failed commit: not looked up, not sent, and the bar never says syncing');
});

check('one sync at a time, however it is asked for', async () => {
  const held = holder();
  const p = page({ answer: () => held.promise });
  await p.store.add(PUT('a'));
  const first = p.queue.sync();
  const second = p.queue.sync(true);
  await settle();
  await second;
  assert.strictEqual(p.of('api').length, 1, 'the second finds the first running');
  held.resolve({ commit: 'c'.repeat(40) });
  await first;
  assert.strictEqual(p.of('api').length, 1, 'sent once');
  await p.store.add(PUT('b'));
  await p.queue.sync();
  assert.strictEqual(p.of('api').length, 2, 'and the next sync runs once it is done');
});

check('a commit discarded while the queue is being sent is not sent; one marked failed meanwhile neither, nor any once the queue is cleared', async () => {
  const held = holder();
  const p = page({ answer: path => (p.of('api').length === 1 ? held.promise : { commit: 'c'.repeat(40) }) });
  await p.store.add(PUT('a'));
  await p.store.add(PUT('b'));
  await p.store.add(PUT('c'));
  const syncing = p.queue.sync();
  await settle();
  await p.store.remove(2);
  await p.store.put({ ...PUT('c'), id: 3, err: 'refused' });
  held.resolve({ commit: 'c'.repeat(40) });
  await syncing;
  assert.deepStrictEqual(p.of('api').map(entry => entry[3].path), ['a']);
  assert.deepStrictEqual(p.of('toast'), [['toast', '\u2726 Synced 1 queued commit', 'ok']]);
  /* The queue cleared meanwhile, as clearing this browser's data or a change of account does: nothing more is sent. */
  const cleared = holder();
  const q = page({ answer: () => (q.of('api').length === 1 ? cleared.promise : { commit: 'c'.repeat(40) }) });
  await q.store.add(PUT('a'));
  await q.store.add(PUT('b'));
  const going = q.queue.sync();
  await settle();
  const db = await openQueueDatabase(q.idb);
  await new Promise(resolve => { const tx = db.transaction(QUEUE_STORE, 'readwrite'); tx.objectStore(QUEUE_STORE).clear(); tx.oncomplete = resolve; });
  cleared.resolve({ commit: 'c'.repeat(40) });
  await going;
  assert.deepStrictEqual([q.of('api').map(entry => entry[3].path), q.rows()], [['a'], []]);
});

check('a commit the provider refuses is kept, marked with why, and the rest sent; offline or signed out, the sync stops', async () => {
  const p = page({ answer: path => (path.endsWith('/batch') ? new Error('Head moved') : { commit: 'c'.repeat(40) }) });
  await p.store.add(BATCH(1));
  await p.store.add(PUT('b'));
  await p.queue.sync();
  assert.deepStrictEqual(p.rows().map(c => [c.id, c.err]), [[1, 'Head moved']]);
  assert.deepStrictEqual(p.of('toast'), [['toast', '\u2726 Synced 1 queued commit', 'ok']]);
  await p.queue.sync();
  assert.strictEqual(p.of('api').length, 2, 'a failed commit is not sent again');
  const blank = page({ answer: () => new Error('') });
  await blank.store.add(PUT('a'));
  await blank.queue.sync();
  assert.strictEqual(blank.rows()[0].err, 'failed', 'a refusal that says nothing is still marked');
  const odd = page();
  await odd.store.add({ kind: 'move', owner: 'o', repo: 'r' });
  await odd.queue.sync();
  assert.deepStrictEqual([odd.of('api'), odd.rows()[0].err, odd.of('toast')], [[], 'Not a commit this page can send', []], 'what cannot be sent is not counted as synced');
  /* A retired route (NX-2: 410 ROUTE_RETIRED, with the error line an older page shows) is a refusal like any other: kept, marked, never sent again. */
  const retired = page({ answer: () => new Error(ROUTE_RETIRED.error) });
  await retired.store.add(PUT('a'));
  await retired.queue.sync();
  await retired.queue.sync();
  assert.deepStrictEqual([retired.of('api').length, retired.rows().map(c => c.err)], [1, [ROUTE_RETIRED.error]], 'a commit for a retired route is never replayed');
  for (const stop of [offline(), new Error('Not signed in'), new Error('HTTP 401'), new Error('403 Forbidden')]) {
    const s = page({ answer: () => stop });
    await s.store.add(PUT('a'));
    await s.store.add(PUT('b'));
    await s.queue.sync();
    assert.deepStrictEqual([s.of('api').length, s.rows().map(c => c.err)], [1, [undefined, undefined]], String(stop.message));
  }
  /* The store will not mark the first refused: the rest are still sent, and the next sync sends it again. */
  const unkept = page({ answer: (path, options) => { if (unkept.of('api').length === 1) unkept.idb.failNext('transaction'); return new Error(`Conflict ${options.body.path}`); } });
  await unkept.store.add(PUT('a'));
  await unkept.store.add(PUT('b'));
  await unkept.queue.sync();
  assert.deepStrictEqual([unkept.of('api').map(entry => entry[3].path), unkept.rows().map(c => [c.id, c.err])], [['a', 'b'], [[1, undefined], [2, 'Conflict b']]]);
  await unkept.queue.sync();
  assert.deepStrictEqual([unkept.of('api').map(entry => entry[3].path), unkept.rows().map(c => [c.id, c.err])], [['a', 'b', 'a'], [[1, 'Conflict a'], [2, 'Conflict b']]]);
});

check('a sync goes on after a store that fails: the next one runs', async () => {
  const p = page();
  await p.store.add(PUT('a'));
  p.idb.failNext('request');
  await p.queue.sync();
  assert.deepStrictEqual(p.of('api'), [], 'a queue that cannot be read sends nothing');
  await p.queue.sync();
  assert.strictEqual(p.of('api').length, 1, 'and does not hold the next sync back');
  /* A commit that landed but could not be taken off the queue is marked with why, and not sent again. */
  const q = page({ answer: () => { q.idb.failNext('transaction'); return { commit: 'c'.repeat(40) }; } });
  await q.store.add(PUT('a'));
  await q.queue.sync();
  assert.deepStrictEqual([q.of('api').length, q.of('committed').length, q.rows().map(c => c.err), q.of('toast'), q.of('synced')], [1, 1, ['The transaction was refused'], [], []]);
  await q.queue.sync();
  assert.strictEqual(q.of('api').length, 1);
});

check('safeguards that freeze syncing hold back every sync but the reader\'s; offline, nothing is sent', async () => {
  const p = page({ frozen: true });
  await p.store.add(PUT('a'));
  await p.queue.sync();
  assert.deepStrictEqual(p.of('api'), []);
  await p.queue.sync(true);
  assert.strictEqual(p.of('api').length, 1);
  const q = page({ online: false });
  await q.store.add(PUT('a'));
  await q.queue.sync(true);
  assert.deepStrictEqual(q.of('api'), []);
});

check('the queue shown: each commit with what it is and whether it failed, discardable; Sync now only for what can be sent', async () => {
  const p = page({ frozen: true });
  await p.queue.show();
  assert.deepStrictEqual(p.of('modal'), [['modal', 'Offline commit queue', 'Close', '<p class="hint">Queue is empty.</p>']]);
  assert.strictEqual(p.body.innerHTML, '');
  await p.store.add(PUT('<b>a</b>'));
  await p.store.add({ ...BATCH(2), err: 'Head <moved>' });
  await p.queue.show();
  assert.strictEqual(p.of('modal')[1][3], '');
  const rows = p.body.querySelectorAll('.br-row');
  assert.deepStrictEqual(rows.map(row => [row.querySelector('.mono').textContent, row.querySelector('.br-tag').textContent, row.title || '']),
    [['<b>a</b> \u2192 main', 'pending', ''], ['2 files \u2192 sandbox/other@dev', 'failed', 'Head <moved>']]);
  assert.strictEqual(rows[1].querySelector('.br-tag').getAttribute('style'), 'color:var(--red)');
  rows[1].querySelector('button').click();
  await settle();
  assert.deepStrictEqual([p.rows().map(c => c.id), p.body.querySelectorAll('.br-row').length, p.bar.count.textContent], [[1], 1, '1']);
  const now = p.body.querySelector('.btn-primary');
  assert.strictEqual(now.textContent, 'Sync now');
  now.click();
  await settle();
  assert.deepStrictEqual([p.of('close'), p.of('api').length], [[['close']], 1], 'the reader\'s own sync, frozen or not');
  const failedOnly = page();
  await failedOnly.store.add({ ...PUT('a'), err: 'x' });
  await failedOnly.queue.show();
  assert.strictEqual(failedOnly.body.querySelector('.btn-primary'), null);
  const stuck = page();
  await stuck.store.add(PUT('a'));
  await stuck.queue.show();
  stuck.idb.failNext('transaction');
  stuck.body.querySelector('.br-row button').click();
  await settle();
  assert.deepStrictEqual([stuck.body.querySelectorAll('.br-row').length, stuck.of('toast')], [1, [['toast', 'The transaction was refused', 'err']]], 'a discard refused is said, and the row kept');
  /* With no dialog body and no bar to draw on, the queue is still asked for, and nothing is drawn. */
  const nobody = page();
  const asked = [];
  const lone = createOfflineQueue({ document: nobody.doc, store: nobody.store, online: () => true, frozen: () => false, now: () => 0, api: async () => ({}), committed: () => {}, synced: () => {}, toast: () => {}, bar: () => null, modal: async request => { asked.push(request.title); }, modalBody: () => null, closeModal: () => {} });
  await nobody.store.add(PUT('a'));
  await lone.show();
  await lone.paint();
  assert.deepStrictEqual([asked, nobody.body.innerHTML, nobody.bar.count.textContent], [['Offline commit queue'], '', '']);
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  for (const [name, run] of checks) {
    await run();
    console.log(`ok - ${name}`);
  }
  console.log(`page offline queue: ${checks.length} checks passed`);
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exit(1); });
