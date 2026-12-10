'use strict';

/*
 * The tabs of one browser taking turns to exchange a Clerk token
 * (apps/web/src/account/exchange-lock.ts), against stand-ins for the
 * browser's lock manager and storage.
 *
 *   - With a lock manager, exchanges run one at a time, in the order asked.
 *   - A lock that cannot be had within its bound, a manager that refuses the
 *     request, or none at all, lets the exchange run on its own, once.
 *   - The exchange's own failure is its answer: it is not run again.
 *   - The record of the last mint is the later of this page's and the one
 *     every tab reads; storage that fails leaves this page's own record.
 */
const assert = require('node:assert/strict');
const { loadPageModule } = require('./helpers/page-module');

const { createExchangeCoordinator, browserLocks, createMintClock, EXCHANGE_LOCK, EXCHANGE_LOCK_WAIT_MS, MINT_CLOCK_KEY } =
  loadPageModule('apps/web/src/account/exchange-lock.ts', { AbortSignal, Promise, Error, Number, Math, Reflect, String, Uint8Array, crypto: globalThis.crypto });
const tick = async (n = 4) => { for (let i = 0; i < n; i += 1) await new Promise(resolve => setImmediate(resolve)); };

/* A lock manager as a browser's: one holder of a name at a time, the rest waiting in order; a waiter's signal aborts its wait. */
function lockManager() {
  const queue = [];
  let held = false;
  const asked = [];
  const next = () => {
    if (held || queue.length === 0) return;
    const { callback, resolve, reject } = queue.shift();
    held = true;
    Promise.resolve().then(callback).then(resolve, reject).finally(() => { held = false; next(); });
  };
  return {
    asked,
    request(name, options, callback) {
      asked.push([name, typeof options.signal]);
      return new Promise((resolve, reject) => {
        const entry = { callback, resolve, reject };
        if (options.signal) {
          options.signal.addEventListener('abort', () => {
            const index = queue.indexOf(entry);
            if (index >= 0) { queue.splice(index, 1); reject(Object.assign(new Error('aborted'), { name: 'AbortError' })); }
          }, { once: true });
        }
        queue.push(entry);
        next();
      });
    }
  };
}

process.exitCode = 1;
(async () => {
  assert.equal(EXCHANGE_LOCK, 'nv-account-exchange');
  assert.equal(EXCHANGE_LOCK_WAIT_MS, 20_000);

  /* One at a time, in the order asked, under the one name; each answers its own value. */
  {
    const manager = lockManager();
    const coordinate = createExchangeCoordinator({ locks: manager });
    const order = [];
    const gates = [];
    const work = label => () => new Promise(resolve => { order.push(`start ${label}`); gates.push(() => { order.push(`end ${label}`); resolve(label); }); });
    const both = [coordinate(work('one')), coordinate(work('two'))];
    await tick();
    assert.deepEqual(order, ['start one'], 'the second waits its turn');
    gates.shift()();
    await tick();
    assert.deepEqual(order, ['start one', 'end one', 'start two']);
    gates.shift()();
    assert.deepEqual(await Promise.all(both), ['one', 'two']);
    assert.deepEqual(manager.asked, [['nv-account-exchange', 'object'], ['nv-account-exchange', 'object']], 'each waits with a bound');
  }

  /* A lock held past the bound (a frozen tab): the exchange runs on its own, once. */
  {
    const manager = lockManager();
    const holder = createExchangeCoordinator({ locks: manager });
    let release;
    const held = holder(() => new Promise(resolve => { release = resolve; }));
    await tick();
    let runs = 0;
    /* Node lets AbortSignal.timeout's timer go when nothing else runs; a browser does not. The same bound, on a timer Node keeps. */
    const timeout = ms => { const controller = new AbortController(); setTimeout(() => controller.abort(), ms); return controller.signal; };
    const waiting = createExchangeCoordinator({ locks: manager, waitMs: 20, timeout })(async () => { runs += 1; return 'alone'; });
    assert.equal(await waiting, 'alone');
    assert.equal(runs, 1);
    release('held');
    assert.equal(await held, 'held');
  }

  /* No lock manager, or one that refuses the request outright: the exchange runs on its own, once. */
  for (const locks of [null, { request: () => Promise.reject(new TypeError('not supported')) }, { request: () => { throw new TypeError('not supported'); } }]) {
    let runs = 0;
    const coordinate = createExchangeCoordinator({ locks: locks && { request: (...args) => Promise.resolve().then(() => locks.request(...args)) } });
    assert.equal(await coordinate(async () => { runs += 1; return 'ran'; }), 'ran');
    assert.equal(runs, 1);
  }

  /* A manager that answers without running the exchange: it runs on its own, once. */
  {
    let runs = 0;
    const coordinate = createExchangeCoordinator({ locks: { request: async () => 'skipped' } });
    assert.equal(await coordinate(async () => { runs += 1; return 'ran'; }), 'ran');
    assert.equal(runs, 1);
  }

  /* The exchange's own failure is its answer, not a reason to run it again without the lock. */
  {
    let runs = 0;
    const coordinate = createExchangeCoordinator({ locks: lockManager() });
    await assert.rejects(coordinate(async () => { runs += 1; throw new Error('the exchange failed'); }), /the exchange failed/);
    assert.equal(runs, 1);
    assert.equal(await coordinate(async () => 'and the lock was let go'), 'and the lock was let go');
  }

  /* The browser's lock manager, called as its own method; none where there is none. */
  {
    const seen = [];
    const locks = { request(name, options, callback) { seen.push(this === locks); return Promise.resolve(callback()); } };
    const adapted = browserLocks({ locks });
    assert.equal(await adapted.request('x', {}, async () => 'value'), 'value');
    assert.deepEqual(seen, [true]);
    for (const nav of [null, undefined, {}, { locks: null }, { locks: {} }, { locks: { request: 'no' } }]) assert.equal(browserLocks(nav), null);
  }

  /* The last mint: the later of this page's record and the one every tab reads, and whose; failing storage leaves this page's own. */
  {
    const store = new Map();
    const storage = { getItem: key => (store.has(key) ? store.get(key) : null), setItem: (key, value) => { store.set(key, value); } };
    const clock = createMintClock(() => storage, MINT_CLOCK_KEY, 'tab-a');
    const other = createMintClock(() => storage, MINT_CLOCK_KEY, 'tab-b');
    assert.deepEqual([clock.read(), clock.byAnotherTab()], [0, false]);
    clock.write(1000, 'sess_a1');
    assert.equal(store.get(MINT_CLOCK_KEY), '1000:tab-a:sess_a1', 'only a time, the tab\'s random name and the Clerk session id are kept');
    assert.deepEqual([clock.byAnotherTab(), other.byAnotherTab()], [false, true], 'each tab knows whether the last mint was its own');
    assert.deepEqual([clock.session(), other.session()], ['sess_a1', 'sess_a1'], 'and every tab knows for which session');
    other.write(5000, 'sess_b2');
    assert.deepEqual([clock.read(), clock.byAnotherTab(), other.byAnotherTab(), clock.session()], [5000, true, false, 'sess_b2'], 'another tab minted later');
    clock.write(6000, 'sess_a1');
    assert.deepEqual([clock.byAnotherTab(), other.byAnotherTab()], [false, true]);
    for (const odd of ['', 'sess_', 'sess_a:b', 'session-a', `sess_${'a'.repeat(65)}`]) {
      clock.write(6500, odd);
      assert.deepEqual([other.read(), other.byAnotherTab(), other.session()], [6500, true, ''], `a mint for "${odd}" still paces the tabs, and names no session`);
      assert.equal(clock.session(), '', `nor does the tab that minted for "${odd}"`);
    }
    store.set(MINT_CLOCK_KEY, '6600:tab-b');
    assert.deepEqual([clock.read(), clock.byAnotherTab(), clock.session()], [6600, true, ''], 'a record naming no session paces, and says no session');
    store.set(MINT_CLOCK_KEY, '6700:tab-b:not-a-session');
    assert.deepEqual([clock.read(), clock.byAnotherTab(), clock.session()], [6700, true, ''], 'what another tab wrote is read as a session id only when it is one');
    clock.write(6000, 'sess_a1');
    store.set(MINT_CLOCK_KEY, 'not a time');
    assert.deepEqual([clock.read(), clock.byAnotherTab()], [6000, false], 'what cannot be read is this page\'s own record');
    store.set(MINT_CLOCK_KEY, '9000');
    assert.deepEqual([clock.read(), clock.byAnotherTab()], [6000, false], 'nor is a record that names no tab');
    const named = createMintClock(() => storage);
    named.write(7000, 'sess_a1');
    assert.match(store.get(MINT_CLOCK_KEY), /^7000:[0-9a-f]{16}:sess_a1$/, 'a page names itself at random');
    const failing = createMintClock(() => ({ getItem: () => { throw new Error('denied'); }, setItem: () => { throw new Error('denied'); } }));
    failing.write(7000, 'sess_a1');
    assert.deepEqual([failing.read(), failing.byAnotherTab(), failing.session()], [7000, false, 'sess_a1']);
    const absent = createMintClock(() => null);
    absent.write(3000, 'sess_a1');
    assert.equal(absent.read(), 3000);
    const thrower = createMintClock(() => { throw new Error('no storage'); });
    thrower.write(9000, 'sess_a1');
    assert.equal(thrower.read(), 9000);
  }

  process.exitCode = 0;
  console.log('account exchange lock tests passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
