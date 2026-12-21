'use strict';

/*
 * What the earlier application left in a browser, as the account page counts
 * it (NX-2 closure, A4): apps/web/src/account/legacy-browser-data.ts.
 *
 *   - Storage is counted by its keys' names, by kind; no value is read.
 *   - The queue is counted only where the browser lists its database, so
 *     counting never creates it; a browser that cannot list leaves it unknown.
 *   - Every ending of the count -- blocked, refused, upgrading, aborted, or no
 *     answer within its bound -- settles it once as unknown and closes what it
 *     opened, a late open included (NX-3 C3).
 *   - The notice says what is there, that it is kept unread and unsent, that
 *     keeping it is the person's decision and what removes it; an uncounted
 *     queue is said as uncounted, never as none; with nothing there, nothing.
 *   - Counting reads no value and deletes nothing: the stand-ins below have
 *     only what counting needs, and every reading, writing or deleting call
 *     fails.
 *   - Clearing, on the person's request, removes the earlier application's
 *     keys by name and nothing else, still reading no value, and deletes the
 *     queue's database only where the browser lists it; a deletion that is
 *     blocked, refused or unanswered is unknown, never said to be done.
 *   - No other part of the account page or the workspace imports the earlier
 *     offline work or names its stores: lint holds that
 *     (nebulavisory/account-isolation), shown here on code written for it.
 */
const assert = require('node:assert/strict');
const path = require('node:path');
const { Linter } = require('eslint');
const config = require('../eslint.config.js');
const { LEGACY_QUEUE_DATABASE, clearLegacyHoldings, legacyNotice, queuedCommits, storedHoldings } = require('../apps/web/src/account/legacy-browser-data.ts');

const root = path.join(__dirname, '..');
const refuse = what => () => assert.fail(what);
const store = keys => ({
  length: keys.length, key: index => keys[index] ?? null,
  getItem: refuse('no value is read'), setItem: refuse('nothing is written'), removeItem: refuse('nothing is removed'), clear: refuse('nothing is cleared')
});

/* A stand-in IndexedDB: the databases it lists, and what opening one finds. */
/*
 * `opening` is how the open ends: in success, blocked by another tab, refused, upgrading (a version this code
 * does not know, or a database removed between the listing and the open), or not at all until `held` is run.
 */
function factory({ listed = [], listing = 'now', storeNames = ['queue'], count = 0, listFails = false, countFails = false, openThrows = false, transactionThrows = false, opening = 'success', transactionAborts = false } = {}) {
  const opened = [];
  const closed = [];
  const aborted = [];
  const held = [];
  const counted = [];
  return {
    opened,
    closed,
    aborted,
    held,
    counted,
    deleteDatabase: refuse('no database is deleted'),
    databases: () => {
      if (listFails) return Promise.reject(new Error('blocked'));
      const answer = listed.map(name => ({ name, version: 1 }));
      return listing === 'never' ? new Promise(resolve => { held.push(() => resolve(answer)); }) : Promise.resolve(answer);
    },
    open(name, version) {
      if (openThrows) throw new Error('SecurityError');
      opened.push([name, version]);
      const request = {};
      queueMicrotask(() => {
        request.result = {
          objectStoreNames: { contains: storeName => storeNames.includes(storeName) },
          close: () => { closed.push(name); },
          transaction: (storeName, mode) => {
            if (transactionThrows) throw new Error('InvalidStateError');
            assert.equal(mode, 'readonly', 'the queue is only ever opened to read its count');
            const transaction = { onabort: null, objectStore: () => ({
              get: refuse('no queued commit is read'), getAll: refuse('no queued commit is read'), openCursor: refuse('no queued commit is read'),
              put: refuse('nothing is queued'), add: refuse('nothing is queued'), delete: refuse('no queued commit is deleted'), clear: refuse('the queue is not cleared'),
              count: () => {
                counted.push(name);
                const counting = {};
                queueMicrotask(() => {
                  if (transactionAborts) transaction.onabort();
                  else if (countFails) counting.onerror();
                  else { counting.result = count; counting.onsuccess(); }
                });
                return counting;
              }
            }) };
            return transaction;
          }
        };
        if (opening === 'blocked') request.onblocked();
        else if (opening === 'error') request.onerror();
        else if (opening === 'upgrade') { request.transaction = { abort: () => aborted.push(name) }; request.onupgradeneeded(); }
        else if (opening === 'never') held.push(() => request.onsuccess());
        else request.onsuccess();
      });
      return request;
    }
  };
}

(async () => {
  /* ---- Storage, by name ---------------------------------------------------------------------- */
  assert.deepEqual(storedHoldings(store(['nv_draft:o/r@main:a.txt', 'nv_draft:o/r@main:b.txt', 'nv_offline_repos:scope', 'nv_snap_1', 'nv_audit:x', 'theme', 'nv_me'])),
    { drafts: 2, offline: 1, other: 2 }, 'drafts, offline lists and the other saved kinds are counted apart; what is not the application\'s is not counted');
  assert.deepEqual(storedHoldings(null), { drafts: 0, offline: 0, other: 0 }, 'storage that cannot be used holds nothing countable');
  assert.deepEqual(storedHoldings(store([])), { drafts: 0, offline: 0, other: 0 });

  /* ---- The queue, without creating it -------------------------------------------------------- */
  assert.equal(await queuedCommits(undefined), null, 'no IndexedDB: unknown');
  const unlisting = factory();
  delete unlisting.databases;
  assert.equal(await queuedCommits(unlisting), null, 'a browser that cannot list its databases leaves the count unknown');
  assert.deepEqual(unlisting.opened, [], 'and nothing is opened, so nothing is created');
  const empty = factory({ listed: ['something-else'] });
  assert.equal(await queuedCommits(empty), 0, 'no queue database: none queued');
  assert.deepEqual(empty.opened, [], 'and it is not opened, so it is not created');
  assert.equal(await queuedCommits(factory({ listFails: true })), null, 'a listing that fails is unknown');
  const queued = factory({ listed: [LEGACY_QUEUE_DATABASE], count: 3 });
  assert.equal(await queuedCommits(queued), 3, 'the queue is counted');
  assert.deepEqual(queued.opened, [[LEGACY_QUEUE_DATABASE, undefined]], 'opened at whatever version it has, never upgraded');
  assert.equal(await queuedCommits(factory({ listed: [LEGACY_QUEUE_DATABASE], storeNames: [] })), 0, 'a database without the queue holds none');
  assert.equal(await queuedCommits(factory({ listed: [LEGACY_QUEUE_DATABASE], countFails: true })), null, 'a count that fails is unknown');
  assert.equal(await queuedCommits(factory({ listed: [LEGACY_QUEUE_DATABASE], openThrows: true })), null, 'an open that throws at once is unknown, not a failure');
  const refusing = factory({ listed: [LEGACY_QUEUE_DATABASE], transactionThrows: true });
  assert.equal(await queuedCommits(refusing), null, 'so is a read that throws at once');
  assert.deepEqual(refusing.closed, [LEGACY_QUEUE_DATABASE], 'and the database it opened is closed');

  /* ---- Every ending of the count settles it once, and closes what it opened (NX-3 C3) --------- */
  const clock = () => {
    const timers = [];
    const bound = {
      waitMs: 3000,
      later: (run, ms) => { const timer = { run, ms, cancelled: false }; timers.push(timer); return timer; },
      cancel: timer => { if (timer) timer.cancelled = true; }
    };
    return { timers, bound };
  };
  for (const [name, options] of [['blocked by another tab', { opening: 'blocked' }], ['refused', { opening: 'error' }], ['whose transaction aborts', { transactionAborts: true }]]) {
    const timed = clock();
    const ending = factory({ listed: [LEGACY_QUEUE_DATABASE], count: 4, ...options });
    assert.equal(await queuedCommits(ending, timed.bound), null, `an open ${name} is unknown, not a count`);
    assert.deepEqual(timed.timers.map(timer => [timer.ms, timer.cancelled]), [[3000, true]], `and its bound is let go (${name})`);
    assert.deepEqual(ending.closed, options.transactionAborts ? [LEGACY_QUEUE_DATABASE] : [], `and what it opened is closed (${name})`);
  }
  /* Removed between the listing and the open: opening would create it, so the creation is aborted and nothing is made. */
  const raced = factory({ listed: [LEGACY_QUEUE_DATABASE], opening: 'upgrade' });
  assert.equal(await queuedCommits(raced, clock().bound), null, 'a database gone between the listing and the open is unknown');
  assert.deepEqual(raced.aborted, [LEGACY_QUEUE_DATABASE], 'and the open that would have created it is aborted');
  /* Nothing answers: given up at the bound, and a database that opens after that is closed unread. */
  const timed = clock();
  const silent = factory({ listed: [LEGACY_QUEUE_DATABASE], count: 5, opening: 'never' });
  const waiting = queuedCommits(silent, timed.bound);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(timed.timers.length, 1, 'the count waits on one bound');
  timed.timers[0].run();
  assert.equal(await waiting, null, 'an open that never answers is given up as unknown at the bound');
  assert.equal(silent.held.length, 1, 'the open was still on its way');
  silent.held[0]();
  assert.deepEqual([silent.closed, silent.counted], [[LEGACY_QUEUE_DATABASE], []], 'opened late, it is closed at once and never read');
  /* The listing itself never answers: given up at the same bound, and a listing that comes after it opens nothing. */
  const unlisted = clock();
  const mute = factory({ listed: [LEGACY_QUEUE_DATABASE], count: 3, listing: 'never' });
  const pending = queuedCommits(mute, unlisted.bound);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(unlisted.timers.length, 1, 'the listing waits on the one bound of the count');
  unlisted.timers[0].run();
  assert.equal(await pending, null, 'a listing that never answers is given up as unknown at the bound');
  mute.held[0]();
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual([mute.opened, mute.counted], [[], []], 'a listing that answers late opens and reads nothing');
  const quick = clock();
  assert.equal(await queuedCommits(factory({ listed: [LEGACY_QUEUE_DATABASE], count: 2 }), quick.bound), 2, 'a count within the bound is the count');
  assert.deepEqual(quick.timers.map(timer => timer.cancelled), [true], 'and its bound is let go');

  /* ---- What the person is told --------------------------------------------------------------- */
  assert.equal(legacyNotice({ queued: 0, drafts: 0, offline: 0, other: 0 }), null, 'nothing left, nothing said');
  /* An uncounted queue is never said as none: unsent commits may be there (NX-3 C3). */
  assert.match(legacyNotice({ queued: null, drafts: 0, offline: 0, other: 0 }),
    /^This browser still keeps what the earlier application saved here: commits it may have queued and never sent, which this browser could not count\. /,
    'an uncounted queue alone is still said, as uncounted');
  assert.match(legacyNotice({ queued: null, drafts: 2, offline: 0, other: 0 }), /could not count, 2 drafts\./);
  const said = legacyNotice({ queued: 2, drafts: 1, offline: 1, other: 3 });
  assert.match(said, /^This browser still keeps what the earlier application saved here: 2 unsent commits, 1 draft, 1 offline repository list, 3 other saved items\. /);
  assert.match(said, /unread and unsent: this workspace does not use it and sends it nowhere\./, 'it says the work is kept, unused and unsent');
  assert.match(said, /Whether it is kept is your decision: Privacy, in your account menu, removes it from this browser once you are signed in\.$/,
    'and that keeping it is the person\'s decision, and what removes it');

  /* ---- Clearing, on the person's request ----------------------------------------------------- */
  const clearable = keys => {
    const kept = [...keys];
    return { kept, length: 0, key: index => kept[index] ?? null, getItem: refuse('no value is read while clearing'),
      setItem: refuse('nothing is written while clearing'), removeItem: key => { kept.splice(kept.indexOf(key), 1); } };
  };
  const live = area => Object.defineProperty(area, 'length', { get: () => area.kept.length });
  const local = live(clearable(['nv_draft:o/r@main:a.txt', 'nv_offline_repos:scope', 'nv_audit:x', 'nv_theme', 'nv_settings', 'nv_rail_collapsed']));
  const session = live(clearable(['nv_view:repo', 'nv-account-signing-out']));
  const deleting = (outcome, listed = [LEGACY_QUEUE_DATABASE]) => {
    const asked = [];
    return { asked, databases: () => Promise.resolve(listed.map(name => ({ name, version: 1 }))), open: refuse('nothing is opened to be deleted'),
      deleteDatabase: name => { asked.push(name); const request = {}; queueMicrotask(() => request[outcome]()); return request; } };
  };
  const gone = deleting('onsuccess');
  assert.deepEqual(await clearLegacyHoldings([local, session, null], gone, clock().bound), { keys: 4, queue: 'removed' }, 'the earlier keys and the queue are removed');
  assert.deepEqual(local.kept, ['nv_theme', 'nv_settings', 'nv_rail_collapsed'], 'and the workspace\'s own preferences are kept');
  assert.deepEqual(session.kept, ['nv-account-signing-out'], 'as is the account page\'s own state');
  assert.deepEqual(gone.asked, [LEGACY_QUEUE_DATABASE], 'only the queue\'s database is deleted');
  const none = deleting('onsuccess', ['something-else']);
  assert.deepEqual(await clearLegacyHoldings([], none, clock().bound), { keys: 0, queue: 'absent' }, 'a queue that is not listed is absent');
  assert.deepEqual(none.asked, [], 'and is not deleted, so nothing is created to be deleted');
  for (const outcome of ['onblocked', 'onerror']) {
    assert.equal((await clearLegacyHoldings([], deleting(outcome), clock().bound)).queue, 'unknown', `a deletion ${outcome.slice(2)} is unknown, never done`);
  }
  assert.equal((await clearLegacyHoldings([], undefined, clock().bound)).queue, 'unknown', 'no IndexedDB: unknown');
  /* A browser that cannot list its databases deletes the queue's directly: deleting creates nothing. */
  for (const [outcome, said] of [['onsuccess', 'removed'], ['onblocked', 'unknown']]) {
    const unlisted = deleting(outcome);
    delete unlisted.databases;
    assert.equal((await clearLegacyHoldings([], unlisted, clock().bound)).queue, said, `unlisted, a deletion ${outcome.slice(2)} is ${said}`);
    assert.deepEqual(unlisted.asked, [LEGACY_QUEUE_DATABASE]);
  }
  const stuck = clock();
  const holding = { databases: () => new Promise(() => {}), deleteDatabase: refuse('a late listing deletes nothing') };
  const waited = clearLegacyHoldings([], holding, stuck.bound);
  await new Promise(resolve => setImmediate(resolve));
  stuck.timers[0].run();
  assert.equal((await waited).queue, 'unknown', 'a listing that never answers is unknown at the bound');
  assert.match(legacyNotice({ queued: 1, drafts: 2, offline: 0, other: 1 }), /1 unsent commit, 2 drafts, 1 other saved item\./);

  /* ---- Isolated: lint refuses the earlier stores anywhere else in the account page ------------ */
  const linter = new Linter({ configType: 'flat', cwd: root });
  const blocks = ['nebulavisory/typescript', 'nebulavisory/account-isolation'].map(name => config.find(block => block.name === name));
  assert.ok(blocks.every(Boolean), 'the account page is linted by the blocks named nebulavisory/typescript and nebulavisory/account-isolation');
  const refused = (code, file) => linter.verify(code, blocks, { filename: path.join(root, file) })
    .map(message => message.fatal ? `parse: ${message.message}` : message.ruleId)
    .filter(rule => rule === null || /^parse:|^no-restricted-(imports|syntax)$/.test(rule));
  /* Specifiers built here, not written whole, so nothing reads this program as depending on them. */
  const from = (...parts) => `'${parts.join('/')}'`;
  const earlier = [
    `import { queueCommit } from ${from('..', 'features', 'workbench', 'commit-queue-store.ts')};\nexport const go = queueCommit;`,
    "export const draft = 'nv_draft:' + 'o/r';",
    'export const lists = (scope: string): string => `nv_offline_repos:${scope}`;'
  ];
  for (const code of earlier) {
    assert.equal(refused(code, 'apps/web/src/account/probe.ts').length, 1, `an account file is refused: ${code}`);
    assert.equal(refused(code, 'apps/web/src/account/Probe.tsx').length, 1, `and so is an account component: ${code}`);
    assert.deepEqual(refused(code, 'apps/web/src/account/legacy-browser-data.ts'), [], `the counting module alone may name them: ${code}`);
  }
  assert.deepEqual(refused("export const theme = 'nv_theme';", 'apps/web/src/account/probe.ts'), [], 'what is not the earlier stores is not refused');
  assert.deepEqual(refused(`import { api } from ${from('..', '..', '..', 'api', 'src', 'server.ts')};\nexport const go = api;`, 'apps/web/src/account/probe.ts').length, 1,
    'and the page still never imports the server');

  console.log('legacy browser data tests passed');
})().catch(error => { console.error(error); process.exit(1); });
