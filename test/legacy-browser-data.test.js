'use strict';

/*
 * What the earlier application left in a browser, as the account page counts
 * it (NX-2 closure, A4): apps/web/src/account/legacy-browser-data.ts.
 *
 *   - Storage is counted by its keys' names, by kind; no value is read.
 *   - The queue is counted only where the browser lists its database, so
 *     counting never creates it; a browser that cannot list leaves it unknown.
 *   - The notice says what is there, that it is kept unread and unsent, that
 *     its fate is undecided and what removes it; with nothing to say, nothing.
 *   - The module reads no value and deletes nothing: the stand-ins below have
 *     only what counting needs, and every reading, writing or deleting call
 *     fails. No other part of the account page or the workspace imports the
 *     earlier offline work or names its stores: lint holds that
 *     (nebulavisory/account-isolation), shown here on code written for it.
 */
const assert = require('node:assert/strict');
const path = require('node:path');
const { Linter } = require('eslint');
const config = require('../eslint.config.js');
const { LEGACY_QUEUE_DATABASE, legacyNotice, queuedCommits, storedHoldings } = require('../apps/web/src/account/legacy-browser-data.ts');

const root = path.join(__dirname, '..');
const refuse = what => () => assert.fail(what);
const store = keys => ({
  length: keys.length, key: index => keys[index] ?? null,
  getItem: refuse('no value is read'), setItem: refuse('nothing is written'), removeItem: refuse('nothing is removed'), clear: refuse('nothing is cleared')
});

/* A stand-in IndexedDB: the databases it lists, and what opening one finds. */
function factory({ listed = [], storeNames = ['queue'], count = 0, listFails = false, countFails = false, openThrows = false, transactionThrows = false } = {}) {
  const opened = [];
  const closed = [];
  return {
    opened,
    closed,
    deleteDatabase: refuse('no database is deleted'),
    databases: async () => { if (listFails) throw new Error('blocked'); return listed.map(name => ({ name, version: 1 })); },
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
            return { objectStore: () => ({
              get: refuse('no queued commit is read'), getAll: refuse('no queued commit is read'), openCursor: refuse('no queued commit is read'),
              put: refuse('nothing is queued'), add: refuse('nothing is queued'), delete: refuse('no queued commit is deleted'), clear: refuse('the queue is not cleared'),
              count: () => {
                const counting = {};
                queueMicrotask(() => { if (countFails) counting.onerror(); else { counting.result = count; counting.onsuccess(); } });
                return counting;
              }
            }) };
          }
        };
        request.onsuccess();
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

  /* ---- What the person is told --------------------------------------------------------------- */
  assert.equal(legacyNotice({ queued: 0, drafts: 0, offline: 0, other: 0 }), null, 'nothing left, nothing said');
  assert.equal(legacyNotice({ queued: null, drafts: 0, offline: 0, other: 0 }), null, 'an unknown queue alone says nothing it cannot back');
  const said = legacyNotice({ queued: 2, drafts: 1, offline: 1, other: 3 });
  assert.match(said, /^This browser still keeps what the earlier application saved here: 2 unsent commits, 1 draft, 1 offline repository list, 3 other saved items\. /);
  assert.match(said, /unread and unsent: this workspace does not use it and sends it nowhere\./, 'it says the work is kept, unused and unsent');
  assert.match(said, /Whether it is kept or removed has not been decided; clearing this site's data in your browser removes it, and signs you out here\.$/,
    'and that its fate is undecided, and what removes it');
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
