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
 *   - The module reads no value and deletes nothing, and no other part of the
 *     account page or the workspace names the earlier stores at all.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { LEGACY_QUEUE_DATABASE, legacyNotice, queuedCommits, storedHoldings } = require('../apps/web/src/account/legacy-browser-data.ts');

const root = path.join(__dirname, '..');
const store = keys => ({ length: keys.length, key: index => keys[index] ?? null, getItem: () => assert.fail('no value is read') });

/* A stand-in IndexedDB: the databases it lists, and what opening one finds. */
function factory({ listed = [], storeNames = ['queue'], count = 0, listFails = false, countFails = false } = {}) {
  const opened = [];
  return {
    opened,
    databases: async () => { if (listFails) throw new Error('blocked'); return listed.map(name => ({ name, version: 1 })); },
    open(name, version) {
      opened.push([name, version]);
      const request = {};
      queueMicrotask(() => {
        request.result = {
          objectStoreNames: { contains: storeName => storeNames.includes(storeName) },
          close: () => {},
          transaction: (storeName, mode) => {
            assert.equal(mode, 'readonly', 'the queue is only ever opened to read its count');
            return { objectStore: () => ({ count: () => {
              const counting = {};
              queueMicrotask(() => { if (countFails) counting.onerror(); else { counting.result = count; counting.onsuccess(); } });
              return counting;
            } }) };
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

  /* ---- What the person is told --------------------------------------------------------------- */
  assert.equal(legacyNotice({ queued: 0, drafts: 0, offline: 0, other: 0 }), null, 'nothing left, nothing said');
  assert.equal(legacyNotice({ queued: null, drafts: 0, offline: 0, other: 0 }), null, 'an unknown queue alone says nothing it cannot back');
  const said = legacyNotice({ queued: 2, drafts: 1, offline: 1, other: 3 });
  assert.match(said, /^This browser still keeps what the earlier application saved here: 2 unsent commits, 1 draft, 1 offline repository list, 3 other saved items\. /);
  assert.match(said, /unread and unsent: this workspace does not use it and sends it nowhere\./, 'it says the work is kept, unused and unsent');
  assert.match(said, /Whether it is kept or removed has not been decided; clearing this site's data in your browser removes it, and signs you out here\.$/,
    'and that its fate is undecided, and what removes it');
  assert.match(legacyNotice({ queued: 1, drafts: 2, offline: 0, other: 1 }), /1 unsent commit, 2 drafts, 1 other saved item\./);

  /* ---- Read nothing, delete nothing, and isolated ------------------------------------------- */
  const source = fs.readFileSync(path.join(root, 'apps/web/src/account/legacy-browser-data.ts'), 'utf8');
  for (const [pattern, what] of [
    [/getItem|\.get\(|getAll|openCursor/, 'reads a value'],
    [/removeItem|deleteDatabase|\.delete\(|\.clear\(|\.put\(|\.add\(|setItem/, 'writes or deletes']
  ]) assert.doesNotMatch(source, pattern, `the module never ${what}`);
  const accountFiles = fs.readdirSync(path.join(root, 'apps/web/src/account'))
    .filter(name => /\.(ts|tsx)$/.test(name) && name !== 'legacy-browser-data.ts');
  for (const name of accountFiles) {
    const text = fs.readFileSync(path.join(root, 'apps/web/src/account', name), 'utf8');
    assert.doesNotMatch(text, /nebulaverse|nv_draft:|nv_offline_repos:|commit-queue|offline-repos|features\/workbench/,
      `${name} never names the earlier application's stores: the workspace uses none of it`);
  }

  console.log(`legacy browser data tests passed (${accountFiles.length} other account sources isolated)`);
})().catch(error => { console.error(error); process.exit(1); });
