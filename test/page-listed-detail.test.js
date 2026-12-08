'use strict';

/*
 * The workbench's list whose rows open a detail under them, asked directly
 * (features/workbench/listed-detail.ts), with rows of its own: what the
 * pull request and issue lists share. Their own tests ask it through them;
 * this asks what neither of them alone does -- the detail open read again
 * where it is, and what a list does once it is drawn -- and the place a list
 * and a detail are kept to.
 */

const assert = require('assert');
const { createDocument } = require('./helpers/markup-dom');
const { createListedDetail, samePlace } = require('../apps/web/src/features/workbench/listed-detail.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);
const tick = async (n = 3) => { for (let i = 0; i < n; i += 1) await new Promise(resolve => setImmediate(resolve)); };
const holder = () => { const h = {}; h.promise = new Promise(resolve => { h.release = resolve; }); return h; };

const PLACE = { owner: 'o', repo: 'r', state: 'open' };

function page({ list = () => [{ n: 1 }, { n: 2 }], one = (number, reads) => ({ n: number, read: reads }), drawn = undefined } = {}) {
  const doc = createDocument();
  const host = doc.createElement('div');
  const box = doc.createElement('div');
  box.setAttribute('id', 'detail');
  box.hidden = true;
  doc.body.appendChild(host);
  doc.body.appendChild(box);
  const log = [];
  const at = { place: PLACE };
  let reads = 0;
  const shared = createListedDetail({
    host: () => host,
    box: () => box,
    place: () => at.place,
    list: async place => { log.push(['list', place.state]); const answer = await list(place); if (answer instanceof Error) throw answer; return answer; },
    one: async (place, number) => {
      reads += 1;
      log.push(['one', number, reads]);
      const answer = await one(number, reads);
      if (answer instanceof Error) throw answer;
      return answer;
    },
    row: (item, index) => {
      const el = doc.createElement('div');
      el.className = 'list-item';
      el.innerHTML = `<div class="li-head" role="button" tabindex="0" aria-expanded="false" aria-controls="detail">${item.n}</div>`;
      log.push(['row', item.n, index]);
      return el;
    },
    number: item => item.n,
    empty: place => `<p class="none">none ${place.state}</p>`,
    draw: (into, item, number) => { log.push(['draw', number, item.read]); into.innerHTML = `<h3>${number}:${item.read}</h3>`; },
    reveal: into => log.push(['reveal', into === box]),
    toast: (message, kind) => log.push(['toast', message, kind]),
    drawn
  });
  const rows = () => host.querySelectorAll('.list-item');
  const of = kind => log.filter(entry => entry[0] === kind);
  return { doc, host, box, shared, log, at, rows, of };
}

check('a place is the same only in its owner, repository and state together', () => {
  assert.ok(samePlace(PLACE, { ...PLACE }));
  for (const other of [{ ...PLACE, owner: 'x' }, { ...PLACE, repo: 'x' }, { ...PLACE, state: 'closed' }]) assert.ok(!samePlace(PLACE, other), JSON.stringify(other));
  assert.ok(!samePlace(null, PLACE) && !samePlace(PLACE, null) && !samePlace(null, null));
});

check('rows are the list\'s own, each opening the number it says by pointer, Enter or Space', async () => {
  const p = page();
  await p.shared.load();
  assert.deepStrictEqual(p.of('row'), [['row', 1, 0], ['row', 2, 1]]);
  await p.rows()[1].click();
  await tick();
  assert.deepStrictEqual(p.of('draw'), [['draw', 2, 1]]);
  const head = p.rows()[0].querySelector('.li-head');
  for (const key of ['Enter', ' ']) {
    let prevented = false;
    await head.dispatch('keydown', { key, preventDefault() { prevented = true; } });
    await tick();
    assert.ok(prevented, key);
  }
  await head.dispatch('keydown', { key: 'a', preventDefault() { throw new Error('not this key'); } });
  await tick();
  assert.deepStrictEqual(p.of('draw').map(entry => entry[1]), [2, 1, 1]);
  const empty = page({ list: () => [] });
  await empty.shared.load();
  assert.strictEqual(empty.host.innerHTML, '<p class="none">none open</p>');
});

check('once a list is drawn, it is handed its place, items and rows, and a way to open one', async () => {
  const seen = [];
  const p = page({ drawn: (place, list, rows, open) => { seen.push([place.state, list.map(item => item.n), rows.length]); open(2, rows[1]); } });
  await p.shared.load();
  await tick();
  assert.deepStrictEqual(seen, [['open', [1, 2], 2]]);
  assert.deepStrictEqual(p.of('draw'), [['draw', 2, 1]]);
  assert.strictEqual(p.rows()[1].querySelector('.li-head').getAttribute('aria-expanded'), 'true');
  const none = [];
  const empty = page({ list: () => [], drawn: () => none.push('called') });
  await empty.shared.load();
  assert.deepStrictEqual(none, [], 'an empty list has no rows to hand');
  const failed = page({ list: () => new Error('down'), drawn: () => none.push('called') });
  await failed.shared.load();
  assert.deepStrictEqual(none, [], 'nor one that failed');
});

check('the detail open is read again where it is, and only while it is the one open', async () => {
  const p = page();
  await p.shared.load();
  await p.rows()[0].click();
  await tick();
  await p.shared.again(1);
  await tick();
  assert.deepStrictEqual(p.of('draw'), [['draw', 1, 1], ['draw', 1, 2]], 'read again and drawn anew');
  assert.strictEqual(p.host.children[1], p.box, 'under its row still');
  assert.strictEqual(p.rows()[0].querySelector('.li-head').getAttribute('aria-expanded'), 'true');
  const before = p.of('one').length;
  await p.shared.again(2);
  assert.strictEqual(p.of('one').length, before, 'another number is not the one open');
  p.shared.close();
  await p.shared.again(1);
  assert.strictEqual(p.of('one').length, before, 'a closed detail is not read again');
  await p.rows()[1].click();
  await tick();
  await p.shared.again(1);
  assert.strictEqual(p.of('one').length, before + 1, 'nor one another has replaced');
  await p.shared.load();
  await p.shared.again(2);
  assert.strictEqual(p.of('one').length, before + 1, 'nor one put away as the list is read again');
  await p.rows()[1].click();
  await tick();
  p.shared.clear();
  await p.shared.again(2);
  assert.strictEqual(p.of('one').length, before + 2, 'nor one put away as the list is emptied');
});

check('a detail opened for an item with no number is still the one open, and once put away is not', async () => {
  const p = page({ list: () => [{ n: null }, { n: 2 }] });
  await p.shared.load();
  await p.rows()[0].click();
  await tick();
  await p.shared.again(null);
  await tick();
  assert.deepStrictEqual(p.of('one').map(entry => entry[1]), [null, null], 'open, it is read again');
  await p.shared.load();
  await p.shared.again(null);
  p.shared.close();
  await p.shared.again(null);
  assert.deepStrictEqual(p.of('one').map(entry => entry[1]), [null, null], 'put away, it is not');
});

check('a detail read again that is overtaken, or fails, keeps to the rules of any other read', async () => {
  const late = holder();
  const p = page({ one: (number, reads) => (reads === 2 ? late.promise : { n: number, read: reads }) });
  await p.shared.load();
  await p.rows()[0].click();
  await tick();
  const again = p.shared.again(1);
  await p.rows()[1].click();
  await tick();
  late.release({ n: 1, read: 2 });
  await again;
  assert.deepStrictEqual(p.of('draw').map(entry => entry[1]), [1, 2], 'the detail opened since stands');
  const failing = page({ one: (number, reads) => (reads === 2 ? new Error('Gone <now>') : { n: number, read: reads }) });
  await failing.shared.load();
  await failing.rows()[0].click();
  await tick();
  await failing.shared.again(1);
  assert.strictEqual(failing.box.textContent, '\u26a0 Gone <now>');
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  for (const [name, run] of checks) {
    await run();
    console.log(`ok - ${name}`);
  }
  console.log(`page listed detail: ${checks.length} checks passed`);
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exit(1); });
