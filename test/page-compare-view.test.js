'use strict';

/*
 * Two branches compared, asked directly (features/workbench/compare-view.ts):
 * how far ahead and behind, how many files, each file's difference, the two
 * branches named as text; a pull request offered from the difference only
 * when the head is ahead, declaring what it needs for the page's
 * capabilities to decide, and opened with the branches compared; a
 * comparison overtaken, or for a repository left, drawn nowhere; and a
 * failure said.
 */

const assert = require('assert');
const { createDocument } = require('./helpers/markup-dom');
const { createComparison } = require('../apps/web/src/features/workbench/compare-view.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);
const holder = () => { const h = {}; h.promise = new Promise(resolve => { h.release = resolve; }); return h; };

function page({ answer = () => ({ ahead_by: 3, behind_by: 1, files: [{ filename: 'a' }, { filename: 'b' }] }) } = {}) {
  const doc = createDocument();
  const host = doc.createElement('div');
  doc.body.appendChild(host);
  const log = [];
  const at = { where: 'sandbox/demo', sides: { base: 'main<b>', head: 'topic<i>' } };
  const comparison = createComparison({
    host: () => host,
    where: () => at.where,
    sides: () => at.sides,
    compare: async (where, sides) => {
      log.push(['compare', where, sides.base, sides.head]);
      const value = await answer(sides);
      if (value instanceof Error) throw value;
      return value;
    },
    files: (into, files) => { log.push(['files', into.id, files.length]); into.innerHTML = files.map(file => `<div class="diff-file">${file.filename}</div>`).join(''); },
    applyCapabilities: root => log.push(['capabilities', root === host, root.querySelectorAll('[data-feature]').map(el => el.getAttribute('data-feature'))]),
    openPull: sides => log.push(['openPull', sides.head, sides.base])
  });
  const of = kind => log.filter(entry => entry[0] === kind);
  return { doc, host, comparison, log, at, of };
}

check('a comparison says how far ahead and behind, how many files, the files, and the two branches as text', async () => {
  const p = page();
  const running = p.comparison.run();
  assert.strictEqual(p.host.querySelectorAll('.skeleton').length, 1, 'shown as working while asked');
  await running;
  assert.deepStrictEqual(p.of('compare'), [['compare', 'sandbox/demo', 'main<b>', 'topic<i>']]);
  assert.deepStrictEqual(p.host.querySelectorAll('.cmp-stats span').map(s => s.textContent), ['3 ahead', '1 behind', '2 files changed', 'topic<i> vs main<b>']);
  assert.deepStrictEqual(p.of('files'), [['files', 'cmpFiles', 2]]);
  assert.strictEqual(p.host.querySelectorAll('#cmpFiles .diff-file').length, 2);
  const same = page({ answer: () => ({ ahead_by: 0, behind_by: 0, files: [] }) });
  await same.comparison.run();
  assert.strictEqual(same.host.querySelector('#cmpFiles').textContent, 'Branches are identical.');
  const odd = page({ answer: () => ({ ahead_by: 'x', behind_by: null }) });
  await odd.comparison.run();
  assert.deepStrictEqual(odd.host.querySelectorAll('.cmp-stats span').map(s => s.textContent).slice(0, 3), ['0 ahead', '0 behind', '0 files changed']);
});

check('a pull request is offered only when the head is ahead, for the page\'s capabilities to decide, and opened with the branches compared', async () => {
  const p = page();
  await p.comparison.run();
  const open = p.host.querySelector('#cmpPrBtn');
  assert.strictEqual(open.textContent, 'Open PR from this diff \u2726');
  assert.deepStrictEqual(p.of('capabilities'), [['capabilities', true, ['pulls.write']]], 'what it needs declared, and the capabilities applied once drawn');
  p.at.sides = { base: 'later', head: 'changed' };
  open.click();
  assert.deepStrictEqual(p.of('openPull'), [['openPull', 'topic<i>', 'main<b>']], 'the branches compared, not those chosen since');
  const behind = page({ answer: () => ({ ahead_by: 0, behind_by: 3, files: [{}] }) });
  await behind.comparison.run();
  assert.strictEqual(behind.host.querySelector('#cmpPrBtn'), null, 'nothing ahead, nothing to open');
  assert.deepStrictEqual(behind.of('capabilities'), [['capabilities', true, []]]);
});

check('a comparison that fails says why, as text', async () => {
  const p = page({ answer: () => new Error('No <common> ancestor') });
  await p.comparison.run();
  assert.strictEqual(p.host.textContent, '\u26a0 No <common> ancestor');
});

check('a comparison overtaken by another, or answered after another repository opened or the view was cleared, is drawn nowhere', async () => {
  const first = holder();
  let n = 0;
  const p = page({ answer: () => (n++ === 0 ? first.promise : { ahead_by: 1, behind_by: 0, files: [{ filename: 'second' }] }) });
  const running = p.comparison.run();
  await p.comparison.run();
  first.release({ ahead_by: 1, behind_by: 0, files: [{ filename: 'first' }] });
  await running;
  assert.strictEqual(p.host.querySelector('#cmpFiles').textContent, 'second');
  const failing = holder();
  let m = 0;
  const f = page({ answer: () => (m++ === 0 ? failing.promise : { ahead_by: 1, behind_by: 0, files: [] }) });
  const failed = f.comparison.run();
  await f.comparison.run();
  failing.release(new Error('late'));
  await failed;
  assert.ok(!f.host.textContent.includes('late'), 'nor its failure');
  for (const [name, leave] of [['another repository', q => { q.at.where = 'sandbox/other'; }], ['cleared', q => q.comparison.clear()]]) {
    for (const value of [{ ahead_by: 1, behind_by: 0, files: [] }, new Error('late')]) {
      const late = holder();
      const q = page({ answer: () => late.promise });
      const running2 = q.comparison.run();
      leave(q);
      if (name === 'cleared') assert.strictEqual(q.host.innerHTML, '', 'emptied');
      late.release(value);
      await running2;
      assert.ok(!q.host.querySelector('.cmp-stats') && !q.host.textContent.includes('late'), name);
    }
  }
  /* Branches chosen again while a comparison is out: what it shows names the two it compared. */
  const held = holder();
  const c = page({ answer: () => held.promise });
  const asking = c.comparison.run();
  c.at.sides = { base: 'later', head: 'changed' };
  held.release({ ahead_by: 1, behind_by: 0, files: [{ filename: 'x' }] });
  await asking;
  assert.strictEqual(c.host.querySelectorAll('.cmp-stats span')[3].textContent, 'topic<i> vs main<b>');
  const none = page();
  none.at.where = null;
  await none.comparison.run();
  assert.deepStrictEqual(none.of('compare'), [], 'no repository, nothing asked');
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  for (const [name, run] of checks) {
    await run();
    console.log(`ok - ${name}`);
  }
  console.log(`page compare view: ${checks.length} checks passed`);
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exit(1); });
