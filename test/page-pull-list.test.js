'use strict';

/*
 * The pull request list, asked directly (features/workbench/pull-list.ts):
 * rows drawn for the repository and state open, each head a button that
 * opens the detail under its row, the detail drawn for the pull request last
 * asked for and closed with focus given back; a pull request a card asked to
 * see opened once its list is drawn; and an answer for another state,
 * repository or pull request drawn nowhere, the detail kept on the page
 * whatever empties the list.
 */

const assert = require('assert');
const { createDocument } = require('./helpers/markup-dom');
const { createPullList, pullState } = require('../apps/web/src/features/workbench/pull-list.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);
const tick = () => new Promise(resolve => setTimeout(resolve, 0));

const PLACE = { owner: 'Sandbox', repo: 'Demo', state: 'open' };
const pull = (number, extra = {}) => ({ number, title: `Pull ${number}`, state: 'open', draft: false, merged: false, user: `u${number}`, head: `h${number}`, base: 'main', updated_at: `d${number}`, ...extra });

/*
 * A page of stand-ins. `pulls` and `detail` answer each read: a value, an
 * Error to refuse with, or a promise of either, to hold it until the check
 * lets it go.
 */
function page({ pulls = () => [pull(1), pull(2)], detail = number => pull(number, { body: 'b' }), pending = null } = {}) {
  const doc = createDocument();
  const host = doc.createElement('div');
  const box = doc.createElement('div');
  box.setAttribute('id', 'prDetail');
  box.hidden = true;
  doc.body.appendChild(host);
  doc.body.appendChild(box);
  const log = [];
  const at = { place: PLACE, pending };
  const list = createPullList({
    document: doc,
    host: () => host,
    box: () => (box.isConnected ? box : null),
    place: () => at.place,
    pulls: async place => {
      log.push(['pulls', place ? `${place.owner}/${place.repo}:${place.state}` : place]);
      const answer = await pulls(place);
      if (answer instanceof Error) throw answer;
      return answer;
    },
    pull: async (place, number) => {
      log.push(['pull', `${place.owner}/${place.repo}:${place.state}`, number]);
      const answer = await detail(number);
      if (answer instanceof Error) throw answer;
      return answer;
    },
    draw: (into, drawn, number) => { log.push(['draw', number]); into.innerHTML = `<h3 class="drawn">${drawn.title}</h3>`; },
    reveal: into => log.push(['reveal', into === box]),
    pending: () => at.pending,
    forget: () => { log.push(['forget']); at.pending = null; },
    emptyIcon: '<svg></svg>',
    ago: date => `ago ${date}`,
    toast: (message, kind) => log.push(['toast', message, kind])
  });
  const rows = () => host.querySelectorAll('.list-item');
  const of = kind => log.filter(entry => entry[0] === kind);
  return { doc, host, box, list, log, at, rows, of };
}
const holder = () => { const h = {}; h.promise = new Promise(resolve => { h.release = resolve; }); return h; };

check('a pull request\'s state is said as it is: merged, a draft, open or closed', () => {
  assert.deepStrictEqual(pullState({ merged: true, draft: true, state: 'open' }), ['merged', 'state-merged']);
  assert.deepStrictEqual(pullState({ draft: true, state: 'open' }), ['draft', 'state-draft']);
  assert.deepStrictEqual(pullState({ state: 'open' }), ['open', 'state-open']);
  assert.deepStrictEqual(pullState({ state: 'closed' }), ['closed', 'state-closed']);
  assert.deepStrictEqual(pullState(null), ['closed', 'state-closed']);
});

check('the pull requests are drawn as rows, each head a button for the detail', async () => {
  const p = page({ pulls: () => [pull(4, { title: 'Fix <b>it</b>', user: 'm<a>', head: 'feat/<x>', merged: true }), pull('7', { title: null, user: null }), pull(null)].concat(Array.from({ length: 10 }, (_, i) => pull(10 + i))) });
  const loading = p.list.load();
  assert.strictEqual(p.host.querySelectorAll('.skeleton').length, 3, 'shown as loading while it is read');
  await loading;
  assert.deepStrictEqual(p.of('pulls'), [['pulls', 'Sandbox/Demo:open']]);
  const [first, second] = p.rows();
  assert.strictEqual(p.rows().length, 13);
  assert.strictEqual(first.className, 'card list-item pressable');
  assert.deepStrictEqual([first.style.animationDelay, second.style.animationDelay, p.rows()[12].style.animationDelay], ['0ms', '40ms', '360ms']);
  assert.strictEqual(p.rows()[2].querySelector('.li-meta span').textContent, '#0', 'a pull request without a number is drawn as #0');
  assert.strictEqual(first.querySelector('.state-pill').textContent, 'merged');
  assert.strictEqual(first.querySelector('.state-pill').className, 'state-pill state-merged');
  assert.strictEqual(first.querySelector('.li-title').textContent, 'Fix <b>it</b>', 'the title is text');
  const meta = first.querySelector('.li-meta').querySelectorAll('span');
  assert.deepStrictEqual(meta.map(span => span.textContent), ['#4', 'm<a>', 'feat/<x> \u2192 main', 'ago d4']);
  assert.deepStrictEqual(second.querySelector('.li-meta').querySelectorAll('span').slice(0, 2).map(span => span.textContent), ['#7', '']);
  assert.strictEqual(second.querySelector('.li-title').textContent, '');
  const head = first.querySelector('.li-head');
  assert.deepStrictEqual([head.getAttribute('role'), head.getAttribute('tabindex'), head.getAttribute('aria-expanded'), head.getAttribute('aria-controls')], ['button', '0', 'false', 'prDetail']);
  assert.strictEqual(p.host.querySelectorAll('.skeleton').length, 0);
});

check('a list with nothing in it says so for the state chosen, and a list that cannot be read says why', async () => {
  for (const [state, words] of [['open', 'No open pull requests.'], ['closed', 'No closed pull requests.'], ['all', 'No pull requests.']]) {
    const p = page({ pulls: () => [] });
    p.at.place = { ...PLACE, state };
    await p.list.load();
    assert.strictEqual(p.host.querySelector('p').textContent, words);
    assert.strictEqual(p.host.querySelector('.empty-icon').innerHTML, '<svg></svg>');
  }
  const failed = page({ pulls: () => new Error('No <access>') });
  await failed.list.load();
  assert.strictEqual(failed.host.innerHTML, '');
  assert.deepStrictEqual(failed.of('toast'), [['toast', 'No <access>', 'err']]);
});

check('a row or its head\'s keys open the detail under it, drawn for that pull request, and Close gives focus back', async () => {
  const p = page();
  await p.list.load();
  const [first, second] = p.rows();
  await first.click();
  await tick();
  assert.strictEqual(p.box.hidden, false);
  assert.strictEqual(p.host.children[1], p.box, 'the detail sits under its row');
  assert.strictEqual(first.querySelector('.li-head').getAttribute('aria-expanded'), 'true');
  assert.deepStrictEqual(p.of('pull'), [['pull', 'Sandbox/Demo:open', 1]]);
  assert.strictEqual(p.box.querySelector('.drawn').textContent, 'Pull 1');
  assert.deepStrictEqual(p.of('reveal'), [['reveal', true], ['reveal', true]], 'brought into view as it opens and once drawn');
  const head = second.querySelector('.li-head');
  let prevented = false;
  await head.dispatch('keydown', { key: 'Enter', preventDefault: () => { prevented = true; } });
  await tick();
  assert.ok(prevented);
  assert.strictEqual(p.host.children[2], p.box, 'moved under the row opened next');
  assert.deepStrictEqual([first.querySelector('.li-head').getAttribute('aria-expanded'), head.getAttribute('aria-expanded')], ['false', 'true']);
  assert.strictEqual(p.box.querySelector('.drawn').textContent, 'Pull 2');
  await head.dispatch('keydown', { key: ' ', preventDefault() {} });
  for (const key of ['a', 'Tab', 'Escape']) await head.dispatch('keydown', { key, preventDefault() { throw new Error(`${key} is not the head's`); } });
  await tick();
  assert.deepStrictEqual(p.of('pull').map(entry => entry[2]), [1, 2, 2], 'Space opens too; nothing else does');
  p.list.close();
  assert.strictEqual(p.box.hidden, true);
  assert.strictEqual(head.getAttribute('aria-expanded'), 'false');
  assert.strictEqual(p.doc.activeElement, head, 'focus given back to the row it was open under');
  p.list.close();
});

check('a detail that cannot be read says why, as text, and a detail on its way when another is asked for is drawn nowhere', async () => {
  const p = page({ detail: number => (number === 1 ? new Error('Gone <now>') : pull(number)) });
  await p.list.load();
  await p.rows()[0].click();
  await tick();
  assert.strictEqual(p.box.innerHTML, '<p class="hint">\u26a0 Gone &lt;now&gt;</p>');
  const slow = holder();
  const loading = page({ detail: () => slow.promise });
  await loading.list.load();
  await loading.rows()[0].click();
  assert.strictEqual(loading.box.querySelectorAll('.skeleton').length, 1, 'shown as loading while it is read');
  void loading.list.load();
  slow.release(pull(1));
  await tick();
  assert.deepStrictEqual(loading.of('draw'), [], 'a detail on its way when the list is read again is drawn nowhere');
  const held = holder();
  const q = page({ detail: number => (number === 1 ? held.promise : pull(number)) });
  await q.list.load();
  await q.rows()[0].click();
  await q.rows()[1].click();
  await tick();
  held.release(pull(1));
  await tick();
  assert.strictEqual(q.box.querySelector('.drawn').textContent, 'Pull 2');
  assert.deepStrictEqual(q.of('draw').map(entry => entry[1]), [2]);
  const refused = holder();
  const r = page({ detail: number => (number === 1 ? refused.promise : pull(number)) });
  await r.list.load();
  await r.rows()[0].click();
  await r.rows()[1].click();
  await tick();
  refused.release(new Error('late'));
  await tick();
  assert.strictEqual(r.box.querySelector('.drawn').textContent, 'Pull 2', 'nor its failure');
  for (const move of [at => { at.place = { ...PLACE, state: 'closed' }; }, at => { at.place = { ...PLACE, repo: 'Other' }; }, at => { at.place = null; }]) {
    const late = holder();
    const s = page({ detail: () => late.promise });
    await s.list.load();
    await s.rows()[0].click();
    move(s.at);
    late.release(pull(1));
    await tick();
    assert.deepStrictEqual(s.of('draw'), [], 'a detail for a place left is drawn nowhere');
  }
});

check('an answer for a state, repository or list left behind is drawn nowhere, and its failure not said', async () => {
  for (const move of [
    at => { at.place = { ...PLACE, state: 'closed' }; },
    at => { at.place = { ...PLACE, repo: 'Other' }; },
    at => { at.place = { ...PLACE, owner: 'Elsewhere' }; },
    at => { at.place = null; }
  ]) {
    const held = holder();
    const p = page({ pulls: () => held.promise });
    const loading = p.list.load();
    move(p.at);
    held.release([pull(1)]);
    await loading;
    assert.strictEqual(p.rows().length, 0);
    const refused = holder();
    const q = page({ pulls: () => refused.promise });
    const failing = q.list.load();
    move(q.at);
    refused.release(new Error('late'));
    await failing;
    assert.deepStrictEqual(q.of('toast'), []);
  }
  /* The state chosen twice: only the last list is drawn. */
  const first = holder();
  let asked = 0;
  const p = page({ pulls: () => (asked++ === 0 ? first.promise : [pull(9)]) });
  const one = p.list.load();
  p.at.place = { ...PLACE, state: 'all' };
  await p.list.load();
  first.release([pull(1)]);
  await one;
  assert.deepStrictEqual(p.rows().map(row => row.querySelector('.li-title').textContent), ['Pull 9']);
  /* The same list read twice: only the later answer is drawn. */
  const earlier = holder();
  let reads = 0;
  const twice = page({ pulls: () => (reads++ === 0 ? earlier.promise : [pull(5)]) });
  const once = twice.list.load();
  await twice.list.load();
  earlier.release([pull(1)]);
  await once;
  assert.deepStrictEqual(twice.rows().map(row => row.querySelector('.li-title').textContent), ['Pull 5']);
  /* Emptied as another repository opens. */
  const old = holder();
  const q = page({ pulls: () => old.promise });
  const stale = q.list.load();
  q.list.clear();
  old.release([pull(1)]);
  await stale;
  assert.strictEqual(q.host.children.length, 0);
});

check('the detail is put back after the list, hidden, before the list is read again or emptied', async () => {
  for (const empty of [p => p.list.load(), p => p.list.clear()]) {
    const p = page();
    await p.list.load();
    await p.rows()[1].click();
    await tick();
    assert.ok(p.host.contains(p.box));
    const head = p.rows()[1].querySelector('.li-head');
    await empty(p);
    assert.ok(p.box.isConnected, 'still on the page');
    assert.ok(!p.host.contains(p.box));
    assert.strictEqual(p.box.hidden, true);
    assert.strictEqual(head.getAttribute('aria-expanded'), 'false');
    await p.list.load();
    await p.rows()[0].click();
    await tick();
    assert.strictEqual(p.box.querySelector('.drawn').textContent, 'Pull 1', 'and opens again');
  }
  const p = page();
  await p.list.load();
  const late = holder();
  const q = page({ detail: () => late.promise });
  await q.list.load();
  await q.rows()[0].click();
  q.list.clear();
  late.release(pull(1));
  await tick();
  assert.deepStrictEqual(q.of('draw'), [], 'a detail on its way when the list is emptied is drawn nowhere');
  void p;
});

check('a pull request a card asked to see is opened under its row once its repository\'s list is drawn, and only there', async () => {
  const p = page({ pending: { key: 'sandbox/demo', number: 2 } });
  await p.list.load();
  await tick();
  assert.deepStrictEqual(p.of('forget'), [['forget']]);
  assert.deepStrictEqual(p.of('pull').map(entry => entry[2]), [2]);
  assert.strictEqual(p.host.children[2], p.box);
  const gone = page({ pending: { key: 'sandbox/demo', number: 5 } });
  await gone.list.load();
  assert.deepStrictEqual(gone.of('toast'), [['toast', 'Pull request #5 is no longer in this list', 'err']]);
  assert.deepStrictEqual(gone.of('pull'), []);
  const elsewhere = page({ pending: { key: 'sandbox/other', number: 2 } });
  await elsewhere.list.load();
  assert.deepStrictEqual([elsewhere.of('forget'), elsewhere.of('pull')], [[], []], 'another repository\'s is left for it');
  const empty = page({ pulls: () => [], pending: { key: 'sandbox/demo', number: 2 } });
  await empty.list.load();
  assert.deepStrictEqual(empty.of('forget'), [], 'an empty list opens nothing and keeps the ask');
});

check('without a list, a detail or a repository, nothing is asked', async () => {
  const p = page();
  p.at.place = null;
  await p.list.load();
  await p.list.open(1, null);
  assert.deepStrictEqual(p.log, []);
  const q = page();
  await q.list.load();
  q.box.parent.childNodes = q.box.parent.childNodes.filter(node => node !== q.box);
  q.box.parent = null;
  await q.list.open(1, q.rows()[0]);
  assert.deepStrictEqual(q.of('pull'), []);
  q.list.clear();
  q.list.close();
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  for (const [name, run] of checks) {
    await run();
    console.log(`ok - ${name}`);
  }
  console.log(`page pull list: ${checks.length} checks passed`);
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exit(1); });
