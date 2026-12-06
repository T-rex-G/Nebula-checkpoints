'use strict';

/*
 * The issue list, asked directly (features/workbench/issue-list.ts): rows
 * drawn for the repository and state open -- state, title, number, author,
 * labels in their own colours, comments and when it last moved, as text --
 * each head a button that opens the detail under its row, the detail closed
 * with focus given back; an empty list said for its state; and a list or a
 * detail for another state or repository drawn nowhere, the detail kept on
 * the page whatever empties the list.
 */

const assert = require('assert');
const { createDocument } = require('./helpers/markup-dom');
const { createIssueList, labelColor, issueState } = require('../apps/web/src/features/workbench/issue-list.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);
const tick = async (n = 3) => { for (let i = 0; i < n; i += 1) await new Promise(resolve => setImmediate(resolve)); };
const holder = () => { const h = {}; h.promise = new Promise(resolve => { h.release = resolve; }); return h; };

const PLACE = { owner: 'sandbox', repo: 'demo', state: 'open' };
const issue = (number, extra = {}) => ({ number, title: `Issue ${number}`, state: 'open', user: `u${number}`, comments: number, updated_at: `d${number}`, labels: [], ...extra });

function page({ issues = () => [issue(1), issue(2)], detail = number => issue(number, { body: 'b' }) } = {}) {
  const doc = createDocument();
  const host = doc.createElement('div');
  const box = doc.createElement('div');
  box.setAttribute('id', 'issueDetail');
  box.hidden = true;
  doc.body.appendChild(host);
  doc.body.appendChild(box);
  const log = [];
  const at = { place: PLACE };
  const list = createIssueList({
    document: doc,
    host: () => host,
    box: () => (box.isConnected ? box : null),
    place: () => at.place,
    issues: async place => {
      log.push(['issues', place ? `${place.owner}/${place.repo}:${place.state}` : place]);
      const answer = await issues(place);
      if (answer instanceof Error) throw answer;
      return answer;
    },
    issue: async (place, number) => {
      log.push(['issue', `${place.owner}/${place.repo}:${place.state}`, number]);
      const answer = await detail(number);
      if (answer instanceof Error) throw answer;
      return answer;
    },
    draw: (into, drawn, number) => { log.push(['draw', number]); into.innerHTML = `<h3 class="drawn">${drawn.title}</h3><button id="issCloseDetail">x</button>`; },
    reveal: into => log.push(['reveal', into === box]),
    emptyIcon: '<svg class="empty"></svg>',
    commentsIcon: '<svg class="talk"></svg>',
    ago: date => `ago <${date}>`,
    toast: (message, kind) => log.push(['toast', message, kind])
  });
  const rows = () => host.querySelectorAll('.list-item');
  const of = kind => log.filter(entry => entry[0] === kind);
  return { doc, host, box, list, log, at, rows, of };
}

check('a label\'s colour is six hex digits, or a quiet grey for anything else', () => {
  assert.strictEqual(labelColor('d73a4a'), 'd73a4a');
  assert.strictEqual(labelColor('#A1B2C3'), 'A1B2C3');
  for (const odd of ['red', 'fff', '1234567', 'abc"><x', '', null, undefined, 0x123456]) assert.strictEqual(labelColor(odd), '8a8fa8', String(odd));
  assert.strictEqual(labelColor('zz', '000000'), '000000');
});

check('an issue\'s state is said as it is, and only open is open', () => {
  assert.deepStrictEqual(issueState({ state: 'open' }), ['open', 'state-open']);
  assert.deepStrictEqual(issueState({ state: 'closed' }), ['closed', 'state-closed']);
  assert.deepStrictEqual(issueState({ state: '<b>odd</b>' }), ['&lt;b&gt;odd&lt;/b&gt;', 'state-closed']);
  assert.deepStrictEqual(issueState(null), ['', 'state-closed']);
});

check('the issues are drawn as rows, as text, each head a button for the detail', async () => {
  const p = page({ issues: () => [
    issue(4, { title: 'Fix <b>it</b>', user: 'm<i>a</i>', comments: 3, state: 'closed', labels: [{ name: 'bug <x>', color: 'd73a4a' }, { name: 'odd', color: '"><script>' }] }),
    issue('7', { title: null, user: null, comments: 'x', labels: null }),
    issue(null, { labels: undefined })
  ].concat(Array.from({ length: 10 }, (_, i) => issue(10 + i))) });
  const loading = p.list.load();
  assert.strictEqual(p.host.querySelectorAll('.skeleton').length, 3, 'shown as loading while read');
  await loading;
  const rows = p.rows();
  assert.strictEqual(rows.length, 13);
  const first = rows[0];
  assert.strictEqual(first.className, 'card list-item pressable');
  const head = first.querySelector('.li-head');
  assert.deepStrictEqual(['role', 'tabindex', 'aria-expanded', 'aria-controls'].map(name => head.getAttribute(name)), ['button', '0', 'false', 'issueDetail']);
  assert.deepStrictEqual([head.querySelector('.state-pill').className, head.querySelector('.state-pill').textContent], ['state-pill state-closed', 'closed']);
  assert.strictEqual(first.querySelector('.li-title').textContent, 'Fix <b>it</b>', 'the title is text');
  const meta = first.querySelectorAll('.li-meta span');
  assert.deepStrictEqual(meta.map(span => span.textContent.trim()), ['#4', 'm<i>a</i>', 'bug <x>', 'odd', '3', 'ago <d4>']);
  const pills = first.querySelectorAll('.label-pill');
  assert.deepStrictEqual(pills.map(pill => pill.getAttribute('style')), ['border-color:#d73a4a88;color:#d73a4a', 'border-color:#8a8fa888;color:#8a8fa8']);
  assert.strictEqual(meta[4].querySelector('svg').className, 'talk', 'comments said with their mark');
  const second = rows[1];
  assert.deepStrictEqual(second.querySelectorAll('.li-meta span').map(span => span.textContent.trim()), ['#7', '', '0', 'ago <d7>']);
  assert.strictEqual(second.querySelector('.li-title').textContent, '');
  assert.strictEqual(rows[2].querySelectorAll('.li-meta span')[0].textContent, '#0');
  assert.deepStrictEqual(rows.map(row => row.style.animationDelay).slice(0, 3), ['0ms', '40ms', '80ms']);
  assert.strictEqual(rows[12].style.animationDelay, '360ms', 'a long list does not keep the reader waiting');
  await head.dispatch('keydown', { key: 'Enter', preventDefault() {} });
  await tick();
  assert.deepStrictEqual(p.of('issue'), [['issue', 'sandbox/demo:open', 4]]);
  assert.strictEqual(p.host.children[1], p.box, 'the detail under its row');
  assert.strictEqual(head.getAttribute('aria-expanded'), 'true');
  assert.strictEqual(p.box.querySelector('.drawn').textContent, 'Issue 4');
  p.list.close();
  assert.strictEqual(p.box.hidden, true);
  assert.strictEqual(head.getAttribute('aria-expanded'), 'false');
  assert.strictEqual(p.doc.activeElement, head, 'focus given back to its row');
});

check('an empty list says so for the state chosen, and one that cannot be read says why', async () => {
  for (const state of ['open', 'closed']) {
    const p = page({ issues: () => [] });
    p.at.place = { ...PLACE, state };
    await p.list.load();
    assert.strictEqual(p.host.textContent.trim(), `No ${state} issues. Peace in the galaxy.`);
    assert.strictEqual(p.host.querySelector('.empty-icon svg').className, 'empty');
  }
  const failed = page({ issues: () => new Error('Issues <down>') });
  await failed.list.load();
  assert.strictEqual(failed.host.innerHTML, '');
  assert.deepStrictEqual(failed.of('toast'), [['toast', 'Issues <down>', 'err']]);
  const gone = page({ detail: () => new Error('Detail <gone>') });
  await gone.list.load();
  await gone.rows()[0].click();
  await tick();
  assert.strictEqual(gone.box.textContent, '\u26a0 Detail <gone>');
});

check('a list or a detail for a state or repository left is drawn nowhere, and the detail stays on the page as the list empties', async () => {
  const held = holder();
  const p = page({ issues: place => (place.repo === 'demo' ? held.promise : [issue(9, { title: 'Other' })]) });
  const first = p.list.load();
  p.list.clear();
  p.at.place = { ...PLACE, repo: 'other' };
  await p.list.load();
  held.release([issue(1, { title: 'Demo' })]);
  await first;
  assert.deepStrictEqual(p.rows().map(row => row.querySelector('.li-title').textContent), ['Other']);
  /* A detail open as the list is emptied is put back after it, hidden, and opens again from the next list. */
  await p.rows()[0].click();
  await tick();
  assert.strictEqual(p.host.children[1], p.box);
  p.list.clear();
  assert.ok(p.box.isConnected, 'still on the page');
  assert.strictEqual(p.box.hidden, true);
  assert.strictEqual(p.host.innerHTML, '');
  await p.list.load();
  await p.rows()[0].click();
  await tick();
  assert.strictEqual(p.box.querySelector('.drawn').textContent, 'Issue 9', 'the next list\'s issue, read for it');
  /* A detail for a state left is drawn nowhere. */
  const late = holder();
  const s = page({ detail: number => (number === 1 ? late.promise : issue(number)) });
  await s.list.load();
  await s.rows()[0].click();
  s.at.place = { ...PLACE, state: 'closed' };
  late.release(issue(1, { title: 'Late' }));
  await tick();
  assert.deepStrictEqual(s.of('draw'), []);
});

check('without a list, a box or a repository, nothing is asked', async () => {
  const p = page();
  p.at.place = null;
  await p.list.load();
  await p.list.open(1, null);
  assert.deepStrictEqual(p.log, []);
  const q = page();
  q.box.parent.childNodes.splice(q.box.parent.childNodes.indexOf(q.box), 1);
  q.box.parent = null;
  await q.list.load();
  await q.list.open(1, q.rows()[0]);
  assert.deepStrictEqual(q.of('issue'), []);
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  for (const [name, run] of checks) {
    await run();
    console.log(`ok - ${name}`);
  }
  console.log(`page issue list: ${checks.length} checks passed`);
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exit(1); });
