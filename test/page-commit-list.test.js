'use strict';

/*
 * The commit list and the diff view, asked directly
 * (features/workbench/commit-list.ts, components/diff-view.ts): a page of
 * commits drawn as rows, each head a button that opens its diff with the
 * time machine's actions; the next page added, and a page that fails asked
 * for again; an answer for a branch or repository left behind, or for a
 * list emptied or asked for afresh since, drawn nowhere; and a diff's files,
 * their patches line by line, with whatever the provider sent shown as text.
 */

const assert = require('assert');
const { createDocument } = require('./helpers/markup-dom');
const { renderDiffFiles, changedSpan } = require('../apps/web/src/components/diff-view.ts');
const { createCommitList, headline, COMMIT_PAGE } = require('../apps/web/src/features/workbench/commit-list.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);
const tick = () => new Promise(resolve => setTimeout(resolve, 0));

/* ---------- the diff view ---------- */

check('the part of a changed line that differs is found between what both lines share', () => {
  assert.deepStrictEqual(changedSpan('const a = 1;', 'const a = 2;'), { start: 10, removedEnd: 11, addedEnd: 11 });
  assert.deepStrictEqual(changedSpan('abc', 'abc'), { start: 3, removedEnd: 3, addedEnd: 3 });
  assert.deepStrictEqual(changedSpan('', 'new'), { start: 0, removedEnd: 0, addedEnd: 3 });
  assert.deepStrictEqual(changedSpan('aXa', 'aa'), { start: 1, removedEnd: 2, addedEnd: 1 }, 'the shared end never crosses the shared start');
  assert.deepStrictEqual(changedSpan('aaa', 'aaaa'), { start: 3, removedEnd: 3, addedEnd: 4 });
});

check('a diff\'s files are drawn with their counts, status and patch, all of it as text', () => {
  const doc = createDocument();
  const host = doc.createElement('div');
  renderDiffFiles(doc, host, [
    { filename: 'src/<b>a</b>.js', status: 'modified<i>', additions: 3, deletions: '2', patch: '@@ -1,2 +1,2 @@\n context <i>kept</i>\n-old <x>\n+new <x>\n-gone\n+\n+only added\n-only removed' },
    { filename: 'bin/logo.png', status: 'added', additions: 'many', deletions: null },
    { status: 'removed', additions: 1, deletions: 1, patch: '' }
  ]);
  const files = host.querySelectorAll('.diff-file');
  assert.strictEqual(files.length, 3);
  const [text, binary, nameless] = files;
  assert.strictEqual(text.querySelector('.diff-file-head span').textContent, 'src/<b>a</b>.js', 'the name is text');
  assert.strictEqual(text.querySelector('.diff-adds').textContent, '+3');
  assert.strictEqual(text.querySelector('.diff-dels').textContent, '\u22122', 'a count sent as text read as its number');
  assert.ok(text.querySelector('.diff-file-head').innerHTML.includes('modified&lt;i&gt;'), 'the status is text');
  const lines = text.querySelectorAll('.diff-patch span');
  assert.deepStrictEqual(lines.map(line => [line.className, line.textContent]), [
    ['hunk', '@@ -1,2 +1,2 @@'], ['', ' context <i>kept</i>'], ['del', '-old <x>'], ['add', '+new <x>'], ['del', '-gone'], ['add', '+'], ['add', '+only added'], ['del', '-only removed']
  ]);
  assert.deepStrictEqual(lines.map(line => (line.querySelector('mark') ? line.querySelector('mark').textContent : null)), [null, null, 'old', 'new', 'gone', '', null, null], 'a removed line and the one replacing it marked where they differ');
  assert.strictEqual(binary.querySelector('.diff-patch'), null, 'no patch, no box');
  assert.deepStrictEqual([binary.querySelector('.diff-adds').textContent, binary.querySelector('.diff-dels').textContent], ['+0', '\u22120']);
  assert.strictEqual(nameless.querySelector('.diff-file-head span').textContent, '', 'a file without a name is drawn without one');
  assert.strictEqual(nameless.querySelector('.diff-patch'), null, 'an empty patch, no box');
  const none = doc.createElement('div');
  renderDiffFiles(doc, none, null);
  renderDiffFiles(doc, none, { length: 2 });
  assert.strictEqual(none.children.length, 0, 'what is not a list of files draws nothing');
});

check('a commit is listed by the first line of its message', () => {
  assert.strictEqual(headline('Fix the thing\n\nA longer body.'), 'Fix the thing');
  assert.strictEqual(headline('one line'), 'one line');
  assert.strictEqual(headline(null), '');
  assert.strictEqual(headline(undefined), '');
  assert.strictEqual(headline(42), '42');
});

/* ---------- the commit list ---------- */

const PLACE = { owner: 'sandbox', repo: 'demo', branch: 'main' };
const commitsOf = (count, from = 0, extra = {}) => Array.from({ length: count }, (_, i) => ({
  sha: String(from + i + 1).padStart(40, 'a'), message: `Change ${from + i + 1}\n\nbody`, author: `author${from + i + 1}`, avatar: null, date: `d${from + i + 1}`, ...extra
}));

/*
 * A page of stand-ins. `pages` answers each page asked for: a list, an Error
 * to refuse with, or a function returning either -- or a promise of one, to
 * hold the answer until the check lets it go.
 */
function page({ pages = { 1: commitsOf(COMMIT_PAGE), 2: commitsOf(3, COMMIT_PAGE) }, detail = sha => ({ message: `Message of ${sha}`, files: [{ filename: 'a.js', status: 'modified', additions: 1, deletions: 0, patch: '+a' }] }), offered = true, guarded = false } = {}) {
  const doc = createDocument();
  const host = doc.createElement('div');
  const more = doc.createElement('button');
  more.hidden = true;
  doc.body.appendChild(host);
  doc.body.appendChild(more);
  const log = [];
  const at = { place: PLACE, selected: '' };
  const list = createCommitList({
    document: doc,
    host: () => host,
    more: () => more,
    place: () => at.place,
    commits: async (place, number) => {
      log.push(['commits', place ? `${place.owner}/${place.repo}@${place.branch}` : place, number]);
      let answer = typeof pages[number] === 'function' ? pages[number]() : pages[number];
      answer = await answer;
      if (answer instanceof Error) throw answer;
      return answer === undefined ? [] : answer;
    },
    commit: async (place, sha) => {
      log.push(['commit', `${place.owner}/${place.repo}@${place.branch}`, sha]);
      const answer = await detail(sha);
      if (answer instanceof Error) throw answer;
      return answer;
    },
    ago: date => `ago(${date})`,
    selected: () => at.selected,
    toast: (message, kind) => log.push(['toast', message, kind]),
    travel: { offered: () => offered, guarded: () => guarded, run: (action, sha, message) => log.push(['travel', action, sha, message]) }
  });
  const rows = () => host.querySelectorAll('.commit-item');
  const of = kind => log.filter(entry => entry[0] === kind);
  return { doc, host, more, list, log, at, rows, of };
}
const key = (element, name) => element.dispatch('keydown', { key: name });

check('a page of commits is drawn as rows, the next page offered only when the page was full', async () => {
  const p = page({ pages: { 1: [{ sha: 'abcdef1234567890', message: 'First <b>line</b>\nsecond', author: 'm<a>', avatar: 'https://x/a.png?a=1&b="2"', date: 'yesterday' }, { sha: null, message: 'No sha', author: null, date: 'now' }] } });
  const loading = p.list.load(true);
  assert.strictEqual(p.host.querySelectorAll('.skeleton').length, 4, 'shown as loading while it is read');
  await loading;
  assert.deepStrictEqual(p.of('commits'), [['commits', 'sandbox/demo@main', 1]]);
  const [first, second] = p.rows();
  assert.strictEqual(p.rows().length, 2);
  assert.strictEqual(first.className, 'card commit-item pressable');
  assert.deepStrictEqual([first.style.animationDelay, second.style.animationDelay], ['0ms', '40ms']);
  assert.strictEqual(first.querySelector('.commit-msg').textContent, 'First <b>line</b>', 'the first line, as text');
  assert.strictEqual(first.querySelector('.commit-meta span').textContent, 'm<a>');
  assert.strictEqual(first.querySelector('.commit-sha').textContent, 'abcdef1');
  assert.strictEqual(first.querySelector('.commit-meta').querySelectorAll('span')[2].textContent, 'ago(yesterday)');
  assert.strictEqual(first.querySelector('img').getAttribute('src'), 'https://x/a.png?a=1&b="2"', 'the avatar\'s address as an attribute');
  assert.strictEqual(second.querySelector('img'), null, 'no avatar, no picture');
  assert.deepStrictEqual([second.querySelector('.commit-sha').textContent, second.querySelector('.commit-meta span').textContent], ['', '']);
  const head = first.querySelector('.commit-head');
  assert.deepStrictEqual([head.getAttribute('role'), head.getAttribute('tabindex'), head.getAttribute('aria-expanded')], ['button', '0', 'false']);
  assert.strictEqual(first.querySelector('.commit-diff').id, head.getAttribute('aria-controls'), 'the head says which diff it opens');
  assert.notStrictEqual(first.querySelector('.commit-diff').id, second.querySelector('.commit-diff').id);
  assert.strictEqual(p.more.hidden, true, 'a short page is the last');
  const full = page();
  await full.list.load(true);
  assert.strictEqual(full.rows().length, COMMIT_PAGE);
  assert.strictEqual(full.host.querySelectorAll('.skeleton').length, 0, 'what was shown as loading goes');
  assert.strictEqual(full.rows()[COMMIT_PAGE - 1].style.animationDelay, '400ms', 'the later rows arrive together');
  assert.strictEqual(full.more.hidden, false, 'a full page may have more after it');
  /* Read afresh, the list offers no next page until its first page says there is one, and starts from it. */
  const again = full.list.load(true);
  assert.strictEqual(full.more.hidden, true);
  await again;
  assert.strictEqual(full.more.hidden, false);
  await full.list.more();
  await full.list.load(true);
  assert.deepStrictEqual(full.of('commits').map(entry => entry[2]), [1, 1, 2, 1]);
  assert.strictEqual(full.rows().length, COMMIT_PAGE);
  assert.strictEqual(full.more.hidden, false);
});

check('a commit\'s diff opens and closes from its row or its head\'s keys, read once, with the time machine on it', async () => {
  const p = page();
  await p.list.load(true);
  const row = p.rows()[1];
  const head = row.querySelector('.commit-head');
  const sha = String(2).padStart(40, 'a');
  await row.click();
  await tick();
  assert.ok(row.classList.contains('open'));
  assert.strictEqual(head.getAttribute('aria-expanded'), 'true');
  assert.deepStrictEqual(p.of('commit'), [['commit', 'sandbox/demo@main', sha]]);
  const box = row.querySelector('.commit-diff');
  assert.deepStrictEqual(box.querySelectorAll('[data-tm]').map(b => b.dataset.tm), ['revert', 'restore', 'paths', 'reset']);
  assert.strictEqual(box.querySelector('[data-tm="reset"]').disabled, false);
  assert.strictEqual(box.querySelectorAll('.diff-file').length, 1);
  assert.strictEqual(box.querySelector('.hint'), null);
  await row.click();
  assert.ok(!row.classList.contains('open'));
  assert.strictEqual(head.getAttribute('aria-expanded'), 'false');
  await key(head, 'Enter');
  await tick();
  assert.ok(row.classList.contains('open'), 'Enter on the head opens it');
  await key(head, ' ');
  assert.ok(!row.classList.contains('open'), 'and Space closes it');
  for (const other of ['a', 'Tab', 'Escape', 'ArrowDown']) await key(head, other);
  assert.ok(!row.classList.contains('open'), 'no other key does');
  assert.strictEqual(p.of('commit').length, 1, 'read once, however often opened');
  let prevented = false;
  await head.dispatch('keydown', { key: 'Enter', preventDefault: () => { prevented = true; } });
  assert.ok(prevented, 'the key is the head\'s: the page does not scroll');
  /* An action runs the time machine for the commit, and leaves the diff open. */
  const stopped = [];
  await box.querySelector('[data-tm="revert"]').dispatch('click', { stopPropagation: () => stopped.push(true) });
  const actions = box.querySelector('.detail-actions');
  await actions.dispatch('click', { target: box.querySelector('[data-tm="paths"]'), stopPropagation: () => stopped.push(true) });
  await actions.dispatch('click', { target: actions, stopPropagation: () => stopped.push(true) });
  assert.deepStrictEqual(p.of('travel'), [['travel', 'paths', sha, `Message of ${sha}`]]);
  assert.deepStrictEqual(stopped, [true]);
  /* A press inside the diff, or with text selected, is reading it. */
  await row.dispatch('click', { target: box.querySelector('.diff-file') });
  assert.ok(row.classList.contains('open'));
  p.at.selected = 'some text';
  await row.click();
  assert.ok(row.classList.contains('open'));
  p.at.selected = '';
  await row.click();
  assert.ok(!row.classList.contains('open'));
});

check('the time machine is offered only where it is, and a hard reset refused on a guarded branch', async () => {
  const hidden = page({ offered: false });
  await hidden.list.load(true);
  await hidden.rows()[0].click();
  await tick();
  assert.strictEqual(hidden.rows()[0].querySelector('.detail-actions'), null);
  assert.strictEqual(hidden.rows()[0].querySelectorAll('.diff-file').length, 1);
  const guarded = page({ guarded: true });
  await guarded.list.load(true);
  await guarded.rows()[0].click();
  await tick();
  const reset = guarded.rows()[0].querySelector('[data-tm="reset"]');
  assert.strictEqual(reset.disabled, true);
  assert.strictEqual(reset.getAttribute('title'), 'Branch is protected \u2014 hard reset blocked');
});

check('a diff with no files says so, and one that cannot be read says why, as text, and is read again when opened again', async () => {
  let fail = true;
  let hold = null;
  const p = page({ detail: sha => (sha.endsWith('1') ? new Promise(resolve => { hold = () => resolve({ message: 'm', files: [] }); }) : fail ? new Error('Not <found>') : { message: 'm', files: [] }) });
  await p.list.load(true);
  await p.rows()[0].click();
  assert.strictEqual(p.rows()[0].querySelectorAll('.commit-diff .skeleton').length, 1, 'shown as loading while it is read');
  hold();
  await tick();
  assert.strictEqual(p.rows()[0].querySelector('.hint').textContent, 'No file changes reported.');
  const row = p.rows()[1];
  await row.click();
  await tick();
  assert.strictEqual(row.querySelector('.commit-diff').innerHTML, '<p class="hint">\u26a0 Not &lt;found&gt;</p>');
  fail = false;
  await row.click();
  await row.click();
  await tick();
  assert.strictEqual(row.querySelector('.hint').textContent, 'No file changes reported.', 'a diff that failed is read again');
});

check('the next page is added, and a page that fails is asked for again rather than skipped', async () => {
  let refuse = true;
  const p = page({ pages: { 1: commitsOf(COMMIT_PAGE), 2: () => (refuse ? new Error('GitHub did not answer') : commitsOf(COMMIT_PAGE, COMMIT_PAGE)), 3: commitsOf(2, 2 * COMMIT_PAGE) } });
  await p.list.load(true);
  await p.list.more();
  assert.deepStrictEqual(p.of('toast'), [['toast', 'GitHub did not answer', 'err']]);
  assert.strictEqual(p.rows().length, COMMIT_PAGE, 'what was listed stays');
  refuse = false;
  await p.list.more();
  await p.list.more();
  assert.deepStrictEqual(p.of('commits').map(entry => entry[2]), [1, 2, 2, 3], 'the page that failed, then the one after it');
  assert.strictEqual(p.rows().length, 2 * COMMIT_PAGE + 2);
  assert.strictEqual(p.rows()[COMMIT_PAGE].querySelector('.commit-msg').textContent, `Change ${COMMIT_PAGE + 1}`);
  assert.strictEqual(p.more.hidden, true);
  const failed = page({ pages: { 1: new Error('Offline') } });
  await failed.list.load(true);
  assert.strictEqual(failed.host.innerHTML, '', 'a first page that fails leaves nothing shown as loading');
  assert.deepStrictEqual(failed.of('toast'), [['toast', 'Offline', 'err']]);
});

check('More pressed while a page is on its way does nothing more', async () => {
  let release;
  const p = page({ pages: { 1: commitsOf(COMMIT_PAGE), 2: () => new Promise(resolve => { release = () => resolve(commitsOf(COMMIT_PAGE, COMMIT_PAGE)); }), 3: [] } });
  await p.list.load(true);
  const first = p.list.more();
  const second = p.list.more();
  await tick();
  release();
  await Promise.all([first, second]);
  assert.deepStrictEqual(p.of('commits').map(entry => entry[2]), [1, 2]);
  assert.strictEqual(p.rows().length, 2 * COMMIT_PAGE);
  await p.list.more();
  assert.deepStrictEqual(p.of('commits').map(entry => entry[2]), [1, 2, 3], 'the next press, after, asks for the next page');
  let held;
  const busy = page({ pages: { 1: () => new Promise(resolve => { held = () => resolve(commitsOf(COMMIT_PAGE)); }) } });
  const loading = busy.list.load(true);
  const pressed = busy.list.more();
  held();
  await Promise.all([loading, pressed]);
  assert.deepStrictEqual(busy.of('commits').map(entry => entry[2]), [1], 'nor while the first page is on its way');
  /* Emptied while a page is on its way, the list offers nothing more, and the next press starts from the second page. */
  const emptied = page({ pages: { 1: commitsOf(COMMIT_PAGE), 2: () => new Promise(() => {}) } });
  await emptied.list.load(true);
  void emptied.list.more();
  await tick();
  emptied.list.clear();
  assert.strictEqual(emptied.more.hidden, true);
  void emptied.list.more();
  await tick();
  assert.deepStrictEqual(emptied.of('commits').map(entry => entry[2]), [1, 2, 2]);
});

check('an answer for a branch or repository left behind, or for a list emptied or asked for afresh since, is drawn nowhere', async () => {
  const holder = () => { const h = {}; h.promise = new Promise(resolve => { h.release = resolve; }); return h; };
  for (const [name, move] of [
    ['another branch', at => { at.place = { ...PLACE, branch: 'dev' }; }],
    ['another repository', at => { at.place = { ...PLACE, repo: 'other' }; }],
    ['another owner', at => { at.place = { ...PLACE, owner: 'elsewhere' }; }],
    ['no repository', at => { at.place = null; }]
  ]) {
    const h = holder();
    const p = page({ pages: { 1: () => h.promise } });
    const loading = p.list.load(true);
    move(p.at);
    h.release(commitsOf(2));
    await loading;
    assert.strictEqual(p.rows().length, 0, name);
    const refused = holder();
    const q = page({ pages: { 1: () => refused.promise } });
    const failing = q.list.load(true);
    move(q.at);
    refused.release(new Error('late'));
    await failing;
    assert.deepStrictEqual(q.of('toast'), [], `${name}: a failure there is not said here`);
  }
  /* Emptied as another repository opens, then asked for afresh. */
  const old = holder();
  const p = page({ pages: { 1: () => old.promise } });
  const stale = p.list.load(true);
  p.list.clear();
  assert.strictEqual(p.host.innerHTML, '');
  old.release(commitsOf(3));
  await stale;
  assert.strictEqual(p.host.children.length, 0, 'a list emptied stays empty');
  /* Asked for afresh while the first answer and a More are on their way. */
  const first = holder();
  const later = holder();
  let asked = 0;
  const q = page({ pages: { 1: () => (asked++ === 0 ? first.promise : later.promise), 2: () => new Promise(() => {}) } });
  const one = q.list.load(true);
  const two = q.list.load(true);
  later.release(commitsOf(1, 100));
  await two;
  first.release(commitsOf(1));
  await one;
  assert.deepStrictEqual(q.rows().map(row => row.querySelector('.commit-msg').textContent), ['Change 101'], 'only the newest answer drawn');
});

check('without a list or a repository open, nothing is asked', async () => {
  const p = page();
  p.at.place = null;
  await p.list.load(true);
  assert.deepStrictEqual(p.log, []);
  const doc = createDocument();
  const list = createCommitList({ document: doc, host: () => null, more: () => null, place: () => PLACE, commits: async () => { throw new Error('asked'); }, commit: async () => ({}), ago: String, selected: () => '', toast: () => { throw new Error('said'); }, travel: { offered: () => true, guarded: () => false, run: () => {} } });
  await list.load(true);
  await list.more();
  list.clear();
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  for (const [name, run] of checks) {
    await run();
    console.log(`ok - ${name}`);
  }
  console.log(`page commit list: ${checks.length} checks passed`);
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exit(1); });
