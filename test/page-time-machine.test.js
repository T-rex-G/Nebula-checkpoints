'use strict';

/*
 * The Time Machine, asked directly (features/workbench/time-machine.ts): the
 * timeline read and laid out oldest to newest, opening at now; a commit
 * compared with now, file by file; the controls waiting for a timeline; an
 * opening's answers drawn only while it is the one open, for the repository
 * open; a comparison that failed asked for again; a file brought back once,
 * and the timeline read again; the commit reverted or the repository
 * restored to it, handed to the history's own actions; a drag that rests
 * before comparing; the history played and stopped; and closing letting go
 * of all of it.
 */

const assert = require('assert');
const { createDocument } = require('./helpers/markup-dom');
const { createTimeMachine, LISTED_FILES, PLAY_STEP_MS, SCRUB_REST_MS } = require('../apps/web/src/features/workbench/time-machine.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);
const settle = async (n = 12) => { for (let i = 0; i < n; i += 1) await new Promise(resolve => setImmediate(resolve)); };
const holder = () => { const h = {}; h.promise = new Promise((resolve, reject) => { h.resolve = resolve; h.reject = reject; }); return h; };

const sha = n => String(n).repeat(40).slice(0, 40);
const commit = n => ({ sha: sha(n), message: `Commit ${n}\nbody`, author: { name: `A${n}`, date: `d${n}` } });
/* Newest first, as the provider answers. */
const COMMITS = [commit(3), commit(2), commit(1)];
const TREES = { [sha(3)]: { 'a.js': 'x3', 'b.js': 'y', 'new.js': 'n' }, [sha(2)]: { 'a.js': 'x2', 'b.js': 'y' }, [sha(1)]: { 'a.js': 'x1', 'old.js': 'o', 'b.js': 'y' } };
const snapshotOf = tree => ({ count: Object.keys(tree).length, truncated: false, files: Object.entries(tree).map(([path, blob]) => ({ path, sha: blob })) });

function machine(over = {}) {
  const doc = createDocument();
  const make = (id, tag = 'div') => { const el = doc.createElement(tag); el.setAttribute('id', id); doc.body.appendChild(el); return el; };
  const elements = {
    sub: make('tmSub'), message: make('tmMsg'), meta: make('tmMeta'), range: make('tmRange', 'input'),
    prev: make('tmPrev', 'button'), next: make('tmNext', 'button'), play: make('tmPlay', 'button'),
    stats: make('tmStats'), files: make('tmFiles'), revert: make('tmRevertBtn', 'button'), restore: make('tmRestoreBtn', 'button'), close: make('tmClose', 'button')
  };
  elements.play.textContent = 'Play history';
  const log = [];
  const at = { place: over.place || { owner: 'sandbox', repo: 'demo', branch: 'main' }, supported: true, open: false };
  const timers = [];
  const answers = {
    commits: over.commits || (() => COMMITS),
    snapshot: over.snapshot || (s => snapshotOf(TREES[s] || {})),
    restore: over.restore || (() => ({ ok: true, commit: 'd'.repeat(40), restored: 1 }))
  };
  const tm = createTimeMachine({
    document: doc,
    elements: () => elements,
    place: () => at.place,
    supported: () => at.supported,
    writable: () => over.writable !== false,
    api: (path, options) => {
      log.push(['api', path, options ? JSON.stringify(options.body) : null]);
      const kind = /\/commits\?/.test(path) ? 'commits' : /\/snapshot\?/.test(path) ? 'snapshot' : 'restore';
      const s = new URL(`http://x${path}`).searchParams.get('sha');
      return Promise.resolve().then(() => answers[kind](s, path)).then(value => { if (value instanceof Error) throw value; return value; });
    },
    guarded: (body, branch) => ({ ...body, expectedHeadSha: `head-of-${branch}` }),
    committed: (made, branch) => log.push(['committed', made, branch]),
    reread: () => log.push(['reread']),
    history: (kind, s, message) => log.push(['history', kind, s, message]),
    toast: (message, kind) => log.push(['toast', String(message), kind]),
    /* As the page's: nothing for no date. */
    timeAgo: date => (date ? `ago ${date}` : ''),
    layer: { open: () => { at.open = true; log.push(['layer-open']); }, close: () => { at.open = false; log.push(['layer-close']); }, isOpen: () => at.open },
    later: (run, ms) => { const timer = { run, ms }; timers.push(timer); return timer; },
    cancel: timer => { const i = timers.indexOf(timer); if (i !== -1) timers.splice(i, 1); }
  });
  const of = kind => log.filter(entry => entry[0] === kind);
  const asked = kind => of('api').filter(entry => entry[1].includes(`/${kind}`)).map(entry => entry[1]);
  const rows = () => elements.files.querySelectorAll('.tm-file').map(row => [row.querySelector('.mono').textContent, row.querySelector('.uq-verdict').textContent, Boolean(row.querySelector('button'))]);
  const stats = () => elements.stats.querySelectorAll('.tm-stat').map(span => [span.className, span.textContent]);
  /* Runs the timers due, as the browser would once their time has passed. */
  const tick = async () => { const due = timers.splice(0); for (const timer of due) timer.run(); await settle(); return due.map(timer => timer.ms); };
  return { tm, elements, log, at, of, asked, rows, stats, tick, timers, doc };
}

check('opening reads the branch\'s timeline, oldest to newest, and opens at now', async () => {
  const m = machine();
  await m.tm.open();
  await settle();
  const { elements: e } = m;
  assert.deepStrictEqual(m.of('layer-open'), [['layer-open']]);
  assert.deepStrictEqual(m.asked('commits'), ['/api/repo/sandbox/demo/commits?ref=main']);
  assert.strictEqual(e.sub.textContent, 'sandbox/demo @ main \u2014 last commits, oldest \u2192 newest');
  assert.deepStrictEqual([e.range.max, e.range.value, e.range.style['--tmfill'], e.range.getAttribute('aria-valuetext')], ['2', '2', '100%', '3 of 3: Commit 3']);
  assert.deepStrictEqual([e.message.textContent, e.meta.textContent], ['Commit 3', '3333333 \u00b7 A3 \u00b7 ago d3 \u00b7 3/3 \u00b7 NOW']);
  assert.deepStrictEqual(m.stats(), [['tm-stat same', 'You are at the present \u2014 3 files']]);
  assert.deepStrictEqual([e.revert.disabled, e.restore.disabled, e.prev.disabled, e.range.disabled], [false, true, false, false], 'now cannot be restored to; it can be reverted');
  assert.deepStrictEqual(m.asked('snapshot'), [`/api/repo/sandbox/demo/snapshot?sha=${sha(3)}`], 'now read once, for both sides');
  assert.strictEqual(m.tm.isOpen(), true);
});

check('where the deployment no longer serves reverting and restoring, both stay disabled and say why (C2)', async () => {
  const m = machine({ writable: false });
  await m.tm.open();
  await settle();
  const { elements: e } = m;
  assert.deepStrictEqual([e.revert.disabled, e.restore.disabled, e.prev.disabled, e.range.disabled], [true, true, false, false], 'the timeline still reads');
  assert.deepStrictEqual([e.revert.title, e.restore.title], ['Reverting and restoring are not available in this release.', 'Reverting and restoring are not available in this release.']);
  assert.deepStrictEqual(m.of('history'), [], 'nothing is handed to the history\'s actions');
});

check('a commit is compared with now: born since, deleted after and changed after, each by name, the first two restorable', async () => {
  const m = machine();
  await m.tm.open();
  await settle();
  m.elements.prev.click();
  await settle();
  assert.deepStrictEqual([m.elements.meta.textContent, m.elements.range.value, m.elements.range.style['--tmfill']], ['2222222 \u00b7 A2 \u00b7 ago d2 \u00b7 2/3', '1', '50%']);
  assert.deepStrictEqual(m.stats(), [['tm-stat add', '+1 since here'], ['tm-stat del', '\u22120 deleted after'], ['tm-stat mod', '~1 changed after']]);
  assert.deepStrictEqual(m.rows(), [['a.js', 'was different', true], ['new.js', 'not yet born', false]]);
  m.elements.prev.click();
  await settle();
  assert.deepStrictEqual(m.rows(), [['old.js', 'existed here', true], ['a.js', 'was different', true], ['new.js', 'not yet born', false]]);
  assert.strictEqual(m.elements.files.querySelector('button').getAttribute('aria-label'), 'Restore old.js as it was at 1111111');
  assert.deepStrictEqual([m.elements.revert.disabled, m.elements.restore.disabled], [false, false]);
  /* The ends of the timeline hold. */
  m.elements.prev.click();
  await settle();
  assert.strictEqual(m.elements.range.value, '0');
  await m.tm.select(9);
  assert.strictEqual(m.elements.range.value, '2');
  assert.deepStrictEqual(new Set(m.asked('snapshot')).size, 3, 'each snapshot read once');
});

check('a large repository says the comparison is partial, and no more than so many files are listed', async () => {
  const many = Object.fromEntries(Array.from({ length: 80 }, (_, i) => [`f${i}.js`, 'v']));
  const m = machine({ snapshot: s => ({ ...snapshotOf(s === sha(3) ? { ...many, 'z.js': 'z' } : {}), truncated: s === sha(1) }) });
  await m.tm.open();
  await settle();
  await m.tm.select(0);
  assert.deepStrictEqual(m.stats().map(s => s[1]), ['+81 since here', '\u22120 deleted after', '~0 changed after', 'large repo \u2014 partial']);
  assert.strictEqual(m.rows().length, LISTED_FILES);
});

check('the controls wait for a timeline; with none, the reader is told and the time machine closes', async () => {
  const held = holder();
  const m = machine({ commits: () => held.promise });
  const opening = m.tm.open();
  await settle();
  const e = m.elements;
  assert.deepStrictEqual([e.range.disabled, e.prev.disabled, e.next.disabled, e.play.disabled, e.revert.disabled, e.restore.disabled], [true, true, true, true, true, true]);
  assert.strictEqual(e.message.textContent, 'Charting the timeline\u2026');
  e.revert.click(); e.prev.click();
  await m.tm.select(0);
  assert.deepStrictEqual([m.of('history'), m.asked('snapshot')], [[], []], 'nothing to revert, nothing to compare');
  held.resolve([]);
  await opening;
  assert.deepStrictEqual([m.of('toast'), m.at.open], [[['toast', 'No commits on this branch yet', 'err']], false]);
  const refused = machine({ commits: () => new Error('Provider unavailable') });
  await refused.tm.open();
  assert.deepStrictEqual([refused.of('toast'), refused.at.open], [[['toast', 'Provider unavailable', 'err']], false]);
  const silent = machine({ commits: () => new Error('') });
  await silent.tm.open();
  assert.deepStrictEqual(silent.of('toast'), [['toast', 'The timeline could not be read', 'err']]);
});

check('with no repository open, or a provider without the history, nothing opens', async () => {
  const m = machine();
  m.at.place = null;
  await m.tm.open();
  m.at.place = { owner: 'sandbox', repo: 'demo', branch: 'main' };
  m.at.supported = false;
  await m.tm.open();
  assert.deepStrictEqual([m.of('layer-open'), m.of('api'), m.of('toast')], [[], [], [['toast', 'The Time Machine currently supports GitHub repos', 'err']]]);
});

check('an answer for an opening since closed or replaced, or a repository the reader left, is drawn nowhere', async () => {
  const first = holder();
  let calls = 0;
  const m = machine({ commits: () => (calls++ === 0 ? first.promise : COMMITS) });
  const one = m.tm.open();
  await settle();
  m.tm.close();
  const two = m.tm.open();
  await two;
  await settle();
  first.resolve([commit(9)]);
  await one;
  await settle();
  assert.strictEqual(m.elements.meta.textContent, '3333333 \u00b7 A3 \u00b7 ago d3 \u00b7 3/3 \u00b7 NOW', 'the second opening\'s timeline, not the first\'s');
  /* A comparison still being read when the reader leaves the repository. */
  const late = holder();
  const left = machine({ snapshot: s => (s === sha(2) ? late.promise : snapshotOf(TREES[s])) });
  await left.tm.open();
  await settle();
  left.elements.prev.click();
  await settle();
  left.at.place = { owner: 'sandbox', repo: 'other', branch: 'main' };
  late.resolve(snapshotOf(TREES[sha(2)]));
  await settle();
  assert.deepStrictEqual(left.stats(), [['tm-stat same', 'comparing with now\u2026']]);
  /* And only the commit last asked for is drawn, whichever comparison answers last. */
  const slow = holder();
  const scrub = machine({ snapshot: s => (s === sha(2) ? slow.promise : snapshotOf(TREES[s])) });
  await scrub.tm.open();
  await settle();
  void scrub.tm.select(1);
  await scrub.tm.select(0);
  slow.resolve(snapshotOf(TREES[sha(2)]));
  await settle();
  assert.deepStrictEqual(scrub.rows().map(r => r[0]), ['old.js', 'a.js', 'new.js']);
});

check('a comparison that failed is said, and asked for again the next time', async () => {
  let refusals = 1;
  const m = machine({ snapshot: s => (s === sha(2) && refusals-- > 0 ? new Error('Provider <unavailable>') : snapshotOf(TREES[s])) });
  await m.tm.open();
  await settle();
  await m.tm.select(1);
  await settle();
  assert.deepStrictEqual(m.stats(), [['tm-stat same', '\u26a0 Provider <unavailable>']]);
  await m.tm.select(2);
  await m.tm.select(1);
  await settle();
  assert.deepStrictEqual(m.stats().map(s => s[1]), ['+1 since here', '\u22120 deleted after', '~1 changed after']);
  assert.strictEqual(m.asked('snapshot').filter(path => path.endsWith(sha(2))).length, 2);
});

check('a file is brought back once, however often its button is pressed, and the timeline read again with the commit kept', async () => {
  const held = holder();
  let landed = false;
  const m = machine({
    restore: () => held.promise,
    commits: () => (landed ? [commit(4), ...COMMITS] : COMMITS),
    snapshot: s => snapshotOf(s === sha(4) ? { ...TREES[sha(3)], 'old.js': 'o' } : TREES[s])
  });
  await m.tm.open();
  await settle();
  await m.tm.select(0);
  await settle();
  const button = m.elements.files.querySelector('button');
  button.click();
  button.click();
  await settle();
  assert.strictEqual(button.disabled, true);
  assert.deepStrictEqual(m.of('api').filter(entry => entry[1].endsWith('/restore-paths')).map(entry => entry[2]),
    [JSON.stringify({ sha: sha(1), branch: 'main', prefix: 'old.js', expectedHeadSha: 'head-of-main' })]);
  landed = true;
  held.resolve({ ok: true, commit: 'e'.repeat(40), restored: 1 });
  await settle(20);
  assert.deepStrictEqual([m.of('committed'), m.of('reread'), m.of('toast')], [[['committed', 'e'.repeat(40), 'main']], [['reread']], [['toast', 'Restored old.js from 1111111 \u2726', 'ok']]]);
  assert.strictEqual(m.asked('commits').length, 2, 'the timeline read again');
  assert.deepStrictEqual([m.elements.meta.textContent, m.rows().map(r => r[0])], ['1111111 \u00b7 A1 \u00b7 ago d1 \u00b7 1/4', ['a.js', 'new.js']], 'still at the commit, compared with the new now');
  /* A refusal is said, and the file can be asked for again. */
  const refused = machine({ restore: () => new Error('Branch moved') });
  await refused.tm.open();
  await settle();
  await refused.tm.select(0);
  await settle();
  const again = refused.elements.files.querySelector('button');
  again.click();
  await settle();
  assert.deepStrictEqual([refused.of('toast'), again.disabled, refused.of('committed')], [[['toast', 'Branch moved', 'err']], false, []]);
  /* Brought back after the time machine closed: landed and said, nothing drawn. */
  const gone = holder();
  const closed = machine({ restore: () => gone.promise });
  await closed.tm.open();
  await settle();
  await closed.tm.select(0);
  await settle();
  closed.elements.files.querySelector('button').click();
  await settle();
  closed.tm.close();
  gone.resolve({ commit: 'f'.repeat(40) });
  await settle();
  assert.deepStrictEqual([closed.of('committed').length, closed.asked('commits').length], [1, 1]);
});

check('reverting the commit or restoring the repository to it closes the time machine and hands it to the history\'s actions', async () => {
  const m = machine();
  await m.tm.open();
  await settle();
  await m.tm.select(1);
  m.elements.revert.click();
  assert.deepStrictEqual([m.of('history'), m.at.open], [[['history', 'revert', sha(2), 'Commit 2\nbody']], false]);
  await m.tm.open();
  await settle();
  await m.tm.select(0);
  m.elements.restore.click();
  assert.deepStrictEqual(m.of('history')[1], ['history', 'restore', sha(1), 'Commit 1\nbody']);
});

check('a drag along the timeline says the commit under it at once, and compares it once the drag rests', async () => {
  const m = machine();
  await m.tm.open();
  await settle();
  m.elements.range.value = '1';
  await m.elements.range.dispatch('input');
  m.elements.range.value = '0';
  await m.elements.range.dispatch('input');
  assert.deepStrictEqual([m.elements.message.textContent, m.elements.range.style['--tmfill'], m.timers.length], ['Commit 1', '0%', 1], 'the earlier rest let go of');
  const asked = m.asked('snapshot').length;
  assert.deepStrictEqual(await m.tick(), [SCRUB_REST_MS]);
  assert.strictEqual(m.elements.meta.textContent, '1111111 \u00b7 A1 \u00b7 ago d1 \u00b7 1/3');
  assert.strictEqual(m.asked('snapshot').length, asked + 1);
  /* Closed while resting: nothing compared after. */
  m.elements.range.value = '1';
  await m.elements.range.dispatch('input');
  m.tm.close();
  assert.strictEqual(m.timers.length, 0);
});

check('the history plays oldest to newest and can be stopped; a scrub or a closing stops it', async () => {
  const m = machine();
  await m.tm.open();
  await settle();
  m.elements.play.click();
  await settle();
  assert.deepStrictEqual([m.elements.play.textContent, m.elements.range.value], ['Stop', '0']);
  assert.deepStrictEqual(await m.tick(), [PLAY_STEP_MS]);
  assert.strictEqual(m.elements.range.value, '1');
  await m.tick();
  await m.tick();
  assert.deepStrictEqual([m.elements.play.textContent, m.elements.range.value, m.timers.length], ['Play history', '2', 0], 'played to now, and done');
  m.elements.play.click();
  await settle();
  m.elements.play.click();
  assert.strictEqual(m.elements.play.textContent, 'Play history');
  await m.tick();
  assert.deepStrictEqual([m.elements.range.value, m.timers.length], ['0', 0], 'a play stopped goes no further');
  /* Played again at once: the stopped play does not go on beside it. */
  m.elements.play.click();
  await settle();
  m.elements.play.click();
  m.elements.play.click();
  await settle();
  assert.strictEqual(m.timers.length, 2, 'the stopped play\'s last rest, and the new play\'s first');
  await m.tick();
  assert.deepStrictEqual([m.timers.length, m.elements.range.value], [1, '1'], 'one play goes on, a step at a time');
  m.elements.next.click();
  assert.strictEqual(m.elements.play.textContent, 'Play history');
  await settle();
  assert.strictEqual(m.elements.range.value, '2', 'Next is one newer');
  /* Prev and a drag stop a play too. */
  for (const stop of [() => m.elements.prev.click(), () => { m.elements.range.value = '1'; return m.elements.range.dispatch('input'); }]) {
    m.elements.play.click();
    await settle();
    await stop();
    assert.strictEqual(m.elements.play.textContent, 'Play history');
    const at = m.elements.range.value;
    await m.tick();
    await m.tick();
    assert.ok(Number(m.elements.range.value) <= Math.max(1, Number(at)), 'and it goes no further');
  }
  m.elements.play.click();
  await settle();
  m.tm.close();
  assert.strictEqual(m.elements.play.textContent, 'Play history');
  await m.tick();
  assert.strictEqual(m.elements.range.value, '0', 'nothing played once closed');
});

check('what a timeline holds: commits without a sha left out, an author missing said as such, file names as text, another branch', async () => {
  const m = machine({
    place: { owner: 'sandbox', repo: 'demo', branch: 'dev' },
    commits: () => [{ ...commit(3), author: null }, { message: 'no sha' }, commit(1)],
    snapshot: s => snapshotOf(s === sha(1) ? { '<b>x</b>.js': 'o' } : {})
  });
  await m.tm.open();
  await settle();
  assert.deepStrictEqual([m.elements.range.max, m.elements.meta.textContent], ['1', '3333333 \u00b7 ? \u00b7  \u00b7 2/2 \u00b7 NOW']);
  assert.deepStrictEqual(m.asked('commits'), ['/api/repo/sandbox/demo/commits?ref=dev']);
  await m.tm.select(0);
  await settle();
  assert.deepStrictEqual(m.rows(), [['<b>x</b>.js', 'existed here', true]]);
  m.elements.files.querySelector('button').click();
  await settle();
  assert.strictEqual(JSON.parse(m.of('api').find(entry => entry[1].endsWith('/restore-paths'))[2]).branch, 'dev', 'brought back to the branch it was opened on');
  assert.deepStrictEqual(m.of('committed')[0], ['committed', 'd'.repeat(40), 'dev']);
  /* A refusal that says nothing is still said. */
  const quiet = machine({ restore: () => new Error('') });
  await quiet.tm.open();
  await settle();
  await quiet.tm.select(0);
  await settle();
  quiet.elements.files.querySelector('button').click();
  await settle();
  assert.deepStrictEqual(quiet.of('toast'), [['toast', 'The file could not be restored', 'err']]);
});

check('an answer for another branch, or for a machine whose layer was closed under it, is drawn nowhere', async () => {
  const late = holder();
  const m = machine({ snapshot: s => (s === sha(2) ? late.promise : snapshotOf(TREES[s])) });
  await m.tm.open();
  await settle();
  void m.tm.select(1);
  await settle();
  m.at.place = { owner: 'sandbox', repo: 'demo', branch: 'dev' };
  late.resolve(snapshotOf(TREES[sha(2)]));
  await settle();
  assert.deepStrictEqual(m.stats(), [['tm-stat same', 'comparing with now\u2026']]);
  const later = holder();
  const shut = machine({ snapshot: s => (s === sha(2) ? later.promise : snapshotOf(TREES[s])) });
  await shut.tm.open();
  await settle();
  void shut.tm.select(1);
  await settle();
  shut.at.open = false;
  later.resolve(snapshotOf(TREES[sha(2)]));
  await settle();
  assert.deepStrictEqual(shut.stats(), [['tm-stat same', 'comparing with now\u2026']]);
});

check('opened again, the previous timeline and comparison are let go of, and a drag\'s rest with them', async () => {
  const held = holder();
  let calls = 0;
  const m = machine({ commits: () => (calls++ === 0 ? COMMITS : held.promise) });
  await m.tm.open();
  await settle();
  await m.tm.select(0);
  await settle();
  m.elements.range.value = '1';
  await m.elements.range.dispatch('input');
  assert.strictEqual(m.timers.length, 1);
  const again = m.tm.open();
  await settle();
  assert.deepStrictEqual([m.timers.length, m.stats(), m.rows(), m.elements.meta.textContent], [0, [], [], '']);
  const asked = m.asked('snapshot').length;
  await m.tm.select(0);
  assert.strictEqual(m.asked('snapshot').length, asked, 'nothing of the earlier timeline compared while the next is read');
  held.resolve(COMMITS);
  await again;
});

check('closing by its own button lets go of the layer; closed, it says so', async () => {
  const m = machine();
  await m.tm.open();
  await settle();
  m.elements.close.click();
  assert.deepStrictEqual([m.at.open, m.tm.isOpen(), m.of('layer-close').length], [false, false, 1]);
  m.tm.close();
  assert.strictEqual(m.of('layer-close').length, 1, 'closed once');
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  for (const [name, run] of checks) {
    await run();
    console.log(`ok - ${name}`);
  }
  console.log(`page time machine: ${checks.length} checks passed`);
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exit(1); });
