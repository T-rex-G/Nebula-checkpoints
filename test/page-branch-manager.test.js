'use strict';

/*
 * The branch manager, asked directly (features/workbench/branch-manager.ts):
 * the branches read afresh into the dialog, each named as text with what it
 * is; a branch deleted by a second press, in the repository whose branches
 * are shown and only while it is open, and taken out of the page's lists;
 * a refusal said; and an answer for a dialog closed or a repository left
 * drawn nowhere.
 */

const assert = require('assert');
const { createDocument } = require('./helpers/markup-dom');
const { createBranchManager } = require('../apps/web/src/features/workbench/branch-manager.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);
const settled = () => new Promise(resolve => setImmediate(resolve));
const INFO = {
  full_name: 'sandbox/demo', default_branch: 'main',
  branches: [{ name: 'main', protected: true }, { name: 'dev', protected: false }, { name: 'feature/<x>', protected: false }, { name: 'release', protected: true }, { name: 'work', protected: false }]
};

function held() {
  let resolve; let reject;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}

function harness(options = {}) {
  const doc = createDocument();
  const body = doc.createElement('div');
  doc.body.appendChild(body);
  const log = [];
  const at = { work: { id: 1 }, place: { owner: 'sandbox', repo: 'demo', branch: 'work' }, owner: 1 };
  const answers = options.answers || {};
  const manager = createBranchManager({
    document: doc,
    place: () => at.place,
    opened: () => at.work,
    open: request => { log.push(['open', request.title, request.okText, request.bodyHTML]); at.owner += 1; body.innerHTML = request.bodyHTML; },
    owns: () => { const mine = at.owner; return () => at.owner === mine; },
    body: () => body,
    api: (path, sent) => {
      log.push(['api', path, sent ? sent.method : 'GET']);
      const answer = answers[sent ? sent.method : 'GET'];
      return typeof answer === 'function' ? answer(path) : Promise.resolve(answer === undefined ? INFO : answer);
    },
    listed: branches => log.push(['listed', branches.map(b => b.name)]),
    removed: name => log.push(['removed', name]),
    toast: (message, kind) => log.push(['toast', String(message), kind])
  });
  const rows = () => body.querySelectorAll('.br-row').map(row => [row.querySelector('.mono').textContent, row.querySelectorAll('.br-tag').map(tag => tag.textContent), row.querySelector('button') ? row.querySelector('button').getAttribute('aria-label') : null]);
  const button = name => body.querySelectorAll('.br-row').find(row => row.querySelector('.mono').textContent === name).querySelector('button');
  const of = kind => log.filter(entry => entry[0] === kind);
  return { manager, body, log, at, rows, button, of };
}

check('the branches read afresh, each named as text with what it is, the others each deletable by a button named for it', async () => {
  const h = harness();
  await h.manager.open();
  assert.deepStrictEqual(h.log.slice(0, 3), [['open', 'Branches', 'Done', '<div class="skeleton" style="height:80px"></div>'], ['api', '/api/repo/sandbox/demo', 'GET'], ['listed', ['main', 'dev', 'feature/<x>', 'release', 'work']]]);
  assert.deepStrictEqual(h.rows(), [
    ['main', ['default', 'protected'], null],
    ['dev', [], 'Delete branch dev'],
    ['feature/<x>', [], 'Delete branch feature/<x>'],
    ['release', ['protected'], null],
    ['work', ['current'], null]
  ]);
  assert.strictEqual(h.body.querySelectorAll('.mono').length, 5, 'a name carrying markup is text');
  assert.strictEqual(h.body.querySelectorAll('.skeleton').length, 0, 'the skeleton gone once the branches are drawn');
  /* The branch open is the one open when the branches are drawn, not when they were asked for. */
  const read = held();
  const moved = harness({ answers: { GET: () => read.promise } });
  const opening = moved.manager.open();
  moved.at.place = { owner: 'sandbox', repo: 'demo', branch: 'dev' };
  read.resolve(INFO);
  await opening;
  assert.deepStrictEqual(moved.rows().filter(r => r[1].includes('current')).map(r => r[0]), ['dev']);
  const none = harness();
  none.at.place = null;
  await none.manager.open();
  assert.deepStrictEqual(none.of('api'), [], 'no repository open: nothing read');
});

check('a branch is deleted by a second press: the first asks, the second sends, and the page lets go of it', async () => {
  const h = harness({ answers: { DELETE: null } });
  await h.manager.open();
  const del = h.button('feature/<x>');
  del.click();
  assert.deepStrictEqual([h.of('api').length, del.textContent, del.getAttribute('aria-label')], [1, 'Delete?', 'Press again to delete branch feature/<x>'], 'asked, not sent');
  del.click();
  await settled();
  assert.deepStrictEqual(h.of('api')[1], ['api', '/api/repo/sandbox/demo/branches/feature%2F%3Cx%3E', 'DELETE']);
  assert.deepStrictEqual([h.rows().map(r => r[0]), h.of('removed'), h.of('toast')], [['main', 'dev', 'release', 'work'], [['removed', 'feature/<x>']], [['toast', 'Branch feature/<x> deleted', 'ok']]]);
  /* Another row's first press asks only for its own. */
  h.button('dev').click();
  assert.strictEqual(h.of('api').length, 2);
});

check('pressed again while it is sent, a branch is deleted once', async () => {
  const answer = held();
  const h = harness({ answers: { DELETE: () => answer.promise } });
  await h.manager.open();
  const del = h.button('dev');
  del.click();
  del.click();
  del.click();
  del.click();
  assert.deepStrictEqual([h.of('api').length, del.disabled], [2, true]);
  answer.resolve(null);
  await settled();
  assert.deepStrictEqual(h.of('removed'), [['removed', 'dev']]);
});

check('a refusal is said, the branch kept, and its button offered again', async () => {
  let refuse = true;
  const h = harness({ answers: { DELETE: () => (refuse ? Promise.reject(new Error('Branch is protected by a ruleset')) : Promise.resolve(null)) } });
  await h.manager.open();
  const del = h.button('dev');
  del.click();
  del.click();
  await settled();
  assert.deepStrictEqual([h.rows().some(r => r[0] === 'dev'), del.disabled, h.of('removed'), h.of('toast')], [true, false, [], [['toast', 'Branch is protected by a ruleset', 'err']]]);
  refuse = false;
  del.click();
  await settled();
  assert.deepStrictEqual(h.of('removed'), [['removed', 'dev']], 'pressed again, it is sent again');
});

check('a dialog left showing a repository no longer open deletes nothing; one deleted as the reader left is let go of only there', async () => {
  const h = harness({ answers: { DELETE: null } });
  await h.manager.open();
  const del = h.button('dev');
  del.click();
  h.at.work = { id: 2 };
  h.at.place = { owner: 'sandbox', repo: 'other', branch: 'main' };
  del.click();
  await settled();
  assert.deepStrictEqual(h.of('api').length, 1, 'nothing sent anywhere');
  assert.deepStrictEqual(h.of('toast'), [['toast', 'Nothing was deleted: these are sandbox/demo\'s branches, which is no longer open', 'err']]);
  /* Sent while open, landing after the reader left: deleted there, nothing taken out of the lists open now. */
  const answer = held();
  const g = harness({ answers: { DELETE: () => answer.promise } });
  await g.manager.open();
  const away = g.button('dev');
  away.click();
  away.click();
  g.at.work = { id: 3 };
  answer.resolve(null);
  await settled();
  assert.deepStrictEqual([g.of('api')[1][1], g.of('removed'), g.of('toast')], ['/api/repo/sandbox/demo/branches/dev', [], [['toast', 'Branch dev deleted', 'ok']]]);
});

check('a dialog closed or replaced takes no press', async () => {
  const h = harness({ answers: { DELETE: null } });
  await h.manager.open();
  const del = h.button('dev');
  h.at.owner += 1;
  del.click();
  del.click();
  assert.deepStrictEqual([h.of('api').length, h.of('toast')], [1, []]);
});

check('branches answered after the dialog closed or the repository changed are drawn nowhere and kept nowhere', async () => {
  for (const leave of [h => { h.at.owner += 1; }, h => { h.at.work = { id: 9 }; }]) {
    const answer = held();
    const h = harness({ answers: { GET: () => answer.promise } });
    const opening = h.manager.open();
    leave(h);
    answer.resolve(INFO);
    await opening;
    assert.deepStrictEqual([h.of('listed'), h.rows()], [[], []]);
  }
});

check('a failure to read the branches is said in the dialog, as text, while it is still the one shown', async () => {
  const h = harness({ answers: { GET: () => Promise.reject(new Error('Not <allowed>')) } });
  await h.manager.open();
  assert.strictEqual(h.body.textContent, '\u26a0 Not <allowed>');
  assert.strictEqual(h.body.querySelectorAll('allowed').length, 0);
  const answer = held();
  const gone = harness({ answers: { GET: () => answer.promise } });
  const opening = gone.manager.open();
  gone.at.owner += 1;
  gone.body.innerHTML = '<p>another dialog</p>';
  answer.reject(new Error('late'));
  await opening;
  assert.strictEqual(gone.body.textContent, 'another dialog');
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  for (const [name, run] of checks) {
    await run();
    console.log(`ok - ${name}`);
  }
  console.log(`page branch manager: ${checks.length} checks passed`);
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exit(1); });
