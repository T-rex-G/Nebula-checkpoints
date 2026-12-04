'use strict';

/*
 * The history's own actions, asked directly
 * (features/workbench/history-actions.ts): each asks first, saying what it
 * will do to which branch, and sends a guarded write to the repository it
 * was asked on; a hard reset needs the branch's name and a step up; one
 * action at a time; nothing sent when the question was confirmed after the
 * reader left; and an answer that lands after the reader left recorded only
 * on its own repository, with nothing read again.
 */

const assert = require('assert');
const { createHistoryActions } = require('../apps/web/src/features/workbench/history-actions.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);
const SHA = 'abc1234' + '0'.repeat(33);
const HEAD = 'e'.repeat(40);
const settled = () => new Promise(resolve => setImmediate(resolve));

/* A held promise and the hands that settle it. */
function held() {
  let resolve; let reject;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}

function harness(options = {}) {
  const log = [];
  const at = { place: { owner: 'sandbox', repo: 'demo', branch: 'main' } };
  const questions = [];
  const values = {};
  const answers = options.answers || {};
  const actions = createHistoryActions({
    place: () => at.place,
    confirm: question => { questions.push(question); log.push(['ask', question.title]); return options.confirm ? options.confirm(question) : Promise.resolve(true); },
    value: id => (id in values ? values[id] : null),
    api: (path, sent) => {
      log.push(['api', path, sent.method, sent.body]);
      const answer = answers[path.split('/').pop()];
      return typeof answer === 'function' ? answer(sent) : Promise.resolve(answer);
    },
    stepUp: (action, scope, path, sent, label) => {
      log.push(['step-up', action, scope, path, sent.body, label]);
      return options.stepUp ? options.stepUp() : Promise.resolve({ ok: true });
    },
    guarded: (body, branch) => ({ ...body, expectedHeadSha: `head-of-${branch}` }),
    committed: (commit, branch) => log.push(['committed', commit, branch]),
    reread: () => log.push(['reread']),
    toast: (message, kind) => log.push(['toast', String(message), kind]),
    escape: text => String(text).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
  });
  const sent = () => log.filter(entry => entry[0] === 'api' || entry[0] === 'step-up');
  const toasts = () => log.filter(entry => entry[0] === 'toast').map(entry => [entry[1], entry[2]]);
  return { actions, log, at, questions, values, sent, toasts, of: kind => log.filter(entry => entry[0] === kind) };
}

check('a revert asks about its commit on its branch, is sent guarded, and once landed is remembered and read again', async () => {
  const h = harness({ answers: { revert: { commit: HEAD, changed: 2 } } });
  h.at.place = { owner: 'sandbox', repo: 'demo', branch: 'b<1>' };
  await h.actions.run('revert', SHA, 'Fix <the> build\n\nand more');
  const [question] = h.questions;
  assert.strictEqual(question.title, 'Revert commit');
  assert.strictEqual(question.okText, 'Revert \u2726');
  assert(question.bodyHTML.includes('<b>b&lt;1&gt;</b>') && question.bodyHTML.includes('<b class="mono">abc1234</b>'), 'the branch and the commit, the branch as text');
  assert(question.bodyHTML.includes('\u201cFix &lt;the&gt; build\u201d') && !question.bodyHTML.includes('and more'), 'the message\'s first line, as text');
  assert.deepStrictEqual(h.sent(), [['api', '/api/repo/sandbox/demo/revert', 'POST', { sha: SHA, branch: 'b<1>', expectedHeadSha: 'head-of-b<1>' }]]);
  assert.deepStrictEqual(h.log.slice(-3), [['committed', HEAD, 'b<1>'], ['toast', 'Reverted \u2014 2 paths restored in eeeeeee', 'ok'], ['reread']]);
  const one = harness({ answers: { revert: { commit: HEAD, changed: 1 } } });
  await one.actions.run('revert', SHA, null);
  assert.deepStrictEqual(one.toasts(), [['Reverted \u2014 1 path restored in eeeeeee', 'ok']]);
  assert(one.questions[0].bodyHTML.includes('\u201c\u201d'), 'no message, nothing quoted');
});

check('a question not confirmed sends nothing and reads nothing', async () => {
  for (const kind of ['revert', 'restore', 'paths', 'reset']) {
    const h = harness({ confirm: () => Promise.resolve(false) });
    await h.actions.run(kind, SHA, 'm');
    assert.deepStrictEqual([h.sent(), h.of('committed'), h.of('reread'), h.toasts()], [[], [], [], []], kind);
    assert.strictEqual(h.actions.busy(), false);
  }
});

check('the repository restored to a commit, said with the commit it made', async () => {
  const h = harness({ answers: { restore: { ok: true, commit: HEAD } } });
  await h.actions.run('restore', SHA, 'Release');
  assert.deepStrictEqual([h.questions[0].title, h.questions[0].okText], ['Restore repository to this point', 'Restore \u2726']);
  assert(h.questions[0].bodyHTML.includes('<b>main</b>') && h.questions[0].bodyHTML.includes('\u201cRelease\u201d'));
  assert.deepStrictEqual(h.sent(), [['api', '/api/repo/sandbox/demo/restore', 'POST', { sha: SHA, branch: 'main', expectedHeadSha: 'head-of-main' }]]);
  assert.deepStrictEqual(h.log.slice(-3), [['committed', HEAD, 'main'], ['toast', 'Repository restored to abc1234 in eeeeeee \u2726', 'ok'], ['reread']]);
});

check('a file or folder restored from a commit: its path named, the slashes around it let go of; none named, said', async () => {
  const h = harness({ answers: { 'restore-paths': { ok: true, commit: HEAD, restored: 3 } } });
  h.values.tmPath = '  /src/app/  ';
  await h.actions.run('paths', SHA, 'm');
  assert.deepStrictEqual([h.questions[0].title, h.questions[0].okText], ['Restore from this commit', 'Restore path \u2726']);
  assert(h.questions[0].bodyHTML.includes('<input id="tmPath"') && h.questions[0].bodyHTML.includes('<label class="field-label" for="tmPath">'));
  assert.deepStrictEqual(h.sent(), [['api', '/api/repo/sandbox/demo/restore-paths', 'POST', { sha: SHA, branch: 'main', prefix: 'src/app', expectedHeadSha: 'head-of-main' }]]);
  assert.deepStrictEqual(h.log.slice(-3), [['committed', HEAD, 'main'], ['toast', 'Restored 3 files from abc1234 \u2726', 'ok'], ['reread']]);
  const one = harness({ answers: { 'restore-paths': { ok: true, commit: HEAD, restored: 1 } } });
  one.values.tmPath = 'a.txt';
  await one.actions.run('paths', SHA, 'm');
  assert.deepStrictEqual(one.toasts(), [['Restored 1 file from abc1234 \u2726', 'ok']]);
  for (const path of ['', '  ', '///', null]) {
    const none = harness();
    if (path !== null) none.values.tmPath = path;
    await none.actions.run('paths', SHA, 'm');
    assert.deepStrictEqual([none.sent(), none.toasts(), none.of('reread')], [[], [['Name a file or folder to restore', 'err']], []], JSON.stringify(path));
  }
});

check('a hard reset needs the branch\'s name typed and a step up, and moves the head to the commit', async () => {
  const h = harness();
  h.values.tmReset = '  main ';
  await h.actions.run('reset', SHA, 'm');
  assert.deepStrictEqual([h.questions[0].title, h.questions[0].okText, h.questions[0].danger], ['Hard reset \u2014 destructive', 'Hard reset', true]);
  assert(h.questions[0].bodyHTML.includes('<input id="tmReset"') && h.questions[0].bodyHTML.includes('Type the branch name <b class="mono">main</b>'));
  assert.deepStrictEqual(h.sent(), [['step-up', 'branch.reset', { owner: 'sandbox', repo: 'demo', branch: 'main', targetSha: SHA, expectedHeadSha: 'head-of-main' },
    '/api/repo/sandbox/demo/reset', { sha: SHA, branch: 'main', expectedHeadSha: 'head-of-main' }, 'Hard reset main to abc1234']]);
  assert.deepStrictEqual(h.log.slice(-3), [['committed', SHA, 'main'], ['toast', 'Branch main hard-reset to abc1234', 'ok'], ['reread']]);
  const wrong = harness();
  wrong.values.tmReset = 'Main';
  await wrong.actions.run('reset', SHA, 'm');
  assert.deepStrictEqual([wrong.sent(), wrong.toasts(), wrong.of('reread')], [[], [['Branch name mismatch \u2014 aborted', 'err']], []]);
  const declined = harness({ stepUp: () => Promise.resolve(null) });
  declined.values.tmReset = 'main';
  await declined.actions.run('reset', SHA, 'm');
  assert.deepStrictEqual([declined.sent().length, declined.of('committed'), declined.toasts(), declined.of('reread')], [1, [], [], []], 'the step up declined: nothing moved, nothing said');
});

check('one action at a time: another asked for before the first lands is refused with a word, not sent', async () => {
  const answer = held();
  const h = harness({ answers: { revert: () => answer.promise, restore: { commit: HEAD } } });
  const first = h.actions.run('revert', SHA, 'm');
  await settled();
  assert.strictEqual(h.actions.busy(), true);
  await h.actions.run('revert', SHA, 'm');
  await h.actions.run('restore', SHA, 'm');
  assert.deepStrictEqual([h.sent().length, h.questions.length], [1, 1], 'neither asked nor sent');
  assert.deepStrictEqual(h.toasts(), [['Another change to the history is still on its way \u2014 wait for it to land', 'err'], ['Another change to the history is still on its way \u2014 wait for it to land', 'err']]);
  answer.resolve({ commit: HEAD, changed: 2 });
  await first;
  assert.strictEqual(h.actions.busy(), false);
  await h.actions.run('restore', SHA, 'm');
  assert.strictEqual(h.sent().length, 2, 'once it has landed, the next is asked and sent');
  /* While the question is open, it is on its way too. */
  const asked = held();
  const q = harness({ confirm: () => asked.promise });
  const open = q.actions.run('revert', SHA, 'm');
  await q.actions.run('restore', SHA, 'm');
  assert.deepStrictEqual([q.questions.length, q.toasts().length], [1, 1]);
  asked.resolve(false);
  await open;
  assert.strictEqual(q.actions.busy(), false);
});

check('confirmed after the reader left -- another repository or another branch -- nothing is sent anywhere', async () => {
  for (const [elsewhere, label] of [[{ owner: 'sandbox', repo: 'other', branch: 'main' }, 'another repository'], [{ owner: 'fork', repo: 'demo', branch: 'main' }, 'a fork of the same name'], [{ owner: 'sandbox', repo: 'demo', branch: 'dev' }, 'another branch'], [null, 'no repository']]) {
    for (const kind of ['revert', 'restore', 'paths', 'reset']) {
      const asked = held();
      const h = harness({ confirm: () => asked.promise, answers: { revert: { commit: HEAD, changed: 1 }, restore: { commit: HEAD }, 'restore-paths': { commit: HEAD, restored: 1 } } });
      h.values.tmPath = 'a';
      h.values.tmReset = elsewhere ? elsewhere.branch : 'main';
      const run = h.actions.run(kind, SHA, 'm');
      h.at.place = elsewhere;
      asked.resolve(true);
      await run;
      const noun = { revert: 'revert', restore: 'restore', paths: 'restore', reset: 'hard reset' }[kind];
      assert.deepStrictEqual([h.sent(), h.of('committed'), h.of('reread')], [[], [], []], `${kind}, ${label}`);
      assert.deepStrictEqual(h.toasts(), [[`Nothing was sent: the ${noun} was for sandbox/demo on main, which is no longer open`, 'err']], `${kind}, ${label}`);
    }
  }
});

check('an answer that lands after the reader left is remembered only on its own repository, and nothing is read again', async () => {
  /* Another repository: its head is not this one's, and the files and commits open are not this action's. */
  const away = held();
  const h = harness({ answers: { revert: () => away.promise } });
  const run = h.actions.run('revert', SHA, 'm');
  await settled();
  h.at.place = { owner: 'sandbox', repo: 'other', branch: 'main' };
  away.resolve({ commit: HEAD, changed: 2 });
  await run;
  assert.deepStrictEqual([h.of('committed'), h.of('reread')], [[], []]);
  assert.deepStrictEqual(h.toasts(), [['sandbox/demo: Reverted \u2014 2 paths restored in eeeeeee', 'ok']], 'said, and said where');
  /* A fork of the same name is another repository. */
  const forked = held();
  const f = harness({ answers: { revert: () => forked.promise } });
  const forkRun = f.actions.run('revert', SHA, 'm');
  await settled();
  f.at.place = { owner: 'fork', repo: 'demo', branch: 'main' };
  forked.resolve({ commit: HEAD, changed: 2 });
  await forkRun;
  assert.deepStrictEqual([f.of('committed'), f.of('reread')], [[], []]);
  /* Another branch of the same repository: the branch it was made on remembers its head; the branch open is not read again. */
  const branch = held();
  const b = harness({ answers: { restore: () => branch.promise } });
  const second = b.actions.run('restore', SHA, 'm');
  await settled();
  b.at.place = { owner: 'sandbox', repo: 'demo', branch: 'dev' };
  branch.resolve({ commit: HEAD });
  await second;
  assert.deepStrictEqual([b.of('committed'), b.of('reread'), b.toasts()], [[['committed', HEAD, 'main']], [], [['Repository restored to abc1234 in eeeeeee \u2726', 'ok']]]);
  /* No repository open at all. */
  const gone = held();
  const g = harness({ answers: { revert: () => gone.promise } });
  const third = g.actions.run('revert', SHA, 'm');
  await settled();
  g.at.place = null;
  gone.resolve({ commit: HEAD, changed: 1 });
  await third;
  assert.deepStrictEqual([g.of('committed'), g.of('reread'), g.toasts()], [[], [], [['sandbox/demo: Reverted \u2014 1 path restored in eeeeeee', 'ok']]]);
});

check('a refusal is said in its own words, nothing remembered or read again, and the next action may be asked', async () => {
  const h = harness({ answers: { revert: () => Promise.reject(new Error('The branch moved on; read it again')), restore: { commit: HEAD } } });
  await h.actions.run('revert', SHA, 'm');
  assert.deepStrictEqual([h.toasts(), h.of('committed'), h.of('reread'), h.actions.busy()], [[['The branch moved on; read it again', 'err']], [], [], false]);
  await h.actions.run('restore', SHA, 'm');
  assert.strictEqual(h.sent().length, 2);
  const step = harness({ stepUp: () => Promise.reject(new Error('Step up refused')) });
  step.values.tmReset = 'main';
  await step.actions.run('reset', SHA, 'm');
  assert.deepStrictEqual([step.toasts(), step.of('committed')], [[['Step up refused', 'err']], []]);
});

check('an action that is not one, or no repository open, asks nothing', async () => {
  const h = harness();
  await h.actions.run('merge', SHA, 'm');
  h.at.place = null;
  await h.actions.run('revert', SHA, 'm');
  assert.deepStrictEqual([h.questions, h.sent(), h.toasts()], [[], [], []]);
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  for (const [name, run] of checks) {
    await run();
    console.log(`ok - ${name}`);
  }
  console.log(`page history actions: ${checks.length} checks passed`);
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exit(1); });
