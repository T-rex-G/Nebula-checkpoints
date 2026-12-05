'use strict';

/*
 * An issue's detail, asked directly (features/workbench/issue-detail.ts):
 * its head, description and comments drawn from the server's answer as
 * text; a comment and a close each sent once, to the issue and repository
 * the detail was drawn for, a comment read back only into the issue still
 * open; failures said, a comment kept; and an issue opened from what the
 * reader wrote. The comments' own drawing is components/comments.ts's.
 */

const assert = require('assert');
const { createDocument } = require('./helpers/markup-dom');
const { createIssueDetail } = require('../apps/web/src/features/workbench/issue-detail.ts');
const { drawComments } = require('../apps/web/src/components/comments.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);
const tick = async (n = 3) => { for (let i = 0; i < n; i += 1) await new Promise(resolve => setImmediate(resolve)); };

const ISSUE = {
  number: 7, title: 'Fix <b>it</b>', state: 'open', user: 'u<i>1</i>', created_at: 'C', body: 'A **body**',
  comments: [{ user: 'c<i>1</i>', avatar: 'https://a/"x".png', body: 'first', created_at: 'T1' }, { user: null, avatar: '', body: null, created_at: 'T2' }]
};

/* A page around the detail: every request held until answered, or answered at once by `answer`; dialogs answered in turn. */
function page({ answer = null, dialogs = [], fields = {}, where = 'sandbox/demo' } = {}) {
  const doc = createDocument();
  const box = doc.createElement('div');
  box.setAttribute('id', 'issueDetail');
  doc.body.appendChild(box);
  const log = [];
  const held = [];
  const at = { where };
  const asked = [...dialogs];
  const applied = [];
  const detail = createIssueDetail({
    document: doc,
    where: () => at.where,
    api: (path, options) => {
      log.push(['api', path, options ? options.method : 'GET', options ? options.body : undefined]);
      if (answer) {
        const value = answer(path, options);
        return value instanceof Error ? Promise.reject(value) : Promise.resolve(value);
      }
      return new Promise((resolve, reject) => held.push({ path, resolve, reject }));
    },
    confirm: async request => {
      log.push(['confirm', request.title, request.okText]);
      const next = asked.shift();
      return typeof next === 'function' ? next(request) : !!next;
    },
    field: id => (id in fields ? fields[id] : null),
    toast: (message, kind) => log.push(['toast', String(message), kind]),
    markdown: (el, text) => { el.textContent = `md:${text}`; },
    ago: date => `ago(${date})`,
    close: () => log.push(['close']),
    again: number => log.push(['again', number]),
    reload: () => log.push(['reload']),
    closeIcon: '<svg class="x"></svg>',
    /* What declares a feature when the capabilities are applied, and where. */
    applyCapabilities: root => applied.push([root === box, root.querySelectorAll('[data-feature]').map(el => [el.className === 'detail-compose' ? 'compose' : el.textContent, el.getAttribute('data-feature')])]),
  });
  const answerHeld = value => {
    const request = held.shift();
    if (value instanceof Error) request.reject(value); else request.resolve(value);
  };
  return { doc, box, detail, log, held, at, applied, answerHeld, part: selector => box.querySelector(selector) };
}
const kinds = (log, kind) => log.filter(entry => entry[0] === kind);

check('comments are drawn in order, each with its author, picture, time and Markdown, as text', () => {
  const doc = createDocument();
  const host = doc.createElement('div');
  drawComments(doc, host, ISSUE.comments, { markdown: (el, text) => { el.textContent = `md:${text}`; }, ago: date => `ago <${date}>` });
  const comments = host.querySelectorAll('.comment');
  assert.strictEqual(comments.length, 2);
  assert.strictEqual(comments[0].querySelector('img').getAttribute('src'), 'https://a/"x".png');
  assert.strictEqual(comments[0].querySelector('img').getAttribute('alt'), '');
  assert.deepStrictEqual(comments[0].querySelectorAll('.comment-head span').map(s => s.textContent), ['c<i>1</i>', 'ago <T1>']);
  assert.strictEqual(comments[0].querySelector('.comment-body').textContent, 'md:first');
  assert.strictEqual(comments[1].querySelector('img'), null, 'no picture, none drawn');
  assert.deepStrictEqual(comments[1].querySelectorAll('.comment-head span').map(s => s.textContent), ['', 'ago <T2>']);
  assert.strictEqual(comments[1].querySelector('.comment-body').textContent, 'md:');
  const none = doc.createElement('div');
  drawComments(doc, none, 'not a list', { markdown() {}, ago: String });
  assert.strictEqual(none.innerHTML, '');
});

check('an open issue is drawn with its state, title, number, author, date, description and comments, as text', () => {
  const p = page({ answer: () => ({}) });
  p.detail.draw(p.box, ISSUE, 7);
  assert.deepStrictEqual([p.part('.state-pill').className, p.part('.state-pill').textContent], ['state-pill state-open', 'open']);
  assert.strictEqual(p.part('.detail-title').textContent, 'Fix <b>it</b>');
  assert.deepStrictEqual(p.part('.detail-meta').querySelectorAll('span').map(s => s.textContent), ['#7 by u<i>1</i>', 'ago(C)']);
  assert.deepStrictEqual([p.part('#issBody').hidden, p.part('#issBody').textContent], [false, 'md:A **body**']);
  assert.strictEqual(p.part('#issComments').querySelectorAll('.comment').length, 2);
  assert.strictEqual(p.part('#issToggleBtn').textContent, 'Close issue');
  assert.strictEqual(p.part('#issCommentBtn').textContent, 'Comment \u2726');
  assert.strictEqual(p.part('#issNewComment').getAttribute('placeholder'), 'Write a comment\u2026');
  assert.strictEqual(p.part('#issCloseDetail').getAttribute('aria-label'), 'Close');
  assert.strictEqual(p.part('#issCloseDetail svg').className, 'x');
  p.part('#issCloseDetail').click();
  assert.deepStrictEqual(kinds(p.log, 'close'), [['close']]);
  const closed = page({ answer: () => ({}) });
  closed.detail.draw(closed.box, { ...ISSUE, state: 'closed', body: '', number: undefined, user: null }, 7);
  assert.deepStrictEqual([closed.part('.state-pill').className, closed.part('.state-pill').textContent], ['state-pill state-closed', 'closed']);
  assert.strictEqual(closed.part('#issToggleBtn').textContent, 'Reopen issue');
  assert.strictEqual(closed.part('#issBody').hidden, undefined, 'no description, nothing shown');
  assert.strictEqual(closed.part('.detail-meta span').textContent, '#0 by ');
});

check('a comment is sent once, to its own issue and repository, said, and read back only through the list', async () => {
  const p = page();
  p.detail.draw(p.box, ISSUE, 7);
  const send = p.part('#issCommentBtn');
  await send.click();
  assert.deepStrictEqual(kinds(p.log, 'api'), [], 'nothing written, nothing sent');
  p.part('#issNewComment').value = '  hello <b>  ';
  const posting = send.click();
  send.click();
  await tick();
  assert.strictEqual(send.disabled, true, 'it waits while it is sent');
  assert.deepStrictEqual(kinds(p.log, 'api'), [['api', '/api/repo/sandbox/demo/issues/7/comments', 'POST', { body: 'hello <b>' }]], 'sent once');
  p.at.where = 'sandbox/other';
  p.answerHeld({ ok: true });
  await posting;
  assert.deepStrictEqual(kinds(p.log, 'toast'), [['toast', 'Comment posted \u2726', 'ok']]);
  assert.deepStrictEqual(kinds(p.log, 'again'), [['again', 7]], 'the list reads it again, if it is still the one open');
  assert.strictEqual(send.disabled, false);
  /* Pressed after another repository opened, it is still sent to its own issue's. */
  const away = page({ answer: () => ({ ok: true }) });
  away.detail.draw(away.box, ISSUE, 7);
  away.at.where = 'sandbox/other';
  away.part('#issNewComment').value = 'there';
  await away.part('#issCommentBtn').click();
  away.part('#issToggleBtn').click();
  await tick();
  assert.deepStrictEqual(kinds(away.log, 'api').map(entry => entry[1]), ['/api/repo/sandbox/demo/issues/7/comments', '/api/repo/sandbox/demo/issues/7']);
  /* A comment that fails is said, kept, and can be sent again. */
  const failing = page({ answer: () => new Error('Refused <now>') });
  failing.detail.draw(failing.box, ISSUE, 7);
  failing.part('#issNewComment').value = 'keep me';
  await failing.part('#issCommentBtn').click();
  assert.deepStrictEqual(kinds(failing.log, 'toast'), [['toast', 'Refused <now>', 'err']]);
  assert.deepStrictEqual(kinds(failing.log, 'again'), []);
  assert.strictEqual(failing.part('#issNewComment').value, 'keep me');
  assert.strictEqual(failing.part('#issCommentBtn').disabled, false);
});

check('an issue is closed or reopened once, the list read again; a refusal is said and can be pressed again', async () => {
  const p = page();
  p.detail.draw(p.box, ISSUE, 7);
  const toggle = p.part('#issToggleBtn');
  const closing = toggle.click();
  toggle.click();
  await tick();
  assert.strictEqual(toggle.disabled, true);
  assert.deepStrictEqual(kinds(p.log, 'api'), [['api', '/api/repo/sandbox/demo/issues/7', 'PATCH', { state: 'closed' }]]);
  p.answerHeld({ ok: true });
  await closing;
  assert.deepStrictEqual([kinds(p.log, 'toast'), kinds(p.log, 'reload')], [[['toast', 'Issue closed', 'ok']], [['reload']]]);
  assert.strictEqual(toggle.disabled, true, 'closed, it is not closed again from here');
  const reopen = page({ answer: () => ({ ok: true }) });
  reopen.detail.draw(reopen.box, { ...ISSUE, state: 'closed' }, 7);
  await reopen.part('#issToggleBtn').click();
  assert.deepStrictEqual(kinds(reopen.log, 'api'), [['api', '/api/repo/sandbox/demo/issues/7', 'PATCH', { state: 'open' }]]);
  assert.deepStrictEqual(kinds(reopen.log, 'toast'), [['toast', 'Issue reopened', 'ok']]);
  const refused = page({ answer: () => new Error('No') });
  refused.detail.draw(refused.box, ISSUE, 7);
  await refused.part('#issToggleBtn').click();
  assert.deepStrictEqual([kinds(refused.log, 'toast'), kinds(refused.log, 'reload')], [[['toast', 'No', 'err']], []]);
  assert.strictEqual(refused.part('#issToggleBtn').disabled, false);
});

check('an issue is opened from what the reader wrote, or not without a title', async () => {
  const fields = { niTitle: { value: '  New <one>  ' }, niBody: { value: 'Why' } };
  const p = page({ answer: () => ({ number: 12 }), dialogs: [request => { p.asked = request; return true; }], fields });
  await p.detail.create();
  assert.deepStrictEqual([p.asked.title, p.asked.okText], ['New issue', 'Open issue \u2726']);
  const doc = createDocument();
  const form = doc.createElement('div');
  form.innerHTML = p.asked.bodyHTML;
  assert.ok(form.querySelector('#niTitle') && form.querySelector('#niBody'));
  assert.deepStrictEqual(kinds(p.log, 'api'), [['api', '/api/repo/sandbox/demo/issues', 'POST', { title: 'New <one>', body: 'Why' }]]);
  assert.deepStrictEqual([kinds(p.log, 'toast'), kinds(p.log, 'reload')], [[['toast', 'Issue #12 opened \u2726', 'ok']], [['reload']]]);
  const untitled = page({ answer: () => ({}), dialogs: [true], fields: { niTitle: { value: '  ' } } });
  await untitled.detail.create();
  assert.deepStrictEqual([kinds(untitled.log, 'api'), kinds(untitled.log, 'toast')], [[], [['toast', 'Title required', 'err']]]);
  const declined = page({ answer: () => ({}), dialogs: [false], fields });
  await declined.detail.create();
  assert.deepStrictEqual(kinds(declined.log, 'api'), []);
  const refused = page({ answer: () => new Error('Gone'), dialogs: [true], fields });
  await refused.detail.create();
  assert.deepStrictEqual([kinds(refused.log, 'toast'), kinds(refused.log, 'reload')], [[['toast', 'Gone', 'err']], []]);
});

check('its write controls declare that they write issues, and the page\'s capabilities are applied once it is drawn', () => {
  const p = page({ answer: () => ({ ok: true }) });
  p.detail.draw(p.box, ISSUE, 3);
  p.detail.draw(p.box, { ...ISSUE, state: 'closed' }, 3);
  assert.deepStrictEqual(p.applied, [[true, [['compose', 'issues.write']]], [true, [['compose', 'issues.write']]]]);
  assert.ok(p.part('.detail-compose #issNewComment') && p.part('.detail-compose #issCommentBtn') && p.part('.detail-compose #issToggleBtn'));
  assert.ok(!p.part('.detail-compose #issCloseDetail') && !p.part('.detail-compose #issComments'), 'reading and closing the detail are not writes');
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  for (const [name, run] of checks) {
    await run();
    console.log(`ok - ${name}`);
  }
  console.log(`page issue detail: ${checks.length} checks passed`);
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exit(1); });
