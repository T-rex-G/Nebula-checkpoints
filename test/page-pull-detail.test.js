'use strict';

/*
 * A pull request's detail, asked directly
 * (features/workbench/pull-detail.ts): its head, description, gate's
 * place, actions, files and comments drawn from the server's answer, all of
 * it as text; a merge, a review and a comment each sent once, to the pull
 * request and repository the detail was drawn for, with what they read back
 * drawn into that detail only; comments that cannot be read said; and a
 * pull request opened from what the reader wrote.
 */

const assert = require('assert');
const { createDocument } = require('./helpers/markup-dom');
const { MERGE_METHODS, REVIEW_EVENTS, createPullDetail } = require('../apps/web/src/features/workbench/pull-detail.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);
const tick = async (n = 4) => { for (let i = 0; i < n; i += 1) await new Promise(resolve => setImmediate(resolve)); };
const holder = () => { const h = {}; h.promise = new Promise((resolve, reject) => { h.release = resolve; h.fail = reject; }); return h; };

const PULL = {
  number: 7, title: 'Fix <b>it</b>', state: 'open', draft: false, merged: false, mergeable: true, user: 'u<i>1</i>', head: 'feat/<x>', base: 'main',
  additions: 3, deletions: 1, changed_files: 2, body: 'A **body**', headSha: 'f'.repeat(40), files: [{ filename: 'a.js' }]
};
const COMMENTS = number => ({ number, comments: [{ user: `c<i>${number}</i>`, avatar: 'https://a/"x".png', body: `on ${number}`, created_at: 'T' }] });

/*
 * A page around the detail: the box it is drawn in, every request held
 * until answered (or answered at once by `answer`), every dialog answered by
 * `dialogs` in turn, and everything the detail asks of the page logged.
 */
function page({ answer = null, dialogs = [], stepUp = null, branch = 'main', where = 'sandbox/demo', fields = {}, refreshFails = false } = {}) {
  const doc = createDocument();
  const box = doc.createElement('div');
  box.setAttribute('id', 'prDetail');
  doc.body.appendChild(box);
  const log = [];
  const held = [];
  const at = { where, branch };
  const asked = [...dialogs];
  const applied = [];
  const detail = createPullDetail({
    document: doc,
    where: () => at.where,
    scope: () => ({ owner: at.where.split('/')[0], repo: at.where.split('/')[1] }),
    branch: () => at.branch,
    branches: () => ({ names: ['main', 'feat/<x>', 'dev'], head: 'feat/<x>', base: 'main' }),
    api: (path, options) => {
      log.push(['api', path, options ? options.method : 'GET', options ? options.body : undefined]);
      if (answer) {
        const value = answer(path, options);
        return value instanceof Error ? Promise.reject(value) : Promise.resolve(value);
      }
      return new Promise((resolve, reject) => held.push({ path, resolve, reject }));
    },
    stepUp: async (action, scope, path, options, label) => {
      log.push(['stepUp', action, scope, path, options, label]);
      const value = stepUp ? await stepUp() : { merged: true, sha: 'e'.repeat(40) };
      if (value instanceof Error) throw value;
      return value;
    },
    confirm: async request => {
      log.push(['confirm', request.title, request.okText]);
      const next = asked.shift();
      return typeof next === 'function' ? next(request) : !!next;
    },
    field: id => (id in fields ? fields[id] : null),
    toast: (message, kind) => log.push(['toast', String(message), kind]),
    markdown: (el, text) => { el.textContent = `md:${text}`; },
    files: (host, files) => log.push(['files', files.length, host.id]),
    gate: (pull, into) => log.push(['gate', pull.number, into === box]),
    close: () => log.push(['close']),
    reload: () => log.push(['reload']),
    merged: (sha, onto) => log.push(['merged', sha, onto]),
    refresh: async () => { log.push(['refresh']); if (refreshFails) throw new Error('Not read again'); },
    ago: date => `ago(${date})`,
    closeIcon: '<svg class="x"></svg>',
    /* What declares a feature when the capabilities are applied, and where. */
    applyCapabilities: root => applied.push([root === box, root.querySelectorAll('[data-feature]').map(el => [el.className === 'detail-compose' ? 'compose' : el.textContent, el.getAttribute('data-feature')])]),
  });
  const answerHeld = (pathPart, value) => {
    const index = held.findIndex(request => request.path.includes(pathPart));
    assert.ok(index !== -1, `nothing held for ${pathPart}`);
    const [request] = held.splice(index, 1);
    if (value instanceof Error) request.reject(value); else request.resolve(value);
  };
  return { doc, box, detail, log, held, at, applied, answerHeld, part: selector => box.querySelector(selector) };
}
const kinds = (log, kind) => log.filter(entry => entry[0] === kind);
const buttons = p => p.part('#prActions').querySelectorAll('button');
const button = (p, name) => buttons(p).find(b => b.textContent === name);

check('a pull request can be merged three ways and reviewed two, as the provider names them', () => {
  assert.deepStrictEqual(MERGE_METHODS.map(([method, label]) => [method, label]), [['merge', 'Merge'], ['squash', 'Squash & merge'], ['rebase', 'Rebase & merge']]);
  assert.deepStrictEqual(REVIEW_EVENTS.map(([event, label]) => [event, label]), [['APPROVE', '\u2713 Approve'], ['REQUEST_CHANGES', 'Request changes']]);
  assert.ok(Object.isFrozen(MERGE_METHODS) && Object.isFrozen(REVIEW_EVENTS));
});

check('an open pull request is drawn with its head, description, gate, actions, files and comments, as text', async () => {
  const p = page({ answer: path => COMMENTS(Number(path.split('/').pop())) });
  p.detail.draw(p.box, PULL, 7);
  await tick();
  assert.strictEqual(p.part('.state-pill').className, 'state-pill state-open');
  assert.strictEqual(p.part('.state-pill').textContent, 'open');
  assert.strictEqual(p.part('.detail-title').textContent, 'Fix <b>it</b>', 'the title is text');
  const meta = p.part('.detail-meta');
  assert.strictEqual(meta.querySelectorAll('span')[0].textContent, '#7 by u<i>1</i>');
  assert.strictEqual(meta.querySelector('.mono').textContent, 'feat/<x> \u2192 main');
  assert.deepStrictEqual([meta.querySelector('.diff-adds').textContent, meta.querySelector('.diff-dels').textContent], ['+3', '\u22121']);
  assert.strictEqual(meta.querySelectorAll('span').pop().textContent, '2 files');
  assert.ok(!meta.innerHTML.includes('<b>') && !meta.innerHTML.includes('<i>'));
  assert.deepStrictEqual([p.part('#prBody').hidden, p.part('#prBody').textContent], [false, 'md:A **body**']);
  assert.ok(p.part('#prGate'), 'a place for the gate');
  assert.deepStrictEqual(kinds(p.log, 'gate'), [['gate', 7, true]]);
  assert.deepStrictEqual(buttons(p).map(b => [b.textContent, b.className]), [
    ['Merge', 'btn btn-primary small'], ['Squash & merge', 'btn btn-ghost small'], ['Rebase & merge', 'btn btn-ghost small'],
    ['\u2713 Approve', 'btn btn-ghost small'], ['Request changes', 'btn btn-ghost small']
  ]);
  assert.strictEqual(p.part('#prActions .hint'), null, 'no conflict said');
  assert.deepStrictEqual(kinds(p.log, 'files'), [['files', 1, 'prFiles']]);
  assert.deepStrictEqual(kinds(p.log, 'api'), [['api', '/api/repo/sandbox/demo/issues/7', 'GET', undefined]]);
  const comment = p.part('#prComments .comment');
  assert.strictEqual(comment.querySelector('img').getAttribute('src'), 'https://a/"x".png');
  assert.deepStrictEqual(comment.querySelectorAll('.comment-head span').map(s => s.textContent), ['c<i>7</i>', 'ago(T)']);
  assert.strictEqual(comment.querySelector('.comment-body').textContent, 'md:on 7');
  assert.strictEqual(p.part('#prNewComment').getAttribute('placeholder'), 'Write a comment\u2026');
  assert.strictEqual(p.part('#prCommentBtn').textContent, 'Comment \u2726');
  await p.part('#prCloseDetail').click();
  assert.deepStrictEqual(kinds(p.log, 'close'), [['close']]);
  assert.strictEqual(p.part('#prCloseDetail').getAttribute('aria-label'), 'Close');
  assert.strictEqual(p.part('#prCloseDetail svg').className, 'x');
});

check('a draft, a closed, a merged and a conflicting pull request offer only what can be done with them', async () => {
  const answer = () => ({ comments: [] });
  const draft = page({ answer });
  draft.detail.draw(draft.box, { ...PULL, draft: true, body: '' }, 7);
  assert.deepStrictEqual(buttons(draft).map(b => b.textContent), ['\u2713 Approve', 'Request changes'], 'a draft is not merged');
  assert.strictEqual(draft.part('.state-pill').textContent, 'draft');
  assert.strictEqual(draft.part('#prBody').hidden, undefined, 'no description, nothing shown');
  assert.deepStrictEqual(kinds(draft.log, 'gate').length, 1);
  for (const extra of [{ state: 'closed' }, { state: 'closed', merged: true }]) {
    const shut = page({ answer });
    shut.detail.draw(shut.box, { ...PULL, ...extra }, 7);
    assert.deepStrictEqual(buttons(shut), [], JSON.stringify(extra));
    assert.deepStrictEqual(kinds(shut.log, 'gate'), [], 'no gate for a pull request no longer open');
    assert.ok(shut.part('#prNewComment'), 'it can still be commented on');
  }
  const conflict = page({ answer });
  conflict.detail.draw(conflict.box, { ...PULL, mergeable: false }, 7);
  assert.strictEqual(conflict.part('#prActions .hint').textContent, '\u26a0 Conflicts with base \u2014 resolve before merging.');
  const unknown = page({ answer });
  unknown.detail.draw(unknown.box, { ...PULL, mergeable: null, files: 'x', additions: 'x', deletions: undefined, changed_files: null, number: undefined }, 7);
  assert.deepStrictEqual(unknown.part('.detail-meta').querySelectorAll('span').map(s => s.textContent), ['#0 by u<i>1</i>', 'feat/<x> \u2192 main', '+0', '\u22120', '0 files']);
  assert.strictEqual(unknown.part('#prActions .hint'), null, 'mergeability not yet known says nothing');
  assert.deepStrictEqual(kinds(unknown.log, 'files'), [['files', 0, 'prFiles']]);
});

check('comments that cannot be read say so, as text', async () => {
  const p = page({ answer: () => new Error('Down <now>') });
  p.detail.draw(p.box, PULL, 7);
  await tick();
  assert.strictEqual(p.part('#prComments').textContent, '\u26a0 The comments could not be read: Down <now>');
  assert.strictEqual(p.part('#prComments .hint').className, 'hint');
});

check('comments read for a detail drawn again, for a repository left, or overtaken by a later read are drawn nowhere', async () => {
  const p = page();
  p.detail.draw(p.box, PULL, 7);
  p.detail.draw(p.box, { ...PULL, number: 8 }, 8);
  p.answerHeld('/issues/8', COMMENTS(8));
  p.answerHeld('/issues/7', COMMENTS(7));
  await tick();
  assert.strictEqual(p.part('#prComments .comment-body').textContent, 'md:on 8');
  const failing = page();
  failing.detail.draw(failing.box, PULL, 7);
  failing.detail.draw(failing.box, { ...PULL, number: 8 }, 8);
  failing.answerHeld('/issues/7', new Error('late'));
  await tick();
  assert.strictEqual(failing.part('#prComments').textContent, '', 'nor its failure');
  const left = page();
  left.detail.draw(left.box, PULL, 7);
  left.at.where = 'sandbox/other';
  left.answerHeld('/issues/7', COMMENTS(7));
  await tick();
  assert.strictEqual(left.part('#prComments').textContent, '');
  const gone = page();
  gone.detail.draw(gone.box, PULL, 7);
  const host = gone.part('#prComments');
  gone.box.childNodes.splice(0);
  host.parent = null;
  gone.answerHeld('/issues/7', COMMENTS(7));
  await tick();
  assert.strictEqual(host.textContent, '', 'off the page');
  /* A detail drawn into another box: the first box's comments are no longer this detail's to draw. */
  const second = page();
  const other = second.doc.createElement('div');
  second.doc.body.appendChild(other);
  second.detail.draw(second.box, PULL, 7);
  second.detail.draw(other, { ...PULL, number: 8 }, 8);
  second.answerHeld('/issues/7', COMMENTS(7));
  second.answerHeld('/issues/8', COMMENTS(8));
  await tick();
  assert.deepStrictEqual([second.part('#prComments').textContent, other.querySelector('#prComments .comment-body').textContent], ['', 'md:on 8']);
  /* A failure for a repository left is not said in the detail put away. */
  const leftFailing = page();
  leftFailing.detail.draw(leftFailing.box, PULL, 7);
  leftFailing.at.where = 'sandbox/other';
  leftFailing.answerHeld('/issues/7', new Error('late'));
  await tick();
  assert.strictEqual(leftFailing.part('#prComments').textContent, '');
  /* Two reads for one detail: the later one's answer stands, whichever comes last. */
  const twice = page({ fields: {} });
  twice.detail.draw(twice.box, PULL, 7);
  twice.part('#prNewComment').value = 'hello';
  const posting = twice.part('#prCommentBtn').click();
  twice.answerHeld('/issues/7/comments', { ok: true });
  await posting;
  await tick();
  const reads = twice.held.filter(request => request.path === '/api/repo/sandbox/demo/issues/7');
  assert.strictEqual(reads.length, 2, 'the comments read as the detail opened, and again after the comment');
  reads[1].resolve({ comments: [{ user: 'new', body: 'after' }] });
  await tick();
  reads[0].resolve({ comments: [{ user: 'old', body: 'before' }] });
  await tick();
  assert.strictEqual(twice.part('#prComments .comment-body').textContent, 'md:after');
  /* And the older one failing after the later one was drawn says nothing over it. */
  const olderFails = page();
  olderFails.detail.draw(olderFails.box, PULL, 7);
  olderFails.part('#prNewComment').value = 'hello';
  const sent = olderFails.part('#prCommentBtn').click();
  olderFails.answerHeld('/issues/7/comments', { ok: true });
  await sent;
  await tick();
  const both = olderFails.held.filter(request => request.path === '/api/repo/sandbox/demo/issues/7');
  both[1].resolve({ comments: [{ user: 'new', body: 'after' }] });
  await tick();
  both[0].reject(new Error('older'));
  await tick();
  assert.strictEqual(olderFails.part('#prComments .comment-body').textContent, 'md:after');
});

check('a comment is sent once, to its own pull request, and empties only the box it was written in', async () => {
  const p = page();
  p.detail.draw(p.box, PULL, 7);
  p.answerHeld('/issues/7', COMMENTS(7));
  await tick();
  const send = p.part('#prCommentBtn');
  await send.click();
  assert.strictEqual(kinds(p.log, 'api').length, 1, 'nothing written, nothing sent');
  p.part('#prNewComment').value = '  hello <b>  ';
  const posting = send.click();
  send.click();
  await tick();
  assert.strictEqual(send.disabled, true, 'it waits while it is sent');
  assert.deepStrictEqual(kinds(p.log, 'api').slice(1), [['api', '/api/repo/sandbox/demo/issues/7/comments', 'POST', { body: 'hello <b>' }]], 'sent once');
  /* Another pull request opened while it is sent, and a draft begun there. */
  p.detail.draw(p.box, { ...PULL, number: 8 }, 8);
  p.part('#prNewComment').value = 'draft for 8';
  p.answerHeld('/issues/8', COMMENTS(8));
  p.answerHeld('/issues/7/comments', { ok: true });
  await posting;
  await tick();
  assert.strictEqual(p.part('#prNewComment').value, 'draft for 8', 'the draft of the pull request opened since is kept');
  assert.ok(kinds(p.log, 'toast').some(entry => entry[1] === 'Comment posted \u2726' && entry[2] === 'ok'));
  const reread = p.held.find(request => request.path === '/api/repo/sandbox/demo/issues/7');
  if (reread) { p.answerHeld('/issues/7', COMMENTS(7)); await tick(); }
  assert.strictEqual(p.part('#prComments .comment-body').textContent, 'md:on 8', 'its comments are not drawn under the other');
  /* In its own detail, the box empties and the comments are read again. */
  const own = page();
  own.detail.draw(own.box, PULL, 7);
  own.answerHeld('/issues/7', COMMENTS(7));
  own.part('#prNewComment').value = 'mine';
  const mine = own.part('#prCommentBtn').click();
  own.answerHeld('/issues/7/comments', { ok: true });
  await mine;
  assert.strictEqual(own.part('#prNewComment').value, '');
  assert.strictEqual(own.part('#prCommentBtn').disabled, false);
  own.answerHeld('/issues/7', { comments: [{ user: 'me', body: 'mine' }] });
  await tick();
  assert.strictEqual(own.part('#prComments .comment-body').textContent, 'md:mine');
  /* Pressed after another repository opened, it is still sent to, and read back from, its own. */
  const away = page();
  away.detail.draw(away.box, PULL, 7);
  away.answerHeld('/issues/7', COMMENTS(7));
  away.part('#prNewComment').value = 'there';
  away.at.where = 'sandbox/other';
  const there = away.part('#prCommentBtn').click();
  away.answerHeld('/issues/7/comments', { ok: true });
  await there;
  await tick();
  assert.deepStrictEqual(kinds(away.log, 'api').slice(1).map(entry => [entry[1], entry[2]]), [['/api/repo/sandbox/demo/issues/7/comments', 'POST'], ['/api/repo/sandbox/demo/issues/7', 'GET']]);
});

check('a comment that fails is said, kept, and can be sent again', async () => {
  const p = page();
  p.detail.draw(p.box, PULL, 7);
  p.part('#prNewComment').value = 'keep me';
  const posting = p.part('#prCommentBtn').click();
  p.answerHeld('/issues/7/comments', new Error('Refused'));
  await posting;
  assert.deepStrictEqual(kinds(p.log, 'toast'), [['toast', 'Refused', 'err']]);
  assert.strictEqual(p.part('#prNewComment').value, 'keep me');
  assert.strictEqual(p.part('#prCommentBtn').disabled, false);
  assert.strictEqual(p.held.filter(request => request.path === '/api/repo/sandbox/demo/issues/7').length, 1, 'the comments not read again');
});

check('a merge is confirmed, stepped up and sent once for the head on screen, and the branch open remembers its new head', async () => {
  const gate = holder();
  const p = page({ answer: () => ({ comments: [] }), dialogs: [true], stepUp: () => gate.promise });
  p.detail.draw(p.box, PULL, 7);
  const merging = button(p, 'Squash & merge').click();
  await tick();
  assert.ok(buttons(p).slice(0, 3).every(b => b.disabled), 'every merge waits');
  assert.ok(buttons(p).slice(3).every(b => !b.disabled), 'a review need not');
  await button(p, 'Merge').click();
  assert.strictEqual(kinds(p.log, 'confirm').length, 1, 'pressed again while it is sent, nothing more is asked');
  const [confirm] = kinds(p.log, 'confirm');
  assert.deepStrictEqual(confirm, ['confirm', 'Squash & merge', 'Squash & merge']);
  gate.release({ merged: true, sha: 'e'.repeat(40) });
  await merging;
  assert.deepStrictEqual(kinds(p.log, 'stepUp'), [['stepUp', 'pull.merge', { owner: 'sandbox', repo: 'demo', pullNumber: 7, method: 'squash' },
    '/api/repo/sandbox/demo/pulls/7/merge', { method: 'PUT', body: { method: 'squash', expectedHeadSha: 'f'.repeat(40) } }, 'Squash & merge PR #7']]);
  assert.deepStrictEqual(kinds(p.log, 'merged'), [['merged', 'e'.repeat(40), 'main']]);
  const after = p.log.slice(p.log.findIndex(entry => entry[0] === 'merged'));
  assert.deepStrictEqual(after.map(entry => entry[0]), ['merged', 'refresh', 'toast', 'reload']);
  assert.deepStrictEqual(kinds(p.log, 'toast'), [['toast', 'PR #7 merged \u2726', 'ok']]);
  assert.ok(buttons(p).slice(0, 3).every(b => b.disabled), 'a merged pull request has nothing more to merge');
  /* The repository not read again after it still says the merge, and reads the list again. */
  const unrefreshed = page({ answer: () => ({ comments: [] }), dialogs: [true], refreshFails: true });
  unrefreshed.detail.draw(unrefreshed.box, PULL, 7);
  await button(unrefreshed, 'Merge').click();
  assert.deepStrictEqual(kinds(unrefreshed.log, 'toast'), [['toast', 'PR #7 merged \u2726', 'ok']]);
  assert.deepStrictEqual(kinds(unrefreshed.log, 'reload'), [['reload']]);
  /* Into another branch than the one open, and with no head known: nothing remembered, nothing claimed. */
  const other = page({ answer: () => ({ comments: [] }), dialogs: [true], branch: 'dev' });
  other.detail.draw(other.box, { ...PULL, headSha: '' }, 7);
  await button(other, 'Rebase & merge').click();
  assert.deepStrictEqual(kinds(other.log, 'merged'), []);
  assert.deepStrictEqual(kinds(other.log, 'stepUp')[0][4], { method: 'PUT', body: { method: 'rebase' } });
});

check('a merge declined, not stepped up, or refused does nothing more, says why, and can be pressed again', async () => {
  const declined = page({ answer: () => ({ comments: [] }), dialogs: [false] });
  declined.detail.draw(declined.box, PULL, 7);
  await button(declined, 'Merge').click();
  assert.deepStrictEqual(kinds(declined.log, 'stepUp'), []);
  assert.ok(buttons(declined).every(b => !b.disabled));
  const unstepped = page({ answer: () => ({ comments: [] }), dialogs: [true], stepUp: async () => null });
  unstepped.detail.draw(unstepped.box, PULL, 7);
  await button(unstepped, 'Merge').click();
  assert.deepStrictEqual([kinds(unstepped.log, 'toast'), kinds(unstepped.log, 'reload'), kinds(unstepped.log, 'merged')], [[], [], []]);
  assert.ok(buttons(unstepped).every(b => !b.disabled));
  const refused = page({ answer: () => ({ comments: [] }), dialogs: [true, true], stepUp: async () => new Error('Head moved') });
  refused.detail.draw(refused.box, PULL, 7);
  await button(refused, 'Merge').click();
  assert.deepStrictEqual(kinds(refused.log, 'toast'), [['toast', 'Head moved', 'err']]);
  assert.deepStrictEqual(kinds(refused.log, 'reload'), []);
  assert.ok(buttons(refused).every(b => !b.disabled));
  await button(refused, 'Merge').click();
  assert.strictEqual(kinds(refused.log, 'confirm').length, 2, 'pressed again');
  const modalBody = page({ answer: () => ({ comments: [] }), dialogs: [request => { modalBody.body = request.bodyHTML; return false; }] });
  modalBody.detail.draw(modalBody.box, PULL, 7);
  await button(modalBody, 'Merge').click();
  assert.ok(modalBody.body.includes('Merge PR #7 <b class="mono">feat/&lt;x&gt;</b> into <b class="mono">main</b>?'), modalBody.body);
});

check('a review is confirmed and sent once; changes asked for need a comment; what it reads back is its own detail\'s', async () => {
  const p = page({ dialogs: [true, true], fields: { rvBody: { value: '  looks good  ' } } });
  p.detail.draw(p.box, PULL, 7);
  p.answerHeld('/issues/7', COMMENTS(7));
  const approving = button(p, '\u2713 Approve').click();
  await tick();
  assert.ok(buttons(p).slice(3).every(b => b.disabled), 'both reviews wait');
  await button(p, 'Request changes').click();
  assert.strictEqual(kinds(p.log, 'confirm').length, 1);
  assert.deepStrictEqual(kinds(p.log, 'api').pop(), ['api', '/api/repo/sandbox/demo/pulls/7/reviews', 'POST', { event: 'APPROVE', body: 'looks good' }]);
  p.answerHeld('/reviews', { ok: true });
  await approving;
  assert.deepStrictEqual(kinds(p.log, 'toast'), [['toast', 'Review submitted \u2726', 'ok']]);
  assert.ok(buttons(p).every(b => !b.disabled));
  assert.ok(p.held.some(request => request.path === '/api/repo/sandbox/demo/issues/7'), 'the comments read again');
  const body = page({ answer: () => ({ comments: [] }), dialogs: [request => { body.asked = request; return true; }], fields: { rvBody: { value: '   ' } } });
  body.detail.draw(body.box, PULL, 7);
  await button(body, 'Request changes').click();
  assert.ok(body.asked.bodyHTML.includes('Review comment (required)'));
  assert.deepStrictEqual(kinds(body.log, 'toast'), [['toast', 'A comment is required to request changes', 'err']]);
  assert.ok(!kinds(body.log, 'api').some(entry => entry[1].endsWith('/reviews')));
  assert.ok(buttons(body).every(b => !b.disabled));
  const optional = page({ answer: () => ({ comments: [] }), dialogs: [request => { optional.asked = request; return false; }] });
  optional.detail.draw(optional.box, PULL, 7);
  await button(optional, '\u2713 Approve').click();
  assert.ok(optional.asked.bodyHTML.includes('Review comment (optional)'));
  assert.deepStrictEqual([optional.asked.title, optional.asked.okText], ['\u2713 Approve', '\u2713 Approve']);
  assert.ok(!kinds(optional.log, 'api').some(entry => entry[1].endsWith('/reviews')), 'declined, nothing sent');
  const refused = page({ answer: path => (path.endsWith('/reviews') ? new Error('No') : { comments: [] }), dialogs: [true], fields: {} });
  refused.detail.draw(refused.box, PULL, 7);
  await button(refused, '\u2713 Approve').click();
  assert.deepStrictEqual(kinds(refused.log, 'api').pop(), ['api', '/api/repo/sandbox/demo/pulls/7/reviews', 'POST', { event: 'APPROVE', body: '' }]);
  assert.deepStrictEqual(kinds(refused.log, 'toast'), [['toast', 'No', 'err']]);
  /* A review answered after another pull request was opened reads nothing into it. */
  const moved = page({ dialogs: [true], fields: { rvBody: { value: 'ok' } } });
  moved.detail.draw(moved.box, PULL, 7);
  moved.answerHeld('/issues/7', COMMENTS(7));
  const sending = button(moved, '\u2713 Approve').click();
  await tick();
  moved.detail.draw(moved.box, { ...PULL, number: 8 }, 8);
  moved.answerHeld('/issues/8', COMMENTS(8));
  moved.answerHeld('/reviews', { ok: true });
  await sending;
  const late = moved.held.find(request => request.path.endsWith('/issues/7'));
  if (late) { moved.answerHeld('/issues/7', COMMENTS(7)); await tick(); }
  assert.strictEqual(moved.part('#prComments .comment-body').textContent, 'md:on 8');
});

check('a pull request is opened between the branches chosen, with its title, description and draft', async () => {
  const fields = { prTitle: { value: '  New <one>  ' }, prHead: { value: 'feat/<x>' }, prBase: { value: 'main' }, prDesc: { value: 'Why' }, prDraft: { value: '', checked: true } };
  const p = page({ answer: () => ({ number: 12 }), dialogs: [request => { p.asked = request; return true; }], fields });
  await p.detail.create();
  assert.deepStrictEqual([p.asked.title, p.asked.okText], ['New pull request', 'Open PR \u2726']);
  const doc = createDocument();
  const form = doc.createElement('div');
  form.innerHTML = p.asked.bodyHTML;
  assert.deepStrictEqual(form.querySelectorAll('#prHead option').map(o => [o.textContent, o.hasAttribute('selected')]), [['main', false], ['feat/<x>', true], ['dev', false]]);
  assert.deepStrictEqual(form.querySelectorAll('#prBase option').map(o => [o.textContent, o.hasAttribute('selected')]), [['main', true], ['feat/<x>', false], ['dev', false]]);
  assert.ok(form.querySelector('#prTitle') && form.querySelector('#prDesc') && form.querySelector('#prDraft'));
  assert.deepStrictEqual(kinds(p.log, 'api'), [['api', '/api/repo/sandbox/demo/pulls', 'POST', { title: 'New <one>', head: 'feat/<x>', base: 'main', body: 'Why', draft: true }]]);
  assert.deepStrictEqual(kinds(p.log, 'toast'), [['toast', 'PR #12 opened \u2726', 'ok']]);
  assert.deepStrictEqual(kinds(p.log, 'reload'), [['reload']]);
  const plain = page({ answer: () => ({ number: 13 }), dialogs: [true], fields: { ...fields, prDraft: { value: '', checked: false } } });
  await plain.detail.create();
  assert.strictEqual(kinds(plain.log, 'api')[0][3].draft, false);
  const untitled = page({ answer: () => ({}), dialogs: [true], fields: { ...fields, prTitle: { value: '   ' } } });
  await untitled.detail.create();
  assert.deepStrictEqual([kinds(untitled.log, 'api'), kinds(untitled.log, 'toast')], [[], [['toast', 'Title required', 'err']]]);
  const declined = page({ answer: () => ({}), dialogs: [false], fields });
  await declined.detail.create();
  assert.deepStrictEqual(kinds(declined.log, 'api'), []);
  const refused = page({ answer: () => new Error('Same branch'), dialogs: [true], fields });
  await refused.detail.create();
  assert.deepStrictEqual([kinds(refused.log, 'toast'), kinds(refused.log, 'reload')], [[['toast', 'Same branch', 'err']], []]);
});

check('a pull request opened from two branches compared has them chosen as its head and its base', async () => {
  const chosen = page({ dialogs: [request => { chosen.asked = request; return false; }] });
  await chosen.detail.create({ head: 'dev', base: 'feat/<x>' });
  const form = createDocument().createElement('div');
  form.innerHTML = chosen.asked.bodyHTML;
  const picked = id => form.querySelectorAll(`#${id} option`).filter(o => o.hasAttribute('selected')).map(o => o.textContent);
  assert.deepStrictEqual([picked('prHead'), picked('prBase')], [['dev'], ['feat/<x>']]);
  const half = page({ dialogs: [request => { half.asked = request; return false; }] });
  await half.detail.create({ head: 'dev' });
  form.innerHTML = half.asked.bodyHTML;
  assert.deepStrictEqual([picked('prHead'), picked('prBase')], [['dev'], ['main']], 'a side not chosen is the one offered');
});

check('its write controls declare that they write pull requests, and the page\'s capabilities are applied once it is drawn', () => {
  const p = page({ answer: () => ({ comments: [] }) });
  const writes = labels => labels.map(label => [label, 'pulls.write']);
  p.detail.draw(p.box, PULL, 7);
  p.detail.draw(p.box, { ...PULL, draft: true }, 7);
  p.detail.draw(p.box, { ...PULL, state: 'closed' }, 7);
  assert.deepStrictEqual(p.applied, [
    [true, writes(['Merge', 'Squash & merge', 'Rebase & merge', '\u2713 Approve', 'Request changes', 'compose'])],
    [true, writes(['\u2713 Approve', 'Request changes', 'compose'])],
    [true, writes(['compose'])]
  ], 'merging, reviewing and commenting; the comment box with its button; and nothing that only reads');
  assert.ok(p.part('.detail-compose #prNewComment') && p.part('.detail-compose #prCommentBtn'));
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  for (const [name, run] of checks) {
    await run();
    console.log(`ok - ${name}`);
  }
  console.log(`page pull detail: ${checks.length} checks passed`);
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exit(1); });
