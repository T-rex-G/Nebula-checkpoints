'use strict';

const { test, expect } = require('@playwright/test');
const { HEAD_SHA, mockPublicAlphaApi } = require('./public-alpha-fixtures');
const ui = require('./semantic');

test.use({ serviceWorkers: 'block' });

/*
 * A pull request's detail where a reader acts on it: a comment, a review and
 * a merge each sent once, however often pressed while it is on its way, the
 * merge carrying the step up's grant asked for it; what
 * a comment reads back drawn under its own pull request, and the draft of a
 * pull request opened meanwhile left alone; comments that cannot be read
 * said; changes asked for only with a comment; and a pull request opened
 * from the list's button.
 */

const now = new Date().toISOString();
const held = () => { const h = {}; h.promise = new Promise(resolve => { h.release = resolve; }); return h; };

/* The sandbox's pull requests, each answering its own comments, and every write logged and held while `hold` is. */
async function openPull(page, { hold = null, comments = null, branch = 'main' } = {}) {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  /* A second branch, open when asked for, so the branch open and the default one differ. */
  await page.route('**/api/repo/sandbox/demo', route => (route.request().method() === 'GET' ? route.fulfill({ json: { full_name: 'sandbox/demo', private: true, default_branch: 'main', homepage: null,
    branches: [{ name: 'main', protected: false, sha: HEAD_SHA }, { name: 'topic', protected: false, sha: 'a'.repeat(40) }] } }) : route.fallback()));
  await page.route('**/api/security/step-up', route => route.fulfill({ json: { grant: 'single-use-grant' } }));
  const log = [];
  await page.route(/\/api\/repo\/sandbox\/demo\/(issues\/\d+(\/comments)?|pulls\/\d+\/(reviews|merge)|pulls)$/, async route => {
    const request = route.request();
    const { pathname } = new URL(request.url());
    if (pathname.endsWith('/pulls') && request.method() === 'GET') return route.fallback();
    log.push(`${request.method()} ${pathname}`);
    if (request.method() === 'GET') {
      const number = Number(/\/(\d+)$/.exec(pathname)[1]);
      if (comments) return route.fulfill(comments(number));
      return route.fulfill({ json: { number, comments: [{ user: 'reader', body: `A comment on **${number}**`, created_at: now }] } });
    }
    if (hold) await hold.promise;
    if (pathname.endsWith('/merge')) return route.fulfill({ json: { merged: true, sha: 'e'.repeat(40) } });
    if (pathname.endsWith('/pulls')) return route.fulfill({ json: { number: 43 } });
    return route.fulfill({ json: { ok: true } });
  });
  await page.goto(`/#/sandbox/demo@${branch}/pulls`);
  await page.locator('#prList .list-item').first().locator('.li-head').click();
  await expect(page.locator('#prDetail .detail-title')).not.toBeEmpty();
  return log;
}
const posts = (log, ending) => log.filter(line => line.startsWith('POST') || line.startsWith('PUT')).filter(line => line.endsWith(ending));
async function stepUp(page) {
  const dialog = ui.dialog(page, 'Verify sensitive action');
  await ui.field(dialog, /Type the active account login/).fill('alpha-tester');
  await ui.secretField(dialog, /Re-enter the current provider token/).fill('provider-token-value');
  await ui.button(dialog, 'Authorize once').click();
}

test('a comment sent while another pull request is opened leaves that one\'s draft and comments alone', async ({ page }) => {
  const hold = held();
  const log = await openPull(page, { hold });
  await expect(page.locator('#prComments')).toContainText('A comment on 42');
  /* A comment says who wrote it and when, and is drawn as the Markdown it is; Close shows its mark. */
  await expect(page.locator('#prComments .comment-head')).toHaveText('readerjust now');
  await expect(page.locator('#prComments .comment-body strong')).toHaveText('42');
  await expect(page.locator('#prCloseDetail svg')).toBeVisible();
  await page.locator('#prNewComment').fill('Mine, on 42');
  await page.locator('#prCommentBtn').click();
  await page.locator('#prList .list-item').nth(1).locator('.li-head').click();
  await expect(page.locator('#prComments')).toContainText('A comment on 41');
  await page.locator('#prNewComment').fill('A draft for 41');
  hold.release();
  await expect(page.locator('.toast', { hasText: 'Comment posted' })).toBeVisible();
  await expect.poll(() => log.filter(line => line === 'GET /api/repo/sandbox/demo/issues/42').length).toBe(2);
  await expect(page.locator('#prNewComment')).toHaveValue('A draft for 41');
  await expect(page.locator('#prComments')).toContainText('A comment on 41');
  await expect(page.locator('#prComments')).not.toContainText('A comment on 42');
  expect(posts(log, '/comments')).toEqual(['POST /api/repo/sandbox/demo/issues/42/comments']);
});

test('a comment pressed twice is sent once, and its box empties when it is', async ({ page }) => {
  const hold = held();
  const log = await openPull(page, { hold });
  await page.locator('#prNewComment').fill('Once');
  await page.locator('#prCommentBtn').click();
  await expect(page.locator('#prCommentBtn')).toBeDisabled();
  await page.locator('#prCommentBtn').click({ force: true });
  hold.release();
  await expect(page.locator('#prNewComment')).toHaveValue('');
  await expect(page.locator('#prCommentBtn')).toBeEnabled();
  expect(posts(log, '/comments')).toHaveLength(1);
});

test('comments that cannot be read say so', async ({ page }) => {
  await openPull(page, { comments: () => ({ status: 502, json: { error: 'GitHub did not answer' } }) });
  await expect(page.locator('#prComments')).toHaveText(/The comments could not be read: GitHub did not answer/);
});

test('a merge is sent once while it is on its way, and the merged pull request leaves the list', async ({ page }) => {
  const hold = held();
  const log = await openPull(page, { hold });
  const granted = [];
  await page.route('**/api/security/step-up', route => { granted.push(route.request().postDataJSON()); return route.fulfill({ json: { grant: 'single-use-grant' } }); });
  /* The grant the merge carries: the one just asked for, on the merge itself. */
  const carried = [];
  page.on('request', request => { if (new URL(request.url()).pathname === '/api/repo/sandbox/demo/pulls/42/merge') carried.push(request.headers()['x-nv-step-up']); });
  let reads = 0;
  page.on('request', request => { if (request.method() === 'GET' && new URL(request.url()).pathname === '/api/repo/sandbox/demo') reads += 1; });
  const merge = page.locator('#prActions').getByRole('button', { name: 'Merge', exact: true });
  await merge.click();
  await ui.button(ui.dialog(page, 'Merge'), 'Merge').click();
  await expect(ui.dialog(page, 'Verify sensitive action')).toContainText('Merge PR #42 requires');
  await stepUp(page);
  await expect.poll(() => posts(log, '/merge').length).toBe(1);
  expect(granted.map(body => [body.action, body.scope])).toEqual([['pull.merge', { owner: 'sandbox', repo: 'demo', pullNumber: 42, method: 'merge' }]]);
  expect(carried).toEqual(['single-use-grant']);
  const readsBefore = reads;
  for (const name of ['Merge', 'Squash & merge', 'Rebase & merge']) await expect(page.locator('#prActions').getByRole('button', { name, exact: true })).toBeDisabled();
  await expect(page.locator('#prActions').getByRole('button', { name: /Approve/ })).toBeEnabled();
  hold.release();
  await expect(page.locator('.toast', { hasText: 'PR #42 merged' })).toBeVisible();
  await expect(page.locator('#prDetail')).toBeHidden();
  expect(reads).toBeGreaterThan(readsBefore);
  expect(posts(log, '/merge')).toEqual(['PUT /api/repo/sandbox/demo/pulls/42/merge']);
});

test('an approval is sent once while it is on its way; changes are asked for only with a comment', async ({ page }) => {
  const hold = held();
  const log = await openPull(page, { hold });
  await page.locator('#prActions').getByRole('button', { name: 'Request changes' }).click();
  const ask = ui.dialog(page, 'Request changes');
  await expect(ask).toContainText('Review comment (required)');
  await ui.button(ask, 'Request changes').click();
  await expect(page.locator('.toast', { hasText: 'A comment is required to request changes' })).toBeVisible();
  expect(posts(log, '/reviews')).toEqual([]);
  await page.locator('#prActions').getByRole('button', { name: /Approve/ }).click();
  await ui.button(ui.dialog(page, /Approve/), /Approve/).click();
  await expect.poll(() => posts(log, '/reviews').length).toBe(1);
  await expect(page.locator('#prActions').getByRole('button', { name: /Approve/ })).toBeDisabled();
  await expect(page.locator('#prActions').getByRole('button', { name: 'Request changes' })).toBeDisabled();
  hold.release();
  await expect(page.locator('.toast', { hasText: 'Review submitted' })).toBeVisible();
  await expect(page.locator('#prActions').getByRole('button', { name: /Approve/ })).toBeEnabled();
  expect(posts(log, '/reviews')).toHaveLength(1);
});

test('a pull request is opened from the list\'s button between the branches chosen', async ({ page }) => {
  await openPull(page, { branch: 'topic' });
  /* Routed after the page's own answers, so this one hears what is sent. */
  const sent = [];
  await page.route('**/api/repo/sandbox/demo/pulls', route => {
    if (route.request().method() !== 'POST') return route.fallback();
    sent.push(route.request().postDataJSON());
    return route.fulfill({ json: { number: 43 } });
  });
  await page.locator('#newPrBtn').click();
  const dialog = ui.dialog(page, 'New pull request');
  await ui.button(dialog, /Open PR/).click();
  await expect(page.locator('.toast', { hasText: 'Title required' })).toBeVisible();
  expect(sent).toEqual([]);
  await page.locator('#newPrBtn').click();
  /* The branch open is offered as the head, the default branch as the base. */
  await expect(dialog.locator('#prHead')).toHaveValue('topic');
  await expect(dialog.locator('#prBase')).toHaveValue('main');
  await expect(dialog.locator('#prHead option')).toHaveText(['main', 'topic']);
  await dialog.locator('#prTitle').fill('Read the inventory in pages');
  await dialog.locator('#prDesc').fill('Why it matters');
  await dialog.locator('#prDraft').check();
  await ui.button(dialog, /Open PR/).click();
  await expect(page.locator('.toast', { hasText: 'PR #43 opened' })).toBeVisible();
  expect(sent).toEqual([{ title: 'Read the inventory in pages', head: 'topic', base: 'main', body: 'Why it matters', draft: true }]);
});

/*
 * A merge into the branch open moves its head: the next write claims the
 * head the merge made, even when the repository could not be read again
 * after it.
 */
test('a write after a merge into the branch open claims the head the merge made', async ({ page }) => {
  await openPull(page);
  const sent = [];
  await page.route(url => new URL(url).pathname === '/api/repo/sandbox/demo/file', route => {
    const request = route.request();
    if (request.method() === 'PUT') { sent.push(request.postDataJSON()); return route.fulfill({ json: { sha: 'd'.repeat(40), commit: 'c'.repeat(40) } }); }
    return route.fulfill({ json: { path: 'notes.md', sha: '1'.repeat(40), size: 5, content: Buffer.from('notes').toString('base64') } });
  });
  await page.route('**/api/repo/sandbox/demo', route => (route.request().method() === 'GET' ? route.fulfill({ status: 503, json: { error: 'Not now' } }) : route.fallback()));
  await page.locator('#prActions').getByRole('button', { name: 'Merge', exact: true }).click();
  await ui.button(ui.dialog(page, 'Merge'), 'Merge').click();
  await stepUp(page);
  await expect(page.locator('.toast', { hasText: 'PR #42 merged' })).toBeVisible();
  await page.evaluate(() => { location.hash = '#/sandbox/demo@main/editor/notes.md'; });
  await expect.poll(() => page.evaluate(() => { const cm = document.querySelector('#tab-editor .CodeMirror'); return cm ? cm.CodeMirror.getValue() : null; })).toBe('notes');
  await page.evaluate(() => document.querySelector('#tab-editor .CodeMirror').CodeMirror.replaceRange('More ', { line: 0, ch: 0 }));
  await page.evaluate(() => document.querySelector('#commitFileBtn').click());
  await ui.button(ui.dialog(page, 'Commit changes'), 'Commit \u2726').click();
  await expect.poll(() => sent.length).toBe(1);
  expect(sent[0].expectedHeadSha).toBe('e'.repeat(40));
  expect(sent[0].expectedHeadSha).not.toBe(HEAD_SHA);
});
