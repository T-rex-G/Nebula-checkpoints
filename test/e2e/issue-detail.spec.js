'use strict';

const { test, expect } = require('@playwright/test');
const { mockPublicAlphaApi } = require('./public-alpha-fixtures');
const ui = require('./semantic');

test.use({ serviceWorkers: 'block' });

/*
 * An issue's detail where a reader acts on it: a comment and a close each
 * sent once, however often pressed while on their way; a comment that fails
 * said and kept; an issue closed leaving the open list and reopened from the
 * closed one; its comments drawn as Markdown with who and when; and an issue
 * opened from the list's button, not without a title.
 */

const now = new Date().toISOString();
const held = () => { const h = {}; h.promise = new Promise(resolve => { h.release = resolve; }); return h; };

/* The sandbox's issues, open and closed, each answering its own detail; every write logged, and held while `hold` is. */
async function openIssue(page, { hold = null, refuse = null } = {}) {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  const states = { 1: 'open', 2: 'open', 3: 'closed' };
  const log = [];
  await page.route(/\/api\/repo\/sandbox\/demo\/issues(\/\d+(\/comments)?)?(\?.*)?$/, async route => {
    const request = route.request();
    const url = new URL(request.url());
    log.push(`${request.method()} ${url.pathname}${url.search}`);
    if (url.pathname.endsWith('/issues') && request.method() === 'GET') {
      const state = url.searchParams.get('state');
      return route.fulfill({ json: Object.entries(states).filter(([, s]) => s === state).map(([n, s]) => ({ number: Number(n), title: `Issue ${n}`, state: s, user: 'u', comments: 1, updated_at: now, labels: [] })) });
    }
    if (request.method() !== 'GET') {
      if (hold) await hold.promise;
      if (refuse && refuse(request)) return route.fulfill({ status: 422, json: { error: 'GitHub refused it' } });
      if (request.method() === 'PATCH') states[/\/issues\/(\d+)$/.exec(url.pathname)[1]] = request.postDataJSON().state;
      return route.fulfill({ json: { ok: true, number: 4 } });
    }
    const number = Number(/\/issues\/(\d+)$/.exec(url.pathname)[1]);
    return route.fulfill({ json: { number, title: `Issue ${number}`, state: states[number], user: 'maya', created_at: now, body: `About **${number}**`,
      comments: [{ user: 'jon', body: `A comment on **${number}**`, created_at: now }] } });
  });
  await page.goto('/#/sandbox/demo@main/issues');
  await page.locator('#issueList .list-item').first().locator('.li-head').click();
  await expect(page.locator('#issueDetail .detail-title')).toHaveText('Issue 1');
  return log;
}
const writes = (log, method, ending) => log.filter(line => line.startsWith(method) && line.endsWith(ending));

test('a comment pressed twice is sent once, and read back into its issue', async ({ page }) => {
  const hold = held();
  const log = await openIssue(page, { hold });
  await page.locator('#issNewComment').fill('Once');
  await page.locator('#issCommentBtn').click();
  await expect(page.locator('#issCommentBtn')).toBeDisabled();
  await page.locator('#issCommentBtn').click({ force: true });
  hold.release();
  await expect(page.locator('.toast', { hasText: 'Comment posted' })).toBeVisible();
  expect(writes(log, 'POST', '/issues/1/comments')).toHaveLength(1);
  await expect.poll(() => log.filter(line => line === 'GET /api/repo/sandbox/demo/issues/1').length).toBe(2);
  await expect(page.locator('#issueDetail .detail-title')).toHaveText('Issue 1');
});

test('an issue\'s close pressed twice is sent once; closed, it leaves the open list and is reopened from the closed one', async ({ page }) => {
  const hold = held();
  const log = await openIssue(page, { hold });
  await expect(page.locator('#issToggleBtn')).toHaveText('Close issue');
  await page.locator('#issToggleBtn').click();
  await expect(page.locator('#issToggleBtn')).toBeDisabled();
  await page.locator('#issToggleBtn').click({ force: true });
  hold.release();
  await expect(page.locator('.toast', { hasText: 'Issue closed' })).toBeVisible();
  expect(writes(log, 'PATCH', '/issues/1')).toHaveLength(1);
  await expect(page.locator('#issueList .li-title')).toHaveText(['Issue 2']);
  await page.locator('#issueState .seg-btn[data-v="closed"]').click();
  await expect(page.locator('#issueList .li-title')).toHaveText(['Issue 1', 'Issue 3']);
  await page.locator('#issueList .list-item').first().locator('.li-head').click();
  await expect(page.locator('#issToggleBtn')).toHaveText('Reopen issue');
  await page.locator('#issToggleBtn').click();
  await expect(page.locator('.toast', { hasText: 'Issue reopened' })).toBeVisible();
  await expect(page.locator('#issueList .li-title')).toHaveText(['Issue 3']);
});

test('a comment that fails is said, kept in its box, and can be sent again', async ({ page }) => {
  let refusing = true;
  const log = await openIssue(page, { refuse: request => request.method() === 'POST' && refusing });
  await page.locator('#issNewComment').fill('Keep me');
  await page.locator('#issCommentBtn').click();
  await expect(page.locator('.toast', { hasText: 'GitHub refused it' })).toBeVisible();
  await expect(page.locator('#issNewComment')).toHaveValue('Keep me');
  await expect(page.locator('#issCommentBtn')).toBeEnabled();
  refusing = false;
  await page.locator('#issCommentBtn').click();
  await expect(page.locator('.toast', { hasText: 'Comment posted' })).toBeVisible();
  expect(writes(log, 'POST', '/issues/1/comments')).toHaveLength(2);
});

test('an issue\'s detail says who opened it and when, its description and comments as Markdown', async ({ page }) => {
  await openIssue(page);
  const detail = page.locator('#issueDetail');
  await expect(detail.locator('.detail-meta')).toContainText('#1 by maya');
  await expect(detail.locator('.detail-meta span').nth(1)).toHaveText(/\S/);
  await expect(detail.locator('#issBody strong')).toHaveText('1');
  await expect(detail.locator('#issComments .comment-head')).toContainText('jon');
  await expect(detail.locator('#issComments .comment-body strong')).toHaveText('1');
  await expect(detail.locator('#issCloseDetail svg')).toBeVisible();
});

test('an issue is opened from the list\'s button, and not without a title', async ({ page }) => {
  await openIssue(page);
  const sent = [];
  await page.route('**/api/repo/sandbox/demo/issues', route => {
    if (route.request().method() !== 'POST') return route.fallback();
    sent.push(route.request().postDataJSON());
    return route.fulfill({ json: { number: 9 } });
  });
  await page.locator('#newIssueBtn').click();
  const dialog = ui.dialog(page, 'New issue');
  await ui.button(dialog, /Open issue/).click();
  await expect(page.locator('.toast', { hasText: 'Title required' })).toBeVisible();
  expect(sent).toEqual([]);
  await page.locator('#newIssueBtn').click();
  await dialog.locator('#niTitle').fill('  Read the inventory in pages  ');
  await dialog.locator('#niBody').fill('Why it matters');
  await ui.button(dialog, /Open issue/).click();
  await expect(page.locator('.toast', { hasText: 'Issue #9 opened' })).toBeVisible();
  expect(sent).toEqual([{ title: 'Read the inventory in pages', body: 'Why it matters' }]);
});
