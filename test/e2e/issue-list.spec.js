'use strict';

const { test, expect } = require('@playwright/test');
const { mockPublicAlphaApi } = require('./public-alpha-fixtures');
const ui = require('./semantic');

test.use({ serviceWorkers: 'block' });

/*
 * The issue list where a reader meets it: each row's head a button that
 * opens the detail under it, by keyboard as by pointer, and Close giving
 * focus back to it; the list and the detail belonging to the state, issue
 * and repository they were read for; and the detail kept on the page
 * whatever empties the list, so the next repository opens, and its issues
 * list and open.
 */

const now = new Date().toISOString();
const issue = (number, title, extra = {}) => ({ number, title, state: 'open', user: 'u', comments: 0, updated_at: now, labels: [], ...extra });

/* Two repositories, each answering its own issues; any answer can be held by `hold`, keyed by what it answers. */
async function twoRepositories(page, { hold = {} } = {}) {
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.route(url => url.pathname === '/api/repos', route => (route.request().method() === 'GET' ? route.fulfill({ json: [
    { full_name: 'sandbox/demo', name: 'demo', owner: 'sandbox', private: true, description: 'one', language: 'JavaScript', stars: 0, forks: 0, pushed_at: now },
    { full_name: 'sandbox/other', name: 'other', owner: 'sandbox', private: true, description: 'two', language: 'JavaScript', stars: 0, forks: 0, pushed_at: now }
  ] }) : route.fallback()));
  await page.route('**/api/repo/sandbox/other', route => route.fulfill({ json: { full_name: 'sandbox/other', private: true, default_branch: 'main', homepage: null, branches: [{ name: 'main', protected: false, sha: 'd'.repeat(40) }] } }));
  const log = [];
  for (const repo of ['demo', 'other']) {
    await page.route(new RegExp(`/api/repo/sandbox/${repo}/(issues(/\\d+(/comments)?)?|tree)(\\?.*)?$`), async route => {
      const request = route.request();
      const url = new URL(request.url());
      log.push(`${request.method()} ${url.pathname}${url.search}`);
      if (url.pathname.endsWith('/tree')) return route.fulfill({ json: [] });
      if (url.pathname.endsWith('/issues') && request.method() === 'GET') {
        const state = url.searchParams.get('state');
        const key = `${repo}:${state}`;
        if (hold[key]) await hold[key];
        return route.fulfill({ json: [issue(1, `${repo} ${state} one`, { state }), issue(2, `${repo} ${state} two`, { state })] });
      }
      if (request.method() !== 'GET') {
        if (hold.write) await hold.write;
        return route.fulfill({ json: { ok: true } });
      }
      const number = Number(/\/issues\/(\d+)$/.exec(url.pathname)[1]);
      if (hold[`${repo}#${number}`]) await hold[`${repo}#${number}`];
      return route.fulfill({ json: { number, title: `${repo} detail ${number}`, state: 'open', user: 'u', created_at: now, body: '', comments: [{ user: 'c', body: `comment on ${repo} ${number}`, created_at: now }] } });
    });
  }
  return { errors, log };
}
const held = () => { const h = {}; h.promise = new Promise(resolve => { h.release = resolve; }); return h; };
async function openRepository(page, name) {
  if (!(await ui.screen(page, 'repos').isVisible())) {
    if (await page.getByRole('button', { name: 'Back to repositories' }).isVisible()) {
      await page.getByRole('button', { name: 'Back to repositories' }).click();
      await ui.screen(page, 'repos').waitFor();
    } else await ui.enterRepositories(page);
  }
  await page.locator('.repo-card', { hasText: name }).click();
  await page.locator('#page-work.active').waitFor();
  await expect(page.locator('#workRepoName')).toHaveText(name);
}
const titles = page => page.locator('#issueList .li-title');

test('an issue\'s head is a button that opens its detail by keyboard, and Close gives focus back to it', async ({ page }) => {
  await twoRepositories(page);
  await page.goto('/#/sandbox/demo@main/issues');
  const head = page.locator('#issueList .list-item').first().locator('.li-head');
  await expect(head).toHaveAttribute('role', 'button');
  await expect(head).toHaveAttribute('aria-expanded', 'false');
  await expect(head).toHaveAttribute('aria-controls', 'issueDetail');
  await head.focus();
  await page.keyboard.press('Enter');
  await expect(head).toHaveAttribute('aria-expanded', 'true');
  await expect(page.locator('#issueDetail .detail-title')).toHaveText('demo detail 1');
  await page.locator('#issCloseDetail').click();
  await expect(page.locator('#issueDetail')).toBeHidden();
  await expect(head).toHaveAttribute('aria-expanded', 'false');
  await expect(head).toBeFocused();
  await page.keyboard.press(' ');
  await expect(page.locator('#issueDetail')).toBeVisible();
});

test('an issue\'s detail seen in one repository leaves the next repository opening, its issues listed and opening', async ({ page }) => {
  const { errors } = await twoRepositories(page);
  await page.goto('/');
  await openRepository(page, 'sandbox/demo');
  await ui.openTab(page, 'issues');
  await page.locator('#issueList .list-item').first().click();
  await expect(page.locator('#issueDetail .detail-title')).toHaveText('demo detail 1');
  await openRepository(page, 'sandbox/other');
  await ui.openTab(page, 'issues');
  await expect(titles(page)).toHaveText(['other open one', 'other open two']);
  await page.locator('#issueList .list-item').nth(1).click();
  await expect(page.locator('#issueDetail .detail-title')).toHaveText('other detail 2');
  expect(errors).toEqual([]);
});

test('a repository left while its issues were read does not lend them to the next one opened', async ({ page }) => {
  const list = held();
  const { log } = await twoRepositories(page, { hold: { 'demo:open': list.promise } });
  await page.goto('/');
  await openRepository(page, 'sandbox/demo');
  await ui.openTab(page, 'issues');
  await expect.poll(() => log.filter(line => line.startsWith('GET /api/repo/sandbox/demo/issues?')).length).toBe(1);
  await openRepository(page, 'sandbox/other');
  const answered = page.waitForResponse(response => /sandbox\/demo\/issues\?/.test(response.url()));
  list.release();
  await answered;
  await ui.openTab(page, 'issues');
  await expect(titles(page)).toHaveText(['other open one', 'other open two']);
});

test('the list of the state chosen last is the one shown, whichever answer arrives last', async ({ page }) => {
  const closed = held();
  await twoRepositories(page, { hold: { 'demo:closed': closed.promise } });
  await page.goto('/#/sandbox/demo@main/issues');
  await expect(titles(page)).toHaveText(['demo open one', 'demo open two']);
  await page.locator('#issueState .seg-btn[data-v="closed"]').click();
  await page.locator('#issueState .seg-btn[data-v="open"]').click();
  await expect(titles(page)).toHaveText(['demo open one', 'demo open two']);
  const answered = page.waitForResponse(response => /state=closed/.test(response.url()));
  closed.release();
  await answered;
  await page.waitForTimeout(300);
  await expect(titles(page)).toHaveText(['demo open one', 'demo open two']);
});

test('the detail of the issue opened last is the one shown, under its row', async ({ page }) => {
  const first = held();
  await twoRepositories(page, { hold: { 'demo#1': first.promise } });
  await page.goto('/#/sandbox/demo@main/issues');
  await page.locator('#issueList .list-item').first().click();
  await page.locator('#issueList .list-item').nth(1).click();
  await expect(page.locator('#issueDetail .detail-title')).toHaveText('demo detail 2');
  const answered = page.waitForResponse(response => /sandbox\/demo\/issues\/1$/.test(response.url()));
  first.release();
  await answered;
  await page.waitForTimeout(300);
  await expect(page.locator('#issueDetail .detail-title')).toHaveText('demo detail 2');
  expect(await page.evaluate(() => document.querySelector('#issueList .list-item:nth-child(2)').nextElementSibling.id)).toBe('issueDetail');
});

test('a comment answered after another issue is opened leaves that issue shown', async ({ page }) => {
  const write = held();
  await twoRepositories(page, { hold: { write: write.promise } });
  await page.goto('/#/sandbox/demo@main/issues');
  await page.locator('#issueList .list-item').first().click();
  await expect(page.locator('#issueDetail .detail-title')).toHaveText('demo detail 1');
  await page.locator('#issNewComment').fill('Mine, on 1');
  await page.locator('#issCommentBtn').click();
  await page.locator('#issueList .list-item').nth(1).locator('.li-head').click();
  await expect(page.locator('#issueDetail .detail-title')).toHaveText('demo detail 2');
  write.release();
  await expect(page.locator('.toast', { hasText: 'Comment posted' })).toBeVisible();
  await page.waitForTimeout(300);
  await expect(page.locator('#issueDetail .detail-title')).toHaveText('demo detail 2');
  expect(await page.evaluate(() => document.querySelector('#issueList .list-item:nth-child(2)').nextElementSibling.id)).toBe('issueDetail');
});

test('a comment sent on the issue open is read back into it', async ({ page }) => {
  const { log } = await twoRepositories(page);
  await page.goto('/#/sandbox/demo@main/issues');
  await page.locator('#issueList .list-item').nth(1).click();
  await expect(page.locator('#issueDetail .detail-title')).toHaveText('demo detail 2');
  await page.locator('#issNewComment').fill('Mine, on 2');
  await page.locator('#issCommentBtn').click();
  await expect(page.locator('.toast', { hasText: 'Comment posted' })).toBeVisible();
  await expect.poll(() => log.filter(line => line === 'GET /api/repo/sandbox/demo/issues/2').length).toBe(2);
  await expect(page.locator('#issueDetail .detail-title')).toHaveText('demo detail 2');
  expect(await page.evaluate(() => document.querySelector('#issueList .list-item:nth-child(2)').nextElementSibling.id)).toBe('issueDetail');
});

test('an issue opened far down the list is brought into view, its head whole', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.route('**/api/repo/sandbox/demo/issues?**', route => route.fulfill({ json: Array.from({ length: 60 }, (_, i) => issue(i + 1, `Issue ${i + 1}`)) }));
  await page.route('**/api/repo/sandbox/demo/issues/*', route => {
    const number = Number(new URL(route.request().url()).pathname.split('/').pop());
    return route.fulfill({ json: { number, title: `Issue ${number}`, state: 'open', user: 'u', created_at: now, body: '', comments: [] } });
  });
  await page.goto('/#/sandbox/demo@main/issues');
  await expect(page.locator('#issueList .list-item')).toHaveCount(60);
  /* A row at the very foot of the screen, with more below it: its detail opens out of view unless it is brought in. */
  await page.evaluate(() => document.querySelector('#issueList .list-item:nth-child(30)').scrollIntoView({ block: 'end' }));
  /* Pressed where it is: nothing but the page may move it. */
  await page.locator('#issueList .list-item').nth(29).locator('.li-head').dispatchEvent('click');
  await expect(page.locator('#issueDetail .detail-title')).toHaveText('Issue 30');
  await expect(page.locator('#issueDetail .detail-head')).toBeInViewport({ ratio: 1 });
});

test('an issue\'s row says its labels in their own colours, its author, its comments and when it last moved', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.route('**/api/repo/sandbox/demo/issues?**', route => route.fulfill({ json: [issue(5, 'Labelled', { comments: 4, user: 'maya', labels: [{ name: 'bug', color: 'd73a4a' }, { name: 'odd', color: 'nope' }] })] }));
  await page.goto('/#/sandbox/demo@main/issues');
  const row = page.locator('#issueList .list-item').first();
  await expect(row.locator('.li-title')).toHaveText('Labelled');
  await expect(row.locator('.label-pill')).toHaveText(['bug', 'odd']);
  await expect(row.locator('.label-pill').first()).toHaveCSS('color', 'rgb(215, 58, 74)');
  await expect(row.locator('.label-pill').nth(1)).toHaveCSS('color', 'rgb(138, 143, 168)');
  await expect(row.locator('.li-meta span').nth(1)).toHaveText('maya');
  await expect(row.locator('.li-meta')).toContainText('4');
  await expect(row.locator('.li-meta svg')).toHaveCount(1);
  await expect(row.locator('.li-meta span').last()).toHaveText(/\S/);
});

test('a list that cannot be read says why, and an empty one says there is nothing in its state', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.route('**/api/repo/sandbox/demo/issues?**', route => (new URL(route.request().url()).searchParams.get('state') === 'open'
    ? route.fulfill({ status: 503, json: { error: 'GitHub did not answer' } }) : route.fulfill({ json: [] })));
  await page.goto('/#/sandbox/demo@main/issues');
  await expect(page.locator('.toast', { hasText: 'GitHub did not answer' })).toBeVisible();
  await expect(page.locator('#issueList')).toBeEmpty();
  await page.locator('#issueState .seg-btn[data-v="closed"]').click();
  await expect(page.locator('#issueList')).toContainText('No closed issues.');
  await expect(page.locator('#issueList .empty-icon svg')).toHaveCount(1);
});
