'use strict';

const { test, expect } = require('@playwright/test');
const { mockPublicAlphaApi } = require('./public-alpha-fixtures');
const { mockMediumRepo } = require('./medium-repo-fixtures');
const ui = require('./semantic');

test.use({ serviceWorkers: 'block' });

/*
 * The commit list where a reader meets it: each commit's head a button that
 * opens its diff, by keyboard as by pointer, saying whether it is open; a
 * page that fails asked for again by the next More, not skipped; and a list
 * that belongs to the branch and repository it was asked for -- an answer
 * that arrives after the reader moved to another is drawn nowhere.
 */

const head = (page, index) => page.locator('#commitList .commit-item').nth(index).locator('.commit-head');
const messages = page => page.locator('#commitList .commit-msg').allTextContents();

async function openCommits(page) {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await mockMediumRepo(page);
}

test('a commit\'s head is a button that opens and closes its diff by keyboard, saying so', async ({ page }) => {
  await openCommits(page);
  await page.goto('/#/sandbox/demo@main/commits');
  await expect(page.locator('#commitList .commit-item')).toHaveCount(25);
  const first = head(page, 0);
  /* Each row says when its commit was made. */
  await expect(page.locator('#commitList .commit-item').first().locator('.commit-meta span').nth(2)).toHaveText(/\S/);
  await expect(first).toHaveAttribute('role', 'button');
  await expect(first).toHaveAttribute('aria-expanded', 'false');
  const diff = page.locator(`#${await first.getAttribute('aria-controls')}`);
  await expect(diff).toHaveClass(/commit-diff/);
  await first.focus();
  await expect(first).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(first).toHaveAttribute('aria-expanded', 'true');
  await expect(diff.locator('.diff-file')).toHaveCount(6);
  await expect(diff.getByRole('button', { name: 'Revert this commit' })).toBeVisible();
  /* Tab leaves the head for the diff's own actions, which are not part of it. */
  await page.keyboard.press('Tab');
  await expect(diff.getByRole('button', { name: 'Revert this commit' })).toBeFocused();
  await first.focus();
  await page.keyboard.press('Space');
  await expect(first).toHaveAttribute('aria-expanded', 'false');
  await expect(page.locator('#commitList .commit-item').first()).not.toHaveClass(/open/);
  /* The next commit's head is the next stop. */
  await page.keyboard.press('Tab');
  await expect(head(page, 1)).toBeFocused();
});

test('a page of commits that fails is asked for again by the next More, not skipped', async ({ page }) => {
  await openCommits(page);
  const pages = [];
  let refused = false;
  await page.route('**/api/repo/sandbox/demo/commits?**', route => {
    const number = new URL(route.request().url()).searchParams.get('page');
    pages.push(number);
    if (number === '2' && !refused) {
      refused = true;
      return route.fulfill({ status: 503, json: { error: 'GitHub did not answer' } });
    }
    return route.fallback();
  });
  await page.goto('/#/sandbox/demo@main/commits');
  await expect(page.locator('#commitList .commit-item')).toHaveCount(25);
  await page.locator('#moreCommitsBtn').click();
  await expect(page.locator('.toast').filter({ hasText: 'GitHub did not answer' })).toHaveCount(1);
  await expect(page.locator('#commitList .commit-item')).toHaveCount(25);
  await page.locator('#moreCommitsBtn').click();
  await expect(page.locator('#commitList .commit-item')).toHaveCount(50);
  await expect(page.locator('#commitList .commit-msg').nth(25)).toHaveText('Change 26: the audit engine');
  expect(pages).toEqual(['1', '2', '2']);
});

test('the commits of a branch left while they were read are not drawn in the list of the branch now open', async ({ page }) => {
  await openCommits(page);
  await page.route('**/api/repo/sandbox/demo', route => (route.request().method() === 'GET'
    ? route.fulfill({ json: { full_name: 'sandbox/demo', private: true, default_branch: 'main', homepage: null, branches: [{ name: 'main', protected: false, sha: 'a'.repeat(40) }, { name: 'dev', protected: false, sha: 'c'.repeat(40) }] } })
    : route.fallback()));
  let release;
  const held = new Promise(resolve => { release = resolve; });
  let mainAsked = 0;
  const now = new Date().toISOString();
  await page.route('**/api/repo/sandbox/demo/commits?**', async route => {
    if (new URL(route.request().url()).searchParams.get('ref') === 'main') {
      mainAsked += 1;
      if (mainAsked === 1) await held;
      return route.fulfill({ json: [{ sha: '1'.repeat(40), message: 'On main', author: 'm', date: now }] });
    }
    return route.fulfill({ json: [{ sha: '2'.repeat(40), message: 'On dev', author: 'd', date: now }] });
  });
  await page.goto('/#/sandbox/demo@main/commits');
  await expect.poll(() => mainAsked).toBe(1);
  await page.locator('#branchSelect').selectOption('dev');
  await expect(page.locator('#commitList .commit-msg')).toHaveText(['On dev']);
  const answered = page.waitForResponse(response => /\/commits\?ref=main/.test(response.url()));
  release();
  await answered;
  await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  expect(await messages(page)).toEqual(['On dev']);
});

test('a repository left while its commits were read does not lend them to the next one opened', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  const now = new Date().toISOString();
  await page.route(url => url.pathname === '/api/repos', route => (route.request().method() === 'GET' ? route.fulfill({ json: [
    { full_name: 'sandbox/demo', name: 'demo', owner: 'sandbox', private: true, description: 'one', language: 'JavaScript', stars: 0, forks: 0, pushed_at: now },
    { full_name: 'sandbox/other', name: 'other', owner: 'sandbox', private: true, description: 'two', language: 'JavaScript', stars: 0, forks: 0, pushed_at: now }
  ] }) : route.fallback()));
  await page.route('**/api/repo/sandbox/other', route => route.fulfill({ json: { full_name: 'sandbox/other', private: true, default_branch: 'main', homepage: null, branches: [{ name: 'main', protected: false, sha: 'd'.repeat(40) }] } }));
  await page.route('**/api/repo/sandbox/other/**', route => {
    const { pathname } = new URL(route.request().url());
    if (pathname.endsWith('/commits')) return route.fulfill({ json: [{ sha: '2'.repeat(40), message: 'In other', author: 'o', date: now }] });
    if (pathname.endsWith('/tree')) return route.fulfill({ json: [] });
    return route.fulfill({ json: {} });
  });
  let release;
  const held = new Promise(resolve => { release = resolve; });
  let demoAsked = 0;
  await page.route('**/api/repo/sandbox/demo/commits?**', async route => {
    demoAsked += 1;
    await held;
    return route.fulfill({ json: [{ sha: '1'.repeat(40), message: 'In demo', author: 'd', date: now }] });
  });
  await page.goto('/');
  await ui.enterRepositories(page);
  await page.locator('.repo-card', { hasText: 'sandbox/demo' }).click();
  await page.locator('#page-work.active').waitFor();
  await ui.openTab(page, 'commits');
  await expect.poll(() => demoAsked).toBe(1);
  await page.getByRole('button', { name: 'Back to repositories' }).click();
  await ui.screen(page, 'repos').waitFor();
  await page.locator('.repo-card', { hasText: 'sandbox/other' }).click();
  await page.locator('#page-work.active').waitFor();
  await expect(page.locator('#workRepoName')).toHaveText('sandbox/other');
  const answered = page.waitForResponse(response => /sandbox\/demo\/commits/.test(response.url()));
  release();
  await answered;
  await ui.openTab(page, 'commits');
  await expect(page.locator('#commitList .commit-msg')).toHaveText(['In other']);
});

/*
 * The diff view is the pull request's and the comparison's too: their
 * changed files drawn as a commit's are, a removed line and the line that
 * replaced it marked where they differ, and a name carrying markup shown
 * as text.
 */
test('a pull request\'s and a comparison\'s changed files are drawn as a commit\'s diff is', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.route('**/api/repo/sandbox/demo', route => (route.request().method() === 'GET'
    ? route.fulfill({ json: { full_name: 'sandbox/demo', private: true, default_branch: 'main', homepage: null, branches: [{ name: 'main', protected: false, sha: 'a'.repeat(40) }, { name: 'dev', protected: false, sha: 'c'.repeat(40) }] } })
    : route.fallback()));
  await page.route('**/api/repo/sandbox/demo/compare?**', route => route.fulfill({ json: {
    ahead_by: 1, behind_by: 0,
    files: [{ filename: 'docs/<b>notes</b>.md', status: 'modified', additions: 1, deletions: 1, patch: '@@ -1 +1 @@\n-the old word\n+the new word' }]
  } }));
  await page.goto('/#/sandbox/demo@main/pulls');
  await page.locator('#prList .list-item').first().click();
  const pull = page.locator('#prFiles .diff-file');
  await expect(pull).toHaveCount(1);
  await expect(pull.locator('.diff-file-head span').first()).toHaveText('README.md');
  await expect(pull.locator('.diff-patch .del')).toHaveText('-old');
  await expect(pull.locator('.diff-patch .add')).toHaveText('+new');
  await expect(pull.locator('.diff-patch .del mark')).toHaveText('old');

  await ui.openTab(page, 'compare');
  await page.locator('#cmpBase').selectOption('main');
  await page.locator('#cmpHead').selectOption('dev');
  await page.locator('#cmpGo').click();
  const compared = page.locator('#cmpFiles .diff-file');
  await expect(compared).toHaveCount(1);
  await expect(compared.locator('.diff-file-head span').first()).toHaveText('docs/<b>notes</b>.md');
  await expect(compared.locator('.diff-patch .del mark')).toHaveText('old');
  await expect(compared.locator('.diff-patch .add mark')).toHaveText('new');
  await expect(compared.locator('.diff-patch .add')).toHaveText('+the new word');
});

/*
 * The time machine on a commit: its actions name the commit and its first
 * line, a revert is sent for it and the list read again once it lands; on a
 * guarded branch the hard reset is refused; where the time machine is not
 * offered, a diff has none of its actions; and text selected in a row is
 * read, not a press that opens it.
 */
test('a commit\'s time machine acts on that commit and reads the list again once it lands', async ({ page }) => {
  await openCommits(page);
  const reverts = [];
  const details = [];
  let lists = 0;
  page.on('request', request => {
    if (/\/api\/repo\/sandbox\/demo\/commits\?/.test(request.url())) lists += 1;
    const detail = /\/api\/repo\/sandbox\/demo\/commit\/([0-9a-f]+)$/.exec(new URL(request.url()).pathname);
    if (detail) details.push(detail[1]);
  });
  await page.route('**/api/repo/sandbox/demo/revert', route => {
    reverts.push(route.request().postDataJSON());
    return route.fulfill({ json: { commit: 'e'.repeat(40), changed: 2 } });
  });
  const listed = page.waitForResponse(response => /\/api\/repo\/sandbox\/demo\/commits\?/.test(response.url()));
  await page.goto('/#/sandbox/demo@main/commits');
  const second = (await (await listed).json())[1].sha;
  await expect(page.locator('#commitList .commit-item')).toHaveCount(25);
  const row = page.locator('#commitList .commit-item').nth(1);
  const sha = (await row.locator('.commit-sha').textContent()).trim();
  /* Text selected in a row is being read: the press that ends the selection does not open it. */
  await row.locator('.commit-msg').evaluate(element => window.getSelection().selectAllChildren(element));
  await row.locator('.commit-msg').click();
  await expect(row.locator('.commit-head')).toHaveAttribute('aria-expanded', 'false');
  await page.evaluate(() => window.getSelection().removeAllRanges());
  await row.locator('.commit-msg').click();
  await expect(row.locator('.commit-head')).toHaveAttribute('aria-expanded', 'true');
  /* The diff read is the commit's own. */
  await expect.poll(() => details).toEqual([second]);
  expect(second.slice(0, 7)).toBe(sha);
  const before = lists;
  await row.getByRole('button', { name: 'Revert this commit' }).click();
  const dialog = ui.dialog(page, 'Revert commit');
  await expect(dialog).toContainText(sha);
  await expect(dialog).toContainText('A change');
  await dialog.getByRole('button', { name: /Revert/ }).click();
  await expect.poll(() => reverts.length).toBe(1);
  expect(reverts[0].sha.slice(0, 7)).toBe(sha);
  expect(reverts[0].branch).toBe('main');
  await expect.poll(() => lists).toBeGreaterThan(before);
  await expect(page.locator('#commitList .commit-item')).toHaveCount(25);
});

test('a hard reset is refused on a guarded branch, and a diff has no time machine where it is not offered', async ({ page }) => {
  await openCommits(page);
  await page.route('**/api/repo/sandbox/demo', route => (route.request().method() === 'GET'
    ? route.fulfill({ json: { full_name: 'sandbox/demo', private: true, default_branch: 'main', homepage: null, branches: [{ name: 'main', protected: true, sha: 'a'.repeat(40) }] } })
    : route.fallback()));
  await page.goto('/#/sandbox/demo@main/commits');
  const first = page.locator('#commitList .commit-item').first();
  await first.locator('.commit-msg').click();
  const reset = first.getByRole('button', { name: 'Hard reset\u2026' });
  await expect(reset).toBeDisabled();
  await expect(reset).toHaveAttribute('title', 'Branch is protected \u2014 hard reset blocked');
});

test('where the time machine is not offered, a commit\'s diff has none of its actions', async ({ page }) => {
  await openCommits(page);
  await page.route('**/api/me', route => route.fulfill({ json: {
    login: 'alpha-tester', name: 'Alpha Tester', avatar: '', provider: 'github', authMethod: 'token', offlineCacheScope: 'alpha-scope-0123456789abcdef',
    caps: { prs: true, issues: true, releases: true, actions: true, lfs: true, tm: false, batch: true, search: true, notif: true, compare: true }
  } }));
  await page.goto('/#/sandbox/demo@main/commits');
  const first = page.locator('#commitList .commit-item').first();
  await first.locator('.commit-msg').click();
  await expect(first.locator('.diff-file')).toHaveCount(6);
  await expect(first.locator('[data-tm]')).toHaveCount(0);
});

test('a branch changed while the commits are not open is the branch they are read for when they are', async ({ page }) => {
  await openCommits(page);
  await page.route('**/api/repo/sandbox/demo', route => (route.request().method() === 'GET'
    ? route.fulfill({ json: { full_name: 'sandbox/demo', private: true, default_branch: 'main', homepage: null, branches: [{ name: 'main', protected: false, sha: 'a'.repeat(40) }, { name: 'dev', protected: false, sha: 'c'.repeat(40) }] } })
    : route.fallback()));
  const now = new Date().toISOString();
  await page.route('**/api/repo/sandbox/demo/commits?**', route => route.fulfill({ json: [{ sha: '3'.repeat(40), message: `On ${new URL(route.request().url()).searchParams.get('ref')}`, author: 'a', date: now }] }));
  await page.goto('/#/sandbox/demo@main/commits');
  await expect(page.locator('#commitList .commit-msg')).toHaveText(['On main']);
  await ui.openTab(page, 'upload');
  await page.locator('#branchSelect').selectOption('dev');
  await ui.openTab(page, 'commits');
  await expect(page.locator('#commitList .commit-msg')).toHaveText(['On dev']);
});
