'use strict';

const { test, expect } = require('@playwright/test');
const { mockPublicAlphaApi, HEAD_SHA } = require('./public-alpha-fixtures');
const ui = require('./semantic');

test.use({ serviceWorkers: 'block' });

/*
 * The releases and the comparison where a reader meets them: each release
 * said as what it is, a release published from the branch open and the list
 * read again, a list that cannot be read said; two branches compared, and a
 * pull request opened from their difference with those two branches chosen,
 * offered only where one can be opened and the head is ahead; and either
 * belonging to the repository, and the request, it was read for.
 */

const now = new Date().toISOString();
const release = (tag, extra = {}) => ({ tag, name: `Release ${tag}`, created_at: now, draft: false, prerelease: false, assets: [], body: '', ...extra });

/* Two repositories, each answering its own releases and comparisons; any answer can be held by `hold`, keyed by what it answers. */
async function twoRepositories(page, { hold = {}, scenario = {}, releases = null, compare = null } = {}) {
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current', ...scenario });
  await page.route(url => url.pathname === '/api/repos', route => (route.request().method() === 'GET' ? route.fulfill({ json: [
    { full_name: 'sandbox/demo', name: 'demo', owner: 'sandbox', private: true, description: 'one', language: 'JavaScript', stars: 0, forks: 0, pushed_at: now },
    { full_name: 'sandbox/other', name: 'other', owner: 'sandbox', private: true, description: 'two', language: 'JavaScript', stars: 0, forks: 0, pushed_at: now }
  ] }) : route.fallback()));
  await page.route('**/api/repo/sandbox/demo', route => (route.request().method() === 'GET' ? route.fulfill({ json: { full_name: 'sandbox/demo', private: true, default_branch: 'main', homepage: null,
    branches: [{ name: 'main', protected: false, sha: HEAD_SHA }, { name: 'topic', protected: false, sha: 'a'.repeat(40) }] } }) : route.fallback()));
  await page.route('**/api/repo/sandbox/other', route => route.fulfill({ json: { full_name: 'sandbox/other', private: true, default_branch: 'main', homepage: null, branches: [{ name: 'main', protected: false, sha: 'd'.repeat(40) }] } }));
  const log = [];
  for (const repo of ['demo', 'other']) {
    await page.route(new RegExp(`/api/repo/sandbox/${repo}/(releases|compare|tree)(\\?.*)?$`), async route => {
      const request = route.request();
      const url = new URL(request.url());
      log.push(`${request.method()} ${url.pathname}${url.search}`);
      if (url.pathname.endsWith('/tree')) return route.fulfill({ json: [] });
      if (url.pathname.endsWith('/releases')) {
        if (request.method() !== 'GET') {
          log.push(request.postDataJSON());
          return route.fulfill({ json: { ok: true } });
        }
        if (hold[`${repo}:releases`]) await hold[`${repo}:releases`];
        if (releases) return releases(route, repo);
        return route.fulfill({ json: [release(`${repo}-v1`), release(`${repo}-v2`, { draft: true })] });
      }
      const head = url.searchParams.get('head');
      if (hold[`${repo}:compare:${head}`]) await hold[`${repo}:compare:${head}`];
      if (compare) return compare(route, repo, head);
      return route.fulfill({ json: { ahead_by: 2, behind_by: 0, files: [{ filename: `${repo}-${head}.js`, status: 'modified', additions: 1, deletions: 0, patch: '@@ -1 +1 @@\n-a\n+b' }] } });
    });
  }
  return { errors, log };
}
const held = () => { const h = {}; h.promise = new Promise(resolve => { h.release = resolve; }); return h; };
/* The answer to a request held, once the page has it: released, and its response read. */
const answered = (page, path) => page.waitForEvent('requestfinished', request => new URL(request.url()).pathname === path);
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
async function compareBranches(page, base, head) {
  await page.locator('#cmpBase').selectOption(base);
  await page.locator('#cmpHead').selectOption(head);
  await page.locator('#cmpGo').click();
}

test('each release is said as what it is, its notes and title as text, and a draft or pre-release in the quieter tone', async ({ page }) => {
  const { errors } = await twoRepositories(page, { releases: route => route.fulfill({ json: [
    release('v3', { name: 'Third <b>bold</b>', assets: [{ name: 'a' }, { name: 'b' }], body: '**Notes** <img src=x onerror="window.__xss=1">' }),
    release('v2', { name: '', draft: true }),
    release('v1', { prerelease: true, assets: [{ name: 'a' }] })
  ] }) });
  await page.goto('/#/sandbox/demo@main/releases');
  const cards = page.locator('#releaseList .list-item');
  await expect(cards).toHaveCount(3);
  await expect(page.locator('#releaseList .state-pill')).toHaveText(['release', 'draft', 'pre']);
  await expect(page.locator('#releaseList .state-pill').first()).toHaveClass(/state-open/);
  await expect(page.locator('#releaseList .state-pill').nth(1)).toHaveClass(/state-draft/);
  await expect(page.locator('#releaseList .state-pill').nth(2)).toHaveClass(/state-draft/);
  await expect(page.locator('#releaseList .li-title')).toHaveText(['Third <b>bold</b>', 'v2', 'Release v1']);
  await expect(cards.first().locator('.li-meta')).toContainText('2 assets');
  await expect(cards.first().locator('.li-meta span').first()).toHaveText(/\S/);
  await expect(cards.nth(2).locator('.li-meta')).toContainText('1 asset');
  await expect(cards.first().locator('.rel-body strong')).toHaveText('Notes');
  /* Notes are Markdown the page makes safe: an image stays, what it would run does not. */
  await expect(cards.first().locator('.rel-body img')).not.toHaveAttribute('onerror', /./);
  expect(await page.evaluate(() => window.__xss)).toBeUndefined();
  await expect(cards.nth(1).locator('.rel-body')).toHaveCount(0);
  expect(errors).toEqual([]);
});

test('a repository left while its releases were read does not lend them to the next', async ({ page }) => {
  const list = held();
  const { log, errors } = await twoRepositories(page, { hold: { 'demo:releases': list.promise } });
  await page.goto('/');
  await openRepository(page, 'sandbox/demo');
  await ui.openTab(page, 'releases');
  await expect.poll(() => log.filter(l => l === 'GET /api/repo/sandbox/demo/releases').length).toBe(1);
  await openRepository(page, 'sandbox/other');
  const late = answered(page, '/api/repo/sandbox/demo/releases');
  list.release();
  await late;
  /* Emptied with the workbench: not even a list still loading is left from the repository before. */
  await expect(page.locator('#releaseList > *')).toHaveCount(0);
  await ui.openTab(page, 'releases');
  await expect(page.locator('#releaseList .li-title')).toHaveText(['Release other-v1', 'Release other-v2']);
  expect(errors).toEqual([]);
});

test('a release is published from what the reader wrote, from the branch open, and the list read again', async ({ page }) => {
  const { log } = await twoRepositories(page);
  await page.goto('/#/sandbox/demo@topic/releases');
  await expect(page.locator('#releaseList .list-item')).toHaveCount(2);
  await page.locator('#newReleaseBtn').click();
  const dialog = ui.dialog(page, 'New release');
  await expect(dialog.locator('.hint b')).toHaveText('topic');
  await dialog.locator('#relTag').fill('  v9.0.0  ');
  await dialog.locator('#relName').fill('Nine');
  await dialog.locator('#relBody').fill('What changed');
  await dialog.locator('#relPre').check();
  await dialog.getByRole('button', { name: 'Publish \u2726' }).click();
  await expect(page.locator('.toast', { hasText: 'Release v9.0.0 published' })).toBeVisible();
  expect(log).toContainEqual({ tag: 'v9.0.0', name: 'Nine', body: 'What changed', target: 'topic', prerelease: true });
  await expect.poll(() => log.filter(l => l === 'GET /api/repo/sandbox/demo/releases').length).toBe(2);
  await page.locator('#newReleaseBtn').click();
  await ui.dialog(page, 'New release').getByRole('button', { name: 'Publish \u2726' }).click();
  await expect(page.locator('.toast', { hasText: 'Tag required' })).toBeVisible();
  expect(log.filter(l => l === 'POST /api/repo/sandbox/demo/releases')).toHaveLength(1);
});

test('a release list that cannot be read says why, and an empty one says how to begin', async ({ page }) => {
  await twoRepositories(page, { releases: (route, repo) => (repo === 'demo'
    ? route.fulfill({ status: 503, json: { error: 'GitHub did not answer' } }) : route.fulfill({ json: [] })) });
  await page.goto('/');
  await openRepository(page, 'sandbox/demo');
  await ui.openTab(page, 'releases');
  await expect(page.locator('.toast', { hasText: 'GitHub did not answer' })).toBeVisible();
  await expect(page.locator('#releaseList')).toBeEmpty();
  await openRepository(page, 'sandbox/other');
  await ui.openTab(page, 'releases');
  await expect(page.locator('#releaseList')).toContainText('No releases yet.');
  await expect(page.locator('#releaseList .empty-icon svg')).toHaveCount(1);
});

test('a pull request opened from a comparison has the branches compared chosen, whatever is chosen since', async ({ page }) => {
  const { errors } = await twoRepositories(page);
  await page.goto('/#/sandbox/demo@main/compare');
  await compareBranches(page, 'main', 'topic');
  await expect(page.locator('#cmpResult .cmp-stats')).toContainText('topic vs main');
  await expect(page.locator('#cmpFiles .diff-file')).toHaveCount(1);
  await page.locator('#cmpBase').selectOption('topic');
  await page.locator('#cmpHead').selectOption('main');
  await page.locator('#cmpPrBtn').click();
  await expect(page.locator('#tab-pulls')).toBeVisible();
  const dialog = ui.dialog(page, 'New pull request');
  await expect(dialog.locator('#prHead')).toHaveValue('topic');
  await expect(dialog.locator('#prBase')).toHaveValue('main');
  expect(errors).toEqual([]);
});

test('a pull request is not offered from a comparison where pull requests cannot be opened', async ({ page }) => {
  await twoRepositories(page, { scenario: { demote: ['pulls.write'] } });
  await page.goto('/#/sandbox/demo@main/compare');
  await compareBranches(page, 'main', 'topic');
  await expect(page.locator('#cmpFiles .diff-file')).toHaveCount(1);
  await expect(page.locator('#cmpPrBtn')).toBeHidden();
});

test('a comparison with nothing ahead offers nothing to open, and one that fails says why', async ({ page }) => {
  await twoRepositories(page, { compare: (route, repo, head) => (head === 'main'
    ? route.fulfill({ json: { ahead_by: 0, behind_by: 0, files: [] } })
    : route.fulfill({ status: 404, json: { error: 'No <common> ancestor' } })) });
  await page.goto('/#/sandbox/demo@main/compare');
  await compareBranches(page, 'main', 'main');
  await expect(page.locator('#cmpFiles')).toHaveText('Branches are identical.');
  await expect(page.locator('#cmpPrBtn')).toHaveCount(0);
  await compareBranches(page, 'main', 'topic');
  await expect(page.locator('#cmpResult')).toHaveText('\u26a0 No <common> ancestor');
});

test('a comparison answered after another repository opens is not shown there', async ({ page }) => {
  const cmp = held();
  const { errors } = await twoRepositories(page, { hold: { 'demo:compare:topic': cmp.promise } });
  await page.goto('/#/sandbox/demo@main/compare');
  await compareBranches(page, 'main', 'topic');
  await openRepository(page, 'sandbox/other');
  const late = answered(page, '/api/repo/sandbox/demo/compare');
  cmp.release();
  await late;
  await ui.openTab(page, 'compare');
  await expect(page.locator('#cmpResult > *')).toHaveCount(0);
  await compareBranches(page, 'main', 'main');
  await expect(page.locator('#cmpFiles .diff-file-head span').first()).toHaveText('other-main.js');
  expect(errors).toEqual([]);
});

test('the comparison asked for last is the one shown', async ({ page }) => {
  const first = held();
  await twoRepositories(page, { hold: { 'demo:compare:topic': first.promise } });
  await page.goto('/#/sandbox/demo@main/compare');
  await compareBranches(page, 'main', 'topic');
  await compareBranches(page, 'main', 'main');
  await expect(page.locator('#cmpResult')).toContainText('demo-main.js');
  const late = answered(page, '/api/repo/sandbox/demo/compare');
  first.release();
  await late;
  await expect(page.locator('#cmpResult')).toContainText('demo-main.js');
  await expect(page.locator('#cmpResult')).not.toContainText('demo-topic.js');
});
