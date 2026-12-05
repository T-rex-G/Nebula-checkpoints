'use strict';

/*
 * The repository list in the page (features/repositories/repository-list-
 * controller.ts): a further page that cannot be read leaves the list as it
 * was; the filter narrows every card drawn, the next page's too; a stray
 * percent sign does not stop the filter; a doubled press asks for one
 * page; and a new repository made as it was named, or, where the answer
 * names none, not said to have been made.
 */

const { test, expect } = require('@playwright/test');
const { mockPublicAlphaApi } = require('./public-alpha-fixtures');
const ui = require('./semantic');

test.use({ serviceWorkers: 'block' });

const repo = i => ({ full_name: `sandbox/repo-${i}`, name: `repo-${i}`, owner: 'sandbox', private: false, description: '', language: 'JavaScript', stars: 0, forks: 0, pushed_at: new Date().toISOString() });

/* Thirty repositories a page, for as many pages as asked; `refuse` names a page that cannot be read. */
async function manyRepositories(page, { refuse = 0, delay = 0 } = {}) {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  const asked = [];
  await page.route('**/api/repos?*', async route => {
    const number = Number(new URL(route.request().url()).searchParams.get('page'));
    asked.push(number);
    if (delay) await new Promise(resolve => setTimeout(resolve, delay));
    if (number === refuse) return route.fulfill({ status: 503, json: { error: 'The repository list could not be read.', code: 'OPERATION_FAILED' } });
    return route.fulfill({ json: Array.from({ length: 30 }, (_, k) => repo((number - 1) * 30 + k + 1)) });
  });
  await page.goto('/');
  const repos = await ui.enterRepositories(page);
  await expect(repos.locator('.repo-card')).toHaveCount(30);
  return asked;
}

const shown = page => page.locator('#repoGrid .repo-card:visible');

/* Another order chosen reads the list again from its first page, in that order, and the list it reads is the one shown. */
test('another order chosen reads the repositories again from their first page, in that order', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  const asked = [];
  await page.route('**/api/repos?*', route => {
    const query = new URL(route.request().url()).searchParams;
    asked.push([query.get('page'), query.get('sort')]);
    const first = query.get('sort') === 'full_name' ? 'aardvark' : 'zebra';
    return route.fulfill({ json: [first, 'middle'].map(name => ({ ...repo(1), name, full_name: `sandbox/${name}` })) });
  });
  await page.goto('/');
  const repos = await ui.enterRepositories(page);
  await expect(repos.locator('.repo-card').first()).toContainText('zebra');
  await page.locator('#repoSort').selectOption('full_name');
  await expect.poll(() => asked.at(-1)).toEqual(['1', 'full_name']);
  await expect(repos.locator('.repo-card').first()).toContainText('aardvark');
  await expect(repos.locator('.repo-card', { hasText: 'zebra' })).toHaveCount(0);
});

test('a further page that cannot be read leaves the list as it was, and can be asked for again', async ({ page }) => {
  await manyRepositories(page, { refuse: 2 });
  await page.locator('#moreReposBtn').click();
  await expect(page.locator('.toast').filter({ hasText: 'The repository list could not be read.' })).toBeVisible();
  /* It used to empty the whole list, and the pulse with it. */
  await expect(page.locator('#repoGrid .repo-card')).toHaveCount(30);
  await expect(page.locator('#moreReposBtn')).toBeVisible();
});

test('the filter narrows the next page too', async ({ page }) => {
  await manyRepositories(page);
  await page.locator('#repoFilter').fill('repo-1');
  await expect(shown(page)).toHaveCount(11);
  await page.locator('#moreReposBtn').click();
  await expect(page.locator('#repoGrid .repo-card')).toHaveCount(60);
  /* repo-31 to repo-60: none of them is repo-1-anything. */
  await expect(shown(page)).toHaveCount(11);
});

test('a percent sign in the filter narrows like any other character', async ({ page }) => {
  await manyRepositories(page);
  await page.locator('#repoFilter').fill('sandbox/repo-1');
  await expect(shown(page)).toHaveCount(11);
  /* Read as an address it is a malformed escape, which used to stop the filter where it stood. */
  await page.locator('#repoFilter').fill('sandbox/repo-1%');
  await expect(shown(page)).toHaveCount(0);
});

test('a doubled press on More asks for one page', async ({ page }) => {
  const asked = await manyRepositories(page, { delay: 500 });
  await page.locator('#moreReposBtn').dblclick();
  await expect(page.locator('#repoGrid .repo-card')).toHaveCount(60);
  await page.waitForTimeout(800);
  expect(asked).toEqual([1, 2]);
  await expect(page.locator('#repoGrid .repo-card')).toHaveCount(60);
});

/*
 * A new repository is made as it was named, said to be made, and opened.
 * An answer that names no repository says nothing was made, and the page
 * does not say otherwise: it once said "Created and verified undefined",
 * and then failed on the name it did not have.
 */
async function createRepository(page, answer, name = 'demo') {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current', login: 'sandbox' });
  const sent = [];
  await page.route(url => new URL(url).pathname === '/api/repos', route => {
    if (route.request().method() !== 'POST') return route.fallback();
    sent.push(route.request().postDataJSON());
    return answer ? route.fulfill({ status: 201, json: answer }) : route.fallback();
  });
  await page.goto('/');
  const repos = await ui.enterRepositories(page);
  await ui.button(repos, 'Create repository').click();
  const dialog = ui.dialog(page, 'New repository');
  await dialog.getByLabel('Name').fill(name);
  await dialog.getByLabel('Description').fill('A new galaxy');
  await dialog.getByLabel('Private').uncheck();
  await ui.button(dialog, 'Create').click();
  return sent;
}

test('a new repository is made as it was named, said to be, and opened', async ({ page }) => {
  const sent = await createRepository(page);
  await expect(page.locator('.toast.ok').filter({ hasText: 'Created and verified sandbox/demo' })).toBeVisible();
  expect(sent).toEqual([{ name: 'demo', description: 'A new galaxy', isPrivate: false }]);
  await expect(page.locator('#page-work')).toHaveClass(/active/);
  await expect.poll(() => page.evaluate(() => location.hash)).toContain('sandbox/demo');
});

test('a repository named only by spaces is not asked for', async ({ page }) => {
  const sent = await createRepository(page, null, '   ');
  await expect(ui.dialog(page, 'New repository')).toBeHidden();
  await page.waitForTimeout(500);
  expect(sent).toEqual([]);
  await expect(page.locator('.toast').filter({ hasText: 'Created and verified' })).toHaveCount(0);
  await expect(page.locator('#page-repos')).toHaveClass(/active/);
});

test('an answer that names no repository is not said to have made one', async ({ page }) => {
  const sent = await createRepository(page, { verified: true });
  const failed = page.getByRole('dialog', { name: 'The action was not completed' });
  await expect(failed).toContainText('The new repository was not named in the answer.');
  expect(sent).toHaveLength(1);
  await expect(page.locator('.toast').filter({ hasText: 'Created and verified' })).toHaveCount(0);
  await expect(page.locator('#page-repos')).toHaveClass(/active/);
});
