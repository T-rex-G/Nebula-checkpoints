'use strict';

const { test, expect } = require('@playwright/test');
const { mockPublicAlphaApi } = require('./public-alpha-fixtures');
const ui = require('./semantic');

test.use({ serviceWorkers: 'block' });

/*
 * The branch manager where a reader meets it: each branch named with what it
 * is, and each deletable one's button named for it; a branch deleted by a
 * second press, not the first; a deleted branch offered nowhere afterwards,
 * not even to a new pull request, and one made elsewhere, found by the
 * manager's read, offered; and a manager left open after the address moved
 * to another repository deleting nothing there.
 */

/* sandbox/demo and sandbox/other, each with main (protected), dev and feature/x; every DELETE recorded. */
async function repositories(page) {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  const deletes = [];
  for (const repo of ['demo', 'other']) {
    await page.route(`**/api/repo/sandbox/${repo}`, route => route.fulfill({ json: {
      full_name: `sandbox/${repo}`, private: true, default_branch: 'main',
      branches: [{ name: 'main', protected: true, sha: 'a'.repeat(40) }, { name: 'dev', protected: false, sha: 'b'.repeat(40) }, { name: 'feature/x', protected: false, sha: 'c'.repeat(40) }]
    } }));
  }
  await page.route(/\/api\/repo\/sandbox\/(demo|other)\/branches\/.+/, route => {
    if (route.request().method() !== 'DELETE') return route.fallback();
    deletes.push(new URL(route.request().url()).pathname);
    return route.fulfill({ status: 204, body: '' });
  });
  await page.route('**/api/repo/sandbox/other/**', route => {
    const { pathname } = new URL(route.request().url());
    if (pathname.endsWith('/tree') || pathname.endsWith('/commits')) return route.fulfill({ json: [] });
    return route.fallback();
  });
  await page.goto('/#/sandbox/demo@main/editor');
  await expect(page.locator('#workRepoName')).toHaveText('sandbox/demo');
  return deletes;
}

/* The manager, opened from the command palette. */
async function manager(page) {
  await (await ui.action(page, 'Command palette')).click();
  await page.locator('#paletteInput').fill('Manage branches');
  await page.locator('#paletteList .pal-item', { hasText: 'Manage branches' }).first().click();
  const dialog = ui.dialog(page, 'Branches');
  await expect(dialog.locator('.br-row')).toHaveCount(3);
  return dialog;
}

test('each branch is named with what it is, and each deletable one\'s button is named for it', async ({ page }) => {
  await repositories(page);
  const dialog = await manager(page);
  await expect(dialog.locator('.br-row', { hasText: 'main' })).toContainText('default');
  await expect(dialog.locator('.br-row', { hasText: 'main' })).toContainText('current');
  await expect(dialog.locator('.br-row', { hasText: 'main' })).toContainText('protected');
  await expect(dialog.locator('.br-row', { hasText: 'main' }).getByRole('button')).toHaveCount(0);
  for (const name of ['dev', 'feature/x']) await expect(dialog.getByRole('button', { name: `Delete branch ${name}`, exact: true })).toBeVisible();
});

test('a branch is deleted by a second press, and is offered nowhere afterwards', async ({ page }) => {
  const deletes = await repositories(page);
  await page.route('**/api/repo/sandbox/demo/pulls**', route => route.fulfill({ json: [] }));
  const dialog = await manager(page);
  await dialog.getByRole('button', { name: 'Delete branch dev', exact: true }).click();
  const again = dialog.getByRole('button', { name: 'Press again to delete branch dev', exact: true });
  await expect(again).toHaveText('Delete?');
  expect(deletes).toEqual([]);
  await again.click();
  await expect.poll(() => deletes).toEqual(['/api/repo/sandbox/demo/branches/dev']);
  await expect(dialog.locator('.br-row')).toHaveCount(2);
  await expect(page.locator('#toasts .toast', { hasText: 'Branch dev deleted' })).toBeVisible();
  await dialog.getByRole('button', { name: 'Done' }).click();
  await expect(page.locator('#branchSelect option')).toHaveText(['main', 'feature/x']);
  /* Nor to a new pull request, as its head or its base. */
  await ui.openTab(page, 'pulls');
  await page.locator('#newPrBtn').click();
  await expect(page.locator('#prHead option')).toHaveText(['main', 'feature/x']);
  await expect(page.locator('#prBase option')).toHaveText(['main', 'feature/x']);
});

test('a manager left open after the address moved to another repository deletes nothing there', async ({ page }) => {
  const deletes = await repositories(page);
  const dialog = await manager(page);
  const del = dialog.getByRole('button', { name: 'Delete branch feature/x', exact: true });
  await del.click();
  await page.evaluate(() => { location.hash = '#/sandbox/other@main/editor'; });
  await expect(page.locator('#workRepoName')).toHaveText('sandbox/other');
  if (await dialog.isVisible()) await dialog.getByRole('button', { name: /feature\/x/ }).click();
  await expect(page.locator('#toasts .toast', { hasText: 'Nothing was deleted: these are sandbox/demo\'s branches, which is no longer open' })).toBeVisible();
  expect(deletes).toEqual([]);
});

test('a branch made elsewhere, found by the manager\'s read, is offered afterwards', async ({ page }) => {
  await repositories(page);
  await page.route('**/api/repo/sandbox/demo/pulls**', route => route.fulfill({ json: [] }));
  /* The repository read again finds a fourth branch. */
  await page.route('**/api/repo/sandbox/demo', route => route.fulfill({ json: {
    full_name: 'sandbox/demo', private: true, default_branch: 'main',
    branches: [{ name: 'main', protected: true, sha: 'a'.repeat(40) }, { name: 'dev', protected: false, sha: 'b'.repeat(40) }, { name: 'feature/x', protected: false, sha: 'c'.repeat(40) }, { name: 'made-elsewhere', protected: false, sha: 'd'.repeat(40) }]
  } }));
  await (await ui.action(page, 'Command palette')).click();
  await page.locator('#paletteInput').fill('Manage branches');
  await page.locator('#paletteList .pal-item', { hasText: 'Manage branches' }).first().click();
  const dialog = ui.dialog(page, 'Branches');
  await expect(dialog.locator('.br-row')).toHaveCount(4);
  await dialog.getByRole('button', { name: 'Done' }).click();
  await ui.openTab(page, 'pulls');
  await page.locator('#newPrBtn').click();
  await expect(page.locator('#prHead option')).toHaveText(['main', 'dev', 'feature/x', 'made-elsewhere']);
});
