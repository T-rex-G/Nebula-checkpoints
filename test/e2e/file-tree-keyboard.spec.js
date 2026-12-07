'use strict';

const { test, expect } = require('@playwright/test');
const AxeBuilder = require('@axe-core/playwright').default;
const { mockTask20Api, openRepository } = require('./task20-fixtures');

test.use({ serviceWorkers: 'block' });

/*
 * The file tree by keyboard: a tree to a screen reader, its rows named, one
 * tab stop; the arrows move between the rows shown, open a folder and step
 * into it, close it and step out; Home, End and a letter; Enter opens a file
 * in the editor, and Shift+F10 an entry's menu, which gives focus back to its
 * row. A folder closed over the tab stop keeps the tree in reach of Tab. On a
 * phone, a file opened from the drawer gives focus back to the bar's Files.
 */

const entry = (path, type = 'file') => ({ name: path.split('/').pop(), path, type, size: type === 'file' ? 12 : undefined, sha: 'a'.repeat(40) });
const TREE = {
  '': [entry('docs', 'dir'), entry('src', 'dir'), entry('README.md'), entry('package.json')],
  src: [entry('src/lib', 'dir'), entry('src/app.js'), entry('src/main.js')],
  'src/lib': [entry('src/lib/util.js')],
  docs: [entry('docs/guide.md')]
};

async function workbench(page) {
  await mockTask20Api(page);
  await page.route('**/api/repo/acme/demo/tree**', route => route.fulfill({ json: TREE[new URL(route.request().url()).searchParams.get('path') || ''] || [] }));
  await page.route('**/api/repo/acme/demo/file**', route => {
    const path = new URL(route.request().url()).searchParams.get('path');
    return route.fulfill({ json: { path, sha: 'c'.repeat(40), size: 4, content: Buffer.from('text').toString('base64') } });
  });
  await openRepository(page);
  const files = page.locator('#bottomNav [data-nav="files"]');
  if (await files.isVisible().catch(() => false)) await files.click();
  await page.getByRole('treeitem', { name: 'README.md' }).waitFor();
}
const tree = page => page.getByRole('tree', { name: 'Repository files' });
/* A row's name is its entry's, and a file's size after it. */
const item = (page, name) => tree(page).getByRole('treeitem', { name: new RegExp(`^${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(\\s|$)`) });
const focusedName = page => page.evaluate(() => {
  const active = document.activeElement;
  const name = active && active.querySelector && active.querySelector('.ti-name');
  return name ? name.textContent : null;
});

test('the tree is one tab stop, and the arrows walk, open and close it', async ({ page }) => {
  await workbench(page);
  await expect(tree(page).getByRole('treeitem')).toHaveCount(4);
  await expect(item(page, 'docs')).toHaveAttribute('aria-expanded', 'false');
  await expect(item(page, 'README.md')).toHaveAttribute('aria-selected', 'false');
  /* One row is reached by Tab: the first, until another is moved to. */
  expect(await page.locator('#tree [role="treeitem"][tabindex="0"]').count()).toBe(1);
  await item(page, 'docs').focus();
  await page.keyboard.press('ArrowDown');
  expect(await focusedName(page)).toBe('src');
  await page.keyboard.press('ArrowRight');
  await expect(item(page, 'src')).toHaveAttribute('aria-expanded', 'true');
  await expect(item(page, 'app.js')).toBeVisible();
  expect(await focusedName(page)).toBe('src');
  await expect(item(page, 'app.js')).toHaveAttribute('aria-level', '2');
  await page.keyboard.press('ArrowRight');
  expect(await focusedName(page)).toBe('lib');
  await page.keyboard.press('ArrowRight');
  await expect(item(page, 'util.js')).toBeVisible();
  await page.keyboard.press('ArrowRight');
  expect(await focusedName(page)).toBe('util.js');
  await expect(item(page, 'util.js')).toHaveAttribute('aria-level', '3');
  await page.keyboard.press('ArrowLeft');
  expect(await focusedName(page)).toBe('lib');
  await page.keyboard.press('ArrowLeft');
  await expect(item(page, 'lib')).toHaveAttribute('aria-expanded', 'false');
  await expect(item(page, 'util.js')).toBeHidden();
  await page.keyboard.press('ArrowDown');
  expect(await focusedName(page)).toBe('app.js');
  await page.keyboard.press('End');
  expect(await focusedName(page)).toBe('package.json');
  await page.keyboard.press('Home');
  expect(await focusedName(page)).toBe('docs');
  await page.keyboard.press('ArrowUp');
  expect(await focusedName(page)).toBe('docs');
  /* A letter: the next row named with it, round from the top. */
  await page.keyboard.press('m');
  expect(await focusedName(page)).toBe('main.js');
  await page.keyboard.press('p');
  expect(await focusedName(page)).toBe('package.json');
  await page.keyboard.press('d');
  expect(await focusedName(page)).toBe('docs');
  expect(await page.locator('#tree [role="treeitem"][tabindex="0"]').count()).toBe(1);
});

test('Enter opens a file in the editor and marks it chosen; Tab leaves the tree and comes back to it', async ({ page }) => {
  await workbench(page);
  await item(page, 'docs').focus();
  await page.keyboard.press('End');
  await page.keyboard.press('ArrowUp');
  expect(await focusedName(page)).toBe('README.md');
  await page.keyboard.press('Enter');
  await expect(page.locator('#filePath')).toHaveText('README.md');
  await expect(item(page, 'README.md')).toHaveAttribute('aria-selected', 'true');
  if (!(await page.locator('#bottomNav').isVisible())) {
    await item(page, 'README.md').focus();
    await page.keyboard.press('Tab');
    expect(await page.evaluate(() => document.querySelector('#tree').contains(document.activeElement))).toBe(false);
    await page.keyboard.press('Shift+Tab');
    expect(await focusedName(page)).toBe('README.md');
  }
  /* Space presses a folder as Enter does. */
  await item(page, 'docs').focus();
  await page.keyboard.press(' ');
  await expect(item(page, 'docs')).toHaveAttribute('aria-expanded', 'true');
  await expect(item(page, 'guide.md')).toBeVisible();
});

test('a folder closed over the row Tab comes to becomes that row, so Tab still finds the tree', async ({ page }) => {
  await workbench(page);
  await item(page, 'src').focus();
  await page.keyboard.press('ArrowRight');
  await expect(item(page, 'app.js')).toBeVisible();
  await page.keyboard.press('ArrowRight');
  await page.keyboard.press('ArrowDown');
  expect(await focusedName(page)).toBe('app.js');
  /* The folder closed by a press, as a pointer would. */
  await item(page, 'src').click();
  await expect(item(page, 'app.js')).toBeHidden();
  const stops = await page.locator('#tree [role="treeitem"][tabindex="0"]').evaluateAll(rows => rows.map(row => row.querySelector('.ti-name').textContent));
  expect(stops).toEqual(['src']);
});

test('Shift+F10 opens a row\'s menu, which gives focus back to the row as it closes', async ({ page }) => {
  await workbench(page);
  await item(page, 'package.json').focus();
  await page.keyboard.press('Shift+F10');
  await expect(page.locator('#modalTitle')).toHaveText('package.json');
  await page.keyboard.press('Escape');
  await expect(page.locator('#modal')).toBeHidden();
  await expect(item(page, 'package.json')).toBeFocused();
});

test('the tree, a folder open in it, and a row focused have no accessibility violations, and a focused row is drawn so', async ({ page }) => {
  await workbench(page);
  await item(page, 'src').focus();
  await page.keyboard.press('ArrowRight');
  await expect(item(page, 'app.js')).toBeVisible();
  await page.keyboard.press('ArrowDown');
  /* Drawn, and inside the row: the tree scrolls, and a ring outside a row is cut off at its edges. */
  const ring = await page.evaluate(() => {
    const style = getComputedStyle(document.activeElement);
    return { drawn: style.outlineStyle !== 'none', reach: parseFloat(style.outlineOffset) + parseFloat(style.outlineWidth) };
  });
  expect(ring.drawn).toBe(true);
  expect(ring.reach).toBeLessThanOrEqual(0);
  /* A folder's rows fade in as it opens. They are read once they have arrived: part way there, their text is fainter than it will be. */
  await expect.poll(() => page.locator('#side').evaluate(side => side.getAnimations({ subtree: true }).filter(animation => animation.playState === 'running').length)).toBe(0);
  const results = await new AxeBuilder({ page }).include('#side').analyze();
  expect(results.violations.map(violation => `${violation.id}: ${violation.nodes.map(node => node.target.join(' ')).join(', ')}`)).toEqual([]);
});

test('on a phone, a file opened from the drawer by keyboard gives focus back to Files', async ({ page }, testInfo) => {
  test.skip(testInfo.project.name !== 'mobile', 'the drawer is a phone\'s');
  await workbench(page);
  const files = page.locator('#bottomNav [data-nav="files"]');
  await page.keyboard.press('Escape');
  await expect(page.locator('#side')).not.toHaveClass(/open/);
  await files.focus();
  await page.keyboard.press('Enter');
  await expect(page.locator('#side')).toBeFocused();
  await page.keyboard.press('Tab');
  await page.keyboard.press('Tab');
  /* Into the tree, to its tab stop. */
  for (let i = 0; i < 8 && (await focusedName(page)) === null; i += 1) await page.keyboard.press('Tab');
  expect(await focusedName(page)).toBe('docs');
  await page.keyboard.press('End');
  await page.keyboard.press('Enter');
  await expect(page.locator('#side')).not.toHaveClass(/open/);
  await expect(page.locator('#filePath')).toHaveText('package.json');
  await expect(files).toBeFocused();
});

test('a repository being opened holds the tree\'s place, and it is no tree until its rows come', async ({ page }) => {
  await workbench(page);
  let release;
  const held = new Promise(resolve => { release = resolve; });
  await page.route('**/api/repo/acme/demo', async route => { await held; return route.fallback(); });
  /* On a phone the drawer is closed first: it covers the page's menu. */
  if (await page.locator('#side.open').count()) await page.keyboard.press('Escape');
  await expect(page.locator('#side')).not.toHaveClass(/open/);
  await require('./semantic').rail(page, 'repos');
  await page.locator('.repo-card').first().click();
  await expect(page.locator('#tree .skeleton')).toHaveCount(1);
  expect(await page.locator('#tree').evaluate(tree => [tree.getAttribute('role'), tree.getAttribute('aria-label')])).toEqual([null, null]);
  release();
  await expect(page.locator('#tree [role="treeitem"]')).toHaveCount(4);
  await expect(page.locator('#tree')).toHaveAttribute('role', 'tree');
});

test('code search\'s matches are a tree of their own, walked by the same keys; the note above them is no stop', async ({ page }) => {
  await mockTask20Api(page);
  await page.route('**/api/repo/acme/demo', route => route.fulfill({ json: { full_name: 'acme/demo', private: true, default_branch: 'main',
    branches: [{ name: 'main', protected: true, sha: 'b'.repeat(40) }, { name: 'dev', protected: false, sha: 'c'.repeat(40) }] } }));
  await page.route('**/api/repo/acme/demo/tree**', route => route.fulfill({ json: TREE[new URL(route.request().url()).searchParams.get('path') || ''] || [] }));
  await page.route('**/api/repo/acme/demo/search**', route => route.fulfill({ json: [{ path: 'src/app.js' }, { path: 'src/main.js' }] }));
  await page.route('**/api/repo/acme/demo/file**', route => {
    const path = new URL(route.request().url()).searchParams.get('path');
    return route.fulfill({ json: { path, sha: 'c'.repeat(40), size: 6, content: Buffer.from('needle').toString('base64') } });
  });
  await page.goto('/#/acme/demo@dev/files');
  await page.locator('#page-work.active').waitFor();
  const files = page.locator('#bottomNav [data-nav="files"]');
  if (await files.isVisible().catch(() => false)) await files.click();
  await page.getByRole('treeitem', { name: /^README\.md/ }).waitFor();
  await page.locator('#codeSearch').fill('needle');
  await page.locator('#codeSearch').press('Enter');
  const matches = page.getByRole('tree', { name: 'Code search matches on main' });
  await expect(matches.getByRole('treeitem')).toHaveCount(2);
  await expect(page.locator('#tree .tree-note')).toHaveText('Matches on main, the branch the provider searches');
  await matches.getByRole('treeitem', { name: 'src/main.js' }).focus();
  await page.keyboard.press('Home');
  expect(await focusedName(page)).toBe('src/app.js');
  await page.keyboard.press('ArrowUp');
  expect(await focusedName(page)).toBe('src/app.js');
  await page.keyboard.press('End');
  await page.keyboard.press('Enter');
  await expect(page.locator('#filePath')).toHaveText('src/main.js');
});

