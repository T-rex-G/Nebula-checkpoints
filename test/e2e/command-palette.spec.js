'use strict';

const { test, expect } = require('@playwright/test');
const { mockPublicAlphaApi } = require('./public-alpha-fixtures');
const ui = require('./semantic');

test.use({ serviceWorkers: 'block' });

/*
 * The command palette where a reader meets it: one Escape closes the palette
 * and nothing beneath it; opened again while open, it still gives focus back
 * to what opened it; with no matches the arrow keys select nothing; and the
 * rows are offered, moved through, drawn again as words are typed and as the
 * repository's files arrive, and run by a press or by Enter; and every
 * command it offers does what it names.
 */

async function workbench(page, options = {}) {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current', ...options });
  await page.goto('/#/sandbox/demo@main/files');
  await page.locator('#page-work.active').waitFor();
}
const scrim = page => page.locator('#paletteScrim');
const rows = page => page.locator('#paletteList .pal-item');
const selected = page => page.locator('#paletteList .pal-item[aria-selected="true"]');
/* What the palette gives focus back to: the header's button on a desk; on a phone, the floating control whose menu opened it. */
async function returnsTo(page) {
  const button = page.locator('#paletteBtn');
  return (await button.isVisible()) ? button : page.locator('#paletteFab');
}
async function openFromButton(page) {
  await (await ui.action(page, 'Command palette')).click();
  await expect(ui.palette(page)).toBeFocused();
}

test('one Escape in the palette closes the palette and nothing beneath it', async ({ page }) => {
  await workbench(page);
  await page.locator('#stagedBtn').evaluate(button => button.click());
  await expect(page.locator('#stagePanel')).toBeVisible();
  await page.keyboard.press('Control+k');
  await expect(ui.palette(page)).toBeFocused();
  await page.keyboard.press('Escape');
  /* A layer on its way out is closed as far as the reader is concerned: read at once, and again once settled. */
  const open = () => page.evaluate(() => ['#paletteScrim', '#stageScrim'].map(id => {
    const layer = document.querySelector(id);
    return !layer.hidden && !layer.hasAttribute('data-closing');
  }));
  expect(await open()).toEqual([false, true]);
  await expect(scrim(page)).toBeHidden();
  expect(await open()).toEqual([false, true]);
  await expect(page.locator('#stagePanel')).toBeVisible();
  /* A second Escape is what closes the panel. */
  await page.keyboard.press('Escape');
  expect(await open()).toEqual([false, false]);
  await expect(page.locator('#stagePanel')).toBeHidden();
});

test('opened again while open, the palette still gives focus back to what opened it', async ({ page }) => {
  await workbench(page);
  const opener = await returnsTo(page);
  await opener.focus();
  await page.keyboard.press('Control+k');
  await expect(ui.palette(page)).toBeFocused();
  await ui.palette(page).fill('iss');
  await page.keyboard.press('Control+k');
  await expect(ui.palette(page)).toHaveValue('');
  await expect(ui.palette(page)).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(scrim(page)).toBeHidden();
  await expect(opener).toBeFocused();
  /* Hidden, the box is told so, and points at no row. */
  await expect(page.locator('#paletteInput')).toHaveAttribute('aria-expanded', 'false');
  await expect(page.locator('#paletteInput')).not.toHaveAttribute('aria-activedescendant', /.*/);
});

test('the palette is a modal dialog, and Tab keeps focus in its box', async ({ page }) => {
  await workbench(page);
  await openFromButton(page);
  await expect(page.getByRole('dialog', { name: 'Command palette' })).toBeVisible();
  await expect(page.locator('#palette')).toHaveAttribute('aria-modal', 'true');
  for (const key of ['Tab', 'Tab', 'Shift+Tab']) {
    await page.keyboard.press(key);
    await expect(ui.palette(page)).toBeFocused();
  }
  await expect(scrim(page)).toBeVisible();
});

test('the files opened lately come first', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/#/sandbox/demo@main/editor/README.md');
  await expect(page.locator('#filePath')).toHaveText('README.md');
  await openFromButton(page);
  await expect(rows(page).first().locator('span').first()).toHaveText('README.md');
  await expect(rows(page).first().locator('.pal-kind')).toHaveText('recent');
  /* Words typed offer files by how well they are named, not by when they were opened. */
  await ui.palette(page).fill('readme');
  await expect(rows(page).first().locator('.pal-kind')).toHaveText('file');
});

test('closed while something else deliberately holds focus, the palette leaves it there', async ({ page }) => {
  await workbench(page);
  await openFromButton(page);
  /* A dialog raised over the palette takes focus the way this does. */
  const elsewhere = page.locator('#stagedBtn');
  await elsewhere.focus();
  await page.keyboard.press('Escape');
  await expect(scrim(page)).toBeHidden();
  await expect(elsewhere).toBeFocused();
});

test('when the server could not say what is supported, a command chosen is refused and said, not run', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.route(url => ['/api/capabilities', '/api/account/capabilities'].includes(new URL(url).pathname), route => route.fulfill({ status: 503, json: { error: 'Unavailable' } }));
  await page.goto('/#/sandbox/demo@main/files');
  await page.locator('#page-work.active').waitFor();
  await openFromButton(page);
  await ui.palette(page).fill('New file');
  const row = rows(page).filter({ hasText: 'New file' }).first();
  await expect(row).toHaveAttribute('aria-disabled', 'true');
  await expect(selected(page)).toHaveAttribute('id', await row.getAttribute('id'));
  await page.keyboard.press('Enter');
  await expect(page.locator('.toast.err').filter({ hasText: 'Unavailable' }).last()).toBeVisible();
  await expect(page.locator('#scrim')).toBeHidden();
  /* Refused, the palette stays as it was for another choice: open, not on its way out. */
  await page.waitForTimeout(300);
  await expect(scrim(page)).toBeVisible();
  await expect(scrim(page)).not.toHaveAttribute('data-closing', /.*/);
  await expect(ui.palette(page)).toHaveValue('New file');
});

test('a command for something the server does not support is no choice at all', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current', demote: ['repository.delete'] });
  await page.goto('/#/sandbox/demo@main/files');
  await page.locator('#page-work.active').waitFor();
  await openFromButton(page);
  /* Not drawn and then hidden, where the arrows could still land on it: not offered. */
  await ui.palette(page).fill('Delete this repository');
  await expect(rows(page)).toHaveText(['No matches']);
  await expect(ui.palette(page)).not.toHaveAttribute('aria-activedescendant', /.*/);
});

test('with no matches the arrow keys select nothing', async ({ page }) => {
  await workbench(page);
  await openFromButton(page);
  /* The files read first, so nothing draws the list again under the keys. */
  await expect(rows(page).filter({ hasText: 'README.md' }).first()).toBeVisible();
  await ui.palette(page).fill('zzqqxxjj');
  await expect(rows(page)).toHaveText(['No matches']);
  for (const key of ['ArrowUp', 'ArrowDown', 'ArrowUp']) {
    await page.keyboard.press(key);
    await expect(selected(page)).toHaveCount(0);
  }
  await expect(page.locator('#paletteList .pal-item.sel')).toHaveCount(0);
  await expect(rows(page).first()).toHaveAttribute('aria-disabled', 'true');
  await expect(ui.palette(page)).not.toHaveAttribute('aria-activedescendant', /.*/);
  /* Enter on nothing keeps the palette open, and the words typed with it. */
  await page.keyboard.press('Enter');
  await expect(scrim(page)).toBeVisible();
  await expect(ui.palette(page)).toHaveValue('zzqqxxjj');
  /* Words that match draw rows again, the first selected. */
  await ui.palette(page).fill('Safeguards');
  await expect(selected(page)).toHaveCount(1);
  await expect(selected(page)).toHaveAttribute('id', 'pal-option-0');
});

test('the arrow keys move the selection the box announces, and Enter runs it', async ({ page }) => {
  await workbench(page);
  await openFromButton(page);
  await ui.palette(page).fill('a');
  const count = await rows(page).count();
  expect(count).toBeGreaterThan(2);
  await expect(selected(page)).toHaveAttribute('id', 'pal-option-0');
  await page.keyboard.press('ArrowDown');
  await page.keyboard.press('ArrowDown');
  await expect(selected(page)).toHaveAttribute('id', 'pal-option-2');
  await expect(page.locator('#paletteList .pal-item.sel')).toHaveAttribute('id', 'pal-option-2');
  await expect(ui.palette(page)).toHaveAttribute('aria-activedescendant', 'pal-option-2');
  /* The caret stays where it was: the arrows are the list's. */
  expect(await ui.palette(page).evaluate(input => [input.selectionStart, input.selectionEnd])).toEqual([1, 1]);
  await page.keyboard.press('ArrowUp');
  await page.keyboard.press('ArrowUp');
  await page.keyboard.press('ArrowUp');
  await expect(ui.palette(page)).toHaveAttribute('aria-activedescendant', 'pal-option-0');
  expect(await ui.palette(page).evaluate(input => [input.selectionStart, input.selectionEnd])).toEqual([1, 1]);
  for (let i = 0; i < count + 2; i += 1) await page.keyboard.press('ArrowDown');
  await expect(ui.palette(page)).toHaveAttribute('aria-activedescendant', `pal-option-${count - 1}`);
  await ui.palette(page).fill('Safeguards');
  await expect(rows(page).first()).toContainText('Safeguards');
  await page.keyboard.press('Enter');
  await expect(scrim(page)).toBeHidden();
  await expect(page.locator('.tab[data-tab="safeguards"]')).toHaveClass(/active/);
  await expect(page.locator('#tab-safeguards')).toBeVisible();
});

test('the repository\'s files are offered once read, and a press opens one', async ({ page }) => {
  await workbench(page);
  await openFromButton(page);
  /* A command's row carries what the server says of its feature. */
  await expect(rows(page).filter({ hasText: 'New file' }).first()).toHaveAttribute('data-capability-status', 'Supported');
  await expect(rows(page).filter({ hasText: 'README.md' }).first()).toBeVisible();
  await ui.palette(page).fill('readme');
  await expect(rows(page).first()).toContainText('README.md');
  await expect(rows(page).first().locator('.pal-kind')).toHaveText('file');
  await expect(rows(page).first().locator('span').first()).toHaveClass('mono');
  await rows(page).first().click();
  await expect(scrim(page)).toBeHidden();
  await expect(page.locator('#filePath')).toHaveText('README.md');
});

/* The repository's files are read once for its branch and held: the palette opened again offers them without asking again. */
test('the repository\'s files are read once, however often the palette opens', async ({ page }) => {
  let reads = 0;
  page.on('request', request => { if (new URL(request.url()).pathname === '/api/repo/sandbox/demo/files') reads += 1; });
  await workbench(page);
  for (let opened = 0; opened < 2; opened += 1) {
    await openFromButton(page);
    await expect(rows(page).filter({ hasText: 'README.md' }).first()).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(scrim(page)).toBeHidden();
  }
  expect(reads).toBe(1);
});

test('the palette is the workbench\'s: it does not open on the repositories screen', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/');
  await ui.enterRepositories(page);
  await expect(page.locator('#page-repos')).toHaveClass(/active/);
  await page.keyboard.press('Control+k');
  await page.evaluate(() => document.querySelector('#paletteBtn').click());
  await page.waitForTimeout(300);
  await expect(scrim(page)).toBeHidden();
  await expect(page.locator('#page-repos')).toHaveClass(/active/);
});

/* Where the palette grows from, as a share of its own box: the centre of what opened it. */
async function grownFrom(page, opener) {
  const origin = await page.locator('#palette').evaluate(node => node.style.getPropertyValue('--nv-origin'));
  const [x, y] = origin.split(' ').map(value => Number.parseFloat(value));
  const from = await opener.boundingBox();
  const box = await page.locator('#palette').boundingBox();
  const clamp = value => Math.max(-35, Math.min(135, value * 100));
  return { origin: [x, y], expected: [clamp((from.x + from.width / 2 - box.x) / box.width), clamp((from.y + from.height / 2 - box.y) / box.height)] };
}

test('the palette grows from what opened it, and still does when opened again while open', async ({ page }) => {
  await workbench(page);
  const opener = await returnsTo(page);
  await openFromButton(page);
  await page.waitForTimeout(400);
  const first = await grownFrom(page, opener);
  expect(Math.abs(first.origin[0] - first.expected[0])).toBeLessThan(12);
  expect(Math.abs(first.origin[1] - first.expected[1])).toBeLessThan(12);
  await page.keyboard.press('Control+k');
  await expect(ui.palette(page)).toBeFocused();
  await page.waitForTimeout(400);
  const again = await grownFrom(page, opener);
  expect(Math.abs(again.origin[0] - again.expected[0])).toBeLessThan(12);
  expect(Math.abs(again.origin[1] - again.expected[1])).toBeLessThan(12);
});

test('a press on the backdrop closes the palette and gives focus back', async ({ page }) => {
  await workbench(page);
  const opener = await returnsTo(page);
  await openFromButton(page);
  const viewport = page.viewportSize();
  await scrim(page).click({ position: { x: 4, y: viewport.height - 4 } });
  await expect(scrim(page)).toBeHidden();
  await expect(opener).toBeFocused();
  /* A press inside the palette is not one on the backdrop. */
  await openFromButton(page);
  await page.locator('#palette').click({ position: { x: 4, y: 4 } });
  /* Still open, not on its way out: a layer fading away is still painted. */
  await page.waitForTimeout(300);
  await expect(scrim(page)).toBeVisible();
  await expect(scrim(page)).not.toHaveAttribute('data-closing', /.*/);
});

/*
 * Every command the palette offers, in order, and what each one does as a
 * reader sees it done: the dialog named for it opens, its section is shown,
 * the request it names is made, the archive is downloaded, the theme turns,
 * the repositories come back. The commands are a module of their own
 * (features/workbench/palette-commands.ts), held to the destination each
 * names (test/capability-ui-contract.test.js); that the page reaches it is
 * the page's to show, and a command that runs nothing is shown here.
 */
const COMMANDS = [
  ['New file', 'action', { dialog: 'New file' }],
  ['New branch', 'action', { dialog: 'New branch' }],
  ['Push files (upload)', 'view', { section: 'upload' }],
  ['Pull requests', 'view', { section: 'pulls' }],
  ['Issues', 'view', { section: 'issues' }],
  ['Releases', 'view', { section: 'releases' }],
  ['Compare branches', 'view', { section: 'compare' }],
  ['Commits', 'view', { section: 'commits' }],
  ['Staged changes', 'view', { shown: '#stagePanel' }],
  ['Download repo as zip', 'action', { download: '/api/repo/sandbox/demo/zip?ref=main' }],
  ['Settings', 'action', { dialog: 'Settings' }],
  ['Safeguards (read-only, protection, recovery)', 'action', { section: 'safeguards' }],
  ['Emergency recovery snapshot', 'action', { asks: /^POST \/api\/repo\/sandbox\/demo\/signed-snapshot$/ }],
  ['Security scan \u2014 vulnerable dependencies', 'action', { asks: /^GET \/api\/repo\/sandbox\/demo\/audit-deps$/ }],
  ['Export recent activity', 'action', { asks: /^GET \/api\/repo\/sandbox\/demo\/activity$/ }],
  ['Toggle theme', 'action', { theme: true }],
  ['Actions (CI)', 'view', { section: 'actions' }],
  ['Neural', 'view', { section: 'neural' }],
  ['Governance', 'view', { section: 'governance' }],
  ['Exposure', 'view', { section: 'exposure' }],
  ['Audit \u2014 code and site scanner', 'view', { section: 'audit' }],
  ['Manage branches', 'action', { dialog: 'Branches' }],
  ['Star / unstar this repo', 'action', { asks: /^(PUT|DELETE) \/api\/repo\/sandbox\/demo\/star$/ }],
  ['Open the Time Machine', 'action', { dialog: 'Time Machine', says: ['#tmStats', 'You are at the present \u2014 0 files'] }],
  ['Delete this repository\u2026', 'danger', { dialog: 'Delete repository' }],
  ['Back to repositories', 'view', { screen: '#page-repos' }]
];

test('every command the palette offers does what it names', async ({ page }) => {
  test.setTimeout(240000);
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  /* A history for the Time Machine to open on: one commit, with nothing in it. */
  await page.route('**/api/repo/sandbox/demo/commits?**', route => route.fulfill({ json: [{ sha: 'a'.repeat(40), message: 'First', author: { name: 'A', date: new Date().toISOString() } }] }));
  await page.route('**/api/repo/sandbox/demo/snapshot?**', route => route.fulfill({ json: { sha: 'a'.repeat(40), truncated: false, count: 0, files: [] } }));
  const asked = [];
  page.on('request', request => asked.push(`${request.method()} ${new URL(request.url()).pathname}`));

  /* The workbench again, from a page of its own: what one command opened is not left over the next. */
  const fresh = async () => {
    await page.goto('about:blank');
    await page.goto('/#/sandbox/demo@main/files');
    await page.locator('#page-work.active').waitFor();
  };
  await fresh();
  await openFromButton(page);
  const offered = await rows(page).evaluateAll(list => list
    .map(row => [row.querySelector('span').textContent, row.querySelector('.pal-kind').textContent])
    .filter(([, kind]) => ['view', 'action', 'danger'].includes(kind)));
  expect(offered, 'a command offered without a row here, or one gone').toEqual(COMMANDS.map(([name, kind]) => [name, kind]));

  for (const [name, , does] of COMMANDS) {
    await test.step(name, async () => {
      await fresh();
      const theme = await page.evaluate(() => document.documentElement.dataset.theme);
      asked.length = 0;
      await openFromButton(page);
      await ui.palette(page).fill(name);
      const downloaded = does.download ? page.waitForEvent('download', { timeout: 15000 }) : null;
      await rows(page).filter({ has: page.getByText(name, { exact: true }) }).first().click();
      if (does.dialog) await expect(page.getByRole('dialog', { name: does.dialog })).toBeVisible();
      if (does.says) await expect(page.locator(does.says[0])).toHaveText(does.says[1]);
      if (does.section) await expect(page.locator(`#tab-${does.section}.active`)).toBeVisible();
      if (does.shown) await expect(page.locator(does.shown)).toBeVisible();
      if (does.screen) await expect(page.locator(does.screen)).toHaveClass(/active/);
      if (does.asks) await expect.poll(() => asked.some(request => does.asks.test(request)), { message: `${name} asks ${does.asks}` }).toBe(true);
      if (does.theme) await expect.poll(() => page.evaluate(() => document.documentElement.dataset.theme)).not.toBe(theme);
      if (downloaded) {
        const url = new URL((await downloaded).url());
        expect(url.pathname + url.search).toBe(does.download);
      }
    });
  }
  expect(errors).toEqual([]);
});
