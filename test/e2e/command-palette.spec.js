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
 * repository's files arrive, and run by a press or by Enter.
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
