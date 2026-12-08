'use strict';

const { test, expect } = require('@playwright/test');
const { mockPublicAlphaApi } = require('./public-alpha-fixtures');
const ui = require('./semantic');

test.use({ serviceWorkers: 'block' });

/*
 * The layers over the workbench and the page's keys where a reader meets
 * them: Escape on a dialog over the staged changes closes the dialog alone,
 * and focus goes back to the panel's Review button however the review closes;
 * on a phone the sheet of more actions and the file drawer take focus as they
 * open, keep Tab inside, and give focus back to the bar's button as they
 * close; and the page's keys.
 */

const FILES = { 'src/a.js': 'const a = 1;\n' };
const editorText = page => page.evaluate(() => {
  const editor = document.querySelector('#tab-editor .CodeMirror');
  return editor && editor.CodeMirror ? editor.CodeMirror.getValue() : null;
});
async function workbench(page, path = 'files') {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.route(url => new URL(url).pathname === '/api/repo/sandbox/demo/file', route => {
    const file = new URL(route.request().url()).searchParams.get('path');
    if (!(file in FILES)) return route.fulfill({ status: 404, json: { error: 'Not found' } });
    return route.fulfill({ json: { path: file, sha: 'a'.repeat(40), size: FILES[file].length, content: Buffer.from(FILES[file]).toString('base64') } });
  });
  await page.goto(`/#/sandbox/demo@main/${path}`);
  await page.locator('#page-work.active').waitFor();
}
async function review(page) {
  await workbench(page, 'editor/src/a.js');
  await expect.poll(() => editorText(page)).toBe(FILES['src/a.js']);
  await page.evaluate(() => document.querySelector('#tab-editor .CodeMirror').CodeMirror.replaceRange('// a\n', { line: 0, ch: 0 }));
  await page.evaluate(() => document.querySelector('#stageFileBtn').click());
  await page.evaluate(() => document.querySelector('#stagedBtn').click());
  await expect(page.locator('#stagePanel')).toBeVisible();
  await page.locator('#stageCommitBtn').click();
  await expect(ui.dialog(page, 'Review staged changes')).toBeVisible();
}
/* Open, and not on its way out: a layer fading away is still painted. */
const open = (page, id) => page.evaluate(selector => { const layer = document.querySelector(selector); return !layer.hidden && !layer.hasAttribute('data-closing'); }, id);
const focused = page => page.evaluate(() => { const active = document.activeElement; return active ? active.id || active.className || active.tagName : null; });

test('Escape on the review dialog closes the dialog alone, and focus goes back to Review', async ({ page }) => {
  await review(page);
  await page.keyboard.press('Escape');
  expect([await open(page, '#scrim'), await open(page, '#stageScrim')]).toEqual([false, true]);
  await expect(page.locator('#scrim')).toBeHidden();
  await expect(page.locator('#stagePanel')).toBeVisible();
  await expect(page.locator('#stageCommitBtn')).toBeFocused();
  /* A second Escape is what closes the panel. */
  await page.keyboard.press('Escape');
  await expect(page.locator('#stagePanel')).toBeHidden();
});

test('the review cancelled gives focus back to Review, in the panel still open', async ({ page }) => {
  await review(page);
  await page.locator('#modalCancel').click();
  await expect(page.locator('#scrim')).toBeHidden();
  await expect(page.locator('#stagePanel')).toBeVisible();
  await expect(page.locator('#stageCommitBtn')).toBeFocused();
  await expect(page.locator('#stageCommitBtn')).toBeEnabled();
});

test.describe('on a phone', () => {
  test.beforeEach(async ({}, testInfo) => { test.skip(testInfo.project.name !== 'mobile', 'the bar, sheet and drawer are a phone\'s'); });

  test('the sheet of more actions takes focus, keeps Tab inside, and gives focus back to More', async ({ page }) => {
    await workbench(page);
    const more = page.locator('#bottomNav button[data-nav="more"]');
    await more.focus();
    await page.keyboard.press('Enter');
    await expect(page.locator('#sheet')).toBeVisible();
    const first = page.locator('#sheet .sheet-item:visible').first();
    await expect(first).toBeFocused();
    /* Back to its Close button, round to its last action, and on again to Close: Tab stays in the sheet. */
    await page.keyboard.press('Shift+Tab');
    await expect(page.locator('#sheetClose')).toBeFocused();
    await page.keyboard.press('Shift+Tab');
    await expect(page.locator('#sheet button:visible').last()).toBeFocused();
    await page.keyboard.press('Tab');
    await expect(page.locator('#sheetClose')).toBeFocused();
    await page.keyboard.press('Escape');
    await expect(page.locator('#sheetScrim')).toBeHidden();
    await expect(more).toBeFocused();
    /* Closed by its own button, or by a press beside it, just the same. */
    await page.keyboard.press('Enter');
    await expect(first).toBeFocused();
    await page.locator('#sheetClose').click();
    await expect(page.locator('#sheetScrim')).toBeHidden();
    await expect(more).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(first).toBeFocused();
    await page.locator('#sheetScrim').click({ position: { x: 4, y: 4 } });
    await expect(page.locator('#sheetScrim')).toBeHidden();
    await expect(more).toBeFocused();
  });

  test('the sheet gives focus to its first action shown, not one the server does not offer', async ({ page }) => {
    await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current', demote: ['pulls.read'] });
    await page.goto('/#/sandbox/demo@main/files');
    await page.locator('#page-work.active').waitFor();
    const more = page.locator('#bottomNav button[data-nav="more"]');
    await more.focus();
    await page.keyboard.press('Enter');
    await expect(page.locator('#sheet .sheet-item[data-act="pulls"]')).toBeHidden();
    await expect(page.locator('#sheet .sheet-item[data-act="issues"]')).toBeFocused();
  });

  test('an action chosen from the sheet runs once the sheet has given focus back', async ({ page }) => {
    await workbench(page);
    const more = page.locator('#bottomNav button[data-nav="more"]');
    await more.focus();
    await page.keyboard.press('Enter');
    await page.locator('#sheet .sheet-item[data-act="palette"]').click();
    await expect(ui.palette(page)).toBeFocused();
    /* The palette came from More: closed, it gives focus back there, not to the sheet's hidden row. */
    await page.keyboard.press('Escape');
    await expect(page.locator('#paletteScrim')).toBeHidden();
    await expect(more).toBeFocused();
  });

  /*
   * The sheet is a phone's only way to most of the workbench: each of its
   * items does what it names -- a section shown, the site check, the
   * palette, the archive, a dialog, the look changed, or Settings.
   */
  test('every item of the sheet does what it names', async ({ page }) => {
    test.setTimeout(180000);
    await workbench(page);
    await page.route(url => new URL(url).pathname === '/api/repo/sandbox/demo/zip', route => route.fulfill({
      status: 200, body: 'PK', headers: { 'content-type': 'application/zip', 'content-disposition': 'attachment; filename="demo.zip"' }
    }));
    const more = page.locator('#bottomNav button[data-nav="more"]');
    const choose = async act => {
      if (!(await more.isVisible())) await page.goto('/#/sandbox/demo@main/files');
      await more.click();
      await page.locator(`#sheet .sheet-item[data-act="${act}"]`).click();
      await expect(page.locator('#sheetScrim')).toBeHidden();
    };
    for (const section of ['pulls', 'issues', 'releases', 'actions', 'compare', 'neural', 'governance', 'exposure', 'audit', 'safeguards']) {
      await choose(section);
      await expect(page.locator(`#tab-${section}`)).toHaveClass(/\bactive\b/);
    }
    for (const [act, dialog] of [['branches', 'Branches'], ['delrepo', 'Delete repository'], ['settings', 'Settings']]) {
      await choose(act);
      await expect(ui.dialog(page, dialog)).toBeVisible();
      await page.keyboard.press('Escape');
      await expect(page.getByRole('dialog')).toHaveCount(0);
    }
    await choose('palette');
    await expect(ui.palette(page)).toBeFocused();
    await page.keyboard.press('Escape');
    await expect(page.locator('#paletteScrim')).toBeHidden();
    const theme = await page.evaluate(() => document.documentElement.dataset.theme);
    await choose('theme');
    await expect.poll(() => page.evaluate(() => document.documentElement.dataset.theme)).not.toBe(theme);
    const download = page.waitForEvent('download');
    await choose('zip');
    expect(new URL((await download).url()).pathname).toBe('/api/repo/sandbox/demo/zip');
    await choose('site');
    await expect(page.locator('#page-site')).toHaveClass(/\bactive\b/);
  });

  test('the file drawer takes focus, keeps Tab inside, and gives focus back to Files', async ({ page }) => {
    await workbench(page);
    const files = page.locator('#bottomNav button[data-nav="files"]');
    await files.focus();
    await page.keyboard.press('Enter');
    await expect(page.locator('#side')).toHaveClass(/open/);
    await expect(page.locator('#side')).toBeFocused();
    expect(await focused(page)).toBe('side');
    await page.keyboard.press('Tab');
    const inside = () => page.evaluate(() => document.querySelector('#side').contains(document.activeElement));
    for (let i = 0; i < 12; i += 1) {
      expect(await inside()).toBe(true);
      await page.keyboard.press('Tab');
    }
    await page.keyboard.press('Escape');
    await expect(page.locator('#side')).not.toHaveClass(/open/);
    await expect(files).toBeFocused();
    /* A press on the dimmed page closes it too. */
    await page.keyboard.press('Enter');
    await expect(page.locator('#side')).toBeFocused();
    await page.locator('#sideScrim').click({ position: { x: page.viewportSize().width - 4, y: 4 } });
    await expect(page.locator('#side')).not.toHaveClass(/open/);
    await expect(files).toBeFocused();
  });

  test('one Escape with the palette over the drawer closes the palette alone', async ({ page }) => {
    await workbench(page);
    await page.locator('#bottomNav button[data-nav="files"]').click();
    await expect(page.locator('#side')).toHaveClass(/open/);
    await page.keyboard.press('Control+k');
    await expect(ui.palette(page)).toBeFocused();
    await page.keyboard.press('Escape');
    await expect(page.locator('#paletteScrim')).toBeHidden();
    await expect(page.locator('#side')).toHaveClass(/open/);
    await page.keyboard.press('Escape');
    await expect(page.locator('#side')).not.toHaveClass(/open/);
  });
});

test('a drawer left open on a phone turned into a desk is the page\'s own column: Tab is not kept in it', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await workbench(page);
  await page.locator('#bottomNav button[data-nav="files"]').click();
  await expect(page.locator('#side')).toHaveClass(/open/);
  await page.setViewportSize({ width: 1280, height: 800 });
  await expect(page.locator('#bottomNav')).toBeHidden();
  const stops = () => [...document.querySelectorAll('#side button, #side input, #side [tabindex="0"]')]
    .filter(element => !element.hidden && !element.disabled && element.getClientRects().length > 0);
  await page.evaluate(`(${stops})().pop().focus()`);
  await page.keyboard.press('Tab');
  expect(await page.evaluate(`document.activeElement !== (${stops})()[0]`)).toBe(true);
});

/*
 * Past a phone's width the drawer is the page's own column, so one left open
 * is put away as the page widens: a phone again shows the files it was
 * showing, not a drawer nobody opened since.
 */
test('a drawer left open on a phone turned into a desk is put away, and is not open again on a phone', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await workbench(page);
  await page.locator('#bottomNav button[data-nav="files"]').click();
  await expect(page.locator('#side')).toHaveClass(/\bopen\b/);
  await expect(page.locator('#sideScrim')).toBeVisible();
  await page.setViewportSize({ width: 1280, height: 800 });
  await expect(page.locator('#bottomNav')).toBeHidden();
  await expect(page.locator('#side')).not.toHaveClass(/\bopen\b/);
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(page.locator('#bottomNav')).toBeVisible();
  await expect(page.locator('#sideScrim')).toBeHidden();
  await expect(page.locator('#side')).not.toBeInViewport();
});

test('the page\'s keys: Ctrl+K opens the palette on the workbench and the repositories from the overview, never over a dialog', async ({ page }) => {
  await workbench(page);
  await page.keyboard.press('Control+k');
  await expect(ui.palette(page)).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(page.locator('#paletteScrim')).toBeHidden();
  /* Over a dialog, the dialog keeps the reader. */
  await page.evaluate(() => document.querySelector('#newFileBtn').click());
  await expect(page.locator('#scrim')).toBeVisible();
  await page.keyboard.press('Control+k');
  await page.waitForTimeout(300);
  await expect(page.locator('#paletteScrim')).toBeHidden();
  await page.keyboard.press('Escape');
  await expect(page.locator('#scrim')).toBeHidden();
  await ui.rail(page, 'overview');
  await expect(page.locator('#page-overview')).toHaveClass(/active/);
  await page.keyboard.press('Control+k');
  await expect(page.locator('#page-repos')).toHaveClass(/active/);
});

test('the page\'s keys: Ctrl+F finds in the file open in the editor, Ctrl+S stages it', async ({ page }) => {
  await workbench(page, 'editor/src/a.js');
  await expect.poll(() => editorText(page)).toBe(FILES['src/a.js']);
  await page.evaluate(() => document.querySelector('#tab-editor .CodeMirror').CodeMirror.replaceRange('// a\n', { line: 0, ch: 0 }));
  await page.keyboard.press('Control+f');
  await expect(page.locator('#findBar')).toBeVisible();
  await page.keyboard.press('Escape');
  await page.keyboard.press('Control+s');
  await expect(page.locator('.toast.ok').filter({ hasText: 'Staged src/a.js' }).last()).toBeVisible();
  await expect(page.locator('#stagedCount')).toHaveText('1');
});

test('the page\'s keys: Ctrl+F and Ctrl+S leave a file previewed rather than edited to the browser', async ({ page }) => {
  await workbench(page, 'editor/art/logo.png');
  await expect(page.locator('#binaryPreview')).toBeVisible();
  await page.keyboard.press('Control+f');
  await page.keyboard.press('Control+s');
  await page.waitForTimeout(300);
  await expect(page.locator('#findBar')).toBeHidden();
  await expect(page.locator('#stagedCount')).not.toHaveText('1');
});

test('the page\'s keys: Ctrl+F with another section shown over the file open leaves that section to the browser', async ({ page }) => {
  await workbench(page, 'editor/src/a.js');
  await expect.poll(() => editorText(page)).toBe(FILES['src/a.js']);
  await page.evaluate(() => { location.hash = '#/sandbox/demo@main/commits'; });
  await expect(page.locator('#tab-commits')).toBeVisible();
  await page.keyboard.press('Control+f');
  await page.waitForTimeout(300);
  await expect(page.locator('#findBar')).toBeHidden();
  await expect(page.locator('#tab-commits')).toBeVisible();
});
