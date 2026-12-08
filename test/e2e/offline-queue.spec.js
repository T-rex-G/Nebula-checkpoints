'use strict';

const { test, expect } = require('@playwright/test');
const { mockPublicAlphaApi } = require('./public-alpha-fixtures');
const ui = require('./semantic');

test.use({ serviceWorkers: 'block' });

/*
 * Commits made while offline, where a reader meets them: queued and counted
 * on the bar, listed in the queue's dialog; sent in order once the page is
 * back online, the bar emptied and the sync said; a commit discarded while
 * the queue is being sent not sent; a commit the provider refuses kept and
 * marked with why; a sync that ends with no repository open ending quietly;
 * the head each commit made remembered and the tree read again; the bar
 * following the connection; clearing this browser's data emptying the queue
 * and its bar; and safeguards that freeze syncing holding back the page's
 * own sync, not the reader's.
 */

const FILES = { 'src/a.js': 'const a = 1;\n', 'src/b.js': 'const b = 2;\n' };
const shaOf = path => Buffer.from(path).toString('hex').padEnd(40, '0').slice(0, 40);

/* The sandbox's files; a commit is offline (`mode.offline`), held (`mode.hold`), refused (`mode.refuse(path)`), or taken. */
async function files(page, mode, scenario = {}) {
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current', ...scenario });
  if (mode.frozen) await page.route('**/api/safety', route => route.fulfill({ json: { readOnly: false, freezeSync: true, protected: {}, globalControls: false } }));
  const sent = [];
  const heads = [];
  const trees = [];
  page.on('request', request => { if (new URL(request.url()).pathname === '/api/repo/sandbox/demo/tree') trees.push(request.url()); });
  await page.route(url => new URL(url).pathname === '/api/repo/sandbox/demo/file', async route => {
    const request = route.request();
    if (request.method() === 'PUT') {
      if (mode.offline) return route.abort('internetdisconnected');
      const body = request.postDataJSON();
      sent.push(body.path);
      heads.push([body.path, body.expectedHeadSha]);
      if (mode.hold) await mode.hold;
      if (mode.refuse && mode.refuse(body.path)) return route.fulfill({ status: 409, json: { error: `The branch moved under ${body.path}` } });
      return route.fulfill({ json: { sha: 'e'.repeat(40), commit: 'c'.repeat(40) } });
    }
    const path = new URL(request.url()).searchParams.get('path');
    const text = FILES[path] || '';
    return route.fulfill({ json: { path, sha: shaOf(path), size: text.length, content: Buffer.from(text).toString('base64') } });
  });
  return { sent, errors, heads, trees };
}
const editorText = page => page.evaluate(() => {
  const editor = document.querySelector('#tab-editor .CodeMirror');
  return editor && editor.CodeMirror ? editor.CodeMirror.getValue() : null;
});
const type = (page, text) => page.evaluate(words => document.querySelector('#tab-editor .CodeMirror').CodeMirror.replaceRange(words, { line: 0, ch: 0 }), text);
/* A commit made while offline, and queued: the queue's count is the number it should now hold. */
async function commitOffline(page, path, count) {
  await page.goto(`/#/sandbox/demo@main/editor/${path}`);
  await expect.poll(() => editorText(page)).toBe(FILES[path]);
  await type(page, `// ${path}\n`);
  await page.evaluate(() => document.querySelector('#commitFileBtn').click());
  await ui.button(ui.dialog(page, 'Commit changes'), 'Commit \u2726').click();
  await expect(page.locator('.toast', { hasText: 'No connection \u2014 commit saved to the offline queue' }).last()).toBeVisible();
  await expect(page.locator('#queueCount')).toHaveText(String(count));
}
const backOnline = page => page.evaluate(() => window.dispatchEvent(new Event('online')));

test('commits made offline are queued and counted, then sent in order once back online, the bar emptied', async ({ page }) => {
  const mode = { offline: true };
  const { sent, errors } = await files(page, mode);
  await commitOffline(page, 'src/a.js', 1);
  await commitOffline(page, 'src/b.js', 2);
  await expect(page.locator('#netBar')).toBeVisible();
  await expect(page.locator('#netBarText')).toHaveText('2 queued commits pending');
  await expect(page.locator('#queueCount')).toHaveText('2');
  await page.locator('#queueOpenBtn').click();
  const dialog = ui.dialog(page, 'Offline commit queue');
  await expect(dialog.locator('.br-row .mono')).toHaveText(['src/a.js \u2192 main', 'src/b.js \u2192 main']);
  await expect(dialog.locator('.br-row .br-tag')).toHaveText(['pending', 'pending']);
  await page.locator('#modalOk').click();
  await expect(dialog).toHaveCount(0);
  mode.offline = false;
  await backOnline(page);
  await expect(page.locator('.toast', { hasText: '\u2726 Synced 2 queued commits' })).toBeVisible();
  expect(sent).toEqual(['src/a.js', 'src/b.js']);
  await expect(page.locator('#netBar')).toBeHidden();
  expect(errors).toEqual([]);
});

test('a sync remembers the head each commit made and reads the tree again: the next commit is made on that head', async ({ page }) => {
  const mode = { offline: true };
  const { heads, trees } = await files(page, mode);
  await commitOffline(page, 'src/a.js', 1);
  const read = trees.length;
  mode.offline = false;
  await backOnline(page);
  await expect(page.locator('.toast', { hasText: '\u2726 Synced 1 queued commit' })).toBeVisible();
  await expect.poll(() => trees.length).toBe(read + 1);
  await page.goto('/#/sandbox/demo@main/editor/src/b.js');
  await expect.poll(() => editorText(page)).toBe(FILES['src/b.js']);
  await type(page, '// b\n');
  await page.evaluate(() => document.querySelector('#commitFileBtn').click());
  await ui.button(ui.dialog(page, 'Commit changes'), 'Commit \u2726').click();
  await expect.poll(() => heads.length).toBe(2);
  expect(heads).toEqual([['src/a.js', 'a'.repeat(40)], ['src/b.js', 'c'.repeat(40)]]);
});

test('the bar follows the connection: shown offline, gone once back with nothing queued', async ({ page, context }) => {
  await files(page, {});
  await page.goto('/#/sandbox/demo@main/editor/src/a.js');
  await expect.poll(() => editorText(page)).toBe(FILES['src/a.js']);
  await expect(page.locator('#netBar')).toBeHidden();
  await context.setOffline(true);
  await expect(page.locator('#netBarText')).toHaveText('Offline \u2014 commits will be queued \u2726');
  await expect(page.locator('#netBar')).toBeVisible();
  await expect(page.locator('#queueOpenBtn')).toBeHidden();
  await context.setOffline(false);
  await expect(page.locator('#netBar')).toBeHidden();
});

test('clearing this browser\'s data empties the queue and its bar: nothing queued is sent after', async ({ page }) => {
  const mode = { offline: true };
  const { sent } = await files(page, mode);
  await commitOffline(page, 'src/a.js', 1);
  await (await ui.action(page, 'Settings')).click();
  await ui.button(await ui.settingsSection(page, 'Data'), 'Clear offline data').click();
  await expect(page.locator('.toast').last()).toContainText('Offline caches and queued commits cleared');
  await page.keyboard.press('Escape');
  await expect(page.locator('#netBar')).toBeHidden();
  await expect(page.locator('#queueCount')).toHaveText('0');
  await expect(page.locator('#queueOpenBtn')).toBeHidden();
  mode.offline = false;
  await backOnline(page);
  await page.waitForTimeout(600);
  expect(sent).toEqual([]);
});

test('a queued commit discarded while the queue is being sent is not sent', async ({ page }) => {
  const mode = { offline: true };
  const { sent } = await files(page, mode);
  await commitOffline(page, 'src/a.js', 1);
  await commitOffline(page, 'src/b.js', 2);
  let release;
  mode.hold = new Promise(resolve => { release = resolve; });
  mode.offline = false;
  await backOnline(page);
  await expect.poll(() => sent.length).toBe(1);
  await page.locator('#queueOpenBtn').click();
  const dialog = ui.dialog(page, 'Offline commit queue');
  await dialog.locator('.br-row', { hasText: 'src/b.js' }).getByRole('button', { name: 'Discard' }).click();
  await expect(dialog.locator('.br-row', { hasText: 'src/b.js' })).toHaveCount(0);
  release();
  await expect(page.locator('.toast', { hasText: '\u2726 Synced 1 queued commit' })).toBeVisible();
  await page.waitForTimeout(400);
  expect(sent).toEqual(['src/a.js']);
});

test('a queued commit the provider refuses is kept, marked failed with why, and the rest sent', async ({ page }) => {
  const mode = { offline: true, refuse: path => path === 'src/a.js' };
  const { sent } = await files(page, mode);
  await commitOffline(page, 'src/a.js', 1);
  await commitOffline(page, 'src/b.js', 2);
  mode.offline = false;
  await backOnline(page);
  await expect(page.locator('.toast', { hasText: '\u2726 Synced 1 queued commit' })).toBeVisible();
  expect(sent).toEqual(['src/a.js', 'src/b.js']);
  await expect(page.locator('#netBarText')).toHaveText('1 queued commit pending');
  await page.locator('#queueOpenBtn').click();
  const dialog = ui.dialog(page, 'Offline commit queue');
  const row = dialog.locator('.br-row');
  await expect(row.locator('.mono')).toHaveText('src/a.js \u2192 main');
  await expect(row.locator('.br-tag')).toHaveText('failed');
  await expect(row).toHaveAttribute('title', /The branch moved under src\/a\.js/);
  /* Nothing left that can be sent: no Sync now, and the failed commit discarded. */
  await expect(dialog.getByRole('button', { name: 'Sync now' })).toHaveCount(0);
  await row.getByRole('button', { name: 'Discard' }).click();
  await expect(row).toHaveCount(0);
  await expect(page.locator('#netBar')).toBeHidden();
});

test('a queue that syncs with no repository open is sent, and ends quietly', async ({ page }) => {
  const mode = { offline: true };
  const { sent, errors } = await files(page, mode);
  await commitOffline(page, 'src/a.js', 1);
  mode.offline = false;
  await page.goto('/');
  await page.reload();
  await expect(page.locator('.toast', { hasText: '\u2726 Synced 1 queued commit' })).toBeVisible();
  await page.waitForTimeout(400);
  expect(sent).toEqual(['src/a.js']);
  expect(errors).toEqual([]);
});

test('safeguards that freeze syncing hold back the page\'s own sync; the reader\'s Sync now still sends', async ({ page }) => {
  const mode = { offline: true, frozen: true };
  const { sent } = await files(page, mode);
  await commitOffline(page, 'src/a.js', 1);
  mode.offline = false;
  await backOnline(page);
  await page.waitForTimeout(600);
  expect(sent).toEqual([]);
  await expect(page.locator('#netBarText')).toHaveText('1 queued commit pending');
  await page.locator('#queueOpenBtn').click();
  await ui.button(ui.dialog(page, 'Offline commit queue'), 'Sync now').click();
  await expect(ui.dialog(page, 'Offline commit queue')).toHaveCount(0);
  await expect(page.locator('.toast', { hasText: '\u2726 Synced 1 queued commit' })).toBeVisible();
  expect(sent).toEqual(['src/a.js']);
});
