'use strict';

const { test, expect } = require('@playwright/test');
const { mockPublicAlphaApi } = require('./public-alpha-fixtures');

test.use({ serviceWorkers: 'block' });

/*
 * Unsaved drafts where a reader meets them: an edit kept once it rests and
 * offered when its file opens again, said to a screen reader as it appears,
 * and restored as an edit of the reader's; discarded, gone; an edit made
 * just before the page is left or hidden kept at once, for a page hidden can
 * be ended without being told it is left; and a kept draft that is not one
 * let go of, its file opening as it is.
 */

const TEXT = 'line one\nline two\n';
const KEY = 'nv_draft:sandbox/demo@main:src/a.js';

async function editor(page) {
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.route(url => /\/api\/repo\/sandbox\/demo\/file$/i.test(new URL(url).pathname), route => {
    const path = new URL(route.request().url()).searchParams.get('path');
    return route.fulfill({ json: { path, sha: 'a'.repeat(40), size: TEXT.length, content: Buffer.from(TEXT).toString('base64') } });
  });
  return errors;
}
const open = async page => {
  await page.goto('/#/sandbox/demo@main/editor/src/a.js');
  await expect.poll(() => value(page)).not.toBeNull();
};
const value = page => page.evaluate(() => { const e = document.querySelector('#tab-editor .CodeMirror'); return e && e.CodeMirror ? e.CodeMirror.getValue() : null; });
const type = (page, words) => page.evaluate(w => document.querySelector('#tab-editor .CodeMirror').CodeMirror.replaceRange(w, { line: 0, ch: 0 }), words);
const kept = page => page.evaluate(key => localStorage.getItem(key), KEY);

test('an edit is kept once it rests, offered when its file opens again, and restored as the reader\'s edit', async ({ page }) => {
  const errors = await editor(page);
  await open(page);
  await expect.poll(() => value(page)).toBe(TEXT);
  await type(page, 'TYPED ');
  await expect.poll(() => kept(page)).not.toBeNull();
  expect(JSON.parse(await kept(page)).content).toBe(`TYPED ${TEXT}`);
  await page.reload();
  await expect.poll(() => value(page)).toBe(TEXT);
  const bar = page.getByRole('status').filter({ hasText: 'Unsaved draft from' });
  await expect(bar).toBeVisible();
  await expect(page.locator('#commitFileBtn')).toBeDisabled();
  await bar.getByRole('button', { name: 'Restore' }).click();
  await expect.poll(() => value(page)).toBe(`TYPED ${TEXT}`);
  await expect(page.locator('#draftBar')).toHaveCount(0);
  await expect(page.locator('#commitFileBtn')).toBeEnabled();
  await expect(page.locator('#toasts .toast', { hasText: 'Draft restored' })).toBeVisible();
  expect(errors).toEqual([]);
});

/* Another file opened before an edit rests: the edit is kept for its own file, at once, and the other file keeps none. */
test('an edit not yet rested is kept for its own file when another is opened', async ({ page }) => {
  await editor(page);
  await open(page);
  await expect.poll(() => value(page)).toBe(TEXT);
  await type(page, 'TYPED ');
  await page.evaluate(() => { location.hash = '#/sandbox/demo@main/editor/src/b.js'; });
  await expect(page.locator('#filePath')).toHaveText('src/b.js');
  expect(JSON.parse(await kept(page)).content).toBe(`TYPED ${TEXT}`);
  await page.waitForTimeout(1500);
  expect(JSON.parse(await kept(page)).content).toBe(`TYPED ${TEXT}`);
  expect(await page.evaluate(() => localStorage.getItem('nv_draft:sandbox/demo@main:src/b.js'))).toBeNull();
});

test('a draft discarded is gone, and not offered again', async ({ page }) => {
  await editor(page);
  await page.addInitScript(([key]) => {
    if (!sessionStorage.getItem('seeded')) { sessionStorage.setItem('seeded', '1'); localStorage.setItem(key, JSON.stringify({ content: 'a draft', t: Date.now() - 60000 })); }
  }, [KEY]);
  await open(page);
  await page.locator('#draftBar').getByRole('button', { name: 'Discard' }).click();
  await expect(page.locator('#draftBar')).toHaveCount(0);
  expect(await kept(page)).toBeNull();
  expect(await value(page)).toBe(TEXT);
  await page.reload();
  await expect.poll(() => value(page)).toBe(TEXT);
  await expect(page.locator('#draftBar')).toHaveCount(0);
});

test('an edit made just before the page is hidden is kept at once', async ({ page }) => {
  await editor(page);
  await open(page);
  await expect.poll(() => value(page)).toBe(TEXT);
  await type(page, 'LAST ');
  /* Hidden before the edit rests -- as a phone's browser hides a tab it may end unannounced. */
  await page.evaluate(() => {
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'hidden' });
    document.dispatchEvent(new Event('visibilitychange'));
  });
  expect(JSON.parse(await kept(page))).toMatchObject({ content: `LAST ${TEXT}` });
});

test('an edit made just before the page is left is kept, and offered when the page comes back', async ({ page }) => {
  await editor(page);
  await open(page);
  await expect.poll(() => value(page)).toBe(TEXT);
  await type(page, 'LEFT ');
  expect(await kept(page)).toBeNull();
  await page.reload();
  await expect.poll(() => value(page)).toBe(TEXT);
  await expect(page.getByRole('status').filter({ hasText: 'Unsaved draft from' })).toBeVisible();
  expect(JSON.parse(await kept(page)).content).toBe(`LEFT ${TEXT}`);
});

test('a kept draft that is not one is let go of, and its file opens as it is', async ({ page }) => {
  const errors = await editor(page);
  await page.addInitScript(([key]) => {
    if (!sessionStorage.getItem('seeded')) { sessionStorage.setItem('seeded', '1'); localStorage.setItem(key, JSON.stringify({ content: 'half a draft' })); }
  }, [KEY]);
  await open(page);
  await expect.poll(() => value(page)).toBe(TEXT);
  await expect(page.locator('#draftBar')).toHaveCount(0);
  await expect.poll(() => kept(page)).toBeNull();
  await expect(page.locator('#toasts .toast.err, #toasts .toast', { hasText: /Invalid time|Error/ })).toHaveCount(0);
  expect(errors).toEqual([]);
});
