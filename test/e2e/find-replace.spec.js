'use strict';

const { test, expect } = require('@playwright/test');
const { mockPublicAlphaApi } = require('./public-alpha-fixtures');

test.use({ serviceWorkers: 'block' });

/*
 * Find and replace where a reader meets it, in the file open: every match
 * found and stepped through, its controls named and its toggles saying
 * whether they are on; opened by the keyboard with what is selected, placed
 * under the editor's own bar and closed by its button; a replacement landing
 * where the match is now after the reader has typed, by its button or Enter;
 * a regular expression replaced from its match, its surroundings counted,
 * and one that is not a pattern said; Escape giving the editor its focus
 * back; and a file in a repository the reader cannot change searched, not
 * offered to be rewritten.
 */

const TEXT = 'foo bar foo\nbaz foo\nbar foo\n';

/* The file `src/a.js`, holding `text`, open in the editor of `repository`. */
async function editor(page, { text = TEXT, repository = 'sandbox/demo' } = {}) {
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.route(url => /\/api\/repo\/(sandbox\/demo|octo\/spoon-knife)\/file$/i.test(new URL(url).pathname), route => {
    const path = new URL(route.request().url()).searchParams.get('path');
    return route.fulfill({ json: { path, sha: 'a'.repeat(40), size: text.length, content: Buffer.from(text).toString('base64') } });
  });
  await page.goto(`/#/${repository}@main/editor/src/a.js`);
  await expect.poll(() => value(page)).toBe(text);
  return errors;
}
const value = page => page.evaluate(() => {
  const editor = document.querySelector('#tab-editor .CodeMirror');
  return editor && editor.CodeMirror ? editor.CodeMirror.getValue() : null;
});
const selected = page => page.evaluate(() => document.querySelector('#tab-editor .CodeMirror').CodeMirror.getSelection());
const typeAt = (page, words, line, ch) => page.evaluate(([w, l, c]) => document.querySelector('#tab-editor .CodeMirror').CodeMirror.replaceRange(w, { line: l, ch: c }), [words, line, ch]);
const findField = page => page.getByRole('textbox', { name: 'Find in file', exact: true });
const count = page => page.locator('#findCount');
async function find(page, query) {
  await page.locator('#findBtn').click();
  await findField(page).fill(query);
  await expect(count(page)).not.toHaveText('0/0');
}

test('every match is found and stepped through, by its named controls and by keys', async ({ page }) => {
  const errors = await editor(page);
  await find(page, 'foo');
  await expect(count(page)).toHaveText('1/4');
  await expect(findField(page)).toHaveAttribute('aria-describedby', 'findCount');
  await expect(page.locator('#tab-editor .cm-find-match')).toHaveCount(4);
  await page.getByRole('button', { name: 'Next match', exact: true }).click();
  await expect(count(page)).toHaveText('2/4');
  await findField(page).press('Enter');
  await expect(count(page)).toHaveText('3/4');
  await findField(page).press('Shift+Enter');
  await expect(count(page)).toHaveText('2/4');
  await page.getByRole('button', { name: 'Previous match', exact: true }).click();
  await expect(count(page)).toHaveText('1/4');
  await page.getByRole('button', { name: 'Previous match', exact: true }).click();
  await expect(count(page)).toHaveText('4/4');
  const matchCase = page.getByRole('button', { name: 'Match case', exact: true });
  await expect(matchCase).toHaveAttribute('aria-pressed', 'false');
  await findField(page).fill('Foo');
  await matchCase.click();
  await expect(matchCase).toHaveAttribute('aria-pressed', 'true');
  await expect(count(page)).toHaveText('0/0');
  await expect(page.getByRole('button', { name: 'Regular expression', exact: true })).toHaveAttribute('aria-pressed', 'false');
  for (const name of ['Replace with']) await expect(page.getByRole('textbox', { name, exact: true })).toBeVisible();
  for (const name of ['Replace this match', 'Replace all']) await expect(page.getByRole('button', { name, exact: true })).toBeVisible();
  expect(errors).toEqual([]);
});

test('a replacement lands where the match is now, after the reader has typed', async ({ page }) => {
  await editor(page);
  await find(page, 'foo');
  await expect(count(page)).toHaveText('1/4');
  /* The reader types at the start of the file with the bar open. */
  await typeAt(page, 'XYZ', 0, 0);
  await page.getByRole('textbox', { name: 'Replace with', exact: true }).fill('Q');
  await page.getByRole('button', { name: 'Replace this match', exact: true }).click();
  await expect.poll(() => value(page)).toBe('XYZQ bar foo\nbaz foo\nbar foo\n');
  await expect(count(page)).toHaveText('1/3');
  expect(await selected(page)).toBe('foo');
  /* Enter in the replacement field replaces the match in hand. */
  await page.getByRole('textbox', { name: 'Replace with', exact: true }).press('Enter');
  await expect.poll(() => value(page)).toBe('XYZQ bar Q\nbaz foo\nbar foo\n');
  await page.getByRole('textbox', { name: 'Replace with', exact: true }).fill('Q');
  await page.getByRole('button', { name: 'Replace all', exact: true }).click();
  await expect.poll(() => value(page)).toBe('XYZQ bar Q\nbaz Q\nbar Q\n');
  await expect(page.locator('.toast', { hasText: 'Replaced 2 occurrences \u2014 remember to commit or stage' })).toBeVisible();
  await expect(count(page)).toHaveText('0/0');
});

test('a regular expression is replaced from its match, what is around it counted; one that is not a pattern is said', async ({ page }) => {
  await editor(page);
  await page.locator('#findBtn').click();
  await page.getByRole('button', { name: 'Regular expression', exact: true }).click();
  await findField(page).fill('(?<=bar )(f)oo');
  await expect(count(page)).toHaveText('1/2');
  await page.getByRole('textbox', { name: 'Replace with', exact: true }).fill('[$1$&]');
  await page.getByRole('button', { name: 'Replace all', exact: true }).click();
  await expect.poll(() => value(page)).toBe('foo bar [ffoo]\nbaz foo\nbar [ffoo]\n');
  await findField(page).fill('(');
  await expect(count(page)).toHaveText('Invalid');
  await expect(findField(page)).toHaveAttribute('aria-invalid', 'true');
  await expect(page.locator('#tab-editor .cm-find-match')).toHaveCount(0);
  /* Said in the red the page says refusals in. */
  const red = await page.evaluate(() => {
    const probe = document.createElement('span');
    probe.style.color = 'var(--status-critical-solid)';
    document.body.appendChild(probe);
    const color = getComputedStyle(probe).color;
    probe.remove();
    return color;
  });
  expect(await count(page).evaluate(el => getComputedStyle(el).color)).toBe(red);
  await findField(page).fill('baz');
  await expect(count(page)).toHaveText('1/1');
  await expect(findField(page)).not.toHaveAttribute('aria-invalid', 'true');
});

test('Escape closes the bar and gives the editor its focus back', async ({ page }) => {
  await editor(page);
  await find(page, 'foo');
  await findField(page).press('Escape');
  await expect(page.locator('#findBar')).toBeHidden();
  /* Asked of the editor itself: a phone's editor takes input in other markup than a desk's. */
  await expect.poll(() => page.evaluate(() => document.querySelector('#tab-editor .CodeMirror').CodeMirror.hasFocus())).toBe(true);
  await expect(page.locator('#tab-editor .cm-find-match')).toHaveCount(0);
  /* Closed before a typed query rests: nothing is searched once it would have. */
  await page.locator('#findBtn').click();
  await findField(page).fill('bar');
  await findField(page).press('Escape');
  await page.waitForTimeout(500);
  await expect(page.locator('#tab-editor .cm-find-match')).toHaveCount(0);
  await page.evaluate(() => document.querySelector('#tab-editor .CodeMirror').CodeMirror.setCursor({ line: 0, ch: 0 }));
  /* Typing goes on in the file, where it was left. */
  await page.keyboard.type('Z');
  expect(await value(page)).not.toBe(TEXT);
});

test('the keyboard opens the bar with what is selected, under the editor\'s own bar, and its Close button closes it', async ({ page }) => {
  await editor(page);
  await page.evaluate(() => {
    const cm = document.querySelector('#tab-editor .CodeMirror').CodeMirror;
    cm.focus();
    cm.setSelection({ line: 1, ch: 0 }, { line: 1, ch: 3 });
  });
  await page.keyboard.press('ControlOrMeta+f');
  await expect(findField(page)).toBeFocused();
  await expect(findField(page)).toHaveValue('baz');
  await expect(count(page)).toHaveText('1/1');
  /* Placed where the editor's bar ends, so neither covers the other. */
  const placed = await page.evaluate(() => {
    const bar = document.querySelector('.editor-bar');
    const top = parseFloat(getComputedStyle(bar).top);
    return [getComputedStyle(document.querySelector('#findBar')).getPropertyValue('--findtop').trim(), `${(Number.isFinite(top) ? top : 74) + bar.offsetHeight}px`,
      document.querySelector('#findBar').getBoundingClientRect().top >= bar.getBoundingClientRect().bottom - 0.5];
  });
  expect(placed[0]).toBe(placed[1]);
  expect(placed[2]).toBe(true);
  await page.getByRole('button', { name: 'Close find panel', exact: true }).click();
  await expect(page.locator('#findBar')).toBeHidden();
  await expect(page.locator('#tab-editor .cm-find-match')).toHaveCount(0);
});

test('a file in a repository the reader cannot change is searched, and not offered to be rewritten', async ({ page }) => {
  await editor(page, { repository: 'Octo/Spoon-Knife' });
  await expect(page.locator('body')).toHaveClass(/repo-visitor/);
  await find(page, 'foo');
  await expect(count(page)).toHaveText('1/4');
  await expect(page.locator('#replaceRow')).toBeHidden();
  await expect(page.locator('#replaceAll')).toBeHidden();
  await expect(page.getByRole('button', { name: 'Replace all', exact: true })).toHaveCount(0);
  await findField(page).press('Enter');
  await expect(count(page)).toHaveText('2/4');
  expect(await value(page)).toBe(TEXT);
});

/*
 * The editor is made once and kept: it is read-only while somebody else's
 * repository is open, and writable again once the reader's own is opened in
 * its place.
 */
test('the editor kept from a repository the reader cannot change is writable again for one they can', async ({ page }) => {
  await editor(page, { repository: 'Octo/Spoon-Knife' });
  const readOnly = () => page.evaluate(() => document.querySelector('#tab-editor .CodeMirror').CodeMirror.getOption('readOnly'));
  expect(await readOnly()).toBe(true);
  await page.evaluate(() => { location.hash = '#/sandbox/demo@main/editor/src/a.js'; });
  await expect(page.locator('#workRepoName')).toHaveText('sandbox/demo');
  await expect(page.locator('body')).not.toHaveClass(/repo-visitor/);
  await expect.poll(readOnly).toBe(false);
});
