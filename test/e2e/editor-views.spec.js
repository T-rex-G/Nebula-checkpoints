'use strict';

const { test, expect } = require('@playwright/test');
const { mockPublicAlphaApi } = require('./public-alpha-fixtures');

test.use({ serviceWorkers: 'block' });

/*
 * The views of the file open where a reader meets them: the editor, a
 * Markdown file's preview and the diff of unsaved edits, one shown at a
 * time whichever buttons are pressed in whatever order; the diff's button
 * saying whether the diff is shown; the diff marking a gap only where lines
 * are left out; the preview drawn without the styles or scripts a file
 * carries; and another file opened showing its editor.
 */

const TEXT = '# Title\n\nline two\nline three\n';

async function editor(page, file = 'README.md') {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.route(url => /\/api\/repo\/sandbox\/demo\/file$/i.test(new URL(url).pathname), route => {
    const path = new URL(route.request().url()).searchParams.get('path');
    return route.fulfill({ json: { path, sha: 'a'.repeat(40), size: TEXT.length, content: Buffer.from(TEXT).toString('base64') } });
  });
  await page.goto(`/#/sandbox/demo@main/editor/${file}`);
  await expect.poll(() => value(page)).toBe(TEXT);
}
const value = page => page.evaluate(() => { const e = document.querySelector('#tab-editor .CodeMirror'); return e && e.CodeMirror ? e.CodeMirror.getValue() : null; });
const edit = page => page.evaluate(() => document.querySelector('#tab-editor .CodeMirror').CodeMirror.replaceRange('<b>new</b> ', { line: 2, ch: 0 }));
/* Which of the three is shown: exactly one, always. */
const views = async page => {
  const shown = [];
  if (await page.locator('#editorHost').isVisible()) shown.push('editor');
  if (await page.locator('#mdPreview').isVisible()) shown.push('preview');
  if (await page.locator('#editDiff').isVisible()) shown.push('diff');
  return shown;
};
const diffButton = page => page.getByRole('button', { name: 'Diff unsaved edits' });
const previewButton = page => page.locator('#mdPreviewBtn');

test('the preview and the diff, in whatever order, are never shown together or over the editor', async ({ page }) => {
  await editor(page);
  await edit(page);
  await previewButton(page).click();
  expect(await views(page)).toEqual(['preview']);
  await expect(previewButton(page)).toHaveText('Edit');
  await diffButton(page).click();
  expect(await views(page)).toEqual(['diff']);
  await expect(diffButton(page)).toHaveAttribute('aria-pressed', 'true');
  await expect(previewButton(page)).toHaveText('Preview');
  await diffButton(page).click();
  expect(await views(page)).toEqual(['editor']);
  await expect(diffButton(page)).toHaveAttribute('aria-pressed', 'false');
  await diffButton(page).click();
  await previewButton(page).click();
  expect(await views(page)).toEqual(['preview']);
  await previewButton(page).click();
  expect(await views(page)).toEqual(['editor']);
});

test('the diff shows the lines changed, as text, and marks a gap only where lines are left out', async ({ page }) => {
  await editor(page);
  await edit(page);
  await diffButton(page).click();
  const lines = await page.locator('#editDiffBody span').allTextContents();
  /* The first line shown is the file's first: nothing is left out above it. */
  expect(lines[0]).toBe('  # Title');
  expect(lines).toContain('\u2212 line two');
  expect(lines).toContain('+ <b>new</b> line two');
  await expect(page.locator('#editDiffBody b')).toHaveCount(0);
  await expect(page.locator('#editDiffBody .add')).toHaveCount(1);
  await expect(page.locator('#editDiffBody .del')).toHaveCount(1);
});

test('a Markdown file\'s preview draws it, without the styles or scripts it carries, its links opening apart', async ({ page }) => {
  await editor(page);
  await page.evaluate(() => document.querySelector('#tab-editor .CodeMirror').CodeMirror.setValue('# Heading\n\n<style>body{display:none}</style>\n\n<p style="color:red" onclick="alert(1)">styled</p>\n\n[out](https://example.test/)\n'));
  await previewButton(page).click();
  const preview = page.locator('#mdPreview');
  await expect(preview.locator('h1')).toHaveText('Heading');
  await expect(preview.locator('style, [style], [onclick]')).toHaveCount(0);
  await expect(preview.getByRole('link', { name: 'out' })).toHaveAttribute('target', '_blank');
  await expect(preview.getByRole('link', { name: 'out' })).toHaveAttribute('rel', 'noopener noreferrer nofollow');
});

test('another file opened shows its editor, whichever view was shown', async ({ page }) => {
  await editor(page);
  await edit(page);
  await diffButton(page).click();
  expect(await views(page)).toEqual(['diff']);
  await page.goto('/#/sandbox/demo@main/editor/src/a.js');
  await expect.poll(() => value(page)).toBe(TEXT);
  expect(await views(page)).toEqual(['editor']);
  await expect(diffButton(page)).toHaveAttribute('aria-pressed', 'false');
  await expect(diffButton(page)).toBeDisabled();
  await expect(previewButton(page)).toBeHidden();
});
