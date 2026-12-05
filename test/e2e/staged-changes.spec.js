'use strict';

const { test, expect } = require('@playwright/test');
const { HEAD_SHA, mockPublicAlphaApi } = require('./public-alpha-fixtures');
const ui = require('./semantic');

test.use({ serviceWorkers: 'block' });

/*
 * The staged changes where a reader meets them: a commit the provider took
 * while something else was staged is said, and only what it took leaves the
 * staged changes, its head the next review's; Unstage takes away the change
 * pressed even after the list was reordered beneath it, which is drawn again
 * as it changes; one change is said as one, and a commit named only when the
 * provider names it; the panel takes focus and gives it back; a commit
 * refused for want of a connection is kept in the offline queue; and leaving
 * for the repositories, or leaving the page, with something waiting asks
 * first.
 */

const FILES = { 'src/a.js': 'const a = 1;\n', 'src/b.js': 'const b = 2;\n' };
async function workbench(page, { put, batch } = {}) {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  const sent = [];
  /* Every read the page makes, by path, for the checks of what it reads again. */
  sent.reads = [];
  page.on('request', request => { if (request.method() === 'GET') sent.reads.push(new URL(request.url()).pathname); });
  await page.route(url => new URL(url).pathname === '/api/repo/sandbox/demo/file', async route => {
    const request = route.request();
    if (request.method() === 'PUT') {
      sent.push(['PUT', request.postDataJSON()]);
      return put ? put(route) : route.fulfill({ json: { sha: 'e'.repeat(40), commit: 'c'.repeat(40) } });
    }
    const path = new URL(request.url()).searchParams.get('path');
    if (!(path in FILES)) return route.fulfill({ status: 404, json: { error: 'Not found' } });
    return route.fulfill({ json: { path, sha: `${path.replace(/\W/g, '')}`.padEnd(40, '0').slice(0, 40), size: FILES[path].length, content: Buffer.from(FILES[path]).toString('base64') } });
  });
  await page.route(url => new URL(url).pathname === '/api/repo/sandbox/demo/batch', async route => {
    sent.push(['POST', route.request().postDataJSON()]);
    return batch ? batch(route) : route.fulfill({ json: { commit: 'c'.repeat(40) } });
  });
  return sent;
}
const editorText = page => page.evaluate(() => {
  const editor = document.querySelector('#tab-editor .CodeMirror');
  return editor && editor.CodeMirror ? editor.CodeMirror.getValue() : null;
});
async function stageEdit(page, path, words) {
  await page.evaluate(to => { location.hash = `#/sandbox/demo@main/editor/${to}`; }, path);
  await expect(page.locator('#filePath')).toHaveText(path);
  await expect.poll(() => editorText(page)).not.toBe('Loading\u2026');
  await page.evaluate(text => document.querySelector('#tab-editor .CodeMirror').CodeMirror.replaceRange(text, { line: 0, ch: 0 }), words);
  await page.evaluate(() => document.querySelector('#stageFileBtn').click());
  await expect(page.locator('.toast.ok').filter({ hasText: `Staged ${path}` }).last()).toBeVisible();
}
async function begin(page) {
  await page.goto('/#/sandbox/demo@main/editor/src/a.js');
  await expect.poll(() => editorText(page)).toBe(FILES['src/a.js']);
}
const listed = page => page.locator('#stageList .stage-path');
async function review(page) {
  await page.evaluate(() => document.querySelector('#stagedBtn').click());
  await expect(page.locator('#stagePanel')).toBeVisible();
  await page.getByRole('button', { name: 'Review staged changes', exact: true }).click();
  return ui.dialog(page, 'Review staged changes');
}

test('a commit taken while another change was staged is said, and only what it took leaves the staged changes', async ({ page }) => {
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  const sent = await workbench(page, { put: async route => { await gate; return route.fulfill({ json: { sha: 'e'.repeat(40), commit: 'c'.repeat(40) } }); } });
  await begin(page);
  await stageEdit(page, 'src/a.js', '// a\n');
  const dialog = await review(page);
  await expect(dialog).toContainText(HEAD_SHA);
  await ui.button(dialog, 'Commit 1 change').click();
  await expect.poll(() => sent.length).toBe(1);
  /* While it is out, the reader puts the panel away and stages another file. */
  await page.keyboard.press('Escape');
  await stageEdit(page, 'src/b.js', '// b\n');
  release();
  await expect(page.locator('.toast.ok').filter({ hasText: '\u2726 1 change committed as ccccccc' })).toBeVisible();
  await expect(page.locator('#stagedCount')).toHaveText('1');
  const next = await review(page);
  await expect(listed(page)).toHaveText(['src/b.js']);
  await expect(next).toContainText('c'.repeat(40));
  await expect(next).not.toContainText('src/a.js');
});

test('Unstage takes away the change pressed, even after the list was reordered beneath it', async ({ page }) => {
  await workbench(page);
  await begin(page);
  await stageEdit(page, 'src/a.js', '// a\n');
  await stageEdit(page, 'src/b.js', '// b\n');
  await page.evaluate(() => { location.hash = '#/sandbox/demo@main/editor/src/a.js'; });
  await expect(page.locator('#filePath')).toHaveText('src/a.js');
  await expect.poll(() => editorText(page)).toBe(FILES['src/a.js']);
  await page.evaluate(() => document.querySelector('#tab-editor .CodeMirror').CodeMirror.replaceRange('// again\n', { line: 0, ch: 0 }));
  await page.evaluate(() => document.querySelector('#stagedBtn').click());
  await expect(listed(page)).toHaveText(['src/a.js', 'src/b.js']);
  await expect(page.locator('#stageList .stage-x svg')).toHaveCount(2);
  /* Staged again with the panel open -- Ctrl+S from the editor -- a goes to the end, and the list shows it. */
  await page.evaluate(() => document.querySelector('#stageFileBtn').click());
  await expect(listed(page)).toHaveText(['src/b.js', 'src/a.js']);
  await page.locator('#stageList .stage-item', { hasText: 'src/a.js' }).getByRole('button', { name: 'Unstage', exact: true }).click();
  await expect(listed(page)).toHaveText(['src/b.js']);
  await expect(page.locator('#stagedCount')).toHaveText('1');
});

test('a commit is said by its count, and named only when the provider names it', async ({ page }) => {
  const sent = await workbench(page, { batch: route => route.fulfill({ json: {} }) });
  await begin(page);
  await stageEdit(page, 'src/a.js', '// a\n');
  await stageEdit(page, 'src/b.js', '// b\n');
  const dialog = await review(page);
  await expect(dialog).toContainText('Batch commit (2 changes) via Nebulaverse-X');
  await ui.button(dialog, 'Commit 2 changes').click();
  await expect(page.locator('.toast.ok').filter({ hasText: /2 changes committed$/ })).toBeVisible();
  await expect(page.locator('.toast').filter({ hasText: 'undefin' })).toHaveCount(0);
  expect([...sent]).toEqual([['POST', expect.objectContaining({ branch: 'main', message: 'Batch commit (2 changes) via Nebulaverse-X', expectedHeadSha: HEAD_SHA, ops: [
    { op: 'put', path: 'src/a.js', content: '// a\nconst a = 1;\n' }, { op: 'put', path: 'src/b.js', content: '// b\nconst b = 2;\n' }] })]]);
  await expect(page.locator('#stagedCount')).toBeHidden();
  await expect(page.locator('#stagePanel')).toBeHidden();
});

test('the panel takes focus as it opens and gives it back as it closes', async ({ page }) => {
  await workbench(page);
  await begin(page);
  await stageEdit(page, 'src/a.js', '// a\n');
  await page.locator('#stagedBtn').focus();
  await page.keyboard.press('Enter');
  await expect(page.locator('#stagePanel')).toBeVisible();
  await expect(page.locator('#stageCommitBtn')).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(page.locator('#stagePanel')).toBeHidden();
  await expect(page.locator('#stagedBtn')).toBeFocused();
  await page.locator('#stagedBtn').focus();
  await page.keyboard.press('Enter');
  await page.locator('#stageList').getByRole('button', { name: 'Unstage', exact: true }).click();
  await expect(page.locator('#stageList')).toContainText('Nothing staged yet.');
  await page.locator('#stageClose').click();
  await expect(page.locator('#stagePanel')).toBeHidden();
  await page.evaluate(() => document.querySelector('#stagedBtn').click());
  await expect(page.locator('#stagePanel')).toBeVisible();
  /*
   * A press on the dimmed page beside the panel puts it away. On a phone the
   * panel fills the screen once it has slid in, so there is no page beside it
   * to press: the close button and Escape, above, are how it is put away.
   */
  await page.locator('#stagePanel').evaluate(panel => Promise.all(panel.getAnimations().map(animation => animation.finished)));
  const panel = await page.locator('#stagePanel').boundingBox();
  if (panel.x >= 8) {
    await page.locator('#stageScrim').click({ position: { x: Math.floor(panel.x / 2), y: 4 } });
    await expect(page.locator('#stagePanel')).toBeHidden();
  } else {
    expect(panel.width).toBeGreaterThanOrEqual(page.viewportSize().width - 1);
    await page.keyboard.press('Escape');
    await expect(page.locator('#stagePanel')).toBeHidden();
  }
  await page.locator('#stagedBtn').focus();
  await page.keyboard.press('Enter');
  await expect(page.locator('#stageClose')).toBeFocused();
});

test('a commit refused for want of a connection is kept in the offline queue, and nothing is left staged', async ({ page }) => {
  await workbench(page, { put: route => route.abort('internetdisconnected') });
  await begin(page);
  await stageEdit(page, 'src/a.js', '// a\n');
  const dialog = await review(page);
  await ui.button(dialog, 'Commit 1 change').click();
  await expect(page.locator('.toast.ok').filter({ hasText: 'commit saved to the offline queue' })).toBeVisible();
  await expect(page.locator('#stageList')).toContainText('Nothing staged yet.');
  await expect(page.locator('#stagedCount')).toBeHidden();
  await expect(page.getByRole('button', { name: 'Review staged changes', exact: true })).toBeEnabled();
});

/* The same line diff shows the editor's unsaved edits against the version loaded, with two lines of context. */
test('the editor shows its unsaved edits against the version it loaded', async ({ page }) => {
  await workbench(page);
  await begin(page);
  await page.evaluate(() => document.querySelector('#tab-editor .CodeMirror').CodeMirror.setValue('// added\nconst a = 2;\n'));
  await page.evaluate(() => document.querySelector('#diffBtn').click());
  await expect(page.locator('#editDiff')).toBeVisible();
  await expect(page.locator('#editDiffBody span.add')).toHaveText(['+ // added', '+ const a = 2;']);
  await expect(page.locator('#editDiffBody span.del')).toHaveText(['\u2212 const a = 1;']);
  await page.evaluate(() => document.querySelector('#diffBtn').click());
  await expect(page.locator('#editDiff')).toBeHidden();
  await page.evaluate(() => document.querySelector('#tab-editor .CodeMirror').CodeMirror.setValue('const a = 1;\n'));
  await page.evaluate(() => document.querySelector('#diffBtn').click());
  await expect(page.locator('#editDiffBody')).toHaveText('No changes vs the loaded version.');
});

test('the review reads each file as text against its commit and the message typed; a commit taken clears the message and reads the tree and rate again', async ({ page }) => {
  const sent = await workbench(page);
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  await page.route(url => new URL(url).pathname === '/api/repo/sandbox/demo/file' && new URL(url).searchParams.get('ref') === HEAD_SHA, async route => { await gate; return route.fallback(); });
  await begin(page);
  await page.evaluate(() => document.querySelector('#tab-editor .CodeMirror').CodeMirror.setValue('const a = 2;\n'));
  await page.evaluate(() => document.querySelector('#stageFileBtn').click());
  await page.evaluate(() => document.querySelector('#stagedBtn').click());
  await page.locator('#stageMsg').fill('Tidy a');
  const button = page.locator('#stageCommitBtn');
  await button.click();
  /* While each file is read, the button says so and cannot be pressed again. */
  await expect(button).toBeDisabled();
  await expect(button).toHaveText('Preparing review\u2026');
  release();
  const dialog = ui.dialog(page, 'Review staged changes');
  await expect(dialog.locator('.diff-patch .del')).toHaveText(['- const a = 1;']);
  await expect(dialog.locator('.diff-patch .add')).toHaveText(['+ const a = 2;']);
  await expect(dialog).toContainText('Tidy a');
  const reads = path => sent.reads.filter(read => read === path).length;
  const trees = reads('/api/repo/sandbox/demo/tree');
  const rates = reads('/api/rate');
  await ui.button(dialog, 'Commit 1 change').click();
  await expect(page.locator('.toast.ok').filter({ hasText: '1 change committed' })).toBeVisible();
  expect(sent[0][1]).toMatchObject({ path: 'src/a.js', message: 'Tidy a' });
  await expect(page.locator('#stageMsg')).toHaveValue('');
  await expect.poll(() => reads('/api/repo/sandbox/demo/tree')).toBeGreaterThan(trees);
  await expect.poll(() => reads('/api/rate')).toBeGreaterThan(rates);
  await expect(button).toBeEnabled();
  await expect(button).toHaveText('Review staged changes');
});

test('a change made while the commit is being made ready refuses it', async ({ page }) => {
  const sent = await workbench(page);
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  const asked = [];
  await page.route(url => new URL(url).pathname === '/api/security/csrf', async route => { asked.push(1); await gate; return route.fallback(); });
  await begin(page);
  await stageEdit(page, 'src/a.js', '// a\n');
  const dialog = await review(page);
  await ui.button(dialog, 'Commit 1 change').click();
  await expect.poll(() => asked.length).toBe(1);
  await stageEdit(page, 'src/b.js', '// b\n');
  release();
  await expect(page.locator('#trustErrorBackdrop')).toContainText('Review again before committing');
  expect([...sent]).toEqual([]);
});

test('the staged changes are let go with the repository, once the reader agrees to lose them', async ({ page }) => {
  await workbench(page);
  await begin(page);
  await stageEdit(page, 'src/a.js', '// a\n');
  await expect(page.locator('#stagedCount')).toHaveText('1');
  /* Leaving for the repositories asks first; refused, the reader stays and nothing is lost. */
  const asked = [];
  page.once('dialog', dialog => { asked.push(dialog.message()); return dialog.dismiss(); });
  await page.evaluate(() => document.querySelector('#backBtn').click());
  await expect.poll(() => asked).toEqual(['You have staged changes that will be lost. Leave anyway?']);
  await expect(page.locator('#page-work.active')).toBeVisible();
  await expect(page.locator('#stagedCount')).toHaveText('1');
  page.on('dialog', dialog => dialog.accept());
  await page.evaluate(() => document.querySelector('#backBtn').click());
  await expect(page.locator('#page-repos.active')).toBeVisible();
  /* Back in the repository, nothing is staged and nothing is counted. */
  await page.evaluate(() => { location.hash = '#/sandbox/demo@main/files'; });
  await expect(page.locator('#page-work.active')).toBeVisible();
  await expect(page.locator('#stagedCount')).toBeHidden();
  await page.evaluate(() => document.querySelector('#stagedBtn').click());
  await expect(page.locator('#stageList')).toContainText('Nothing staged yet.');
});

/*
 * The page closed as a reader leaves it, and whether it asked first. A press
 * on the page comes first, as a reader's would: a browser asks only of a page
 * that was used.
 */
async function leaves(page) {
  await page.locator('#filePath').click();
  let asked = false;
  page.on('dialog', dialog => { if (dialog.type() === 'beforeunload') asked = true; return dialog.accept(); });
  const closed = page.waitForEvent('close');
  await page.close({ runBeforeUnload: true });
  await closed;
  return asked;
}

test('leaving the page with a change staged or an edit unsaved asks first, and with nothing waiting asks nothing', async ({ page, context }) => {
  await workbench(page);
  await begin(page);
  await stageEdit(page, 'src/a.js', '// staged\n');
  /* Another file open, unedited: only the staged change is waiting. */
  await page.evaluate(() => { location.hash = '#/sandbox/demo@main/editor/src/b.js'; });
  await expect.poll(() => editorText(page)).toBe(FILES['src/b.js']);
  expect(await leaves(page)).toBe(true);

  const edited = await context.newPage();
  await workbench(edited);
  await begin(edited);
  await edited.evaluate(() => document.querySelector('#tab-editor .CodeMirror').CodeMirror.replaceRange('// unsaved\n', { line: 0, ch: 0 }));
  expect(await leaves(edited)).toBe(true);

  const idle = await context.newPage();
  await workbench(idle);
  await begin(idle);
  expect(await leaves(idle)).toBe(false);
});

test('a file created by a commit is offered by the palette', async ({ page }) => {
  await workbench(page);
  let committed = false;
  await page.route(url => new URL(url).pathname === '/api/repo/sandbox/demo/files', route => route.fulfill({ json: { files: committed ? ['src/a.js', 'src/b.js', 'docs/new.md'] : ['src/a.js', 'src/b.js'], truncated: false } }));
  await page.route(url => new URL(url).pathname === '/api/repo/sandbox/demo/file', route => {
    if (route.request().method() === 'PUT') committed = true;
    return route.fallback();
  });
  await page.goto('/#/sandbox/demo@main/files');
  await page.locator('#page-work.active').waitFor();
  /* The palette reads the files once. */
  await (await ui.action(page, 'Command palette')).click();
  await page.locator('#paletteInput').fill('.js');
  await expect(page.locator('#paletteList .pal-item span.mono')).toHaveText(['src/a.js', 'src/b.js']);
  await page.keyboard.press('Escape');
  await page.locator('#newFileBtn').evaluate(button => button.click());
  const create = ui.dialog(page, 'New file');
  await create.locator('#nfPath').fill('docs/new.md');
  await ui.button(create, 'Stage file').click();
  await page.getByRole('button', { name: 'Review staged changes', exact: true }).click();
  await ui.button(ui.dialog(page, 'Review staged changes'), 'Commit 1 change').click();
  await expect(page.locator('.toast.ok').filter({ hasText: 'Created docs/new.md' })).toBeVisible();
  await (await ui.action(page, 'Command palette')).click();
  await page.locator('#paletteInput').fill('new.md');
  await expect(page.locator('#paletteList .pal-item span.mono')).toHaveText(['docs/new.md']);
});
