'use strict';

const { test, expect } = require('@playwright/test');
const AxeBuilder = require('@axe-core/playwright').default;
const { mockPublicAlphaApi } = require('./public-alpha-fixtures');
const ui = require('./semantic');

test.use({ serviceWorkers: 'block' });

/*
 * The upload panel where a reader meets it: the drop zone's browse reached
 * by keyboard and opening the chooser; each failed file's Retry named for
 * that file; a Retry pressed by keyboard keeping the focus on its file's
 * card, waiting its turn there, and handing the focus to the card its
 * sending draws; a retry that fails again said, not only shown; and the
 * queue's cards readable in every theme.
 */

const GOOD = { ok: true, commit: 'b'.repeat(40), strategy: 'git-data-api' };

async function openUploads(page) {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/');
  await ui.enterRepositories(page);
  await page.locator('.repo-card').first().click();
  await page.locator('#page-work.active').waitFor();
  await ui.openTab(page, 'upload');
}

/* Files given as a folder selection gives them, each with its own path. */
async function selectFiles(page, paths) {
  await page.evaluate(paths => {
    const transfer = new DataTransfer();
    for (const path of paths) {
      const file = new File([`${path}\n`], path.split('/').pop(), { type: 'text/plain' });
      Object.defineProperty(file, 'webkitRelativePath', { value: path });
      transfer.items.add(file);
    }
    const picker = document.querySelector('#folderPicker');
    picker.files = transfer.files;
    picker.dispatchEvent(new Event('change', { bubbles: true }));
  }, paths);
}

/* Uploads answered in turn: `answers[n]` for the n-th, a failure once they run out unless `then` says otherwise. */
async function answer(page, answers, then = { status: 503, json: { error: 'Provider unavailable' } }) {
  const sent = [];
  await page.route('**/api/repo/sandbox/demo/upload?**', async route => {
    sent.push(new URL(route.request().url()).searchParams.get('path'));
    const next = answers[sent.length - 1] || then;
    if (typeof next === 'function') return route.fulfill(await next());
    return route.fulfill(next);
  });
  return sent;
}

const card = (page, path) => page.getByRole('group', { name: path, exact: true });
const focused = page => page.evaluate(() => {
  const at = document.activeElement;
  return at ? [at.getAttribute('role'), at.getAttribute('aria-label') || at.textContent.trim()] : null;
});

test('browse is reached by keyboard and opens the chooser, and the files chosen are queued', async ({ page }) => {
  /*
   * Listened for before the page is opened: the test runner starts watching
   * for a chooser without waiting, so a listener added just before a key
   * press can miss a chooser the page did open.
   */
  const choosers = [];
  page.on('filechooser', chooser => choosers.push(chooser));
  await openUploads(page);
  const sent = await answer(page, [{ json: GOOD }]);
  await page.locator('#tab-upload').evaluate(el => { el.setAttribute('tabindex', '-1'); el.focus(); });
  await page.keyboard.press('Tab');
  const browse = page.getByRole('button', { name: 'Browse for files to upload', exact: true });
  await expect(browse).toBeFocused();
  await expect(browse).toHaveText('browse');
  /* Its ring is drawn in the space before it, clear of the word there. */
  expect(await browse.evaluate(el => { const s = getComputedStyle(el); return [s.outlineStyle, s.outlineWidth, s.outlineOffset]; })).toEqual(['solid', '2px', '1px']);
  await page.keyboard.press('Enter');
  await expect.poll(() => choosers.length).toBe(1);
  const files = choosers[0];
  expect(files.isMultiple()).toBe(true);
  await files.setFiles({ name: 'picked.txt', mimeType: 'text/plain', buffer: Buffer.from('picked\n') });
  await expect(card(page, 'picked.txt')).toHaveClass(/done/);
  await expect(card(page, 'picked.txt').locator('.uq-size')).toHaveText('7 B');
  await expect(card(page, 'picked.txt').locator('.uq-strategy')).toHaveText('Git Data API');
  expect(sent).toEqual(['picked.txt']);
  /* A press anywhere else on the zone opens it too, once. */
  await page.locator('#dropzone .dz-sub').first().click();
  await expect.poll(() => choosers.length).toBe(2);
  await page.waitForTimeout(300);
  expect(choosers).toHaveLength(2);
});

/*
 * A folder dropped is read whole, page by page as the browser hands its
 * entries over, and each file in it is queued by its path inside the drop.
 * A test cannot make the browser's own folder entries, so the drop carries
 * entries shaped as the browser's are.
 */
test('a folder dropped is read whole, and each file in it is queued by its path inside the drop', async ({ page }) => {
  await openUploads(page);
  const sent = await answer(page, [], { json: GOOD });
  await page.evaluate(() => {
    const file = (name, path) => ({ name, isFile: true, isDirectory: false, file: done => done(new File([`${path}\n`], name, { type: 'text/plain' })) });
    const folder = (name, children) => ({
      name, isFile: false, isDirectory: true,
      createReader: () => { let read = false; return { readEntries: done => { const given = read ? [] : children; read = true; done(given); } }; }
    });
    const roots = [folder('docs', [file('a.md', 'docs/a.md'), folder('guides', [file('b.md', 'docs/guides/b.md')])]), file('top.txt', 'top.txt')];
    const drop = new Event('drop', { bubbles: true, cancelable: true });
    Object.defineProperty(drop, 'dataTransfer', { value: { items: roots.map(entry => ({ webkitGetAsEntry: () => entry })), files: [] } });
    document.querySelector('#dropzone').dispatchEvent(drop);
  });
  await expect.poll(() => [...sent].sort()).toEqual(['docs/a.md', 'docs/guides/b.md', 'top.txt']);
});

/* "Select a whole folder" opens the folder chooser, and each file chosen is queued by its path inside the folder. */
test('the whole-folder button opens the folder chooser, and the files chosen are queued by their paths', async ({ page }) => {
  const choosers = [];
  page.on('filechooser', chooser => choosers.push(chooser));
  await openUploads(page);
  await page.locator('#folderPickBtn').click();
  await expect.poll(() => choosers.length).toBe(1);
  expect(await choosers[0].element().evaluate(el => el.id)).toBe('folderPicker');
  expect(choosers[0].isMultiple()).toBe(true);
  const sent = await answer(page, [], { json: GOOD });
  await selectFiles(page, ['notes/one.md', 'notes/deep/two.md', 'top.md']);
  await expect.poll(() => [...sent].sort()).toEqual(['notes/deep/two.md', 'notes/one.md', 'top.md']);
});

test('browse reads as the words around it, in every theme', async ({ page }) => {
  await openUploads(page);
  const browse = page.locator('#dropzone .dz-browse');
  const look = await browse.evaluate(el => {
    const own = getComputedStyle(el);
    const around = getComputedStyle(el.parentElement);
    return {
      background: own.backgroundColor, border: own.borderTopWidth, padding: own.paddingTop, decoration: own.textDecorationLine,
      sameFont: ['fontFamily', 'fontSize', 'fontWeight', 'lineHeight'].every(key => own[key] === around[key]),
      baseline: Math.abs(el.getBoundingClientRect().bottom - el.previousSibling.parentElement.getBoundingClientRect().bottom) < 4
    };
  });
  expect(look).toEqual({ background: 'rgba(0, 0, 0, 0)', border: '0px', padding: '0px', decoration: 'underline', sameFont: true, baseline: true });
  for (const design of ['', 'obsidian']) {
    for (const theme of ['dark', 'light']) {
      await page.evaluate(([d, t]) => { document.documentElement.dataset.theme = t; if (d) document.documentElement.dataset.design = d; else delete document.documentElement.dataset.design; }, [design, theme]);
      const result = await new AxeBuilder({ page }).include('#dropzone').withRules(['color-contrast', 'button-name', 'label-content-name-mismatch']).analyze();
      expect(result.violations.map(v => [v.id, v.nodes.map(n => n.target.join(' '))]), `${design || 'nebula'} ${theme}`).toEqual([]);
    }
  }
});

test('each failed file offers a Retry named for it, and its card reads in every theme', async ({ page }) => {
  await openUploads(page);
  await answer(page, []);
  await selectFiles(page, ['a/one.txt', 'b/two.txt']);
  await expect(page.locator('#modalTitle')).toHaveText("2 of 2 didn't upload");
  await page.locator('#modalCancel').click();
  await expect(page.locator('#scrim')).toBeHidden();
  await expect(page.getByRole('button', { name: /^Retry/ })).toHaveCount(2);
  for (const path of ['a/one.txt', 'b/two.txt']) {
    const retry = card(page, path).getByRole('button', { name: `Retry ${path}`, exact: true });
    await expect(retry).toHaveText('Retry');
    await expect(retry).toHaveAttribute('type', 'button');
  }
  for (const design of ['', 'obsidian']) {
    for (const theme of ['dark', 'light']) {
      await page.evaluate(([d, t]) => { document.documentElement.dataset.theme = t; if (d) document.documentElement.dataset.design = d; else delete document.documentElement.dataset.design; }, [design, theme]);
      const result = await new AxeBuilder({ page }).include('#uploadQueue').withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze();
      expect(result.violations.map(v => [v.id, v.nodes.map(n => n.target.join(' '))]), `${design || 'nebula'} ${theme}`).toEqual([]);
    }
  }
});

test('a Retry pressed by keyboard keeps the focus on its file\u2019s card, and the card its sending draws takes it', async ({ page }) => {
  await openUploads(page);
  const sent = await answer(page, []);
  await selectFiles(page, ['a/one.txt', 'b/two.txt']);
  await expect(page.locator('#modalTitle')).toHaveText("2 of 2 didn't upload");
  await page.locator('#modalCancel').click();
  await expect(page.locator('#scrim')).toBeHidden();
  await card(page, 'a/one.txt').getByRole('button', { name: 'Retry a/one.txt' }).focus();
  await page.keyboard.press('Enter');
  await expect.poll(() => sent.length).toBe(3);
  await expect(page.locator('#uploadQueue .uq-item')).toHaveCount(2);
  await expect(card(page, 'a/one.txt')).toHaveClass(/error/);
  expect(await focused(page)).toEqual(['group', 'a/one.txt']);
  /* Its card is where it was drawn, at the top of the queue, and shows where the focus is. */
  await expect(page.locator('#uploadQueue .uq-name')).toHaveText(['a/one.txt', 'b/two.txt']);
  expect(await card(page, 'a/one.txt').evaluate(el => getComputedStyle(el).outlineStyle)).toBe('solid');
  await page.keyboard.press('Tab');
  await expect(page.getByRole('button', { name: 'Retry a/one.txt', exact: true })).toBeFocused();
  /* Pressed again, now landing, and said so. */
  await page.unroute('**/api/repo/sandbox/demo/upload?**');
  await page.route('**/api/repo/sandbox/demo/upload?**', route => route.fulfill({ json: GOOD }));
  await page.keyboard.press(' ');
  await expect(card(page, 'a/one.txt')).toHaveClass(/done/);
  expect(await focused(page)).toEqual(['group', 'a/one.txt']);
  await expect(page.locator('.toast.ok').filter({ hasText: 'one.txt pushed' })).toHaveCount(1);
});

test('a Retry that waits its turn keeps its card, saying so, and one that fails again is said', async ({ page }) => {
  await openUploads(page);
  let release;
  const held = new Promise(resolve => { release = resolve; });
  const sent = await answer(page, [
    { status: 409, json: { error: 'The branch moved' } },
    async () => { await held; return { json: GOOD }; },
    { json: { ...GOOD, commit: 'c'.repeat(40) } }
  ], { status: 503, json: { error: 'Provider unavailable' } });
  await selectFiles(page, ['bad.txt']);
  await expect(page.locator('#modalTitle')).toHaveText("1 of 1 didn't upload");
  await page.locator('#modalCancel').click();
  await expect(page.locator('#scrim')).toBeHidden();
  await selectFiles(page, ['a1.txt', 'a2.txt']);
  await expect.poll(() => sent.length).toBe(2);
  await page.getByRole('button', { name: 'Retry bad.txt', exact: true }).click();
  await expect(page.locator('.toast').filter({ hasText: '1 file will upload once the files ahead of it have.' })).toHaveCount(1);
  const waiting = card(page, 'bad.txt');
  await expect(waiting.locator('.uq-status')).toHaveText('Waiting to be sent again\u2026');
  await expect(waiting).not.toHaveClass(/error/);
  await expect(waiting.getByRole('button')).toHaveCount(0);
  expect(await focused(page)).toEqual(['group', 'bad.txt']);
  release();
  await expect(page.locator('#uploadQueue .uq-item.done')).toHaveCount(2);
  await expect(page.locator('#uploadQueue .uq-name')).toHaveText(['bad.txt', 'a2.txt', 'a1.txt']);
  await expect(card(page, 'bad.txt')).toHaveClass(/error/);
  await expect(page.locator('.toast.err').filter({ hasText: "bad.txt didn't upload: Provider unavailable" })).toHaveCount(1);
  await expect(page.locator('#modalTitle')).toBeHidden();
  expect(sent).toEqual(['bad.txt', 'a1.txt', 'a2.txt', 'bad.txt']);
});
