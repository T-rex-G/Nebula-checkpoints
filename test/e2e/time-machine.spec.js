'use strict';

const { test, expect } = require('@playwright/test');
const { mockPublicAlphaApi } = require('./public-alpha-fixtures');
const ui = require('./semantic');

test.use({ serviceWorkers: 'block' });

/*
 * The Time Machine where a reader meets it: a dialog named for itself that
 * takes focus as it opens, keeps Tab inside, closes on Escape and gives focus
 * back; the timeline opening at now, a commit compared with now file by
 * file; a comparison that failed asked for again; a file brought back once
 * however often its button is pressed, and compared again with the new now;
 * the head it made remembered and the files read again; the controls
 * waiting for a timeline; reverting a commit handed to its own question;
 * none for a provider without the history; and the time machine closing when
 * the reader leaves the repository, by the address, by the palette, or when
 * the session ends.
 */

const sha = n => String(n).repeat(40).slice(0, 40);
const commit = n => ({ sha: sha(n), message: `Commit ${n}\nbody`, author: { name: `A${n}`, date: new Date(Date.now() - n * 3600e3).toISOString() } });
const TREES = { [sha(4)]: { 'a.js': 'x3', 'b.js': 'y', 'new.js': 'n', 'old.js': 'o' }, [sha(3)]: { 'a.js': 'x3', 'b.js': 'y', 'new.js': 'n' }, [sha(2)]: { 'a.js': 'x2', 'b.js': 'y' }, [sha(1)]: { 'a.js': 'x1', 'old.js': 'o', 'b.js': 'y' } };

/* The sandbox's last commits and their snapshots; `over.snapshot(sha)` may answer a snapshot instead, `over.commits` hold the timeline, `over.restore` a file brought back, and `over.scenario` is the fixture's. */
async function history(page, over = {}) {
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current', ...(over.scenario || {}) });
  const log = { snapshots: [], restores: [], landed: false, trees: 0 };
  page.on('request', request => { if (new URL(request.url()).pathname === '/api/repo/sandbox/demo/tree') log.trees += 1; });
  await page.route('**/api/repo/sandbox/demo/commits?**', async route => {
    if (over.commits) await over.commits;
    return route.fulfill({ json: (log.landed ? [4, 3, 2, 1] : [3, 2, 1]).map(commit) });
  });
  await page.route('**/api/repo/sandbox/demo/snapshot?**', async route => {
    const asked = new URL(route.request().url()).searchParams.get('sha');
    log.snapshots.push(asked);
    const answer = over.snapshot && over.snapshot(asked);
    if (answer) return route.fulfill(answer);
    const files = Object.entries(TREES[asked] || {}).map(([path, blob]) => ({ path, sha: blob.padEnd(40, '0') }));
    return route.fulfill({ json: { sha: asked, truncated: false, count: files.length, files } });
  });
  await page.route('**/api/repo/sandbox/demo/restore-paths', async route => {
    log.restores.push(route.request().postDataJSON());
    if (over.restore) await over.restore;
    log.landed = true;
    return route.fulfill({ json: { ok: true, commit: 'd'.repeat(40), restored: 1 } });
  });
  return { errors, log };
}
const machine = page => page.getByRole('dialog', { name: 'Time Machine' });
/* The overlay itself, whatever it is named: what a reader sees gone is gone, not merely unnamed. */
const overlay = page => page.locator('#tmOverlay');
const rows = page => page.locator('#tmFiles .tm-file');
async function openMachine(page) {
  await page.goto('/#/sandbox/demo@main/commits');
  await page.locator('#tmOpenBtn').click();
  await expect(page.locator('#tmStats')).toHaveText('You are at the present \u2014 3 files');
}

test('the time machine is a dialog that takes focus, keeps Tab inside, and gives focus back on Escape', async ({ page }) => {
  const { errors } = await history(page);
  await openMachine(page);
  const dialog = machine(page);
  await expect(dialog).toBeVisible();
  await expect(page.getByRole('button', { name: 'Close the Time Machine' })).toBeFocused();
  await expect(page.locator('#tmMeta')).toHaveText(/^3333333 \u00b7 A3 \u00b7 .+ \u00b7 3\/3 \u00b7 NOW$/);
  await expect(page.locator('#tmRange')).toHaveAttribute('aria-valuetext', '3 of 3: Commit 3');
  /* Round the dialog's stops and back to the start, never onto the page beneath. */
  const stops = await dialog.locator('button:visible:enabled, input:visible:enabled').count();
  for (let i = 0; i < stops; i += 1) {
    await page.keyboard.press('Tab');
    expect(await page.evaluate(() => Boolean(document.activeElement.closest('#tmOverlay')))).toBe(true);
  }
  await expect(page.getByRole('button', { name: 'Close the Time Machine' })).toBeFocused();
  /* Back from the first stop to the last: at now the repository cannot be restored to, so Revert is last. */
  await page.keyboard.press('Shift+Tab');
  await expect(page.locator('#tmRevertBtn')).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(dialog).toBeHidden();
  await expect(page.locator('#tmOpenBtn')).toBeFocused();
  expect(errors).toEqual([]);
});

test('a commit is compared with now: born since, deleted after, changed after, each file by name', async ({ page }) => {
  await history(page);
  await openMachine(page);
  await page.locator('#tmPrev').click();
  await expect(page.locator('#tmMeta')).toHaveText(/^2222222 \u00b7 A2 \u00b7 .+ \u00b7 2\/3$/);
  await expect(page.locator('#tmStats .tm-stat')).toHaveText(['+1 since here', '\u22120 deleted after', '~1 changed after']);
  /* By keys along the timeline: the commit under it said at once, compared once it rests. */
  await page.locator('#tmRange').focus();
  await page.keyboard.press('ArrowLeft');
  await expect(page.locator('#tmMsg')).toHaveText('Commit 1');
  await expect(page.locator('#tmRange')).toHaveAttribute('aria-valuetext', '1 of 3: Commit 1');
  await expect(rows(page).locator('.mono')).toHaveText(['old.js', 'a.js', 'new.js']);
  await expect(rows(page).locator('.uq-verdict')).toHaveText(['existed here', 'was different', 'not yet born']);
  await expect(page.getByRole('button', { name: 'Restore old.js as it was at 1111111' })).toBeVisible();
  await expect(rows(page).nth(2).getByRole('button')).toHaveCount(0);
  await expect(page.locator('#tmRestoreBtn')).toBeEnabled();
});

test('a comparison that failed is asked for again the next time', async ({ page }) => {
  let refusals = 1;
  const { log } = await history(page, { snapshot: asked => (asked === sha(2) && refusals-- > 0 ? { status: 502, json: { error: 'Provider unavailable' } } : null) });
  await openMachine(page);
  await page.locator('#tmPrev').click();
  await expect(page.locator('#tmStats')).toHaveText('\u26a0 Provider unavailable');
  await page.locator('#tmNext').click();
  await expect(page.locator('#tmStats')).toHaveText('You are at the present \u2014 3 files');
  await page.locator('#tmPrev').click();
  await expect(page.locator('#tmStats .tm-stat')).toHaveText(['+1 since here', '\u22120 deleted after', '~1 changed after']);
  expect(log.snapshots.filter(asked => asked === sha(2))).toHaveLength(2);
});

test('a file is brought back once however often its button is pressed, then compared with the new now', async ({ page }) => {
  let release;
  const restore = new Promise(resolve => { release = resolve; });
  const { log, errors } = await history(page, { restore });
  await openMachine(page);
  await page.locator('#tmPrev').click();
  await page.locator('#tmPrev').click();
  const button = page.getByRole('button', { name: 'Restore old.js as it was at 1111111' });
  const trees = log.trees;
  await button.click();
  await expect(button).toBeDisabled();
  await button.click({ force: true });
  release();
  await expect(page.locator('.toast', { hasText: 'Restored old.js from 1111111 \u2726' })).toBeVisible();
  expect(log.restores).toEqual([{ sha: sha(1), branch: 'main', prefix: 'old.js', expectedHeadSha: 'a'.repeat(40) }]);
  /* Still at the commit, now one of four, and old.js no longer different from now. */
  await expect(page.locator('#tmMeta')).toHaveText(/^1111111 \u00b7 A1 \u00b7 .+ \u00b7 1\/4$/);
  await expect(rows(page).locator('.mono')).toHaveText(['a.js', 'new.js']);
  /* The files read again, and the next file brought back on the head the first one made. */
  await expect.poll(() => log.trees).toBeGreaterThan(trees);
  await page.getByRole('button', { name: 'Restore a.js as it was at 1111111' }).click();
  await expect.poll(() => log.restores.length).toBe(2);
  expect(log.restores[1]).toMatchObject({ prefix: 'a.js', expectedHeadSha: 'd'.repeat(40) });
  expect(errors).toEqual([]);
});

test('the controls wait for the timeline; reverting a commit closes the machine and asks about it', async ({ page }) => {
  let release;
  const commits = new Promise(resolve => { release = resolve; });
  const { errors } = await history(page, { commits });
  await page.goto('/#/sandbox/demo@main/commits');
  await page.locator('#tmOpenBtn').click();
  await expect(page.locator('#tmMsg')).toHaveText('Charting the timeline\u2026');
  for (const id of ['#tmRange', '#tmPrev', '#tmNext', '#tmPlay', '#tmRevertBtn', '#tmRestoreBtn']) await expect(page.locator(id)).toBeDisabled();
  /* And look it: the slider dims with the buttons beside it. */
  const dimmed = id => page.locator(id).evaluate(el => getComputedStyle(el).opacity);
  expect(await dimmed('#tmRange')).toBe(await dimmed('#tmPrev'));
  expect(await dimmed('#tmRange')).not.toBe('1');
  release();
  await expect(page.locator('#tmStats')).toHaveText('You are at the present \u2014 3 files');
  await page.locator('#tmPrev').click();
  await page.locator('#tmRevertBtn').click();
  await expect(overlay(page)).toBeHidden();
  const question = ui.dialog(page, 'Revert commit');
  await expect(question).toContainText('2222222');
  await expect(question).toContainText('Commit 2');
  expect(errors).toEqual([]);
});

test('a new address closes the time machine, and back in the repository it opens afresh', async ({ page }) => {
  const { log } = await history(page);
  await openMachine(page);
  await page.evaluate(() => { window.location.hash = '#/sandbox/demo@main/pulls'; });
  await expect(overlay(page)).toBeHidden();
  await page.goBack();
  await expect(page.locator('#tmOpenBtn')).toBeVisible();
  const read = log.snapshots.length;
  await page.locator('#tmOpenBtn').click();
  await expect(page.locator('#tmStats')).toHaveText('You are at the present \u2014 3 files');
  expect(log.snapshots.length).toBe(read + 1);
  await page.evaluate(() => { window.location.hash = '#/'; });
  await expect(overlay(page)).toBeHidden();
});

test('going back to the repositories from the palette over the time machine closes it', async ({ page }) => {
  await history(page);
  await openMachine(page);
  await page.keyboard.press('Control+k');
  await ui.palette(page).fill('Back to repositories');
  await ui.paletteOption(page, 'Back to repositories').click();
  await expect(page.locator('#page-repos')).toHaveClass(/active/);
  await expect(overlay(page)).toBeHidden();
});

test('a session that ends while the time machine is open: the gate takes over and the machine is gone', async ({ page }) => {
  await history(page, { snapshot: asked => (asked === sha(2) ? { status: 401, json: { error: 'The alpha session has ended.', code: 'ALPHA_SESSION_EXPIRED' } } : null) });
  await openMachine(page);
  await page.locator('#tmPrev').click();
  await expect(page.locator('#page-alpha-access')).toHaveClass(/active/);
  await expect(overlay(page)).toBeHidden();
});

test('a provider without the history says so, and opens nothing', async ({ page }) => {
  await history(page, { scenario: { caps: { tm: false } } });
  await page.goto('/#/sandbox/demo@main/commits');
  await page.locator('#tmOpenBtn').click();
  await expect(page.locator('.toast', { hasText: 'The Time Machine currently supports GitHub repos' })).toBeVisible();
  await expect(overlay(page)).toBeHidden();
});
