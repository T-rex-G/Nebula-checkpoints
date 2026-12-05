'use strict';

const { test, expect } = require('@playwright/test');
const { mockPublicAlphaApi } = require('./public-alpha-fixtures');
const { mockMediumRepo } = require('./medium-repo-fixtures');
const ui = require('./semantic');

test.use({ serviceWorkers: 'block' });

/*
 * The history's own actions where a reader meets them, on a commit's diff:
 * a revert pressed again while the first is on its way refused with a word,
 * not sent twice; a revert that lands after the reader opened another
 * repository remembered only on its own, so the next write there expects
 * that repository's own head; a question confirmed after the address moved
 * to another repository sent nowhere; a file or folder restored by its
 * path, none named said, and a message carrying markup asked about as
 * text; a hard reset refused unless the branch's name is typed, and one
 * that goes through the step up moving the head; and an action on another
 * branch than the default asked and sent for that branch.
 */

const OTHER_HEAD = 'd'.repeat(40);
const DEV_HEAD = 'c'.repeat(40);
const toast = (page, text) => page.locator('#toasts .toast', { hasText: text });

/* The second commit of sandbox/demo's main, its diff open with the time machine's actions. */
async function commitOpen(page) {
  await page.goto('/#/sandbox/demo@main/commits');
  await expect(page.locator('#commitList .commit-item')).toHaveCount(25);
  const row = page.locator('#commitList .commit-item').nth(1);
  await row.locator('.commit-msg').click();
  await expect(row.getByRole('button', { name: 'Revert this commit' })).toBeVisible();
  return row;
}

/* A row's diff opened again, once the list has been read again. */
async function reopen(page, index) {
  const row = page.locator('#commitList .commit-item').nth(index);
  await expect(row.getByRole('button', { name: 'Revert this commit' })).toHaveCount(0);
  await row.locator('.commit-msg').click();
  await expect(row.getByRole('button', { name: 'Revert this commit' })).toBeVisible();
  return row;
}

async function revert(page, row) {
  await row.getByRole('button', { name: 'Revert this commit' }).click();
  await ui.dialog(page, 'Revert commit').getByRole('button', { name: /Revert/ }).click();
}

/* A second repository, sandbox/other, at OTHER_HEAD; what it is asked is recorded. */
async function otherRepository(page) {
  const now = new Date().toISOString();
  const asked = [];
  await page.route(url => url.pathname === '/api/repos', route => (route.request().method() === 'GET' ? route.fulfill({ json: [
    { full_name: 'sandbox/demo', name: 'demo', owner: 'sandbox', private: true, description: 'one', language: 'JavaScript', stars: 0, forks: 0, pushed_at: now },
    { full_name: 'sandbox/other', name: 'other', owner: 'sandbox', private: true, description: 'two', language: 'JavaScript', stars: 0, forks: 0, pushed_at: now }
  ] }) : route.fallback()));
  await page.route('**/api/repo/sandbox/other', route => route.fulfill({ json: { full_name: 'sandbox/other', private: true, default_branch: 'main', homepage: null, branches: [{ name: 'main', protected: false, sha: OTHER_HEAD }, { name: 'dev', protected: false, sha: DEV_HEAD }] } }));
  await page.route('**/api/repo/sandbox/other/**', route => {
    const { pathname } = new URL(route.request().url());
    asked.push([route.request().method(), pathname, route.request().postDataJSON()]);
    if (pathname.endsWith('/commits')) return route.fulfill({ json: [{ sha: '2'.repeat(40), message: 'In other', author: 'o', date: now }, { sha: '3'.repeat(40), message: 'Older', author: 'o', date: now }] });
    if (pathname.includes('/commit/')) return route.fulfill({ json: { sha: '3'.repeat(40), message: 'Older', files: [] } });
    if (pathname.endsWith('/revert')) return route.fulfill({ json: { ok: true, commit: 'f'.repeat(40), changed: 1 } });
    if (pathname.endsWith('/tree')) return route.fulfill({ json: [] });
    return route.fulfill({ json: {} });
  });
  return asked;
}

test('a revert pressed again while the first is on its way is refused with a word, and sent once', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await mockMediumRepo(page);
  const reverts = [];
  let release;
  const held = new Promise(resolve => { release = resolve; });
  await page.route('**/api/repo/sandbox/demo/revert', async route => {
    reverts.push(route.request().postDataJSON());
    await held;
    return route.fulfill({ json: { ok: true, commit: 'e'.repeat(40), changed: 2 } });
  });
  const row = await commitOpen(page);
  await revert(page, row);
  await expect.poll(() => reverts.length).toBe(1);
  await row.getByRole('button', { name: 'Revert this commit' }).click();
  await expect(toast(page, 'Another change to the history is still on its way')).toBeVisible();
  await expect(ui.dialog(page, 'Revert commit')).toHaveCount(0);
  release();
  await expect(toast(page, 'Reverted \u2014 2 paths restored in eeeeeee')).toBeVisible();
  expect(reverts).toHaveLength(1);
  /* The list read again, the head it made is the one the next write expects. */
  await revert(page, await reopen(page, 1));
  await expect.poll(() => reverts.length).toBe(2);
  expect(reverts[1].expectedHeadSha).toBe('e'.repeat(40));
});

test('a revert that lands after the reader opened another repository is remembered only on its own', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await mockMediumRepo(page);
  const asked = await otherRepository(page);
  let release;
  const held = new Promise(resolve => { release = resolve; });
  let sent = 0;
  await page.route('**/api/repo/sandbox/demo/revert', async route => { sent += 1; await held; return route.fulfill({ json: { ok: true, commit: 'e'.repeat(40), changed: 2 } }); });
  const row = await commitOpen(page);
  await revert(page, row);
  await expect.poll(() => sent).toBe(1);
  await page.getByRole('button', { name: 'Back to repositories' }).click();
  await ui.screen(page, 'repos').waitFor();
  await page.locator('.repo-card', { hasText: 'sandbox/other' }).click();
  await expect(page.locator('#workRepoName')).toHaveText('sandbox/other');
  await expect.poll(() => asked.some(([, path]) => path.endsWith('/tree'))).toBe(true);
  const before = asked.length;
  release();
  /* Said, and said where; the repository open now is not read again for it. */
  await expect(toast(page, 'sandbox/demo: Reverted \u2014 2 paths restored in eeeeeee')).toBeVisible();
  await page.waitForTimeout(500);
  expect(asked.slice(before).map(([, path]) => path).filter(path => /\/(tree|commits)$/.test(path))).toEqual([]);
  /* The next write in sandbox/other expects sandbox/other's own head. */
  await ui.openTab(page, 'commits');
  const other = page.locator('#commitList .commit-item').nth(1);
  await other.locator('.commit-msg').click();
  await revert(page, other);
  await expect.poll(() => asked.filter(([method]) => method === 'POST').length).toBe(1);
  const [[, path, body]] = asked.filter(([method]) => method === 'POST');
  expect(path).toBe('/api/repo/sandbox/other/revert');
  expect(body.expectedHeadSha).toBe(OTHER_HEAD);
});

test('a question confirmed after the address moved to another repository sends nothing anywhere', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await mockMediumRepo(page);
  const asked = await otherRepository(page);
  const demo = [];
  await page.route('**/api/repo/sandbox/demo/revert', route => { demo.push(route.request().postDataJSON()); return route.fulfill({ json: { ok: true, commit: 'e'.repeat(40), changed: 2 } }); });
  const row = await commitOpen(page);
  await row.getByRole('button', { name: 'Revert this commit' }).click();
  const dialog = ui.dialog(page, 'Revert commit');
  await expect(dialog).toContainText('main');
  await page.evaluate(() => { location.hash = '#/sandbox/other@main/commits'; });
  await expect(page.locator('#workRepoName')).toHaveText('sandbox/other');
  if (await dialog.isVisible()) await dialog.getByRole('button', { name: /Revert/ }).click();
  await expect(toast(page, 'Nothing was sent: the revert was for sandbox/demo on main, which is no longer open')).toBeVisible();
  expect(asked.filter(([method]) => method === 'POST')).toEqual([]);
  expect(demo).toEqual([]);
});

test('a file or folder is restored by the path named, and none named is said', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await mockMediumRepo(page);
  const sent = [];
  await page.route(/\/api\/repo\/sandbox\/demo\/commit\/[0-9a-f]+$/, route => route.fulfill({ json: { sha: '1'.repeat(40), message: '<b>Bold</b> & co\nmore', files: [] } }));
  await page.route('**/api/repo/sandbox/demo/restore-paths', route => { sent.push(route.request().postDataJSON()); return route.fulfill({ json: { ok: true, commit: 'e'.repeat(40), restored: 2 } }); });
  const row = await commitOpen(page);
  /* A message carrying markup is asked about as text. */
  await row.getByRole('button', { name: 'Restore repo to here' }).click();
  const asked = ui.dialog(page, 'Restore repository to this point');
  await expect(asked).toContainText('\u201c<b>Bold</b> & co\u201d');
  await asked.getByRole('button', { name: 'Cancel' }).click();
  const restore = row.getByRole('button', { name: 'Restore a file/folder from here\u2026' });
  await restore.click();
  let dialog = ui.dialog(page, 'Restore from this commit');
  await dialog.getByRole('button', { name: /Restore path/ }).click();
  await expect(toast(page, 'Name a file or folder to restore')).toBeVisible();
  expect(sent).toEqual([]);
  await restore.click();
  dialog = ui.dialog(page, 'Restore from this commit');
  await dialog.getByLabel(/Path to restore/).fill(' /src/lib/ ');
  await dialog.getByRole('button', { name: /Restore path/ }).click();
  await expect.poll(() => sent.length).toBe(1);
  expect([sent[0].prefix, sent[0].branch]).toEqual(['src/lib', 'main']);
  await expect(toast(page, /Restored 2 files from [0-9a-f]{7} \u2726/)).toBeVisible();
});

test('a hard reset is refused unless the branch\'s name is typed', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await mockMediumRepo(page);
  const sent = [];
  page.on('request', request => { if (/\/reset$|\/step-up/.test(new URL(request.url()).pathname) && request.method() === 'POST') sent.push(request.url()); });
  const row = await commitOpen(page);
  await row.getByRole('button', { name: 'Hard reset\u2026' }).click();
  const dialog = ui.dialog(page, 'Hard reset \u2014 destructive');
  await dialog.getByLabel(/Type the branch name/).fill('Main');
  await dialog.getByRole('button', { name: 'Hard reset' }).click();
  await expect(toast(page, 'Branch name mismatch \u2014 aborted')).toBeVisible();
  expect(sent).toEqual([]);
});

test('a hard reset with the branch\'s name typed goes through the step up, and moves the head to the commit', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await mockMediumRepo(page);
  const resets = [];
  const reverts = [];
  await page.route('**/api/security/step-up', route => route.fulfill({ json: { grant: 'single-use-grant' } }));
  await page.route('**/api/repo/sandbox/demo/reset', route => { resets.push([route.request().postDataJSON(), route.request().headers()]); return route.fulfill({ json: { ok: true } }); });
  await page.route('**/api/repo/sandbox/demo/revert', route => { reverts.push(route.request().postDataJSON()); return route.fulfill({ json: { ok: true, commit: 'e'.repeat(40), changed: 1 } }); });
  const listed = page.waitForResponse(response => /\/api\/repo\/sandbox\/demo\/commits\?/.test(response.url()));
  const row = await commitOpen(page);
  const target = (await (await listed).json())[1].sha;
  await row.getByRole('button', { name: 'Hard reset\u2026' }).click();
  const dialog = ui.dialog(page, 'Hard reset \u2014 destructive');
  await dialog.getByLabel(/Type the branch name/).fill('main');
  await dialog.getByRole('button', { name: 'Hard reset' }).click();
  const stepUp = ui.dialog(page, 'Verify sensitive action');
  await ui.field(stepUp, /Type the active account login/).fill('alpha-tester');
  await ui.secretField(stepUp, /Re-enter the current provider token/).fill('provider-token-value');
  await ui.button(stepUp, 'Authorize once').click();
  await expect.poll(() => resets.length).toBe(1);
  const [[body, headers]] = resets;
  expect([body.sha, body.branch]).toEqual([target, 'main']);
  expect(Object.values(headers)).toContain('single-use-grant');
  await expect(toast(page, `Branch main hard-reset to ${target.slice(0, 7)}`)).toBeVisible();
  /* The branch's head is now the commit it was reset to. */
  await revert(page, await reopen(page, 1));
  await expect.poll(() => reverts.length).toBe(1);
  expect(reverts[0].expectedHeadSha).toBe(target);
});

test('an action on another branch than the default is asked and sent for that branch', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await mockMediumRepo(page);
  const asked = await otherRepository(page);
  await page.goto('/#/sandbox/other@dev/commits');
  const row = page.locator('#commitList .commit-item').nth(1);
  await row.locator('.commit-msg').click();
  await row.getByRole('button', { name: 'Revert this commit' }).click();
  const dialog = ui.dialog(page, 'Revert commit');
  await expect(dialog).toContainText('on dev that undoes');
  await dialog.getByRole('button', { name: /Revert/ }).click();
  await expect.poll(() => asked.filter(([method]) => method === 'POST').length).toBe(1);
  const [[, path, body]] = asked.filter(([method]) => method === 'POST');
  expect([path, body.branch, body.expectedHeadSha]).toEqual(['/api/repo/sandbox/other/revert', 'dev', DEV_HEAD]);
});
