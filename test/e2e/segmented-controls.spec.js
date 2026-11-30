'use strict';

const { test, expect } = require('@playwright/test');
const { mockPublicAlphaApi } = require('./public-alpha-fixtures');
const ui = require('./semantic');

test.use({ serviceWorkers: 'block' });

/*
 * The segmented controls -- the upload's commit mode and transport, and the
 * state a pull request or issue list shows -- are radio groups, and are used
 * as one by keyboard: Tab reaches the choice made and leaves the group, and
 * the arrow keys move to the next choice that can be made and make it, round
 * from the last to the first. Each choice was a stop of its own, and the
 * arrows did nothing: a screen reader announced radio buttons that answered
 * none of the keys it promised.
 */

async function openWorkbench(page, tab, options = {}) {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current', ...options });
  await page.goto('/');
  await ui.enterRepositories(page);
  await page.locator('.repo-card').first().click();
  await page.locator('#page-work.active').waitFor();
  await ui.openTab(page, tab);
}
const choice = (page, group, value) => page.locator(`#${group} [role="radio"][data-v="${value}"]`);
/* The group's choices as [value, checked, tabindex], in order. */
const choices = (page, group) => page.locator(`#${group} [role="radio"]`).evaluateAll(all => all.map(button => [button.dataset.v, button.getAttribute('aria-checked'), button.getAttribute('tabindex')]));

test('a segmented control is one stop for Tab, and the arrow keys make the next choice, round', async ({ page }) => {
  await openWorkbench(page, 'upload');
  const sent = [];
  await page.route('**/api/repo/sandbox/demo/upload?**', route => {
    sent.push(new URL(route.request().url()).searchParams.get('lfs'));
    return route.fulfill({ json: { ok: true, commit: 'b'.repeat(40), strategy: 'lfs' } });
  });
  await expect.poll(() => choices(page, 'uploadTransport')).toEqual([['auto', 'true', '0'], ['git', 'false', '-1'], ['lfs', 'false', '-1']]);
  await expect.poll(() => choices(page, 'uploadMode')).toEqual([['single', 'true', '0'], ['batch', 'false', '-1']]);

  await choice(page, 'uploadTransport', 'auto').focus();
  await page.keyboard.press('ArrowRight');
  await expect(choice(page, 'uploadTransport', 'git')).toBeFocused();
  await expect.poll(() => choices(page, 'uploadTransport')).toEqual([['auto', 'false', '-1'], ['git', 'true', '0'], ['lfs', 'false', '-1']]);
  await page.keyboard.press('ArrowDown');
  await expect(choice(page, 'uploadTransport', 'lfs')).toBeFocused();
  await page.keyboard.press('ArrowRight');
  await expect(choice(page, 'uploadTransport', 'auto')).toBeFocused();
  await page.keyboard.press('ArrowLeft');
  await expect(choice(page, 'uploadTransport', 'lfs')).toBeFocused();
  await expect.poll(() => choices(page, 'uploadTransport')).toEqual([['auto', 'false', '-1'], ['git', 'false', '-1'], ['lfs', 'true', '0']]);

  /* Tab leaves the group, and coming back reaches the choice made. */
  await page.keyboard.press('Tab');
  await expect(page.locator('#uploadTransport [role="radio"]:focus')).toHaveCount(0);
  await page.keyboard.press('Shift+Tab');
  await expect(choice(page, 'uploadTransport', 'lfs')).toBeFocused();

  /* The choice made by keyboard is the one the next upload carries. */
  await page.locator('#filePicker').setInputFiles({ name: 'one.txt', mimeType: 'text/plain', buffer: Buffer.from('one\n') });
  await expect(page.locator('#uploadQueue .uq-item.done')).toHaveCount(1);
  await expect(page.locator('#uploadQueue .uq-strategy')).toHaveText('Git LFS \u2726');
  expect(sent).toEqual(['lfs']);
});

test('a choice the deployment withholds is passed over by the arrow keys', async ({ page }) => {
  await openWorkbench(page, 'upload', { demote: ['lfs'] });
  await expect(choice(page, 'uploadTransport', 'lfs')).toHaveAttribute('aria-disabled', 'true');
  await choice(page, 'uploadTransport', 'auto').focus();
  await page.keyboard.press('ArrowRight');
  await expect(choice(page, 'uploadTransport', 'git')).toBeFocused();
  await page.keyboard.press('ArrowRight');
  await expect(choice(page, 'uploadTransport', 'auto')).toBeFocused();
  await page.keyboard.press('ArrowLeft');
  await expect(choice(page, 'uploadTransport', 'git')).toBeFocused();
  await expect.poll(() => choices(page, 'uploadTransport')).toEqual([['auto', 'false', '-1'], ['git', 'true', '0'], ['lfs', 'false', '-1']]);
});

test('the pull request and issue lists change state by the arrow keys', async ({ page }) => {
  await openWorkbench(page, 'pulls');
  const states = [];
  page.on('request', request => {
    const url = new URL(request.url());
    if (/\/api\/repo\/sandbox\/demo\/(pulls|issues)$/.test(url.pathname)) states.push(`${url.pathname.split('/').pop()}:${url.searchParams.get('state')}`);
  });
  await expect.poll(() => choices(page, 'prState')).toEqual([['open', 'true', '0'], ['closed', 'false', '-1'], ['all', 'false', '-1']]);
  await choice(page, 'prState', 'open').focus();
  await page.keyboard.press('ArrowRight');
  await expect(choice(page, 'prState', 'closed')).toBeFocused();
  await expect.poll(() => states).toContain('pulls:closed');
  await page.keyboard.press('ArrowLeft');
  await page.keyboard.press('ArrowLeft');
  await expect(choice(page, 'prState', 'all')).toBeFocused();
  await expect.poll(() => states).toContain('pulls:all');
  await expect.poll(() => choices(page, 'prState')).toEqual([['open', 'false', '-1'], ['closed', 'false', '-1'], ['all', 'true', '0']]);

  await ui.openTab(page, 'issues');
  await expect.poll(() => choices(page, 'issueState')).toEqual([['open', 'true', '0'], ['closed', 'false', '-1']]);
  await choice(page, 'issueState', 'open').focus();
  await page.keyboard.press('ArrowUp');
  await expect(choice(page, 'issueState', 'closed')).toBeFocused();
  await expect.poll(() => states).toContain('issues:closed');
  await expect.poll(() => choices(page, 'issueState')).toEqual([['open', 'false', '-1'], ['closed', 'true', '0']]);
});

/*
 * A choice the next account is not offered is let go for the one always
 * offered: a batch commit and Git LFS chosen, and the account switched to
 * one whose deployment withholds both, the next upload is a commit for each
 * file, by size -- not sent a way the account cannot honour.
 */
test('a choice the next account is not offered is let go for the one always offered', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  let switched = false;
  const projections = {};
  page.on('response', async response => {
    const { pathname } = new URL(response.url());
    if (!switched && /\/api\/(account\/)?capabilities$/.test(pathname)) projections[pathname] = await response.json().catch(() => null);
  });
  await page.route(url => /\/api\/(account\/)?capabilities$/.test(url.pathname), route => {
    const projection = projections[new URL(route.request().url()).pathname];
    if (!switched || !projection) return route.fallback();
    return route.fulfill({ json: { ...projection, features: { ...projection.features, lfs: { ...projection.features.lfs, status: 'Experimental', evidenceState: 'Inferred' } } } });
  });
  await page.route('**/api/accounts', route => route.fulfill({ json: { active: 0, accounts: [
    { login: 'alpha-tester', provider: 'github' }, { login: 'second-github', provider: 'github' }
  ] } }));
  await page.route('**/api/accounts/switch-idx', route => { switched = true; return route.fulfill({ json: { ok: true, login: 'second-github' } }); });
  await page.route('**/api/me', route => (switched ? route.fulfill({ json: {
    login: 'second-github', name: 'Second Account', avatar: '', provider: 'github', authMethod: 'token',
    offlineCacheScope: 'second-account-scope-0123456789',
    caps: { prs: true, issues: true, releases: true, actions: true, lfs: true, tm: true, batch: false, search: true, notif: true, compare: true }
  } }) : route.fallback()));

  await page.goto('/');
  await ui.enterRepositories(page);
  await page.locator('.repo-card').first().click();
  await page.locator('#page-work.active').waitFor();
  await ui.openTab(page, 'upload');
  await choice(page, 'uploadMode', 'batch').click();
  await choice(page, 'uploadTransport', 'lfs').click();
  await expect.poll(() => choices(page, 'uploadMode')).toEqual([['single', 'false', '-1'], ['batch', 'true', '0']]);
  await expect.poll(() => choices(page, 'uploadTransport')).toEqual([['auto', 'false', '-1'], ['git', 'false', '-1'], ['lfs', 'true', '0']]);

  await ui.rail(page, 'overview');
  await expect(ui.screen(page, 'overview')).toBeVisible();
  await expect(page.locator('#ovWho')).toHaveText('Alpha Tester');
  await ui.button(page, 'Accounts').click();
  await ui.dialog(page, 'Accounts').getByRole('button', { name: 'Switch' }).click();
  await expect(page.locator('#ovWho')).toHaveText('Second Account');
  await expect(choice(page, 'uploadTransport', 'lfs')).toHaveAttribute('aria-disabled', 'true');
  await expect.poll(() => choices(page, 'uploadMode')).toEqual([['single', 'true', '0'], ['batch', 'false', '-1']]);
  await expect.poll(() => choices(page, 'uploadTransport')).toEqual([['auto', 'true', '0'], ['git', 'false', '-1'], ['lfs', 'false', '-1']]);
});
