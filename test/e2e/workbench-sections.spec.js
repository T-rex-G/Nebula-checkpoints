'use strict';

const { test, expect } = require('@playwright/test');
const { mockPublicAlphaApi } = require('./public-alpha-fixtures');
const { mockMediumRepo, LONG_FILE } = require('./medium-repo-fixtures');
const ui = require('./semantic');

test.use({ serviceWorkers: 'block' });

/*
 * The workbench's sections where a reader meets them: the section shown is
 * said, not only drawn, on the tabs and on the phone's bar; another repository
 * opened from a list scrolled deep opens its own list at its top; a Neural
 * module that fails to load is said once however often it was asked for; and
 * a name no section has, a collaborator's section on a repository visited
 * read-only, and a section the server does not support leave the workbench as
 * it was.
 */

async function workbench(page, tab = 'editor', options = {}) {
  await page.addInitScript(() => { localStorage.setItem('nv_settings', JSON.stringify({ fontSize: 14, wrap: false, motion: false })); });
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current', ...options });
  await mockMediumRepo(page);
  /* A second repository, served as the first is. */
  await page.route(url => new URL(url).pathname.startsWith('/api/repo/sandbox/other'), route => route.fallback({ url: route.request().url().replace('/sandbox/other', '/sandbox/demo') }));
  await page.goto(`/#/sandbox/demo@main/${tab}`);
  await expect(page.locator(`#tab-${tab}`)).toBeVisible();
}
const said = page => page.evaluate(() => ({
  tabs: [...document.querySelectorAll('#deskTabs .tab[aria-current]')].map(tab => [tab.dataset.tab, tab.getAttribute('aria-current')]),
  bar: [...document.querySelectorAll('#bottomNav button[aria-current]')].map(button => [button.dataset.nav, button.getAttribute('aria-current')])
}));

test('the section shown is said on its tab and on the phone\'s bar, and only that one', async ({ page }) => {
  await workbench(page, 'commits');
  expect(await said(page)).toEqual({ tabs: [['commits', 'page']], bar: [['commits', 'page']] });
  await ui.openTab(page, 'issues');
  await expect(page.locator('#tab-issues')).toBeVisible();
  /* Issues has no place on the phone's bar: nothing there is said current. */
  expect(await said(page)).toEqual({ tabs: [['issues', 'page']], bar: [] });
  await ui.openTab(page, 'editor');
  expect(await said(page)).toEqual({ tabs: [['editor', 'page']], bar: [['editor', 'page']] });
  /* Reached from the palette, the section is said just the same. */
  await (await ui.action(page, 'Command palette')).click();
  await ui.palette(page).fill('Commits');
  await page.keyboard.press('Enter');
  await expect(page.locator('#tab-commits')).toBeVisible();
  expect(await said(page)).toEqual({ tabs: [['commits', 'page']], bar: [['commits', 'page']] });
});

test('another repository opened from a list scrolled deep opens its own list at its top', async ({ page }) => {
  await workbench(page, 'commits');
  await expect(page.locator('#commitList .commit-item')).toHaveCount(25);
  const deepest = () => page.evaluate(() => {
    document.scrollingElement.scrollTop = 1e6;
    const pane = document.querySelector('.tabpane.active');
    pane.scrollTop = 1e6;
    return document.scrollingElement.scrollTop + pane.scrollTop;
  });
  await deepest();
  await page.waitForTimeout(500);
  expect(await deepest()).toBeGreaterThan(400);
  await page.evaluate(() => { location.hash = '#/sandbox/other@main/editor'; });
  await expect(page.locator('#workRepoName')).toContainText('other');
  await expect(page.locator('#tab-editor')).toBeVisible();
  await ui.openTab(page, 'commits');
  await expect(page.locator('#commitList .commit-item').first()).toBeVisible();
  await page.waitForTimeout(300);
  expect(await page.evaluate(() => document.scrollingElement.scrollTop + document.querySelector('.tabpane.active').scrollTop)).toBe(0);
});

test('the file open when another repository opens leaves no scroll behind for the new one', async ({ page }) => {
  await workbench(page, 'editor');
  await page.evaluate(path => { location.hash = `#/sandbox/demo@main/editor/${path}`; }, LONG_FILE);
  await expect(page.locator('#filePath')).toHaveText(LONG_FILE);
  await page.waitForTimeout(400);
  const deep = await page.evaluate(() => { document.scrollingElement.scrollTop = 1e6; return document.scrollingElement.scrollTop; });
  /* The editor shown, another repository opened: it opens on its editor too. */
  await page.evaluate(() => { location.hash = '#/sandbox/other@main/editor'; });
  await expect(page.locator('#workRepoName')).toContainText('other');
  await page.waitForTimeout(500);
  expect({ deep: deep > 0 || page.viewportSize().width > 900, top: await page.evaluate(() => document.scrollingElement.scrollTop) }).toEqual({ deep: true, top: 0 });
});

test('a Neural module that fails to load is said once, however often it was asked for', async ({ page }) => {
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.route(url => /neural[^/]*\.js$/.test(new URL(url).pathname), async route => { await gate; await route.abort('failed'); });
  await page.goto('/#/sandbox/demo@main/editor');
  await page.locator('#page-work.active').waitFor();
  await ui.openTab(page, 'neural');
  await ui.openTab(page, 'editor');
  await ui.openTab(page, 'neural');
  release();
  const failed = page.locator('.toast.err').filter({ hasText: 'Neural module could not load' });
  await expect(failed).toHaveCount(1);
  await page.waitForTimeout(600);
  await expect(failed).toHaveCount(1);
});

test('the Neural map is built the first time it is shown, and started when shown again', async ({ page }) => {
  /* The graph's state is read through the read-only probe, which the harness marker asks for. */
  await ui.underHarness(page);
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  const chunks = [];
  page.on('request', request => { if (/neural[^/]*\.js$/.test(new URL(request.url()).pathname)) chunks.push(request.url()); });
  await page.goto('/#/sandbox/demo@main/editor');
  await page.locator('#page-work.active').waitFor();
  expect(chunks).toEqual([]);
  await ui.openTab(page, 'neural');
  await page.locator('#neuralCanvas').waitFor({ state: 'visible' });
  const visible = () => page.evaluate(() => (window.__NV_PROBE__.read('neural') || { nodes: [] }).nodes.filter(node => node.visible).length);
  await expect.poll(visible).toBeGreaterThan(2);
  const active = () => page.evaluate(() => Boolean((window.__NV_PROBE__.read('neural') || {}).active));
  await expect.poll(active).toBe(true);
  await ui.openTab(page, 'editor');
  /* Left, it stops. */
  await expect.poll(active).toBe(false);
  await ui.openTab(page, 'neural');
  await expect.poll(active).toBe(true);
  expect(chunks.length).toBe(1);
});

test('the Neural map left before its code arrives is not started', async ({ page }) => {
  await ui.underHarness(page);
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.route(url => /neural[^/]*\.js$/.test(new URL(url).pathname), async route => { await gate; await route.continue(); });
  await page.goto('/#/sandbox/demo@main/editor');
  await page.locator('#page-work.active').waitFor();
  await ui.openTab(page, 'neural');
  await ui.openTab(page, 'editor');
  release();
  /* Its code arrives with the editor shown: kept, not started. */
  await expect.poll(() => page.evaluate(() => Boolean(window.__NV_PROBE__.read('neural')))).toBe(true);
  await page.waitForTimeout(500);
  expect(await page.evaluate(() => Boolean(window.__NV_PROBE__.read('neural').active))).toBe(false);
  await ui.openTab(page, 'neural');
  await expect.poll(() => page.evaluate(() => Boolean(window.__NV_PROBE__.read('neural').active))).toBe(true);
});

const graph = page => page.evaluate(() => (window.__NV_PROBE__.read('neural') || { nodes: [] }).nodes.length);

test('the Neural map of the last repository is let go as another opens, before the new one is read', async ({ page }) => {
  await ui.underHarness(page);
  await workbench(page, 'neural');
  await expect.poll(() => graph(page)).toBeGreaterThan(2);
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  await page.route(url => /^\/api\/repo\/sandbox\/other\/(access-surface|intelligence)/.test(new URL(url).pathname), async route => {
    await gate;
    await route.fallback({ url: route.request().url().replace('/sandbox/other', '/sandbox/demo') });
  });
  /* Another repository opened on its editor: the last one's map is let go at once, not when Neural is next shown. */
  await page.evaluate(() => { location.hash = '#/sandbox/other@main/editor'; });
  await expect(page.locator('#workRepoName')).toContainText('other');
  await expect.poll(() => graph(page)).toBe(0);
  /* Its own map not yet read, nothing of the last repository's is drawn in its place. */
  await ui.openTab(page, 'neural');
  await page.waitForTimeout(300);
  expect(await graph(page)).toBe(0);
  release();
  await expect.poll(() => graph(page)).toBeGreaterThan(2);
});

test('the Neural map goes with the account that signs out', async ({ page }) => {
  await ui.underHarness(page);
  await workbench(page, 'neural');
  await expect.poll(() => graph(page)).toBeGreaterThan(2);
  /* Signed out from the overview, where the reader's account is. */
  await ui.rail(page, 'overview');
  await expect(page.locator('#page-overview')).toHaveClass(/active/);
  await page.locator('#logoutBtnOv').click();
  await expect(ui.screen(page, 'login')).toBeVisible();
  await expect.poll(() => graph(page)).toBe(0);
});

test('a name no section has leaves the workbench as it was', async ({ page }) => {
  await workbench(page, 'commits');
  await page.evaluate(() => { location.hash = '#/sandbox/demo@main/nowhere'; });
  await page.waitForTimeout(400);
  await expect(page.locator('#tab-commits')).toBeVisible();
  expect(await said(page)).toEqual({ tabs: [['commits', 'page']], bar: [['commits', 'page']] });
});

test('a section the server does not support is refused out loud and not shown', async ({ page }) => {
  await workbench(page, 'editor', { demote: ['issues.read'] });
  /* Withheld, its tab is not drawn; a stale link to it is refused. */
  await expect(page.locator('#deskTabs .tab[data-tab="issues"]')).toBeHidden();
  await page.evaluate(() => { location.hash = '#/sandbox/demo@main/issues'; });
  await expect(page.locator('.toast.err').last()).toBeVisible();
  await expect(page.locator('#tab-editor')).toBeVisible();
  await expect(page.locator('#tab-issues')).toBeHidden();
});

test('each section does its own work as it is shown, and stops it when left', async ({ page }) => {
  await workbench(page, 'editor');
  await page.route(url => new URL(url).pathname === '/api/repo/sandbox/demo/releases', route => route.fulfill({
    json: [{ name: 'First light', tag: 'v1.0.0', created_at: new Date().toISOString(), assets: [], body: '', draft: false, prerelease: false }]
  }));
  const reads = [];
  page.on('request', request => { const path = new URL(request.url()).pathname; if (/\/(commits|issues|pulls|releases|actions\/runs)$/.test(path)) reads.push(path.split('/').pop()); });
  await ui.openTab(page, 'commits');
  await expect(page.locator('#commitList .commit-item').first()).toBeVisible();
  await ui.openTab(page, 'issues');
  await expect(page.locator('#issueList .list-item').first()).toBeVisible();
  await ui.openTab(page, 'commits');
  await ui.openTab(page, 'issues');
  await ui.openTab(page, 'releases');
  await expect(page.locator('#tab-releases')).toBeVisible();
  await expect.poll(() => reads.filter(name => name === 'releases').length).toBe(1);
  await ui.openTab(page, 'editor');
  await ui.openTab(page, 'releases');
  await expect(page.locator('#tab-releases')).toBeVisible();
  /* Each list is read once: shown again, it is the list already read. */
  expect(reads.filter(name => name === 'commits')).toEqual(['commits']);
  expect(reads.filter(name => name === 'issues')).toEqual(['issues']);
  expect(reads.filter(name => name === 'releases')).toEqual(['releases']);
});
