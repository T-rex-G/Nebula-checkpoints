// @ts-check
'use strict';

/*
 * The signed-in workspace shell (NX-2, NX-6) in a real browser, on desktop and on a phone. The account page loads
 * Clerk's scripts by their pinned digests, so a stand-in Clerk cannot be served to it, and a sign-in cannot be
 * completed here. Instead the built shell -- the very chunk the page loads once the server opens a workspace -- is
 * mounted into the built account page, under the account page's own Content Security Policy, at the workspace's own
 * addresses; the contract it reads is built by the contract's own code (packages/contracts/src/workspace-contract.ts)
 * and served where the API serves it, and a populated workspace's answers come from the synthetic fixture
 * (test/e2e/workspace-fixtures.js) in the plane's own form. What the account flow would do (sign out, look at the
 * session again) is counted. The server's side -- that the contract is the session's own and refused without one --
 * is held by test/account-route-policy-server.test.js.
 *
 * What is checked is what a person meets:
 *
 *   - the rail: each entry its mark and name, the page in view marked in ink, the person's own pages not in it,
 *     what is not open here folded once with how many, narrowed to its marks on request and kept so after a reload;
 *   - the overview is test/e2e/overview.spec.js's;
 *   - a page not open here says its state, what it needs and, for a page of results, that nothing was checked;
 *   - a direct address, a refresh, links, back and forward land on the page they name, with its heading focused and
 *     its name in the title; an address that is no page says so;
 *   - Findings keeps its filters and the finding opened in the address, so a reload opens the same view;
 *   - the account menu holds the person's own pages and signing out; the appearance and motion chosen are kept;
 *   - the command palette opens on Ctrl+K, goes where it is told, and gives focus back when closed;
 *   - on a phone the drawer is modal: the page behind is inert, and Escape, its close control and a swipe close it,
 *     focus going back to the menu's button;
 *   - the server's word decides: a refused session is handed back to the flow once, a contract of another version
 *     says the page is out of date, an unreadable one shows nothing as available and can be asked again;
 *   - the shell reflows at 320 CSS pixels, drawer open or not, and nothing moves with reduced motion.
 *
 * With NV_WORKSPACE_SCREENSHOTS set, the pages are captured there, for each project, with synthetic data only.
 */
const fs = require('node:fs');
const path = require('node:path');
const { test, expect } = require('@playwright/test');
const { workspaceContract } = require('../../packages/contracts/src/workspace-contract.ts');
const { PRODUCT_NAME } = require('../../packages/contracts/src/product.ts');
const { WORKSPACE_PAGES } = require('../../apps/web/src/account/workspace-routes.ts');
const fixtures = require('./workspace-fixtures.js');
const siteFixtures = require('./site-fixtures.js');
const { workspace } = require('./workspace-dense.js');
const {
  CLOSED, CONNECTING, FACTS, FOLLOWING, HOSTED, POPULATED_AT, RELEASE, STATE, WORKSPACE_ID,
  comeBack, followable, heading, isPhone, leave, nav, noGraveViolation, noSidewaysScroll, openCounted, openPopulated, openShell, settled, shoot, streams, tell
} = require('./workspace-page.js');

test.use({ serviceWorkers: 'block' });

const accountButton = page => page.getByRole('button', { name: 'Account: fixture.person@example.test' });

test('the rail is the workspace\'s, and what is not open here is folded once', async ({ page }, info) => {
  await openShell(page, '/workspace');
  await expect(heading(page)).toHaveText('Overview');
  await expect(heading(page)).toBeFocused();
  await expect(page).toHaveTitle(`Overview — ${PRODUCT_NAME}`);
  if (isPhone(info)) await page.getByRole('button', { name: 'Menu' }).click();
  /* What is open: the overview and the workspace's administration; the overview is the page in view, with a mark in ink at its edge. */
  const current = nav(page).getByRole('link', { name: /^Overview/ });
  await expect(current).toHaveAttribute('aria-current', 'page');
  const ink = await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue('--ink').trim());
  expect(await current.evaluate(link => getComputedStyle(link, '::before').backgroundColor)).toBe(await page.evaluate(colour => {
    const probe = document.createElement('span');
    probe.style.color = colour;
    document.body.append(probe);
    const said = getComputedStyle(probe).color;
    probe.remove();
    return said;
  }, ink));
  await expect(nav(page).getByRole('link', { name: /^Workspace administration/ })).toBeVisible();
  /* The person's own pages are the account menu's, not the workspace's. */
  for (const own of ['Profile & security', 'Sessions', 'Appearance', 'Privacy']) await expect(nav(page).getByRole('link', { name: new RegExp(`^${own}`) })).toHaveCount(0);
  /* What is not open is listed once, folded, with how many; never called retired. */
  const fold = nav(page).getByRole('button', { name: 'Not in this workspace' });
  await expect(fold).toHaveAttribute('aria-expanded', 'false');
  await expect(fold).toContainText('15');
  await expect(nav(page).getByRole('link', { name: /^Agent Center/ })).toHaveCount(0);
  await fold.click();
  await expect(fold).toHaveAttribute('aria-expanded', 'true');
  await expect(nav(page).getByRole('link', { name: /^Agent Center/ })).toContainText('Not available');
  await expect(nav(page).getByRole('link', { name: /^Code Security/ })).toBeVisible();
  await expect(nav(page).getByRole('link', { name: /^Secrets & Exposure/ })).toHaveCount(0);
  await expect(nav(page)).not.toContainText(/retired|coming soon/i);
  await shoot(page, info, 'rail');
});

test('the workspace\'s identifiers are on its administration page, with a copy control', async ({ page }) => {
  await openPopulated(page, '/workspace/management/workspace');
  await expect(heading(page)).toHaveText('Workspace administration');
  await expect(page.getByRole('main')).toContainText(WORKSPACE_ID);
  await expect(page.getByRole('button', { name: 'Copy the workspace id' })).toBeVisible();
});

test('a list that was cut is read whole for the repository it is narrowed to, and says so where it is not', async ({ page }) => {
  await openPopulated(page, '/workspace');
  const [payments, website] = fixtures.REPOSITORIES;
  const { STANDING } = fixtures;
  const of = assetId => list => list.filter(one => one.assetId === assetId);
  const asked = [];
  let alone = 200;
  /* The answer about all of them had no room for the website's one finding, which the first page counts. */
  await page.route(url => url.pathname === '/api/code-security/v1/findings', route => {
    const assetId = new URL(route.request().url()).searchParams.get('assetId');
    asked.push(assetId);
    const body = assetId ? { ...STANDING, tracked: of(assetId)(STANDING.tracked), resolved: [], assets: of(assetId)(STANDING.assets) }
      : { ...STANDING, tracked: of(payments.assetId)(STANDING.tracked), trackedTruncated: true };
    return route.fulfill({ status: assetId ? alone : 200, contentType: 'application/json', body: JSON.stringify(assetId && alone !== 200 ? { code: 'ASSETS_UNAVAILABLE', error: 'x' } : body) });
  });
  await page.getByRole('region', { name: 'Repositories', exact: true }).getByRole('link', { name: new RegExp(`^1 open, \\w+ in ${website.fullName}: see them$`) }).filter({ visible: true }).click();
  await expect(page.locator('.ws-finding-row')).toHaveCount(1);
  await expect(page.locator('.ws-finding-row')).toContainText(website.fullName);
  expect(asked.filter(Boolean)).toEqual([website.assetId]);
  /* So does the finding that the first page names: it opens once it is there, and its heading has the focus. */
  await page.goto('/workspace');
  await page.getByRole('region', { name: 'Priority actions' }).getByRole('link', { name: /^Private key committed to the repository/ }).click();
  await expect(page.locator('#wsFindingTitle')).toHaveText('Private key committed to the repository');
  await expect(page.locator('#wsFindingTitle')).toBeFocused();
  /* Of the others it still knows what it was told, and does not say that there is no more. */
  await page.goto('/workspace/findings?severity=warning&q=nothing-is-called-this');
  await expect(page.getByRole('main')).toContainText(/None of the first \d+ findings that the service returned matches these filters\. There are more/);
  alone = 503;
  await page.goto(`/workspace/findings?repo=${website.assetId}`);
  await expect(page.getByRole('alert')).toContainText('This repository has more findings than are listed here, and the rest could not be read.');
  /* One with no finding, or that nobody knows, is still what the list is narrowed to, and can be undone. */
  const repository = page.getByRole('combobox', { name: 'Repository' });
  if (await page.getByRole('button', { name: /^Filters/ }).isVisible()) await page.getByRole('button', { name: /^Filters/ }).click();
  await expect(repository.locator('option:checked')).toHaveText(website.fullName);
  await repository.selectOption({ label: 'All repositories' });
  await expect(page.locator('.ws-finding-row')).not.toHaveCount(0);
});

test('of many repositories, those that an advisory names have their packages shown first, and any other can be asked for', async ({ page }) => {
  await openPopulated(page, '/workspace');
  const [payments] = fixtures.REPOSITORIES;
  const base = fixtures.STANDING.assets.find(one => one.assetId === payments.assetId);
  const id = n => `5a1b2c3d-0000-4000-8000-0000000001${String(n).padStart(2, '0')}`;
  const name = n => `octo-owner/service-${String(n).padStart(2, '0')}`;
  const assets = Array.from({ length: 15 }, (_, n) => ({ ...base, assetId: id(n), fullName: name(n), known: n === 14 ? { affected: 1, possible: 0, current: true, ofLatest: true, all: true, compared: 'all', packages: 3 } : null }));
  await page.route(url => url.pathname === '/api/code-security/v1/findings', route => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ...fixtures.STANDING, tracked: [], resolved: [], assets }) }));
  await page.goto('/workspace/security/code/dependencies');
  const packages = page.getByRole('region', { name: 'Packages by repository' });
  const shown = packages.getByRole('region', { name: /^octo-owner\/service-/ });
  await expect(shown).toHaveCount(12);
  await expect(page.getByRole('region', { name: 'Advisory matches' }), 'what is not read here is not left to be thought of as clean').toContainText('15 repositories not read here');
  await expect(shown.first()).toHaveAccessibleName(name(14));
  await expect(packages).toContainText('Showing 12 of 15 repositories: first those that an advisory names');
  await expect(packages.getByRole('region', { name: name(13) })).toHaveCount(0);
  await packages.getByRole('combobox', { name: 'Show one of the others first' }).selectOption({ label: name(13) });
  await expect(shown.first()).toHaveAccessibleName(name(13));
  await expect(shown).toHaveCount(12);
});

test('a direct address, links, refresh, back and forward land on the page they name', async ({ page }, info) => {
  await openShell(page, '/workspace/findings');
  await expect(heading(page)).toHaveText('Findings');
  await expect(heading(page)).toBeFocused();
  await expect(page).toHaveTitle(`Findings — ${PRODUCT_NAME}`);
  const state = page.getByRole('region', { name: 'Not available' });
  await expect(state).toContainText('Findings is not available in this workspace.');
  await expect(state).toContainText('That is not the same as a clean result.');
  await expect(page.locator('body')).not.toContainText(/coming soon|next release|0 findings|no findings/i);
  await shoot(page, info, 'findings-closed');

  if (isPhone(info)) await page.getByRole('button', { name: 'Menu' }).click();
  await nav(page).getByRole('button', { name: 'Not in this workspace' }).click();
  await nav(page).getByRole('link', { name: /^Agent Center/ }).click();
  await expect(page).toHaveURL(/\/workspace\/agents$/);
  await expect(heading(page)).toHaveText('Agent Center');
  await expect(heading(page)).toBeFocused();
  await expect(page).toHaveTitle(`Agent Center — ${PRODUCT_NAME}`);
  await expect(page.getByRole('region', { name: 'Not available' })).toContainText('Agents open only once their tools and approvals have been qualified');
  if (isPhone(info)) await expect(page.getByRole('button', { name: 'Menu' })).toHaveAttribute('aria-expanded', 'false');

  await page.goBack();
  await expect(page).toHaveURL(/\/workspace\/findings$/);
  await expect(heading(page)).toHaveText('Findings');
  await expect(heading(page)).toBeFocused();
  await page.goForward();
  await expect(heading(page)).toHaveText('Agent Center');
  await page.reload();
  await expect(heading(page)).toHaveText('Agent Center');
  await expect(heading(page)).toBeFocused();

  await page.getByRole('link', { name: 'Back to Overview' }).click();
  await expect(page).toHaveURL(/\/workspace$/);
  await expect(heading(page)).toHaveText('Overview');

  await page.goto('/workspace/no-such-page');
  await expect(heading(page)).toHaveText('Page not found');
  await expect(page).toHaveTitle(`Page not found — ${PRODUCT_NAME}`);
  await page.getByRole('link', { name: 'Go to Overview' }).click();
  await expect(heading(page)).toHaveText('Overview');
});

test('findings keep their filters and the finding opened in the address', async ({ page }, info) => {
  await openPopulated(page, '/workspace/findings');
  await expect(page.getByRole('heading', { level: 2, name: 'Findings summary' })).toBeVisible();
  /* On a phone the filters past the search wait behind a button that says how many are set. */
  const more = page.getByRole('button', { name: /^Filters/ });
  if (isPhone(info)) { await expect(page.getByRole('combobox', { name: 'Severity' })).toBeHidden(); await more.click(); } else await expect(more).toBeHidden();
  await page.getByRole('combobox', { name: 'Severity' }).selectOption('serious');
  if (isPhone(info)) await expect(more).toHaveText('Filters (1)');
  await expect(page).toHaveURL(/[?&]severity=serious/);
  await expect(page.getByRole('status').filter({ hasText: 'Showing' })).toHaveText('Showing 3 of 7');
  await page.locator('.ws-finding-row').filter({ hasText: 'Private key committed' }).click();
  await expect(page.getByRole('heading', { level: 2, name: 'Private key committed to the repository' })).toBeFocused();
  await expect(page).toHaveURL(/[?&]finding=5a1b2c3d-0000-4000-8000-000000000002%2Ff-key-website/);
  await page.reload();
  await expect(page.getByRole('heading', { level: 2, name: 'Private key committed to the repository' })).toBeFocused();
  await shoot(page, info, 'findings');
  /* On a phone the finding opened is the whole page; back to the list, its filters are as they were. */
  if (isPhone(info)) { await page.getByRole('button', { name: 'Back to the list' }).click(); await more.click(); }
  await expect(page.getByRole('combobox', { name: 'Severity' })).toHaveValue('serious');
  /* An address naming what is not there opens the default view. */
  await page.goto('/workspace/findings?severity=catastrophic&finding=%3Cscript%3E%2Fx');
  if (isPhone(info)) await more.click();
  await expect(page.getByRole('combobox', { name: 'Severity' })).toHaveValue('all');
  await expect(page.locator('#wsFindingDetail')).toHaveCount(0);
  /* A finding of the right shape that is not listed opens nothing, and the page says so rather than nothing. */
  await page.goto('/workspace/findings?finding=5a1b2c3d-0000-4000-8000-000000000001%2F_gone');
  await expect(page.getByRole('main')).toContainText('The finding this address names is not among the findings listed here, so nothing is opened.');
  await expect(page.locator('#wsFindingDetail')).toHaveCount(0);
  /* Secrets & Exposure is the same view, narrowed to its area. */
  await page.goto('/workspace/security/code/exposure');
  await expect(heading(page)).toHaveText('Secrets & Exposure');
  await expect(page.locator('.ws-finding-row')).toHaveCount(1);
  await expect(page.getByRole('main')).toContainText('no secret is tried against its service');
  /* Scan history: every scan, the failed one with no result rather than a nought. */
  await page.goto('/workspace/security/code/scans');
  const scans = page.getByRole('region', { name: 'octo-owner/mobile-app' });
  await expect(scans).toContainText('Showing 2 of 2');
  await expect(scans.getByText('No result', { exact: true }).first()).toBeVisible();
  await noGraveViolation(page);
});

test('the account menu holds the person\'s own pages, and what they choose is kept', async ({ page }, info) => {
  await openPopulated(page, '/workspace');
  const button = accountButton(page);
  await button.click();
  await expect(button).toHaveAttribute('aria-expanded', 'true');
  for (const own of ['Profile & security', 'Sessions', 'Appearance', 'Privacy']) await expect(page.getByRole('link', { name: own, exact: true })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Sign out' })).toBeVisible();
  await shoot(page, info, 'account-menu');
  await page.keyboard.press('Escape');
  await expect(button).toHaveAttribute('aria-expanded', 'false');
  await expect(button).toBeFocused();
  /* Tabbing on past its last item closes it: it is never left drawn over what focus moved on to. */
  await button.click();
  await page.getByRole('button', { name: 'Sign out', exact: true }).focus();
  await page.keyboard.press('Shift+Tab');
  await expect(button).toHaveAttribute('aria-expanded', 'true');
  await page.getByRole('button', { name: 'Sign out', exact: true }).focus();
  await page.keyboard.press('Tab');
  await expect(button).toHaveAttribute('aria-expanded', 'false');
  await expect(page.getByRole('button', { name: 'Sign out', exact: true })).toHaveCount(0);
  /* No bare Sign out stands in the bar. */
  await expect(page.locator('.ws-top').getByRole('button', { name: 'Sign out' })).toHaveCount(0);

  await button.click();
  await page.getByRole('link', { name: 'Appearance', exact: true }).click();
  await expect(heading(page)).toHaveText('Appearance');
  await expect(page.getByRole('navigation', { name: 'Your account' }).getByRole('link', { name: 'Appearance' })).toHaveAttribute('aria-current', 'page');
  await page.getByRole('radio', { name: 'Light' }).click();
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
  const motion = page.getByRole('switch', { name: 'Animate the interface' });
  await expect(motion).toHaveAttribute('aria-checked', 'true');
  await motion.click();
  await expect(motion).toHaveAttribute('aria-checked', 'false');
  await expect(page.locator('html')).toHaveAttribute('data-motion', 'off');
  await page.reload();
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
  await expect(page.locator('html')).toHaveAttribute('data-motion', 'off');
  await expect(page.getByRole('radio', { name: 'Light' })).toHaveAttribute('aria-checked', 'true');
  await noGraveViolation(page);
  await shoot(page, info, 'appearance');
  /* The arrow keys move the choice, as in any radio group. */
  await page.getByRole('radio', { name: 'Light' }).focus();
  await page.keyboard.press('ArrowRight');
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');

  await page.getByRole('navigation', { name: 'Your account' }).getByRole('link', { name: 'Sessions' }).click();
  await expect(page.getByRole('main')).toContainText('sess_fixture');
  await page.getByRole('button', { name: 'Sign out of this browser' }).click();
  expect(await page.evaluate(() => window.__calls.signOut)).toBe(1);
  await page.getByRole('navigation', { name: 'Your account' }).getByRole('link', { name: 'Privacy' }).click();
  await expect(page.getByRole('main')).toContainText('It left nothing in this browser.');
  /* Privacy names what the workspace keeps in this browser, the sign-in exchange's record among them (exchange-lock.ts). */
  await expect(page.getByRole('main').locator('code', { hasText: /^nv-account-last-mint$/ })).toHaveCount(1);
  await button.click();
  await page.getByRole('button', { name: 'Sign out' }).click();
  expect(await page.evaluate(() => window.__calls.signOut)).toBe(2);
});

test('the command palette goes where it is told, and gives focus back', async ({ page }) => {
  await openPopulated(page, '/workspace');
  /* Its name starts with the words it shows, so a person who speaks to the page can say them. */
  const search = page.getByRole('button', { name: 'Search or jump to: pages and actions' });
  await search.click();
  const dialog = page.getByRole('dialog', { name: 'Search the workspace' });
  await expect(dialog).toBeVisible();
  const box = dialog.getByRole('combobox', { name: 'Go to a page or run an action' });
  await expect(box).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(dialog).toBeHidden();
  await expect(search).toBeFocused();
  await page.keyboard.press('Control+k');
  await expect(box).toBeFocused();
  /* The entry the arrows mark is scrolled into the list's view, never chosen unseen. */
  const options = dialog.getByRole('option');
  for (let at = 1; at < await options.count(); at += 1) {
    await page.keyboard.press('ArrowDown');
    await expect(options.nth(at)).toHaveAttribute('aria-selected', 'true');
    await expect(options.nth(at)).toBeInViewport();
  }
  await box.fill('scan hist');
  await expect(dialog.getByRole('option').first()).toContainText('Scan history');
  await expect(dialog.getByRole('option').first()).toHaveAttribute('aria-selected', 'true');
  await page.keyboard.press('Enter');
  await expect(page).toHaveURL(/\/workspace\/security\/code\/scans$/);
  await expect(heading(page)).toHaveText('Scan history');
  await expect(heading(page)).toBeFocused();
  /* What is not open is never offered. */
  await page.keyboard.press('Control+k');
  await box.fill('agent');
  await expect(dialog.getByRole('option')).toHaveText([/Nothing matches/]);
});

test('the rail narrows to its marks and stays so; the keyboard reaches everything with focus seen', async ({ page }, info) => {
  test.skip(isPhone(info), 'A phone has the drawer, which does not narrow.');
  await openPopulated(page, '/workspace');
  await page.getByRole('button', { name: 'Narrow the sidebar to its marks' }).click();
  await expect(page.locator('.ws')).toHaveAttribute('data-rail', 'collapsed');
  await expect.poll(async () => Math.round((await nav(page).boundingBox())?.width ?? 0)).toBe(56);
  await page.reload();
  await expect(page.locator('.ws')).toHaveAttribute('data-rail', 'collapsed');
  /* Narrowed, every entry keeps its name, and a pointer is told it. */
  await expect(nav(page).getByRole('link', { name: /^Findings/ })).toHaveAttribute('title', 'Findings — Everything open, triaged');
  await shoot(page, info, 'narrowed');
  /* A group's heading is a rule while narrowed: nothing to press, and nothing the keyboard stops on. */
  await expect(nav(page).locator('.ws-rail-head-button:visible')).toHaveCount(0);
  /* One name, and whether it is on is its pressed state: never "Widen", pressed. */
  const narrow = page.getByRole('button', { name: 'Narrow the sidebar to its marks' });
  await expect(narrow).toHaveAttribute('aria-pressed', 'true');
  await narrow.click();
  await expect(page.locator('.ws')).toHaveAttribute('data-rail', 'wide');
  await expect(narrow).toHaveAttribute('aria-pressed', 'false');

  /* Once around the page from its heading, where focus starts: every stop seen. */
  const reached = [];
  for (let n = 0; n < 200; n += 1) {
    await page.keyboard.press('Tab');
    const focus = await page.evaluate(() => {
      const active = document.activeElement;
      if (!active || active === document.body) return null;
      const style = getComputedStyle(active);
      /* A link that is a whole tile or a whole line has the ring drawn around that. */
      const around = [getComputedStyle(active, '::after').outlineStyle, active.matches('.ws-kpi-link') ? getComputedStyle(active.closest('.ws-kpi'), '::after').borderStyle : 'none', getComputedStyle(active.closest('.ws-todo-item') ?? active).outlineStyle];
      const holds = around.find(one => one !== 'none') ?? 'none';
      return { text: (active.getAttribute('aria-label') || active.textContent || '').trim(), outline: style.outlineStyle === 'none' ? holds : style.outlineStyle, shadow: style.boxShadow };
    });
    if (!focus) continue;
    if (focus.text === 'Skip to content' && reached.includes(focus.text)) break;
    expect(focus.outline !== 'none' || focus.shadow !== 'none', `focus on ${focus.text} is seen`).toBe(true);
    reached.push(focus.text);
  }
  expect(reached).toEqual(expect.arrayContaining(['Skip to content', 'Search or jump to: pages and actions', 'Account: fixture.person@example.test', 'Narrow the sidebar to its marks']));
  for (const label of ['Overview', 'Assets', 'Findings', 'Code review', 'Scan history', 'Integrations', 'Workspace administration', 'Refresh', 'Critical & serious open']) {
    expect(reached.some(text => text.startsWith(label)), `the keyboard reaches ${label}`).toBe(true);
  }
  await page.getByRole('link', { name: 'Skip to content' }).focus();
  await page.keyboard.press('Enter');
  await expect(heading(page)).toBeFocused();
});

test('on a phone the drawer is modal, and closes every way a drawer closes', async ({ page }, info) => {
  test.skip(!isPhone(info), 'The drawer is the narrow screen\'s.');
  await openPopulated(page, '/workspace');
  const menu = page.getByRole('button', { name: 'Menu' });
  await expect(nav(page)).toBeHidden();
  await menu.focus();
  await page.keyboard.press('Enter');
  await expect(menu).toHaveAttribute('aria-expanded', 'true');
  await expect(nav(page).getByRole('link', { name: /^Overview/ })).toBeFocused();
  await expect(page.locator('#wsMain')).toHaveAttribute('inert', '');
  await expect(page.locator('.ws-top')).toHaveAttribute('inert', '');
  /* Tab stays in the drawer: the page behind it is inert. */
  for (let n = 0; n < 30; n += 1) {
    await page.keyboard.press('Tab');
    expect(await page.evaluate(() => document.activeElement === document.body || Boolean(document.activeElement?.closest('#wsNav'))), 'focus stays in the drawer').toBe(true);
  }
  await shoot(page, info, 'drawer');
  await page.keyboard.press('Escape');
  await expect(menu).toHaveAttribute('aria-expanded', 'false');
  await expect(menu).toBeFocused();
  await expect(page.locator('#wsMain')).not.toHaveAttribute('inert', '');
  /* The palette opened from the drawer gives focus back to the menu's button, not to a link no longer shown. */
  await menu.click();
  await expect(nav(page).getByRole('link', { name: /^Overview/ })).toBeFocused();
  await page.keyboard.press('Control+k');
  await expect(page.getByRole('dialog', { name: 'Search the workspace' })).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(menu).toBeFocused();
  /* Its own close control. */
  await menu.click();
  await nav(page).getByRole('button', { name: 'Close navigation' }).click();
  await expect(menu).toBeFocused();
  await expect(nav(page)).toBeHidden();
  /* The scrim. */
  await menu.click();
  await page.mouse.click(380, 400);
  await expect(nav(page)).toBeHidden();
  /* A swipe to the left. */
  await menu.click();
  await expect(nav(page)).toBeVisible();
  await nav(page).evaluate(drawer => {
    const at = (type, x) => drawer.dispatchEvent(new PointerEvent(type, { pointerType: 'touch', clientX: x, clientY: 300, bubbles: true, isPrimary: true }));
    at('pointerdown', 260);
    at('pointermove', 230);
    at('pointermove', 120);
    at('pointerup', 40);
  });
  await expect(nav(page)).toBeHidden();
  await expect(menu).toBeFocused();
  /* A link in the drawer goes, and the drawer closes. */
  await menu.click();
  await nav(page).getByRole('link', { name: /^Findings/ }).click();
  await expect(heading(page)).toHaveText('Findings');
  await expect(menu).toHaveAttribute('aria-expanded', 'false');
  /* Tables become cards on a phone: the same rows, each a few short lines. */
  await page.goto('/workspace');
  await expect(page.getByRole('list', { name: 'Repositories' })).toBeVisible();
  expect(await page.locator('table:visible').count()).toBe(0);
  /* A card has no column heads: each count says its severity. */
  await expect(page.getByRole('list', { name: 'Repositories' }).locator('.ws-repo-counts').first()).toContainText(/\d+ critical.*\d+ warning/);
});

test('the server\'s word decides what the shell shows', async ({ page }) => {
  /* A refused session goes back to the flow once; a second refusal in a row is reported, not asked again. */
  await openShell(page, '/workspace', () => ({ status: 401, body: { code: 'ACCOUNT_SIGNED_OUT' } }));
  await expect.poll(() => page.evaluate(() => window.__calls.reauthenticate)).toBe(1);
  await expect(page.getByRole('status').filter({ hasText: 'Reading what this workspace can do…' })).toBeVisible();
  await expect(page.getByText('Not available')).toHaveCount(0);
  await page.evaluate(state => window.__shell.update({ ...state, body: { ...state.body, session: { ...state.body.session, verifiedUntil: '2026-12-14T10:20:00.000Z' } } }), STATE);
  await expect(page.getByRole('alert')).toContainText('could not be read, so nothing is shown as available');
  expect(await page.evaluate(() => window.__calls.reauthenticate)).toBe(1);
  await page.unrouteAll({ behavior: 'ignoreErrors' });

  /* Another version: this page is out of date. */
  await openShell(page, '/workspace', () => ({ status: 200, body: { ...RELEASE, version: RELEASE.version + 1 } }));
  await expect(page.getByRole('alert')).toContainText(`This page is out of date: ${PRODUCT_NAME} has changed since it loaded.`);
  await expect(page.getByRole('button', { name: 'Reload' })).toBeVisible();
  await page.unrouteAll({ behavior: 'ignoreErrors' });

  /* A fault: nothing is shown as available, and the contract can be asked again. */
  const asked = await openShell(page, '/workspace/findings', count => (count === 1 ? { status: 500, body: { error: 'fault' } } : { status: 200, body: RELEASE }));
  await expect(page.getByRole('alert')).toContainText('could not be read');
  await page.getByRole('button', { name: 'Try again' }).click();
  await expect(page.getByRole('region', { name: 'Not available' })).toBeVisible();
  expect(asked.count).toBe(2);
  await page.unrouteAll({ behavior: 'ignoreErrors' });

  /* A contract for another workspace than the session's is not shown: the flow looks again. */
  await openShell(page, '/workspace', () => ({ status: 200, body: workspaceContract({ ...FACTS, workspace: { ...FACTS.workspace, id: '0a1b2c3d-0000-4000-8000-000000000000' } }) }));
  await expect.poll(() => page.evaluate(() => window.__calls.reauthenticate)).toBe(1);
  await expect(page.getByText('0a1b2c3d-0000-4000-8000-000000000000')).toHaveCount(0);
  await page.evaluate(state => window.__shell.update({ ...state, body: { ...state.body, session: { ...state.body.session, verifiedUntil: '2026-12-14T10:20:00.000Z' } } }), STATE);
  await expect(page.getByRole('alert')).toContainText('could not be read');
  expect(await page.evaluate(() => window.__calls.reauthenticate)).toBe(1);
  await page.unrouteAll({ behavior: 'ignoreErrors' });

  /* A workspace the contract does not recognise has only its session; a role that may not use a page is told so. */
  await openShell(page, '/workspace', () => ({ status: 200, body: workspaceContract({ ...FACTS, workspace: { ...FACTS.workspace, role: 'auditor' } }) }));
  await expect(page.getByRole('region', { name: 'Not available' })).toContainText(`This workspace is not one this version of ${PRODUCT_NAME} recognises`);
  await page.unrouteAll({ behavior: 'ignoreErrors' });
  const ownerOnly = { ...RELEASE, capabilities: RELEASE.capabilities.map(one => (one.family === 'management' ? { ...one, state: 'denied', reason: 'owner_only' } : one)) };
  await openShell(page, '/workspace/management/audit', () => ({ status: 200, body: ownerOnly }));
  await expect(page.getByRole('region', { name: 'Owner only' })).toContainText('Only this workspace\'s owner can open Audit.');
});

test('the shell reflows at 320 CSS pixels and keeps still with reduced motion', async ({ page }, info) => {
  await page.setViewportSize({ width: 320, height: 640 });
  await page.emulateMedia({ reducedMotion: 'reduce' });
  for (const address of ['/workspace', '/workspace/findings', '/workspace/security/code/scans', '/workspace/management/workspace', '/workspace/account/appearance']) {
    await openPopulated(page, address);
    await expect(heading(page)).toBeFocused();
    await page.waitForLoadState('networkidle');
    const widths = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, view: window.innerWidth }));
    expect(widths.scroll, `nothing beside ${address} to scroll to`).toBeLessThanOrEqual(widths.view);
    await page.unrouteAll({ behavior: 'ignoreErrors' });
  }
  await openShell(page, '/workspace/management/ai-providers');
  await page.getByRole('button', { name: 'Menu' }).click();
  await expect(nav(page)).toBeVisible();
  const open = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, view: window.innerWidth, moving: document.getAnimations().length }));
  expect(open.scroll, 'nor with the drawer open').toBeLessThanOrEqual(open.view);
  expect(open.moving, 'and the drawer arrives without moving').toBe(0);
  const transition = await nav(page).getByRole('link', { name: /^Overview/ }).evaluate(link => getComputedStyle(link).transitionDuration);
  expect(transition.split(',').every(part => parseFloat(part) === 0), `no animated entry (${transition})`).toBe(true);
  await page.keyboard.press('Escape');
  await shoot(page, info, '320');
});

for (const { path: address } of WORKSPACE_PAGES) {
  test(`${address} stays within its sides with letters half as large again, and twice as large`, async ({ page }, info) => {
    await openCounted(page, address);
    await expect(heading(page)).toBeVisible();
    /* What is widest comes with the answers, so the page is looked at once it has them all. */
    await page.waitForLoadState('networkidle');
    /* A hair wider than they are here: a page that fits by a pixel on this machine does not on the next. */
    await page.addStyleTag({ content: '*{letter-spacing:.02em!important}' });
    for (const [width, percent] of isPhone(info) ? [[390, 150], [390, 200]] : [[768, 200], [1024, 200], [1440, 150], [1440, 200]]) {
      await page.setViewportSize({ width, height: 900 });
      await page.evaluate(to => { document.documentElement.style.fontSize = `${to}%`; }, percent);
      await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth), `at ${width} with letters of ${percent} %`).toBeLessThanOrEqual(width);
    }
  });
}

/* A page that is no wider than the window may still break "Show scans" by the letter, or lay one cell over the next. */
for (const [set, open] of [['twelve repositories', openCounted], ['a few', openPopulated]]) {
  test(`with ${set} no button, head or state is broken within a word on a phone, and no cell lies over the next`, async ({ page }, info) => {
    test.skip(!isPhone(info), 'a phone\'s');
    for (const address of ['', '/assets', '/security/code', '/security/code/dependencies', '/security/code/assurance', '/management/workspace']) {
      await open(page, `/workspace${address}`);
      await expect(heading(page)).toBeVisible();
      await page.waitForLoadState('networkidle');
      await page.evaluate(() => document.querySelectorAll('.ws-main details').forEach(one => { one.open = true; }));
      for (const width of [320, 390, 430]) {
        await page.setViewportSize({ width, height: 844 });
        const wrong = await page.evaluate(() => {
          const main = document.querySelector('.ws-main'), all = [];
          /* The words of a part that are seen, each with the boxes that it is drawn in: not what is for a screen reader, and no head that is put out of sight. */
          const words = one => {
            const walk = document.createTreeWalker(one, NodeFilter.SHOW_TEXT), found = [];
            while (walk.nextNode()) {
              if (walk.currentNode.parentElement.closest('.ws-sr') || one.closest('thead')?.offsetWidth === 1) continue;
              /* At a hyphen or a stroke a line may break: what is between them is a word. */
              for (const word of walk.currentNode.data.matchAll(/[\p{L}\p{N}]+/gu)) {
                const range = document.createRange();
                range.setStart(walk.currentNode, word.index);
                range.setEnd(walk.currentNode, word.index + word[0].length);
                found.push({ word: word[0], isName: Boolean(walk.currentNode.parentElement.closest('.ws-mono, .ws-repo')), boxes: [...range.getClientRects()].filter(box => box.width) });
              }
            }
            return found;
          };
          for (const one of main.querySelectorAll('button, th, .ws-chip')) {
            for (const { word, isName, boxes } of words(one)) if (!isName && new Set(boxes.map(box => Math.round(box.top))).size > 1) all.push(`broken: ${word} in ${one.innerText}`);
          }
          const isOver = (a, b) => Math.min(a.right, b.right) - Math.max(a.left, b.left) > 1 && Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 4;
          for (const row of main.querySelectorAll('tr')) {
            const cells = [...row.cells].map(one => [one, words(one).flatMap(({ boxes }) => boxes)]);
            cells.forEach(([one, a], at) => cells.slice(at + 1).forEach(([other, b]) => { if (a.some(box => b.some(next => isOver(box, next)))) all.push(`over each other: ${one.innerText} | ${other.innerText}`); }));
          }
          return all;
        });
        expect(wrong, `/workspace${address} at ${width}`).toEqual([]);
      }
      await page.unrouteAll({ behavior: 'ignoreErrors' });
    }
  });
}

test('a repository\'s long name wraps at 320 CSS pixels instead of running past the page', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 640 });
  /* A name as long as GitHub allows a part to be, with no hyphen in it: nothing but a break inside it keeps it on the page. */
  const long = `${fixtures.OWNER}/${'terraform_provider_azurerm_examples_'.repeat(2)}x`;
  for (const address of ['/workspace/security/code/scans', '/workspace/security/code/dependencies']) {
    await openPopulated(page, address);
    await page.route(url => url.pathname.startsWith('/api/') && url.pathname !== '/api/workspaces/current/contract', route => {
      const fixed = fixtures.answer(route.request().url());
      if (!fixed) return route.fallback();
      return route.fulfill({ status: fixed.status, contentType: 'application/json', body: JSON.stringify(fixed.body).replaceAll(`${fixtures.OWNER}/infra`, long) });
    });
    await page.reload();
    await expect(page.getByRole('region', { name: long, exact: true })).toBeVisible();
    await page.waitForLoadState('networkidle');
    const widths = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, view: window.innerWidth }));
    expect(widths.scroll, `nothing beside ${address} to scroll to`).toBeLessThanOrEqual(widths.view);
    await page.unrouteAll({ behavior: 'ignoreErrors' });
  }
});

/* ---- Investigation, coverage and scan history (NX-6) ----------------------------------------- */

test('a finding opened by its address survives a reload, side by side with the list on a wide screen and alone on a phone', async ({ page }, info) => {
  const address = '/workspace/findings?verdict=needs-validation&finding=5a1b2c3d-0000-4000-8000-000000000001%2Ff-path-download';
  await openPopulated(page, address);
  const detail = page.locator('#wsFindingDetail');
  const title = page.getByRole('heading', { level: 2, name: 'A file path is taken from the request' });
  await expect(title).toBeFocused();
  await page.reload();
  await expect(title).toBeFocused();
  await expect(page).toHaveURL(/[?&]verdict=needs-validation/);
  if (!isPhone(info)) await expect(page.getByRole('status').filter({ hasText: 'Showing' })).toHaveText('Showing 3 of 7');
  /* Severity and how sure the engine is are said apart; the engine's guard wording is made honest. */
  await expect(detail.locator('.ws-chip')).toContainText('Needs validation');
  await expect(detail).toContainText('A check on line 21 (src/files/download.ts) may guard this — validate it.');
  await expect(detail).not.toContainText('A test on the value runs first');
  /* The flow, step by step with its roles, where it is reached from and its standards. */
  const trace = detail.getByRole('list', { name: /^Flow in 3 steps/ });
  await expect(trace.getByRole('listitem')).toHaveCount(3);
  await expect(trace).toContainText('Enters');
  await expect(trace).toContainText('src/files/download.ts:27');
  await expect(detail).toContainText('GET /files/:name');
  await expect(detail).toContainText('CWE-22');
  await expect(detail).toContainText('OWASP A01:2021');
  /* The fixture's stored rank is 5 and has no year. What is told is each edition's own place of the weakness. */
  await expect(detail).toContainText('CWE Top 25: 2026 #7, 2025 #6');
  /* Identifiers are kept to a disclosure with copy controls. */
  await expect(detail.getByText('5a1b2c3d-0000-4000-8000-000000000001', { exact: true })).toBeHidden();
  await detail.getByText('Identifiers').click();
  await expect(detail.getByRole('button', { name: /^Copy the finding id/ })).toBeVisible();
  /* A copy says how it went to a screen reader, whether the clipboard took it or not. */
  await detail.getByRole('button', { name: /^Copy the finding id/ }).click();
  await expect(detail.getByRole('status').filter({ hasText: /copied/ })).toHaveCount(1);
  const list = page.locator('.ws-investigate-list');
  if (isPhone(info)) {
    /* On a phone the finding is the page; back returns to the list, on the row it came from. */
    await expect(list).toBeHidden();
    await expect(page.getByRole('heading', { level: 2, name: 'Findings summary' })).toBeHidden();
    await shoot(page, info, 'finding-alone');
    await page.getByRole('button', { name: 'Back to the list' }).click();
    await expect(detail).toHaveCount(0);
    await expect(list).toBeVisible();
    await expect(page.locator('[data-finding="5a1b2c3d-0000-4000-8000-000000000001/f-path-download"]')).toBeFocused();
    await expect(page).not.toHaveURL(/finding=/);
    await expect(page.getByRole('status').filter({ hasText: 'Showing' })).toHaveText('Showing 3 of 7');
    /* Opened from the list, the finding is a page of its own: the system's back returns to the list, not out of Findings. */
    await page.locator('[data-finding="5a1b2c3d-0000-4000-8000-000000000001/f-path-download"]').click();
    await expect(detail).toBeVisible();
    await expect(page).toHaveURL(/finding=/);
    await page.goBack();
    await expect(page).toHaveURL(/\/workspace\/findings\?verdict=needs-validation$/);
    await expect(list).toBeVisible();
    await expect(detail).toHaveCount(0);
  } else {
    const [listBox, detailBox] = [await list.boundingBox(), await detail.boundingBox()];
    expect(detailBox.x, 'the detail stands beside the list').toBeGreaterThan(listBox.x + listBox.width - 1);
    await expect(page.getByRole('button', { name: 'Back to the list' })).toBeHidden();
    /* Another finding opens in place of the first, and the address follows. */
    await page.locator('.ws-finding-row').filter({ hasText: 'Install step runs a script' }).click();
    await expect(page.getByRole('heading', { level: 2, name: 'Install step runs a script fetched over the network' })).toBeFocused();
    await expect(page).toHaveURL(/f-install-script/);
    await shoot(page, info, 'finding-split');
  }
  await noGraveViolation(page);
});

test('findings and reports name every repository\'s coverage, and nothing unread is called clean', async ({ page }, info) => {
  await openPopulated(page, '/workspace/findings');
  const coverage = page.getByRole('region', { name: 'Coverage by repository' });
  await expect(coverage).toContainText('4 selected repositories, by where the latest scan left them');
  await expect(coverage).toContainText('1,200 of 1,904 eligible files');
  await expect(coverage).toContainText('Not current: newer scan without a result');
  await expect(coverage).toContainText('Dependency advisories, at the latest result of 2 repositories: checked in full for 0, in part for 1, not checked for 1.');
  await expect(coverage.getByText('No result yet').filter({ visible: true })).toHaveCount(2);
  /* infra's latest scan stopped answering with attempts left: when it may be tried again, from the findings answer. */
  await expect(coverage.getByText(/^Waiting to try again, from /).filter({ visible: true })).toHaveCount(1);
  /*
   * Each open finding's day: first seen plus its severity's days, payments-api's from its audit policy file. The rest
   * name none, which is no days set or a result from before days were kept: not known, never the defaults.
   */
  const standing = page.getByRole('region', { name: 'Findings summary' });
  await expect(standing).toContainText('Overdue');
  await expect(standing).toContainText('with no day known');
  await standing.getByRole('button', { name: 'About Overdue' }).click();
  await expect(standing.getByRole('group', { name: 'About Overdue' })).toContainText("Counted on the repositories' audit policy files.");
  await page.keyboard.press('Escape');
  /* What an earlier scan found and the latest result does not hold: gone only after a whole scan, and never called fixed. */
  const gone = page.getByRole('region', { name: 'No longer in the latest results' });
  await expect(gone.getByRole('listitem').filter({ hasText: 'Any origin may read responses' })).toContainText('stood 9 days');
  await expect(gone.getByRole('listitem').filter({ hasText: 'API token in a config file' })).toContainText('Not seen by the latest scan');
  await expect(gone.getByRole('listitem').filter({ hasText: 'API token in a config file' })).not.toContainText('stood');
  await expect(gone).toContainText('so it is not said to be fixed');
  /* By a name of its own, since its rule is not the one of the Overview's lifecycle; and both rules are said. */
  await expect(gone.getByRole('heading', { name: /^No longer found/ })).toBeVisible();
  await standing.getByRole('button', { name: 'About No longer found' }).click();
  await expect(standing.getByRole('group', { name: 'About No longer found' })).toContainText('Verified resolved, on the Overview, is stricter: it compares each result with the next one alone.');
  await page.keyboard.press('Escape');
  /* From the figure to the findings it counts, kept in the address. */
  const overdue = standing.getByRole('button', { name: /^Overdue: \d+\. See these findings$/ });
  const said = Number(/\d+/.exec(await overdue.getAttribute('aria-label'))[0]);
  await overdue.click();
  await expect(page).toHaveURL(/[?&]due=overdue/);
  await expect(page.locator('.ws-finding-row'), 'as many as the figure says').toHaveCount(said);
  await expect(page.locator('#wsFindingsListTitle')).toBeFocused();
  await expect(page.locator('[data-finding$="/f-install-script"]')).toBeVisible();
  await expect(page.locator('[data-finding$="/f-key-website"]')).toHaveCount(0);
  await page.goto('/workspace');
  await expect(page.getByRole('link', { name: '1 open and overdue: see them' })).toHaveAttribute('href', '/workspace/findings?due=overdue');
  await page.goto('/workspace/findings');
  await expect(page.locator('[data-finding$="/f-sql-orders"] time[datetime="2026-12-23T09:41:12.000Z"]')).toHaveCount(1);
  await expect(page.locator('[data-finding$="/f-key-website"] time')).toHaveCount(0);
  await expect(page.locator('[data-finding$="/f-install-script"]')).toContainText('Overdue since');
  await page.locator('[data-finding$="/f-install-script"]').click();
  const detail = page.locator('#wsFindingDetail');
  await expect(detail).toContainText('Overdue since');
  await expect(detail).toContainText("2 days from first seen, on the repository's audit policy file: critical 3, serious 2, warning 60 days");
  await noGraveViolation(page);
  await page.goto('/workspace/reports');
  /* The bill of materials is Dependencies' CycloneDX download, never "not available yet". */
  const sbom = page.getByRole('region', { name: 'Software bill of materials' });
  await expect(sbom).toContainText('CycloneDX 1.7');
  await expect(sbom).not.toContainText('Not available yet');
  await expect(sbom.getByRole('link', { name: 'Go to Dependencies' })).toHaveAttribute('href', '/workspace/security/code/dependencies');
  const report = page.getByRole('region', { name: 'What the report covers' });
  await expect(report).toContainText('octo-owner/mobile-app');
  await expect(report).toContainText('Last scan failed');
  await expect(page.getByRole('region', { name: 'Assessment report' })).toContainText('In scope: 4 repositories selected and listed by GitHub');
  await noGraveViolation(page);
  await shoot(page, info, 'reports');
});

test('scan history says each scan\'s state, attempt, stages and what to do, and cancels and asks again', async ({ page }, info) => {
  const posted = [];
  await openPopulated(page, '/workspace/security/code/scans');
  await page.route(url => url.pathname.startsWith('/api/code-security/v1/scans') && url.pathname !== '/api/code-security/v1/scans', async (route, request) => {
    if (request.method() !== 'POST') return route.fallback();
    posted.push(new URL(request.url()).pathname);
    return route.fulfill({ status: 202, contentType: 'application/json', body: JSON.stringify({ state: 'running' }) });
  });
  await page.route(url => url.pathname === '/api/code-security/v1/scans', async (route, request) => {
    if (request.method() !== 'POST') return route.fallback();
    /* The harness's api() carries no body, so only the address is checked here; the body is test/scan-model.test.js's. */
    posted.push(new URL(request.url()).pathname);
    return route.fulfill({ status: 202, contentType: 'application/json', body: JSON.stringify({ scanId: '9c1b2c3d-0000-4000-8000-000000000099', state: 'queued' }) });
  });
  /* A scan that ran out of attempts: attempt 3 of 3, where it stopped, what to do; the partial result before it stays. */
  const website = page.getByRole('region', { name: 'octo-owner/website' });
  const spent = website.locator('.ws-scan-entry').first();
  await spent.locator('summary').click();
  await expect(spent).toContainText('Attempt 3 of 3');
  await expect(spent).toContainText('It was tried as many times as a scan may be, and did not finish.');
  await expect(spent).toContainText('It stopped while analysing the code.');
  await expect(spent).toContainText('What to do: Scan again.');
  const stages = spent.getByRole('list', { name: /^Stages of the scan/ });
  await expect(stages.getByRole('listitem')).toHaveCount(8);
  await expect(stages.locator('[data-state="stopped"]').first()).toContainText('Code analysed');
  /* Where it stopped says so in words, its time recorded or not: the dot's colour is not the only sign. */
  await expect(stages.locator('[data-state="stopped"]').first()).toContainText('Stopped here');
  await expect(stages.locator('[data-state="skipped"]')).toHaveCount(2);
  await expect(website.locator('.ws-scan-entry').nth(1)).toContainText('1 finding');
  /* Cancelled, and stopped before it started: never a nought for a result. */
  const mobile = page.getByRole('region', { name: 'octo-owner/mobile-app' });
  await expect(mobile.locator('.ws-scan-entry').nth(1)).toContainText('Cancelled');
  await expect(mobile.locator('.ws-scan-entry').nth(1)).toContainText('No result');
  const infra = page.getByRole('region', { name: 'octo-owner/infra' });
  const fenced = infra.locator('.ws-scan-entry').nth(1);
  await fenced.locator('summary').click();
  await expect(fenced).toContainText('Access to the repository changed while it waited or ran. It never started running.');
  await expect(fenced).toContainText('Check that the repository is still selected');
  /* A scan whose worker stopped answering: open, with when it will be tried again, and it can be cancelled. */
  const lapsed = infra.locator('.ws-scan-entry').first();
  await expect(lapsed.locator('details')).toHaveAttribute('open', '');
  await expect(lapsed).toContainText('The last attempt stopped answering while analysing the code.');
  await expect(lapsed).toContainText('Waiting to try again, from ');
  /* It ran until its lease ran out (09:31:04 to 09:35:10), not on to the plane's clock (09:45:00). */
  await expect(lapsed).toContainText(/Ran for\s*4 min 6 s/);
  /* Waiting to try again, nothing is in progress: the stage its last attempt reached is where it stopped (0d365cf0). */
  await expect(lapsed.locator('[data-state="current"]')).toHaveCount(0);
  await expect(lapsed.locator('[data-state="stopped"]')).toContainText('Code analysed');
  await expect(lapsed.locator('[data-state="stopped"]')).toContainText('Stopped here');
  await expect(infra.getByRole('button', { name: 'Scan again: octo-owner/infra' })).toBeDisabled();
  /* What changed: the plane's exact counts with the paths it names; one succeeded scan is nothing to compare, never a nought. */
  const payments = page.getByRole('region', { name: 'octo-owner/payments-api' });
  await payments.getByText('What changed', { exact: true }).click();
  await expect(payments.locator('.ws-stat').filter({ hasText: 'Modified' })).toContainText('103');
  await expect(payments.getByRole('list', { name: 'Modified paths' }).getByRole('listitem')).toHaveCount(100);
  await expect(payments).toContainText('The first 100 of 103, in byte order.');
  await expect(payments).toContainText('whether they changed is not known');
  await website.getByText('What changed', { exact: true }).click();
  await expect(website).toContainText('fewer than two succeeded scans');
  await expect(website.locator('.ws-stat')).toHaveCount(0);
  await noGraveViolation(page);
  await shoot(page, info, 'history');
  /* Read back once cancelled, the scan it ended stays open under the reader: a read that finds it ended does not shut it. */
  const LAPSED = '9c1b2c3d-0000-4000-8000-000000000041';
  const ended = value => {
    if (Array.isArray(value)) value.forEach(ended);
    else if (value && typeof value === 'object') {
      if (value.scanId === LAPSED) Object.assign(value, { state: 'cancelled', retryAt: null, lapsedAt: null });
      Object.values(value).forEach(ended);
    }
  };
  await page.route(url => url.pathname === '/api/code-security/v1/scans', async (route, request) => {
    if (request.method() !== 'GET' || !posted.some(one => one.endsWith('/cancel'))) return route.fallback();
    const fixed = structuredClone(fixtures.answer(request.url()));
    ended(fixed.body);
    return route.fulfill({ status: fixed.status, contentType: 'application/json', body: JSON.stringify(fixed.body) });
  });
  /* By keyboard: the button pressed goes with the scan it cancelled, so focus goes to the repository's heading, not the page's start. */
  await infra.getByRole('button', { name: /^Cancel the scan of octo-owner\/infra/ }).focus();
  await page.keyboard.press('Enter');
  await expect(page.locator('.ws-notice').filter({ hasText: 'Cancelling the scan of octo-owner/infra was asked for.' })).toBeVisible();
  await expect(lapsed.locator('summary')).toContainText('Cancelled');
  await expect(lapsed.locator('details')).toHaveAttribute('open', '');
  await expect(infra.getByRole('heading', { level: 2 })).toBeFocused();
  await website.getByRole('button', { name: 'Scan again: octo-owner/website' }).focus();
  await page.keyboard.press('Enter');
  await expect(page.locator('.ws-notice').filter({ hasText: 'A scan of octo-owner/website was requested: queued.' })).toBeVisible();
  await expect(website.getByRole('heading', { level: 2 })).toBeFocused();
  expect(posted).toEqual(['/api/code-security/v1/scans/9c1b2c3d-0000-4000-8000-000000000041/cancel', '/api/code-security/v1/scans']);
  /* One repository, kept in the address. */
  await page.getByRole('combobox', { name: 'Repository' }).selectOption({ label: 'octo-owner/website' });
  await expect(page).toHaveURL(/[?&]repo=5a1b2c3d-0000-4000-8000-000000000002/);
  await page.reload();
  await expect(page.getByRole('region', { name: /^octo-owner\// })).toHaveCount(1);
});

test('code review, secrets and dependencies say what each scan read, and claim nothing more', async ({ page }, info) => {
  await openPopulated(page, '/workspace/security/code');
  const repositories = page.getByRole('region', { name: 'Repositories' });
  await expect(repositories).toContainText('Uranus 3.0.0');
  await expect(repositories).toContainText('files past the budget not read');
  /* What is known of a repository's packages now is beside the result it was scanned to. */
  const named = repositories.getByRole('link', { name: /^1 advisory names a version this repository uses, and 1 more may\..* See the packages of octo-owner\/payments-api$/ });
  await expect(named).toHaveText('1');
  await expect(named).toHaveAttribute('href', `/workspace/security/code/dependencies?repo=${fixtures.REPOSITORIES[0].assetId}`);
  await expect(repositories.getByRole('row').filter({ hasText: 'octo-owner/payments-api' })).toContainText('+1 may');
  /* One that nobody could compare has no figure, and not a nought. */
  await expect(repositories.getByRole('row').filter({ hasText: 'octo-owner/mobile-app' })).toContainText('no package known to be compared');
  await repositories.getByRole('button', { name: 'Show scans: octo-owner/website' }).click();
  await expect(repositories.getByRole('button', { name: 'Shown below: octo-owner/website' })).toHaveAttribute('aria-pressed', 'true');
  await expect(page.getByRole('heading', { level: 2, name: 'Scan of octo-owner/website' })).toBeVisible();
  await expect(page.getByRole('region', { name: 'Scan of octo-owner/website' })).toContainText('Attempt 3 of 3');
  await noGraveViolation(page);
  await shoot(page, info, 'code');
  await page.goto('/workspace/security/code/exposure');
  const secret = page.locator('.ws-finding-row').filter({ hasText: 'Private key committed' });
  await expect(secret).toContainText('PEM private key');
  await secret.click();
  const detail = page.locator('#wsFindingDetail');
  await expect(detail).toContainText('Credential kind');
  await expect(detail).toContainText('Redacted.');
  await expect(detail).toContainText('a different credential in the same place is a new finding');
  await expect(detail).toContainText('1 place, on line 1');
  await expect(detail).toContainText('private-key');
  await expect(detail).toContainText('deploy/tls/site.pem:1');
  await expect(detail.getByRole('button', { name: 'Record decision' })).toBeVisible();
  await noGraveViolation(page);
  await shoot(page, info, 'exposure');
  await page.goto('/workspace/security/code/dependencies');
  const packages = page.getByRole('region', { name: 'Packages by repository' });
  const payments = packages.getByRole('region', { name: 'octo-owner/payments-api' });
  await openRepository(payments, '3 packages');
  await expect(payments).toContainText('1 package has advisories in OSV. Not every package was checked, so there may be more.');
  await expect(payments).toContainText('2 of 3 packages checked against OSV.');
  await expect(payments).toContainText('OSV (osv.dev), deps.dev');
  await expect(payments.getByRole(info.project.name === 'mobile' ? 'list' : 'table', { name: /^Packages in octo-owner\/payments-api/ })).toContainText('GHSA-35jh-r3h4-6jhm');
  await expect(payments.getByText('Scan\'s lookup quota used up').filter({ visible: true })).toBeVisible();
  const [bom] = await Promise.all([page.waitForEvent('download'), payments.getByRole('button', { name: /^Download SBOM/ }).click()]);
  /* A name of fixed words and the commit: nothing a repository or a person named. */
  expect(bom.suggestedFilename()).toBe('nebulavisory-sbom-3f9a1c2.cdx.json');
  expect(JSON.parse(fs.readFileSync(await bom.path(), 'utf8'))).toMatchObject({ bomFormat: 'CycloneDX', specVersion: '1.7' });
  const website = packages.getByRole('region', { name: 'octo-owner/website' });
  await expect(website).toContainText('No consent has been given');
  await expect(website).toContainText('The scan did not read the whole repository (files past the budget not read), so packages may be missing.');
  await openRepository(website, '1 package');
  await expect(website.getByText('Not asked (no consent)', { exact: true }).filter({ visible: true }).first()).toBeVisible();
  await expect(packages.getByRole('region', { name: 'octo-owner/mobile-app' })).toContainText('No scan of this repository has succeeded yet');
  await expect(page.getByRole('main')).not.toContainText(/No known advisory|clean result for dependencies|CVSS/);
  await noGraveViolation(page);
  await shoot(page, info, 'dependencies');
});

/* Opens a disclosure of a section by its line, which is what a reader presses. */
const layOpen = (section, line) => section.locator('summary').filter({ hasText: line }).click();
const THIRD_PARTIES = /^Third-party lookups: /;
/* Opens a repository of the Dependencies page by its line, which says how many packages it has. */
const openRepository = async (section, packages) => {
  await expect(section.locator('summary.ws-dep-line')).toContainText(packages);
  await section.locator('summary.ws-dep-line').click();
};

test('a package is found among many by a word, by its ecosystem or by an advisory that names it, and a link may name one', async ({ page }, info) => {
  await openPopulated(page, '/workspace');
  const [payments, website] = fixtures.REPOSITORIES;
  const path = `/api/code-security/v1/assets/${payments.assetId}/dependencies`;
  const read = fixtures.answer(`http://fixture.test${path}`).body;
  const [lodash] = read.components;
  const none = { ...lodash.advisory, status: 'not_asked', lookupId: null, complete: false };
  const others = Array.from({ length: 120 }, (_, n) => ({
    ...lodash, ordinal: 100 + n, ecosystem: n % 2 ? 'PyPI' : 'npm', name: `made-${String(n).padStart(3, '0')}`, version: `1.${n}.0`, purl: null, path: n % 2 ? 'uv.lock' : 'package-lock.json', advisory: none, advisories: []
  }));
  await page.route(url => url.pathname === path, route => route.fulfill({
    status: 200, contentType: 'application/json', body: JSON.stringify({ ...read, components: [...others, ...read.components], scan: { ...read.scan, listed: 123, kept: 123 } })
  }));
  /* The repository that the address names is laid open, and the others are not. */
  await page.goto(`/workspace/security/code/dependencies?repo=${payments.assetId}`);
  const section = page.getByRole('region', { name: payments.fullName });
  const packages = section.locator('.ws-opened').first();
  const listed = packages.getByRole('status').filter({ hasText: /listed\.$/ });
  const rows = packages.locator(isPhone(info) ? '.ws-mini' : 'tbody tr');
  await expect(rows).toHaveCount(50);
  await expect(page.getByRole('region', { name: website.fullName }).getByRole('searchbox')).toBeHidden();
  /* What an advisory names comes first, whoever said it, and of the rest it is said that none known here names them. */
  await expect(rows.first()).toContainText('lodash');
  await expect(rows.first(), 'how grave it is stands in words, and not in a colour alone').toContainText('High, affected: GHSA-35jh-r3h4-6jhm');
  await expect(listed).toHaveText('The first 50 of 123 are listed.');
  const more = packages.getByRole('button', { name: 'Show 50 more' });
  await more.click();
  await expect(rows).toHaveCount(100);
  await packages.getByRole('button', { name: 'Show 23 more' }).click();
  await expect(rows).toHaveCount(123);
  await expect(listed, 'the button is gone, and focus is not lost with it').toBeFocused();
  const named = packages.getByRole('group', { name: 'Packages by whether an advisory names them' });
  await named.getByRole('button', { name: 'Named by an advisory 2' }).click();
  await expect(rows).toHaveCount(2);
  await named.getByRole('button', { name: 'All 123' }).click();
  await packages.getByRole('combobox', { name: 'Ecosystem' }).selectOption('PyPI');
  await packages.getByRole('searchbox', { name: 'Find a package' }).fill('made 11');
  await expect(rows).toHaveCount(6);
  await expect(listed).toHaveText('6 of 123 packages are listed.');
  await noGraveViolation(page);
  /* A link from elsewhere names a package, and nothing it could hold is taken for anything but words. */
  await page.goto(`/workspace/security/code/dependencies?repo=${payments.assetId}&package=${encodeURIComponent('made-007')}`);
  await expect(rows).toHaveCount(1);
  await expect(rows).toContainText('made-007 1.7.0');
  await page.goto(`/workspace/security/code/dependencies?repo=${payments.assetId}&package=${encodeURIComponent('<img src=x onerror=alert(1)>')}`);
  await expect(listed).toHaveText('0 of 123 packages are listed.');
  await expect(rows).toHaveCount(0);
});

test('a scan leads from each finding to where it is decided, and only where the finding is counted from it', async ({ page }) => {
  await openPopulated(page, '/workspace');
  const [payments] = fixtures.REPOSITORIES;
  await page.goto(`/workspace/security/code?asset=${payments.assetId}`);
  const repositories = page.getByRole('region', { name: 'Repositories' });
  await expect(repositories.getByRole('link', { name: `2 new since the result before: ${payments.fullName}` }).filter({ visible: true }))
    .toHaveAttribute('href', `/workspace/findings?since=new&repo=${payments.assetId}`);
  const findings = page.getByRole('region', { name: 'Findings', exact: true });
  await expect(findings.getByRole('link', { name: 'Search and decide in Findings' })).toHaveAttribute('href', `/workspace/findings?repo=${payments.assetId}`);
  /* The findings come before the account of what was read, the gravest first. */
  const order = await page.locator('main h2').allTextContents();
  expect(order.indexOf('Findings')).toBeLessThan(order.indexOf('Coverage'));
  await expect(findings.locator('summary').first()).toContainText('Critical');
  await findings.getByRole('link', { name: 'A file path is taken from the request' }).click();
  await expect(page.locator('#wsFindingDetail')).toContainText('A file path is taken from the request');
  /* An earlier scan is told as it was, and leads nowhere: what it found may be decided about, or gone, since. */
  await page.goto(`/workspace/security/code?asset=${payments.assetId}&scan=${fixtures.SCANS[payments.assetId][1].scanId}`);
  await expect(findings).toContainText('findings are counted from another scan, so what was found here is told as it was then.');
  await expect(findings.getByRole('listitem').first()).toBeVisible();
  await expect(findings.getByRole('link')).toHaveCount(0);
});

test('results are narrowed by whether they stand, in the address, and a record\'s word is counted apart', async ({ page }) => {
  await openPopulated(page, '/workspace');
  const [payments, website, , , docs] = fixtures.REPOSITORIES;
  await page.goto('/workspace/security/code/assurance');
  const summary = page.getByRole('region', { name: 'Current assurance' });
  /* As many as the first page counts: what was checked of a repository that was given up is told after the others, and is in no figure. */
  await expect(summary).toContainText('2 of 4 results are current, author-stated. 1 repository is no longer selected or listed: what was checked of it is kept below, and is not counted.');
  const given =page.getByRole('region', { name: docs.fullName });
  await expect(given).toContainText('It is no longer selected, or its installation no longer lists it. What was checked of it is kept, and is in no figure.');
  await expect(page.locator('main section.ws-card').last()).toHaveAccessibleName(docs.fullName);
  const kinds = summary.getByRole('group', { name: 'Results by standing' });
  await expect(kinds.getByRole('button')).toHaveText(['All 4', 'Requalification required 0', 'Failed 0', 'Unknown 2', 'Author-stated 2', 'Signed 0', 'Current 0']);
  await kinds.getByRole('button', { name: /^Author-stated/ }).click();
  await expect(page).toHaveURL(/\/assurance\?state=stated$/);
  await expect(page.getByRole('region', { name: payments.fullName }).locator('.ws-claims > li')).toHaveCount(2);
  await expect(page.getByRole('region', { name: website.fullName })).toHaveCount(0);
  await expect(given, 'the bar counts none of its results, so narrowing by it shows none').toHaveCount(0);
  await expect(summary).toContainText('what was checked of it is not shown while a kind is chosen, and is not counted.');
  await page.goto(`/workspace/security/code/assurance?repo=${docs.assetId}&state=stated`);
  await expect(summary.locator('.ws-summary')).toHaveText('1 repository is no longer selected or listed: what was checked of it is kept below, and is not counted.');
  await expect(kinds).toHaveCount(0);
  await expect(given.locator('.ws-claims > li')).toHaveCount(1);
  await page.goto('/workspace/security/code/assurance?state=stated');
  await page.reload();
  await expect(kinds.getByRole('button', { name: /^Author-stated/ })).toHaveAttribute('aria-pressed', 'true');
  await summary.getByRole('combobox', { name: 'Repository' }).selectOption({ label: website.fullName });
  await expect(page).toHaveURL(new RegExp(`\\?repo=${website.assetId}&state=stated$`));
  await expect(page.getByRole('main')).toContainText('No result of this repository is of that kind now.');
  await kinds.getByRole('button', { name: /^All/ }).click();
  await expect(page.getByRole('region', { name: website.fullName })).toBeVisible();
  await expect(summary).toContainText('The only result is not current.');
});

test('code review, dependencies, assurance and activity fit every width with all of it open, in either theme', async ({ page }, info) => {
  test.slow();
  await page.emulateMedia({ reducedMotion: 'reduce' });
  const pages = [['/workspace/security/code', 'Scans of octo-owner/payments-api'], ['/workspace/security/code/dependencies', 'Advisory matches'],
    ['/workspace/security/code/assurance', 'Current assurance'], ['/workspace/activity?show=all', 'Recorded activity']];
  for (const width of isPhone(info) ? [320, 390] : [768, 1024, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    for (const [address, title] of pages) {
      await openPopulated(page, address);
      await expect(page.getByRole('heading', { name: title }).first()).toBeVisible();
      await page.waitForLoadState('networkidle');
      await page.evaluate(() => {
        document.querySelectorAll('main .ws-fold[aria-expanded="false"]').forEach(one => one.click());
        document.querySelectorAll('main details').forEach(one => { one.open = true; });
      });
      await noSidewaysScroll(page);
      await noGraveViolation(page);
      await page.unrouteAll({ behavior: 'ignoreErrors' });
    }
  }
  await openPopulated(page, '/workspace/account/appearance');
  await page.getByRole('radio', { name: /Light/ }).check();
  for (const [address, title] of pages) {
    await page.goto(address);
    await expect(page.getByRole('heading', { name: title }).first()).toBeVisible();
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
    await noGraveViolation(page);
  }
});

test('consent and the SBOM keep keyboard focus, and a read that fails after consent is withdrawn takes nothing said away', async ({ page }) => {
  await openPopulated(page, '/workspace');
  const [payments] = fixtures.REPOSITORIES;
  const path = `/api/code-security/v1/assets/${payments.assetId}/dependencies`;
  const read = fixtures.answer(`http://fixture.test${path}`).body;
  /* Withdrawn, the next read fails; asked again, it answers with the consent withdrawn. */
  let after = null;
  await page.route(url => url.pathname === `${path}/consent`, (route, request) => {
    if (request.method() !== 'DELETE') return route.fallback();
    after = 'failed';
    return route.fulfill({ status: 204, body: '' });
  });
  await page.route(url => url.pathname === path, route => {
    if (after === null) return route.fallback();
    if (after === 'failed') return route.fulfill({ status: 500, contentType: 'application/json', body: '{}' });
    const consent = { ...read.consent, sources: [], registry: false, decidedAt: '2026-12-20T10:00:00Z' };
    return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ...read, consent }) });
  });
  await page.goto('/workspace/security/code/dependencies');
  const section = page.getByRole('region', { name: 'Packages by repository' }).getByRole('region', { name: 'octo-owner/payments-api' });
  await openRepository(section, '3 packages');
  /* The SBOM's button keeps focus while it reads. */
  const sbom = section.getByRole('button', { name: /^Download SBOM/ });
  await sbom.focus();
  await Promise.all([page.waitForEvent('download'), page.keyboard.press('Enter')]);
  await expect(sbom).toBeFocused();
  /* Withdrawing takes its button away with the consent: focus goes to the consent's heading, not the page's start. */
  await layOpen(section, THIRD_PARTIES);
  await section.getByRole('button', { name: 'Withdraw consent' }).focus();
  await page.keyboard.press('Enter');
  const consentHeading = section.getByRole('heading', { name: 'Consent to ask third parties' });
  await expect(consentHeading).toBeFocused();
  await expect(section.locator('p.ws-notice')).toHaveText('Consent withdrawn. No later scan asks any third party.');
  /* The read after it failed: said, with a way to ask again; what was said and shown stays, named as the earlier read. */
  await expect(section.getByRole('alert')).toContainText('The request was not completed (status 500). What is shown below is as last updated.');
  await expect(section.locator('p.ws-notice')).toHaveText('Consent withdrawn. No later scan asks any third party.');
  await expect(consentHeading).toBeFocused();
  after = 'withdrawn';
  await section.getByRole('alert').getByRole('button', { name: 'Try again' }).click();
  await expect(section.getByRole('alert')).toHaveCount(0);
  await expect(section).toContainText('Withdrawn');
  await expect(section.getByRole('button', { name: 'Withdraw consent' })).toHaveCount(0);
});

test('dependencies, consent, the SBOM and what changed say when an answer failed or could not be read, and claim nothing', async ({ page }) => {
  await openPopulated(page, '/workspace');
  const [payments] = fixtures.REPOSITORIES;
  const base = `/api/code-security/v1/assets/${payments.assetId}`;
  const good = where => fixtures.answer(`http://fixture.test${base}${where}`).body;
  /* Each address set here answers as said: 'failed' is the service's own failure, anything else a body in no form the plane writes. */
  const answers = new Map();
  await page.route(url => answers.has(url.pathname), route => {
    const how = answers.get(new URL(route.request().url()).pathname);
    return route.fulfill({ status: how === 'failed' ? 500 : 200, contentType: 'application/json', body: how === 'failed' ? '{}' : JSON.stringify(how) });
  });
  let downloads = 0;
  page.on('download', () => { downloads += 1; });
  const FAILED = 'The request was not completed (status 500).';
  /* Nothing about the repository's packages or consent is claimed: no count, no verdict, no "no consent", no download. */
  const CLAIMS = /consent|package|advisor|checked|SBOM|clean/i;

  /* The dependencies: failed, then a consent in no form the plane writes; each said, with a way to ask again that works. */
  answers.set(`${base}/dependencies`, 'failed');
  await page.goto('/workspace/security/code/dependencies');
  const section = page.getByRole('region', { name: 'Packages by repository' }).getByRole('region', { name: 'octo-owner/payments-api' });
  await expect(section.getByRole('alert')).toContainText(FAILED);
  await expect(section).not.toContainText(CLAIMS);
  answers.set(`${base}/dependencies`, { ...good('/dependencies'), consent: { sources: ['nowhere'], registry: false, decidedAt: '2026-12-19T12:00:00Z', byYou: true } });
  await section.getByRole('button', { name: 'Try again' }).click();
  await expect(section.getByRole('alert')).toContainText('The answer about this repository\'s dependencies could not be read.');
  await expect(section).not.toContainText(CLAIMS);
  answers.delete(`${base}/dependencies`);
  await section.getByRole('button', { name: 'Try again' }).click();
  await openRepository(section, '3 packages');
  await expect(section).toContainText('2 of 3 packages checked against OSV.');

  /* Consent granted or withdrawn when the service fails: the failure is said, never that it was recorded; the read stands. */
  answers.set(`${base}/dependencies/consent`, 'failed');
  await layOpen(section, THIRD_PARTIES);
  await section.getByRole('checkbox', { name: 'OSV (osv.dev)' }).check();
  await section.getByRole('button', { name: 'Grant consent' }).click();
  await expect(section.locator('p.ws-notice')).toHaveText(FAILED);
  await section.getByRole('button', { name: 'Withdraw consent' }).click();
  await expect(section.locator('p.ws-notice')).toHaveText(FAILED);
  await expect(section).not.toContainText(/Consent (recorded|withdrawn)/);
  await expect(section.getByRole('button', { name: 'Withdraw consent' })).toBeVisible();

  /* The SBOM failed, then in no form CycloneDX has: nothing is saved either time. */
  const sbom = section.getByRole('button', { name: /^Download SBOM/ });
  answers.set(`${base}/dependencies/sbom`, 'failed');
  await sbom.click();
  await expect(section.locator('p.ws-notice')).toHaveText([FAILED, FAILED]);
  answers.set(`${base}/dependencies/sbom`, { bomFormat: 'SPDX', specVersion: '2.3' });
  await sbom.click();
  await expect(section.locator('p.ws-notice').first()).toHaveText('The bill of materials could not be read, so nothing was saved.');
  expect(downloads).toBe(0);

  /* What changed: failed, then an answer that compares with no changes in it; never a nought, and asked again it reads. */
  answers.set(`${base}/changes`, 'failed');
  await page.goto('/workspace/security/code/scans');
  const history = page.getByRole('region', { name: 'octo-owner/payments-api' });
  const changed = history.locator('details', { has: page.locator('summary', { hasText: /^What changed$/ }) });
  await changed.locator('summary').click();
  await expect(changed.getByRole('alert')).toContainText(FAILED);
  await expect(changed.locator('.ws-stat')).toHaveCount(0);
  answers.set(`${base}/changes`, { ...good('/changes'), changes: null });
  await changed.getByRole('button', { name: 'Try again' }).click();
  await expect(changed.getByRole('alert')).toContainText('What changed between the scans of this repository could not be read.');
  await expect(changed.locator('.ws-stat')).toHaveCount(0);
  await expect(changed).not.toContainText(/\b0\b/);
  answers.delete(`${base}/changes`);
  await changed.getByRole('button', { name: 'Try again' }).click();
  await expect(changed.locator('.ws-stat').filter({ hasText: 'Modified' })).toContainText('103');
  /* Two succeeded scans are one comparison: there is nothing to pick. */
  await expect(changed.getByRole('combobox')).toHaveCount(0);
});

test('what changed is asked from the earlier scan a reader picks, says what stands out, and previews going back without offering it', async ({ page }, info) => {
  await openPopulated(page, '/workspace');
  const [payments] = fixtures.REPOSITORIES;
  const [latest, before] = fixtures.SCANS[payments.assetId];
  const oldest = { ...before, scanId: '9c1b2c3d-0000-4000-8000-000000000009', commit: 'a'.repeat(40), requestedAt: '2026-12-11T08:00:00Z', startedAt: '2026-12-11T08:00:02Z', listedAt: '2026-12-11T08:00:04Z', finishedAt: '2026-12-11T08:01:00Z', stageAt: '2026-12-11T08:01:00Z' };
  await page.route(url => url.pathname === '/api/code-security/v1/scans' && url.searchParams.get('assetId') === payments.assetId, route => route.fulfill({ json: { scans: [latest, before, oldest] } }));
  const asked = [];
  await page.route(url => url.pathname.endsWith(`${payments.assetId}/changes`), route => {
    const since = new URL(route.request().url()).searchParams.get('from');
    asked.push(since);
    const usual = fixtures.answer(route.request().url()).body;
    const none = { count: 0, workflows: 0, credentialNames: 0, paths: [] };
    return route.fulfill({ json: since === null ? usual : {
      ...usual, from: { scanId: oldest.scanId, commitSha: oldest.commit, finishedAt: oldest.finishedAt, listedAt: oldest.listedAt, treeTruncated: false },
      changes: { added: none, removed: { count: 1, workflows: 0, credentialNames: 1, paths: ['deploy/server.pem'] }, modified: none, uncompared: none }
    } });
  });
  await page.goto('/workspace/security/code/scans');
  const changed = page.getByRole('region', { name: 'octo-owner/payments-api' }).locator('details', { has: page.locator('summary', { hasText: /^What changed$/ }) });
  await changed.locator('summary').click();
  await expect(changed).toContainText('Among them: 2 files under .github/workflows and 1 file named like a key or an environment file.');
  await expect(changed).toContainText('1 file would come back.');
  await expect(changed).toContainText('2 files added since would be kept.');
  await expect(changed).toContainText('nothing can be restored from here');
  await expect(changed.getByRole('button')).toHaveCount(0);
  const picker = changed.getByRole('combobox', { name: 'Compare the latest succeeded scan with' });
  await expect(picker.getByRole('option')).toHaveCount(2);
  await picker.selectOption(oldest.scanId);
  await expect(changed.getByRole('list', { name: 'Removed paths' })).toContainText('deploy/server.pem');
  await expect(changed.locator('.ws-stat').filter({ hasText: 'Modified' })).toContainText('0');
  expect(asked).toEqual([null, oldest.scanId]);
  await noGraveViolation(page);
  await shoot(page, info, 'history-compare');
});

/* ---- Reports' exports, Activity and Neural (NX-6 sections 6 and 7) ------------------------------------------------ */

/* What a download held, read back from the browser's file. */
async function downloaded(page, button) {
  const [file] = await Promise.all([page.waitForEvent('download'), button.click()]);
  /* A name of fixed words and the day: nothing a repository or a person named. */
  /* An assessment, or findings named by their scope: nebulavisory-findings-all-2026-12-21.csv matches; nebulavisory-findings-2026-12-21.csv does not. */
  expect(file.suggestedFilename()).toMatch(/^nebulavisory-(assessment|findings-(all|shown))-\d{4}-\d{2}-\d{2}\.(json|csv|sarif)$/);
  return { name: file.suggestedFilename(), text: fs.readFileSync(await file.path(), 'utf8') };
}

/* The CSV's rows as cells: quoted cells may hold commas; the fixture's hold no quote or line break of their own. */
const csvRows = text => text.trim().split('\r\n').map(line => [...line.matchAll(/("(?:[^"]|"")*"|[^,]*)(?:,|$)/g)].map(cell => cell[1].replace(/^"|"$/g, '')).slice(0, -1));

test('the assessment exports hold the same repositories, findings and counts, and the findings exports say they are only findings', async ({ page }, info) => {
  await openPopulated(page, '/workspace/reports');
  const assessment = page.getByRole('group', { name: 'Export the assessment' });
  const json = JSON.parse((await downloaded(page, assessment.getByRole('button', { name: 'Assessment JSON' }))).text);
  const csv = csvRows((await downloaded(page, assessment.getByRole('button', { name: 'Summary CSV' }))).text);
  const sarif = JSON.parse((await downloaded(page, assessment.getByRole('button', { name: 'SARIF 2.1.0' }))).text);

  expect(json.schema).toBe('nebulavisory.assessment/1');
  expect(json.scope.workspace).toBe(WORKSPACE_ID);
  expect(json.counts).toMatchObject({ assessed: 4, scanned: 2, complete: 1, failed: 2, inProgress: 1, withFindings: 1, stale: 1 });
  expect(json.engine).toEqual({ name: 'uranus', version: '3.0.0', rulesetDigests: [fixtures.STANDING.tracked[0].ruleset] });
  /* One row a repository in scope, findings or not; the failed and the scanning ones are there too, with why. */
  const [head, ...rows] = csv;
  const col = name => head.indexOf(name);
  expect(rows.map(row => row[col('asset')]).sort()).toEqual(json.assets.map(one => one.fullName).sort());
  expect(rows.find(row => row[col('asset')] === 'octo-owner/website')).toEqual(expect.arrayContaining(['failed', 'yes', 'newer_scan_unsuccessful']));
  expect(rows.find(row => row[col('asset')] === 'octo-owner/infra')[col('status')]).toBe('in_progress');
  /* SARIF: a run for each scan that ended and is assessed; a failed one did not execute, says why, and has no results. */
  expect(sarif.version).toBe('2.1.0');
  const runs = sarif.runs.map(run => [run.properties.asset, run.properties.state, run.invocations[0].executionSuccessful]);
  expect(runs).toEqual([['octo-owner/payments-api', 'succeeded', true], ['octo-owner/website', 'succeeded', true], ['octo-owner/website', 'failed', false],
    ['octo-owner/mobile-app', 'failed', false]]);
  for (const run of sarif.runs.filter(one => !one.invocations[0].executionSuccessful)) {
    expect(run.results).toBeUndefined();
    expect(run.invocations[0].toolExecutionNotifications.map(one => one.level)).toEqual(['error']);
  }
  /* The same findings in each: the JSON's findings are SARIF's results, a decided one a suppression with its reason. */
  const results = sarif.runs.flatMap(run => run.results ?? []);
  const fingerprint = one => one.partialFingerprints['nebulavisory/findingId'];
  expect(results.filter(one => one.kind !== 'open').map(fingerprint).sort()).toEqual(json.findings.map(one => one.findingId).sort());
  /* A finding an incomplete scan did not see is not fixed: SARIF's "open", the JSON's not_seen_not_fixed. */
  expect(results.filter(one => one.kind === 'open').map(fingerprint))
    .toEqual(json.notSeenInLatestScan.filter(one => one.status === 'not_seen_not_fixed').map(one => one.findingId));
  const decided = results.filter(one => one.suppressions?.length);
  expect(decided.map(fingerprint).sort()).toEqual(['f-debug-log', 'f-md5-token']);
  expect(decided.every(one => one.suppressions.every(s => s.justification))).toBe(true);
  /* The CSV's figures are the JSON's. */
  const total = key => rows.reduce((sum, row) => sum + Number(row[col(key)] || 0), 0);
  expect(total('accepted_risk') + total('false_positive')).toBe(decided.length);
  expect(total('not_seen')).toBe(json.notSeenInLatestScan.filter(one => one.status === 'not_seen_not_fixed').length);

  /* The findings exports are findings only, and say so. */
  const only = page.getByRole('group', { name: 'Export every finding, findings only' });
  const findingsJson = JSON.parse((await downloaded(page, only.getByRole('button', { name: 'Findings JSON' }))).text);
  expect(JSON.stringify(findingsJson)).toMatch(/findings only|only the findings/i);
  const findingsCsv = csvRows((await downloaded(page, only.getByRole('button', { name: 'Findings CSV' }))).text);
  expect(findingsCsv.length - 1).toBe(json.findings.length);
  await noGraveViolation(page);
  await shoot(page, info, 'reports-exports');
});

/* The activity in pages of PAGE, newest first, narrowed as the plane narrows it, with its cursor (microseconds, then the id). */
const PAGE = 14;
function pagedActivity(url) {
  const where = new URL(url);
  const by = ['stage', 'decision', 'assetId', 'scanId'].filter(key => where.searchParams.get(key));
  const all = fixtures.ACTIVITY.events.filter(one => by.every(key => one[key] === where.searchParams.get(key)));
  const before = where.searchParams.get('before');
  const from = before ? all.findIndex(one => before.endsWith(one.eventId)) + 1 : 0;
  const events = all.slice(from, from + PAGE);
  const last = events.at(-1);
  const more = from + PAGE < all.length;
  return { events, truncated: more, nextCursor: more && last ? `${Date.parse(last.at) * 1000}_${last.eventId}` : null };
}

test('activity reads day by day, narrows with figures, reads older records and one scan\'s, and leads to what each is about', async ({ page }, info) => {
  const asked = [];
  await openPopulated(page, '/workspace');
  await page.route(url => url.pathname === '/api/assets/v1/activity', route => {
    asked.push(new URL(route.request().url()).search);
    return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(pagedActivity(route.request().url())) });
  });
  /* What came of things is what the page opens with; each step on the way is one press away, and kept in the address. */
  await page.goto('/workspace/activity');
  const card = page.getByRole('region', { name: 'Recorded activity' });
  await expect(card).toContainText('The newest 14 records; older ones can be loaded below.');
  const outcomes = await card.locator('.ws-activity-item').count();
  expect(outcomes).toBeGreaterThan(0);
  expect(outcomes).toBeLessThan(PAGE);
  await expect(card.getByRole('status')).toContainText(`${outcomes} of 14 shown. ${PAGE - outcomes} steps on the way are not listed: All events has them.`);
  await expect(card).not.toContainText('an attempt started');
  await card.getByRole('button', { name: 'All events', exact: true }).click();
  await expect(page).toHaveURL(/\/workspace\/activity\?show=all$/);
  await expect(card).toContainText('an attempt started');
  /* Each day a region named with how many records it holds. */
  await expect(card.getByRole('region', { name: /, 14 records$/ })).toHaveCount(1);
  const items = card.locator('.ws-activity-item');
  await expect(items).toHaveCount(PAGE);
  /* A refusal in words: what was refused, where the scan stood, what followed, who; and a way to the scan. */
  const decisions = card.getByRole('group', { name: 'Decision, of the 14 read' });
  await expect(decisions.getByRole('button', { name: /^Refused 1$/ })).toBeVisible();
  await decisions.getByRole('button', { name: /^Refused/ }).click();
  await expect(decisions.getByRole('button', { name: /^Refused/ })).toHaveAttribute('aria-pressed', 'true');
  await expect(items).toHaveCount(1);
  await expect(items.first()).toContainText('Scan: files unavailable from GitHub, at reading files');
  await expect(items.first()).toContainText('GitHub did not serve the files, so the scan has no result.');
  await expect(items.first()).toContainText('The service · octo-owner/mobile-app');
  const toScan = items.first().getByRole('link', { name: /^Open the scan: Scan, files unavailable from GitHub, octo-owner\/mobile-app$/ });
  await expect(toScan).toHaveAttribute('href', /\/workspace\/security\/code\?asset=5a1b2c3d-0000-4000-8000-000000000003&scan=/);
  await expect(card.getByRole('status')).toContainText('1 of 14 shown.');
  /* Stage and repository narrow together, each choice with how many it would show. */
  await decisions.getByRole('button', { name: /^Everything/ }).click();
  const stage = card.getByRole('combobox', { name: 'Stage' });
  await expect(stage.locator('option', { hasText: 'Scan requested (4)' })).toHaveCount(1);
  await stage.selectOption({ label: 'Scan (9)' });
  const repository = card.getByRole('combobox', { name: 'Repository' });
  await repository.selectOption({ label: 'octo-owner/website (4)' });
  await expect(items).toHaveCount(4);
  /* The view is in the address: a reload, or a link that somebody sends, opens the same. */
  await expect(page).toHaveURL(/\?stage=scan&repo=5a1b2c3d-0000-4000-8000-000000000002&show=all$/);
  await page.reload();
  await expect(items).toHaveCount(4);
  await expect(stage).toHaveValue('scan');
  await card.getByRole('button', { name: 'Clear filters' }).click();
  await expect(items).toHaveCount(PAGE);
  /* The button pressed goes with the filters it cleared: focus goes on to Refresh, not to the page's start. */
  await expect(card.getByRole('button', { name: 'Refresh' })).toBeFocused();
  await noGraveViolation(page);
  await shoot(page, info, 'activity');
  /* Older records, below what is shown, each once; then the oldest is said. */
  await card.getByRole('button', { name: 'Load older records' }).click();
  await expect(items).toHaveCount(fixtures.ACTIVITY.events.length);
  await expect(card).toContainText(`${fixtures.ACTIVITY.events.length} records, newest first.`);
  await expect(card).toContainText('That is the oldest record kept.');
  /* The last page read takes the button's place, and focus with it. */
  await expect(card.getByText('That is the oldest record kept.')).toBeFocused();
  expect(asked.at(-1)).toMatch(/^\?before=\d+_e0a1b2c3-0000-4000-8000-000000000040$/);
  await expect(card.locator('.ws-activity-item').filter({ hasText: 'GitHub delivery: no connection matched' })).toContainText('matched no connection here, so it changed nothing');
  /* One scan's whole history is the plane's to narrow to. */
  await items.filter({ hasText: 'Scan: no attempts left' }).getByRole('button', { name: 'Only this scan' }).click();
  await expect(card).toContainText('Every record of one scan of octo-owner/website, as the plane keeps them.');
  expect(asked.at(-1)).toBe('?scanId=9c1b2c3d-0000-4000-8000-000000000022');
  await expect(items).toHaveCount(3);
  /* The button pressed is gone with the narrowing: focus goes on to the way back, then to the records' heading. */
  await expect(card.getByRole('button', { name: 'Every scan' })).toBeFocused();
  await card.getByRole('button', { name: 'Every scan' }).click();
  await expect(items).toHaveCount(PAGE);
  await expect(card.getByRole('heading', { name: 'Recorded activity' })).toBeFocused();
  /* A decision that names its finding leads to that finding, opened, whatever its status. */
  const toFinding = card.getByRole('link', { name: /^Open the finding: Finding decision, marked a false positive, octo-owner\/payments-api$/ });
  await expect(toFinding).toHaveAttribute('href', /\/workspace\/findings\?status=all&repo=5a1b2c3d-0000-4000-8000-000000000001&finding=5a1b2c3d-0000-4000-8000-000000000001%2Ff-md5-token$/);
  await toFinding.click();
  await expect(page.getByRole('heading', { name: 'Weak hash used for a token' })).toBeVisible();
});

/* From here on a wait of three quarters of a minute or more is over when the test says so, and not before: for what comes of waiting. */
const holdWaits = page => page.evaluate(() => {
  const [wait, stop] = [window.setTimeout.bind(window), window.clearTimeout.bind(window)];
  const held = new Map();
  window.setTimeout = (run, ms, ...rest) => {
    if (!(ms >= 45_000)) return wait(run, ms, ...rest);
    const id = -1 - held.size - Math.floor(performance.now() * 1000);
    held.set(id, run);
    return id;
  };
  window.clearTimeout = id => (held.delete(id) ? undefined : stop(id));
  window.__outwait = () => { const runs = [...held.values()]; held.clear(); runs.forEach(run => run()); return runs.length; };
});
const outwait = page => page.evaluate(() => window.__outwait());
const inView = (page, visible) => page.evaluate(state => {
  Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => state });
  document.dispatchEvent(new Event('visibilitychange'));
}, visible ? 'visible' : 'hidden');

test('activity is told as it is recorded, each record once, and the page says whether it is being told', async ({ page }, info) => {
  let reads = 0;
  const cursor = nth => `176622600012345${nth}_00000000-0000-0000-0000-000000000000`;
  await followable(page);
  await openPopulated(page, '/workspace');
  await leave(page);
  await page.route(url => url.pathname === '/api/assets/v1/activity', route => {
    reads += 1;
    return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ...pagedActivity(route.request().url()), liveCursor: cursor(reads) }) });
  });
  await page.goto('/workspace/activity?show=all');
  const card = page.getByRole('region', { name: 'Recorded activity' });
  const items = card.locator('.ws-activity-item');
  await expect(items).toHaveCount(PAGE);
  await expect(card).toContainText('New records do not appear just now. None is lost');
  expect((await streams(page)).at(-1).url, 'followed from where the read left off').toBe(`${FOLLOWING}&after=${cursor(reads)}`);
  await tell(page, 'open');
  await expect(card).toContainText('New records appear here as they are written, within seconds.');

  /* A result that is published comes with what it changed, its commit, and where it leads. */
  const [payments] = fixtures.REPOSITORIES;
  const published = {
    at: '2026-12-20T10:19:58Z', stage: 'scan', decision: 'allow', reason: 'published', actor: 'service', assetId: payments.assetId, fullName: payments.fullName,
    scanId: '9c1b2c3d-0000-4000-8000-000000000012', eventId: 'e0a1b2c3-0000-4000-8000-0000000000a1', scanStage: 'publishing', findingId: null, commit: 'e5a7c9b1'.repeat(5),
    change: { findings: 7, complete: true, since: '3f9a1c2d'.repeat(5), added: 2, gone: 1, alike: true }
  };
  await tell(page, 'activity', { data: { events: [published] } });
  await expect(items).toHaveCount(PAGE + 1);
  await expect(items.first()).toContainText('Scan: result published');
  await expect(items.first()).toContainText('New since the last refresh');
  await expect(items.first()).toContainText('7 findings. New since 3f9a1c2: 2. Verified resolved since 3f9a1c2: 1.');
  await expect(items.first()).toContainText(`${payments.fullName} at e5a7c9b`);
  await expect(items.first().getByRole('link', { name: /^Open the scan/ })).toHaveAttribute('href', /scan=9c1b2c3d-0000-4000-8000-000000000012$/);
  await expect(card.getByRole('status')).toContainText('1 new since the last refresh.');
  /* The stream may bring it again, and what the page had read: each stays once. */
  await tell(page, 'activity', { data: { events: [published, fixtures.ACTIVITY.events[0]] } });
  await tell(page, 'activity', { data: { events: [{ ...published, reason: 'attempt_started', change: null, at: '2026-12-20T10:19:40Z', eventId: 'e0a1b2c3-0000-4000-8000-0000000000a0' }] } });
  await expect(items).toHaveCount(PAGE + 2);
  await expect(items.first()).toContainText('Scan: result published');
  await expect(items.nth(1)).toContainText('Scan: an attempt started');
  await noGraveViolation(page);
  await shoot(page, info, 'activity-live');
  /* Narrowing is no read: what has come since the read is still new since it, and still counted. */
  await card.getByRole('button', { name: /^Refused/ }).click();
  await expect(card.getByRole('status')).toContainText('2 new since the last refresh.');
  await card.getByRole('button', { name: /^Everything/ }).click();
  await expect(items.first()).toContainText('New since the last refresh');

  /* Cut off, the browser connects again on its own, and it is said; told that too much was missed, the page reads afresh and follows from there. */
  await tell(page, 'error', { state: CONNECTING });
  await expect(card).toContainText('None is lost: they come once this page is connected again.');
  await tell(page, 'open');
  const before = reads;
  await tell(page, 'reset');
  await expect.poll(() => reads).toBe(before + 1);
  await expect(items).toHaveCount(PAGE);
  await expect.poll(async () => (await streams(page)).at(-1).url).toContain(cursor(reads));
  await tell(page, 'open');
  await expect(card).toContainText('within seconds.');

  /* One page in view, one stream; none for a page that is not. */
  const open = async () => (await streams(page)).filter(one => one.readyState !== CLOSED).length;
  expect(await open()).toBe(1);
  await inView(page, false);
  await expect.poll(open).toBe(0);
  await inView(page, true);
  await expect.poll(open).toBe(1);

  /* Refused, the page is not told, says so, and works by reading again. */
  await tell(page, 'error', { state: CLOSED });
  await expect(card).toContainText('New records do not appear on their own. Refresh to see them.');
  await card.getByRole('button', { name: 'Refresh' }).click();
  await expect.poll(() => reads).toBeGreaterThan(before + 1);
});

test('what interrupts a page that follows takes nothing from it, and what it cannot follow it says', async ({ page }) => {
  /* It draws a thousand records at its end, which a busy machine takes long over. */
  test.slow();
  let reads = 0;
  let down = false;
  /* What a read waits for before it is answered: a state that lasts only until the answer can then be looked at. */
  let held = Promise.resolve();
  const cursor = nth => `17662260001234${String(nth).padStart(2, '0')}_00000000-0000-0000-0000-000000000000`;
  const [payments] = fixtures.REPOSITORIES;
  const nth = n => ({
    at: '2026-12-20T10:19:58Z', stage: 'scan', decision: 'record', reason: 'attempt_started', actor: 'service', assetId: payments.assetId, fullName: payments.fullName,
    scanId: null, eventId: `f1a1b2c3-0000-4000-8000-${String(n).padStart(12, '0')}`, scanStage: null, findingId: null
  });
  await followable(page);
  await openPopulated(page, '/workspace');
  await leave(page);
  await page.route(url => url.pathname === '/api/assets/v1/activity', async route => {
    const older = route.request().url().includes('before=');
    reads += older ? 0 : 1;
    await held;
    if (down) return route.fulfill({ status: 503, contentType: 'application/json', body: JSON.stringify({ code: 'ASSETS_UNAVAILABLE', error: 'The service did not answer.' }) });
    return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ...pagedActivity(route.request().url()), ...(!older && { liveCursor: cursor(reads) }) }) });
  });
  await page.goto('/workspace/activity?show=all');
  const card = page.getByRole('region', { name: 'Recorded activity' });
  const items = card.locator('.ws-activity-item');
  const last = async () => (await streams(page)).at(-1).url;
  await expect(items).toHaveCount(PAGE);
  await tell(page, 'open');
  await card.getByRole('button', { name: 'Load older records' }).click();
  await expect.poll(() => items.count()).toBeGreaterThan(PAGE);
  const all = await items.count();
  await holdWaits(page);
  await tell(page, 'activity', { data: { events: [nth(1)] }, id: 'where-1' });
  await expect(items).toHaveCount(all + 1);

  /* Not heard from for longer than the service is ever silent: the connection may be dead with nobody told, so another is opened, from the last message. */
  expect(await outwait(page)).toBe(1);
  await expect.poll(last).toBe(`${FOLLOWING}&after=where-1`);
  /* One that never opens is given up the same. */
  const unopened = (await streams(page)).length;
  expect(await outwait(page)).toBe(1);
  await expect.poll(async () => (await streams(page)).length).toBe(unopened + 1);
  await expect(card).toContainText('New records do not appear just now.');
  await tell(page, 'open');
  await expect(card).toContainText('within seconds.');
  await tell(page, 'quiet', { id: 'where-2' });
  expect(await outwait(page)).toBe(1);
  await expect.poll(last).toBe(`${FOLLOWING}&after=where-2`);
  await tell(page, 'open');
  await expect(items, 'the older records opened, and what came, stay').toHaveCount(all + 1);
  expect(reads, 'and nothing was read again').toBe(1);

  /* What it cannot read is not passed over: the page reads again, says that it could not, and does so once more when the service is heard. */
  down = true;
  await tell(page, 'activity', { data: { events: [{ ...nth(2), actor: 'someone-new' }] } });
  await expect(card.getByRole('alert')).toContainText('The records below are as last updated.');
  await expect(items).toHaveCount(all + 1);
  down = false;
  /* Where it goes on from is looked at before it is heard: heard, it reads again, and goes on from there at once. */
  const reopened = async from => {
    const opened = (await streams(page)).length;
    expect(await outwait(page)).toBe(1);
    await expect.poll(async () => (await streams(page)).length).toBe(opened + 1);
    expect(await last()).toBe(`${FOLLOWING}&after=${from}`);
    await tell(page, 'open');
  };
  await reopened('where-2');
  await expect(card.getByRole('alert')).toHaveCount(0);
  await expect.poll(last).toBe(`${FOLLOWING}&after=${cursor(reads)}`);

  /* Its session over, it says so, aloud as well, until it has read again and follows from there. */
  await tell(page, 'open');
  let answer;
  held = new Promise(resolve => { answer = resolve; });
  await tell(page, 'ended');
  await expect(card.locator('[aria-live="polite"]')).toHaveText('New records do not appear on their own. Refresh to see them.');
  answer();
  await expect.poll(last, 'it has read again, and has another place to go on from').toBe(`${FOLLOWING}&after=${cursor(reads)}`);
  await tell(page, 'open');
  await expect(card.locator('[aria-live="polite"]')).toHaveText('New records appear here as they are written, within seconds.');
  await tell(page, 'error', { state: CONNECTING });
  await expect(card.locator('[aria-live="polite"]'), 'and is not left standing once it is no longer so').toHaveText('');
  await tell(page, 'open');

  /* A message it cannot read may be ahead of wherever it reads again from: it waits before it follows, and does not go round. */
  const before = { reads, opened: (await streams(page)).length };
  await tell(page, 'activity', { data: { events: [{ ...nth(3), actor: 'someone-new' }] } });
  await expect.poll(() => reads).toBe(before.reads + 1);
  await expect(card).toContainText('New records do not appear just now.');
  expect((await streams(page)).length, 'though it has another place to go on from').toBe(before.opened);
  await reopened(cursor(reads));

  /* More than a page is told of is not told: it stops, says so, and keeps what it shows. */
  await expect(items).toHaveCount(PAGE);
  for (let batch = 0; batch < 5; batch += 1) await tell(page, 'activity', { data: { events: Array.from({ length: 200 }, (_, i) => nth(1000 + batch * 200 + i)) } });
  await expect(items).toHaveCount(PAGE + 1000);
  await tell(page, 'activity', { data: { events: [nth(9000)] } });
  await expect(card).toContainText('New records do not appear on their own. Refresh to see them.');
  await expect(items).toHaveCount(PAGE + 1000);
  await card.getByRole('button', { name: 'Refresh' }).click();
  await expect(items).toHaveCount(PAGE);
});

test('a workspace with nothing recorded says whether it is being told, and can be read again', async ({ page }) => {
  let events = [];
  await followable(page);
  await openPopulated(page, '/workspace');
  await page.route(url => url.pathname === '/api/assets/v1/activity', route => route.fulfill({
    status: 200, contentType: 'application/json', body: JSON.stringify({ events, truncated: false, nextCursor: null, liveCursor: '1766226000123456_00000000-0000-0000-0000-000000000000' })
  }));
  await page.goto('/workspace/activity?show=all');
  const empty = page.getByRole('region', { name: 'Nothing recorded yet' });
  await expect(empty).toContainText('New records do not appear just now.');
  await tell(page, 'error', { state: CLOSED });
  await expect(empty).toContainText('New records do not appear on their own. Refresh to see them.');
  await noGraveViolation(page);
  ({ events } = fixtures.ACTIVITY);
  await empty.getByRole('button', { name: 'Refresh' }).click();
  const card = page.getByRole('region', { name: 'Recorded activity' });
  await expect(card.locator('.ws-activity-item')).toHaveCount(events.length);
  await expect(card.getByRole('button', { name: 'Refresh' }), 'focus goes on with the page').toBeFocused();
});

/* The code is read once: what is known of its packages changes on its own, and the page says so within the message that tells it (ADR-125). */
test('an advisory that changes is seen in the dependencies without a scan, and what it changed is said', async ({ page }, info) => {
  const [payments, website] = fixtures.REPOSITORIES;
  const pathOf = one => `/api/code-security/v1/assets/${one.assetId}/dependencies`;
  let answer = fixtures.answer(`http://fixture.test${pathOf(payments)}`).body;
  const reads = { [pathOf(payments)]: 0, [pathOf(website)]: 0 };
  await followable(page);
  await openPopulated(page, '/workspace');
  await page.route(url => url.pathname in reads, async route => {
    const { pathname } = new URL(route.request().url());
    reads[pathname] += 1;
    if (pathname !== pathOf(payments)) { await route.fallback(); return; }
    await route.fulfill({ contentType: 'application/json', body: JSON.stringify(answer) });
  });
  await page.goto('/workspace/security/code/dependencies');
  const section = page.getByRole('region', { name: 'Packages by repository' }).getByRole('region', { name: payments.fullName });
  const matches = page.getByRole('region', { name: 'Advisory matches' });
  await expect(section).toContainText('Advisory feed: 1 advisory names a version this repository uses, and 1 more may.');
  await expect(matches).toContainText('By version, not by whether it can be reached');
  await matches.getByText('Sources and dates', { exact: true }).click();
  await expect(matches).toContainText(/FeedOSV\.devData as of/);
  /* Each advisory once, with every version that it names, and as many as the figures say. */
  const advisories = matches.getByRole('table').locator('tbody');
  const figures = page.getByRole('list', { name: 'Key figures', exact: true });
  await expect(advisories).toHaveCount(2);
  await expect(advisories.first()).toContainText(/High.*lodash 4\.17\.20.*fixed in 4\.17\.21.*direct.*octo-owner\/payments-api.*Affected/i);
  await expect(advisories.last()).toContainText('May be affected');
  await figures.getByRole('button', { name: /^Advisory matches: (at least )?1\. / }).click();
  await expect(advisories).toHaveCount(1);
  await expect(matches.getByRole('heading', { name: 'Advisory matches' }), 'reading goes on at the list').toBeFocused();
  await figures.getByRole('button', { name: /^May match: (at least )?1\. / }).click();
  await expect(advisories).toHaveCount(1);
  await expect(advisories).toContainText('May be affected');
  await matches.getByRole('group', { name: 'Matches by state' }).getByRole('button', { name: 'All' }).click();
  /* A row opens to its evidence. */
  await advisories.first().getByRole('button').click();
  const evidence = advisories.first().getByRole('list', { name: /^Evidence: GHSA-/ });
  await expect(evidence).toContainText('lodash 4.17.20');
  await expect(evidence, 'a lockfile declares nothing').toContainText('package-lock.jsonresolved by a lockfile');
  await expect(evidence).toContainText('Fixed in4.17.21');
  await advisories.last().getByRole('button').click();
  await expect(advisories.last()).toContainText('May be affected: only a range is declared');
  /* Narrowed to those of one severity; one that was given none is not among the low. */
  const severities = matches.getByRole('group', { name: 'Advisories by the severity they were given' });
  await severities.getByRole('button', { name: 'High 1' }).click();
  await expect(advisories).toHaveCount(1);
  await severities.getByRole('button', { name: 'Low 0' }).click();
  await expect(matches).toContainText('No match fits these filters.');
  await severities.getByRole('button', { name: 'All 2' }).click();
  await matches.getByText('Ended matches: 1').click();
  await expect(matches).toContainText(`GHSA-synt-hetc-0003, express 4.21.2 in ${payments.fullName}: the advisory was withdrawn`);
  /* Where nobody gave the deployment a feed, or no scan succeeded, nothing is said of one. */
  await expect(page.getByRole('region', { name: website.fullName })).not.toContainText('Advisory feed');
  await expect.poll(async () => (await streams(page)).at(-1)?.url, 'from now on').toBe(FOLLOWING);
  await tell(page, 'open');
  await expect.poll(() => Object.values(reads)).toEqual([2, 2]);

  const { known } = answer;
  const [lodash, padding] = known.found;
  const added = { ...lodash, judgementId: 'judged-new', advisoryId: 'GHSA-synt-hetc-0004', aliases: [], summary: 'Published since the scan', name: 'express', version: '4.21.2', fixed: '4.21.3', brought: 'advisory', inFindings: false };
  answer = { ...answer, known: { ...known, judged: { ...known.judged, found: 3, kept: 3 }, found: [lodash, added, padding] } };
  const recorded = {
    at: '2026-12-20T10:19:58Z', stage: 'advisory', decision: 'record', reason: 'advisory_changed', actor: 'service', assetId: payments.assetId, fullName: payments.fullName,
    scanId: fixtures.SCANS[payments.assetId][0].scanId, eventId: 'e0a1b2c3-0000-4000-8000-0000000000c1', scanStage: null, findingId: null, advisories: { begun: 1, ended: 0 }
  };
  await tell(page, 'activity', { data: { events: [recorded] } });
  await expect(section).toContainText('2 advisories name a version this repository uses, and 1 more may.');
  const come = advisories.filter({ hasText: 'GHSA-synt-hetc-0004' });
  await come.getByRole('button').click();
  await expect(come).toContainText('the advisories changed, the code did not');
  expect(Object.values(reads), 'only what it is about is read again').toEqual([3, 2]);
  /* What is none of its packages' concern has nothing read. */
  await tell(page, 'activity', { data: { events: [{ ...recorded, stage: 'triage', reason: 'accepted_risk', advisories: null, eventId: 'e0a1b2c3-0000-4000-8000-0000000000c2' }] } });
  await tell(page, 'activity', { data: { events: [{ ...recorded, stage: 'scan', reason: 'published', advisories: null, eventId: 'e0a1b2c3-0000-4000-8000-0000000000c3' }] } });
  await expect.poll(() => reads[pathOf(payments)]).toBe(4);

  /* A feed that could not be taken is said, and takes nothing away. */
  answer = { ...answer, known: { ...answer.known, feed: { ...known.feed, problem: 'feed_unreadable', old: true }, judged: { ...known.judged, whole: false } } };
  await tell(page, 'activity', { data: { events: [{ ...recorded, eventId: 'e0a1b2c3-0000-4000-8000-0000000000c4' }] } });
  await expect(matches).toContainText('What is said here is by the one taken last.');
  await expect(matches).toContainText('feed data over a week old');
  await expect(section).toContainText('What the feed has of these packages is more than a week old');
  await expect(section).toContainText('none is said to be over because it was not read');
  await expect(advisories).toHaveCount(3);
  await noGraveViolation(page);
  await shoot(page, info, 'known-advisories');
  /* One that names nothing here any more goes while its link has the focus: that goes on at the heading. */
  await come.getByRole('link', { name: /^Investigate GHSA-synt-hetc-0004 / }).focus();
  answer = { ...answer, known: { ...answer.known, found: [lodash, padding] } };
  await tell(page, 'activity', { data: { events: [{ ...recorded, eventId: 'e0a1b2c3-0000-4000-8000-0000000000c5' }] } });
  await expect(come).toHaveCount(0);
  await expect(matches.getByRole('heading', { name: 'Advisory matches' })).toBeFocused();
});

test('the figures of Dependencies are those of the first page, and each leads to a list as long as it says', async ({ page }, info) => {
  await openCounted(page, '/workspace');
  const tile = name => page.getByRole('list', { name: 'Key figures', exact: true }).getByRole('listitem').filter({ has: page.getByRole('button', { name: `About ${name}` }) });
  await expect(tile('Advisory matches').locator('.ws-kpi-figure')).toHaveText('8');
  await tile('Advisory matches').getByRole('link').click();
  await expect(heading(page)).toHaveText('Dependencies');
  const matches = page.getByRole('region', { name: 'Advisory matches' });
  const rows = matches.getByRole('table').locator('tbody');
  await expect(tile('Advisory matches').locator('.ws-kpi-figure')).toHaveText('8');
  await expect(rows).toHaveCount(9);
  await tile('Advisory matches').getByRole('button', { name: /See them in the list$/ }).click();
  await expect(rows).toHaveCount(8);
  await expect(rows.filter({ hasText: 'May be affected' })).toHaveCount(0);
  await tile('May match').getByRole('button', { name: /See them in the list$/ }).click();
  await expect(rows).toHaveCount(1);
  const repositories = page.getByRole('region', { name: 'Packages by repository' });
  const lines = repositories.locator('summary.ws-dep-line').filter({ visible: true });
  await expect(lines).toHaveCount(12);
  await tile('Repositories affected').getByRole('button', { name: /See these repositories$/ }).click();
  await expect(lines).toHaveCount(9);
  await expect(repositories.getByRole('heading', { name: 'Packages by repository' })).toBeFocused();
  await repositories.getByRole('button', { name: 'Affected only. Show all 12' }).click();
  await expect(lines).toHaveCount(12);
  /* The packages of each repository add up to the figure, and what was not compared is told beside it. */
  const packages = await lines.evaluateAll(all => all.map(one => Number(/(\d+) packages?/.exec(one.textContent)?.[1] ?? 0)));
  await expect(tile('Packages').locator('.ws-kpi-figure')).toHaveText(String(packages.reduce((sum, one) => sum + one, 0)));
  await expect(tile('Compared with the feed')).toContainText('2 not compared');
  await tile('Feed age').getByRole('button', { name: /See its sources and dates$/ }).click();
  await expect(matches.locator('summary', { hasText: 'Sources and dates' })).toBeFocused();
  await noGraveViolation(page);
  await noSidewaysScroll(page);
  /* An advisory in several repositories is one row, and opens to each of them. */
  await matches.getByRole('group', { name: 'Matches by state' }).getByRole('button', { name: 'All' }).click();
  await rows.first().getByRole('button').click();
  await expect(rows.first().getByRole('list').getByRole('listitem')).toHaveCount(2);
  await expect(rows.first().getByRole('link', { name: /^Investigate GHSA-/ })).toHaveCount(2);
  await shoot(page, info, 'dependencies-dense');
});

test('without a feed, and without a match, Dependencies says which of the two it is, and never a nought for what nobody compared', async ({ page }) => {
  let known = null;
  await openCounted(page, '/workspace');
  await page.route(url => /^\/api\/.+\/dependencies$/.test(url.pathname), async route => {
    const { body } = workspace('dense').answer(route.request().url());
    const none = body.known && { ...body.known, found: [], ended: [], judged: body.known.judged && { ...body.known.judged, found: 0, kept: 0, ...(known === 'silent' ? { uncovered: null } : {}) } };
    await route.fulfill({ contentType: 'application/json', body: JSON.stringify({ ...body, known: known === null ? null : none }) });
  });
  await page.goto('/workspace/security/code/dependencies');
  const matches = page.getByRole('region', { name: 'Advisory matches' });
  const figures = page.getByRole('list', { name: 'Key figures', exact: true });
  await expect(matches).toContainText('This deployment has none, so no package was compared. That is not a clean result.');
  await expect(figures.locator('.ws-kpi-figure')).toHaveText(['Unknown', 'Unknown', 'Unknown', '605', 'Unknown', 'Unknown']);
  known = 'none';
  await page.reload();
  await expect(matches).toContainText('No advisory of the feed names a version in use');
  await expect(matches).toContainText('Not everything was compared, so this is not a clean result.');
  await expect(figures.locator('.ws-kpi-figure').first()).toHaveText('0');
  await expect(matches).toContainText('2 of 605 packages not compared with the feed');
  await noGraveViolation(page);
  /* A feed that names none and does not say what it covers was compared with nothing that is known of. */
  known = 'silent';
  await page.reload();
  await expect(matches).toContainText('None of these packages is known to have been compared with the feed. That is not a clean result.');
  await expect(figures.locator('.ws-kpi-figure')).toHaveText(['Unknown', 'Unknown', 'Unknown', '605', 'Unknown', /./]);
  await expect(figures.getByRole('listitem').filter({ hasText: 'Compared with the feed' })).toContainText('Not known what was compared');
  await expect(matches).toContainText('605 of 605 packages not known to have been compared');
  await expect(figures).not.toContainText(/All of them|None in what was compared|Nothing was compared/);
});

/* What an earlier scan listed was judged, and the feed is not said to cover what is listed now: in the figures, in the list and in the repository opened alike. */
test('of what is listed since a judgement Dependencies says that nobody knows it, beside what is known not to be covered', async ({ page }) => {
  const { answer } = workspace('dense');
  const payments = answer(`${FINDINGS_PATH}`).body.assets.find(one => one.fullName === 'octo-owner/payments-api');
  let others = judged => ({ uncovered: Array.from({ length: judged.components }, (_, place) => place) });
  await openCounted(page, '/workspace');
  await page.route(url => /^\/api\/.+\/dependencies$/.test(url.pathname), async route => {
    const { body } = answer(route.request().url());
    const judged = body.known?.judged;
    const over = body.assetId === payments.assetId ? { ofLatest: false, current: false, uncovered: [] } : judged && others(judged);
    await route.fulfill({ contentType: 'application/json', body: JSON.stringify({ ...body, known: judged ? { ...body.known, found: [], ended: [], judged: { ...judged, found: 0, kept: 0, ...over } } : body.known }) });
  });
  const listed = answer(`/api/code-security/v1/assets/${payments.assetId}/dependencies`).body.components.length;
  const matches = page.getByRole('region', { name: 'Advisory matches' });
  const compared = page.getByRole('list', { name: 'Key figures', exact: true }).getByRole('listitem').filter({ hasText: 'Compared with the feed' });
  /* None of the others is covered, and of these nobody knows it: that is no nought. */
  await page.goto('/workspace/security/code/dependencies');
  await expect(compared.locator('.ws-kpi-figure')).toHaveText('Unknown');
  await expect(compared).toContainText('Not known what was compared');
  await expect(matches).toContainText(`${listed} of 605 packages not known to have been compared`);
  /* Most were compared: what was not, and what is not known, are each told. */
  others = () => ({});
  await page.reload();
  await expect(compared).toContainText(`2 not compared, ${listed} not known`);
  const section = page.getByRole('region', { name: 'Packages by repository' }).getByRole('region', { name: payments.fullName });
  await section.locator('summary.ws-dep-line').click();
  await expect(section).toContainText('The feed was last compared with the packages of an earlier scan, and named none of them.');
  await expect(section).toContainText('packages of an earlier scan');
  await expect(section).not.toContainText('the feed covers');
  await noSidewaysScroll(page);
});

test('the engine is named once over the repositories, and in a row only where another made its result', async ({ page }) => {
  await openCounted(page, '/workspace');
  await page.route(url => url.pathname === '/api/code-security/v1/findings', async route => {
    const { body } = workspace('dense').answer(route.request().url());
    body.assets.find(one => one.fullName === 'octo-owner/ledger').latestSucceeded.engineVersion = '2.9.0';
    await route.fulfill({ contentType: 'application/json', body: JSON.stringify(body) });
  });
  await page.goto('/workspace/security/code');
  const repositories = page.getByRole('region', { name: 'Repositories' });
  await expect(repositories.getByText('Engine: Uranus 3.0.0, ruleset fe8424185bbd', { exact: true })).toHaveCount(1);
  await expect(repositories.getByRole('row').filter({ hasText: 'Engine: ' })).toHaveCount(1);
  await expect(repositories.getByRole('row').filter({ hasText: 'octo-owner/ledger' })).toContainText('Engine: Uranus 2.9.0');
  /* What is open is told by severity, and each count leads to as many findings. */
  const link = repositories.getByRole('link', { name: /^\d+ open, serious in octo-owner\/payments-api: see them$/ });
  const count = Number(await link.textContent().then(text => /\d+/.exec(text)[0]));
  await link.click();
  await expect(page.locator('.ws-finding-row')).toHaveCount(count);
});

const answered = path => fixtures.answer(`http://fixture.test${path}`).body;
/* A feed is silent of a package that it does not cover, and that is no good news: not of the package, nor of its repository, nor in a figure (ADR-125). */
test('what the feed does not cover is said wherever it is told of, and each advisory is the word of whoever stated it', async ({ page }, info) => {
  const [payments] = fixtures.REPOSITORIES;
  const packagesPath = `/api/code-security/v1/assets/${payments.assetId}/dependencies`;
  const { known, ...rest } = answered(packagesPath);
  const [lodash, padding] = known.found;
  /* Beside the export, the list of its releases that a project publishes, which is never all of what is known of it. */
  const runtime = { source: 'nodejs', ecosystem: 'npm', sha256: 'b'.repeat(64), asOf: '2026-12-19T00:00:00Z', complete: false, absent: 0 };
  await openPopulated(page, '/workspace');
  await page.route(url => url.pathname === packagesPath, route => route.fulfill({
    contentType: 'application/json', body: JSON.stringify({ ...rest, known: { ...known, judged: { ...known.judged, uncovered: [2], sources: [...known.judged.sources, runtime] }, found: [lodash, { ...padding, statedBy: null }] } })
  }));
  await page.goto('/workspace/security/code/dependencies');
  const section = page.getByRole('region', { name: 'Packages by repository' }).getByRole('region', { name: payments.fullName });
  const matches = page.getByRole('region', { name: 'Advisory matches' });
  await expect(section).toContainText('The feed does not cover 1 of its 3 packages: that one was not compared.');
  await expect(matches).toContainText('2 of 4 packages not compared with the feed');
  await openRepository(section, '2/3 compared');
  const left = section.locator('tr, .ws-mini').filter({ hasText: 'left-pad 1.3.0' }).filter({ hasText: 'Not covered by the feed' }).filter({ visible: true });
  await expect(left).toHaveCount(1);
  await expect(section.getByText('Not covered by the feed', { exact: true }).filter({ visible: true })).toHaveCount(1);
  await matches.getByText('Sources and dates', { exact: true }).click();
  await expect(matches).toContainText('The feed was made from the export of OSV.dev, which gathers the GitHub Advisory Database');
  /* Each source with its own date, and with whether it was read whole. */
  await expect(matches).toContainText('The feed was made from the list of its releases that the Node.js project publishes.');
  const made = matches.getByRole('listitem').filter({ hasText: 'SHA-256' });
  await expect(made).toHaveCount(2);
  await expect(made.first()).toContainText(/^npm, from osv: as of .*, all that its source had by then, as that source's own list of its records says\. SHA-256 a{64}$/);
  await expect(made.last()).toContainText(/^npm, from nodejs: as of .*, not known to be all that its source had, so where it says nothing nothing is known\. SHA-256 b{64}$/);
  await expect(matches).toContainText('1 advisory listed here was stated by a feed that did not say where it is from.');
  await noGraveViolation(page);
  await shoot(page, info, 'advisory-sources');

  /* Some of its packages were compared: a nought is a reading, and what was left out is said. None was: there is no figure. */
  let compared = 'some';
  await page.route(url => url.pathname === '/api/code-security/v1/posture', route => {
    const posture = answered('/api/code-security/v1/posture');
    const assets = posture.assets.map(one => (one.known ? { ...one, known: { ...one.known, affected: 0, possible: 0, compared } } : one));
    return route.fulfill({ contentType: 'application/json', body: JSON.stringify({ ...posture, assets, advisories: { ...posture.advisories, open: [] } }) });
  });
  const figures = page.getByRole('region', { name: 'Advisory impact' });
  const row = page.getByRole('region', { name: 'Repositories', exact: true }).locator('tr, .ws-repo-item').filter({ hasText: payments.fullName }).filter({ visible: true });
  await page.goto('/workspace');
  await expect(figures).toContainText(/Repositories compared\s*\d of \d, 1 in part/);
  await expect(figures.getByRole('listitem').first()).toContainText(/Critical\s*0/);
  if (!isPhone(info)) await expect(row).toContainText('in part: not every package was compared');
  compared = 'none';
  await page.goto('/workspace');
  if (!isPhone(info)) await expect(row).toContainText(/not known/i);
  await expect(row).not.toContainText('in part');
  await expect(figures).toContainText('of those nothing is said but what an earlier feed stated.');
  await expect(figures.getByText('Affected', { exact: true })).toHaveCount(0);
});

/* A judgement that changes nothing is recorded nowhere, so nobody tells of it: the page asks for one that is due, and does not ask for ever. */
const FINDINGS_PATH = '/api/code-security/v1/findings';
test('Code Security asks again for a count that is not by the latest scan yet', async ({ page }) => {
  const [payments] = fixtures.REPOSITORIES;
  const standing = answered(FINDINGS_PATH);
  let current = false;
  let reads = 0;
  await followable(page);
  await openPopulated(page, '/workspace');
  await page.route(url => url.pathname === FINDINGS_PATH, async route => {
    const assets = standing.assets.map(one => (one.known ? { ...one, known: { ...one.known, current } } : one));
    await route.fulfill({ contentType: 'application/json', body: JSON.stringify({ ...standing, assets }) });
    reads += 1;
  });
  await page.clock.install();
  await page.goto('/workspace/security/code');
  const count = page.getByRole('link', { name: /^1 advisory names a version this repository uses, and 1 more may\./ });
  const row = page.getByRole('row').filter({ hasText: payments.fullName });
  await expect(count, payments.fullName).toHaveAccessibleName(/That is as it was last judged, and not by its latest scan/);
  await expect(row).toContainText('reassessment due');
  const before = reads;
  current = true;
  await page.clock.runFor(6000);
  await expect.poll(() => reads).toBe(before + 1);
  await expect(count).not.toHaveAccessibleName(/That is as it was last judged/);
  await expect(row).not.toContainText('reassessment due');
  await page.clock.runFor(60_000);
  await settled(page);
  expect(reads, 'and no more').toBe(before + 1);
});
test('what is counted of a repository by an earlier scan is told as that, and in part is said of what was compared in part alone', async ({ page }) => {
  const [payments] = fixtures.REPOSITORIES;
  const standing = answered(FINDINGS_PATH);
  let over = { current: false, ofLatest: false };
  await openPopulated(page, '/workspace');
  await page.route(url => url.pathname === FINDINGS_PATH, route => route.fulfill({ contentType: 'application/json', body: JSON.stringify({ ...standing, assets: standing.assets.map(one => (one.known ? { ...one, known: { ...one.known, ...over } } : one)) }) }));
  const row = page.getByRole('row').filter({ hasText: payments.fullName });
  const count = row.getByRole('link', { name: /^1 advisory names a version this repository uses, and 1 more may\./ });
  await page.goto('/workspace/security/code');
  await expect(count).toHaveAccessibleName(/more may\. That is by the packages of an earlier scan: of what the latest lists none is known to have been compared\. See the packages/);
  await expect(row).toContainText('by an earlier scan');
  await expect(row).not.toContainText('in part');
  over = { compared: 'some' };
  await page.goto('/workspace/security/code');
  await expect(row).toContainText('+1 may, in part');
  /* None is named, and there is no package: a nought, and why. Whether there is one is not said by a service of before: no figure. */
  over = { affected: 0, possible: 0, packages: 0 };
  await page.goto('/workspace/security/code');
  await expect(row).toContainText('0 no package listed');
  over = { affected: 0, possible: 0, packages: undefined };
  await page.goto('/workspace/security/code');
  await expect(row).toContainText('no package known to be compared');
});
/* A CSV says what it holds in the row of each finding: where it has none, the page says what it cannot. */
test('beside a findings export without a finding stands what was left out of the results', async ({ page }) => {
  const standing = answered(FINDINGS_PATH);
  const assets = standing.assets.map(one => (one.latestSucceeded ? { ...one, latestSucceeded: { ...one.latestSucceeded, coverage: { ...one.latestSucceeded.coverage, waived: false } } } : one));
  await openPopulated(page, '/workspace');
  await page.route(url => url.pathname === FINDINGS_PATH, route => route.fulfill({ contentType: 'application/json', body: JSON.stringify({ ...standing, assets, tracked: [], resolved: [] }) }));
  for (const address of ['/workspace/findings', '/workspace/reports']) {
    await page.goto(address);
    await expect(page.locator('#wsMain')).toContainText(/With no finding listed the CSV has no row\. The JSON says that in 2 repositories, findings waived in the code were left out: a new scan lists them\./);
    await expect(page.locator('#wsMain')).not.toContainText('Nothing is open');
    await noSidewaysScroll(page);
  }
});
test('a judgement that is due is asked for a few times, and what goes from the page gives its focus on', async ({ page }) => {
  const [payments] = fixtures.REPOSITORIES;
  const path = `/api/code-security/v1/assets/${payments.assetId}/dependencies`;
  /* More repositories than the page shows, none with an open finding, and the address names the last of them. */
  const standing = answered(FINDINGS_PATH);
  const [asset] = standing.assets;
  const others = Array.from({ length: 13 }, (_, n) => ({ ...asset, assetId: `5a1b2c3d-0000-4000-8000-0000000009${10 + n}`, fullName: `octo-owner/zz-${10 + n}`, known: null }));
  const last = others.at(-1);
  const body = fixtures.answer(`http://fixture.test${path}`).body;
  const [lodash] = body.known.found;
  const saying = (current, count) => ({
    ...body, known: { ...body.known, judged: { ...body.known.judged, current }, found: Array.from({ length: count }, (_, i) => ({ ...lodash, judgementId: `judged-${i}`, advisoryId: `GHSA-made-${i}` })) }
  });
  let answer = saying(false, 21);
  let reads = 0;
  let down = false;
  await followable(page);
  await openPopulated(page, '/workspace');
  await page.route(url => url.pathname === FINDINGS_PATH, route => route.fulfill({ contentType: 'application/json', body: JSON.stringify({ ...standing, assets: [...standing.assets, ...others] }) }));
  await page.route(url => url.pathname === path, async route => {
    const failed = { status: 503, body: JSON.stringify({ code: 'ASSETS_UNAVAILABLE', error: 'The service did not answer.' }) };
    await route.fulfill({ contentType: 'application/json', ...(down ? failed : { body: JSON.stringify(answer) }) });
    reads += 1;
  });
  await page.clock.install();
  await page.goto(`/workspace/security/code/dependencies?repo=${last.assetId}`);
  const packages = page.getByRole('region', { name: 'Packages by repository' });
  const matches = page.getByRole('region', { name: 'Advisory matches' });
  await expect(packages.getByRole('region').first(), 'the one the address names comes first').toHaveAccessibleName(last.fullName);
  await expect(matches.getByRole('combobox', { name: 'Repository of the matches' }), 'and the matches are its own').toHaveValue(last.assetId);
  await matches.getByRole('combobox', { name: 'Repository of the matches' }).selectOption({ label: 'All repositories' });
  await expect(matches).toContainText('1 repository pending reassessment');
  const section = packages.getByRole('region', { name: payments.fullName });
  const due = 'A newer scan or feed has not been judged yet';
  await expect(section).toContainText(due);
  expect(reads).toBe(1);
  /* Each wait is twice the last, past the minute after which the service tries again itself; a read that fails ends none of it. */
  for (const [nth, wait] of [6000, 12_000, 24_000, 48_000].entries()) {
    down = nth === 1;
    await page.clock.runFor(wait - 1000);
    await settled(page);
    expect(reads, `not before ${wait}`).toBe(nth + 1);
    await page.clock.runFor(1000);
    await expect.poll(() => reads).toBe(nth + 2);
    await expect(section).toContainText(due);
    await expect(section.getByText('What is shown below is as last updated.')).toHaveCount(down ? 1 : 0);
  }
  await page.clock.runFor(200_000);
  await settled(page);
  expect(reads, 'and no more').toBe(5);
  const recorded = {
    at: '2026-12-20T10:19:58Z', stage: 'scan', decision: 'allow', reason: 'published', actor: 'service', assetId: payments.assetId, fullName: payments.fullName,
    scanId: fixtures.SCANS[payments.assetId][0].scanId, eventId: 'e0a1b2c3-0000-4000-8000-0000000000d1', scanStage: null, findingId: null
  };
  /* As the filters of the findings below change the address. */
  await page.evaluate(() => window.history.replaceState(window.history.state, '', window.location.pathname));
  await tell(page, 'activity', { data: { events: [recorded] } });
  await expect.poll(() => reads, 'told of a result, it begins again').toBe(6);
  await expect(packages.getByRole('region').first(), 'and stays there').toHaveAccessibleName(last.fullName);
  await matches.getByRole('button', { name: 'Show all 21' }).click();
  await expect(matches.getByRole('table').locator('tbody')).toHaveCount(21);
  await expect(matches.getByRole('button', { name: 'Show the first 20' })).toBeFocused();
  answer = saying(true, 20);
  await page.clock.runFor(6000);
  await expect.poll(() => reads).toBe(7);
  await expect(section).not.toContainText(due);
  await expect(matches.getByRole('heading', { name: 'Advisory matches' })).toBeFocused();
  await page.clock.runFor(60_000);
  await settled(page);
  expect(reads, 'nothing is due any more').toBe(7);
});

test('a scan that begins elsewhere is shown at once, without asking', async ({ page }) => {
  const [payments] = fixtures.REPOSITORIES;
  const begun = { ...fixtures.SCANS[payments.assetId][0], scanId: '9c1b2c3d-0000-4000-8000-0000000000b1', state: 'queued', stage: 'queued', reason: 'admitted', findingCount: null, finishedAt: null };
  let scans = fixtures.SCANS[payments.assetId];
  let reads = 0;
  let down = false;
  await followable(page);
  await openPopulated(page, '/workspace');
  await leave(page);
  await page.route(url => url.pathname === '/api/code-security/v1/scans', async route => {
    const answer = down ? { status: 503, body: JSON.stringify({ code: 'ASSETS_UNAVAILABLE', error: 'The service did not answer.' }) } : { status: 200, body: JSON.stringify({ scans }) };
    await route.fulfill({ contentType: 'application/json', ...answer });
    reads += 1;
  });
  await page.goto('/workspace/security/code');
  const list = page.getByRole('region', { name: `Scans of ${payments.fullName}` });
  await expect(list.locator('.ws-scan-row, li').first()).toBeVisible();
  expect((await streams(page)).at(-1).url, 'from now on').toBe(FOLLOWING);
  /* What an open stream reads once more is read before anything changes, so that only the record can bring the change. */
  await expect.poll(() => reads).toBe(1);
  await tell(page, 'open');
  await expect.poll(() => reads).toBe(2);
  await expect(list).not.toContainText('Queued');
  const recorded = {
    at: '2026-12-20T10:19:58Z', stage: 'admission', decision: 'allow', reason: 'admitted', actor: 'member', assetId: payments.assetId, fullName: payments.fullName, scanId: begun.scanId,
    eventId: 'e0a1b2c3-0000-4000-8000-0000000000b2', scanStage: null, findingId: null
  };
  scans = [begun, ...scans];
  await tell(page, 'activity', { data: { events: [recorded] } });
  await expect(list).toContainText('Queued');
  expect(reads).toBe(3);

  /* A read nobody asked for that fails takes nothing away, and can be asked for. */
  down = true;
  await tell(page, 'activity', { data: { events: [{ ...recorded, eventId: 'e0a1b2c3-0000-4000-8000-0000000000b3' }] } });
  await expect(list.getByRole('alert')).toContainText('What is shown is as last updated.');
  await expect(list).toContainText('Queued');
  down = false;
  await list.getByRole('button', { name: 'Refresh' }).click();
  await expect(list.getByRole('alert')).toHaveCount(0);
  await expect(list.getByRole('heading', { name: `Scans of ${payments.fullName}` })).toBeFocused();
  /* The service was away and is heard again on the same stream: what failed meanwhile is read once more. */
  down = true;
  await tell(page, 'waiting');
  await tell(page, 'activity', { data: { events: [{ ...recorded, eventId: 'e0a1b2c3-0000-4000-8000-0000000000b4' }] } });
  await expect(list.getByRole('alert')).toBeVisible();
  down = false;
  await tell(page, 'resumed');
  await expect(list.getByRole('alert')).toHaveCount(0);

  /* A repository selected elsewhere can be chosen here at once, in the summary as in the list. */
  const added = { ...fixtures.REPOSITORIES[1], assetId: '5a1b2c3d-0000-4000-8000-0000000000c9', fullName: 'octo-owner/added' };
  await page.route(url => url.pathname === '/api/assets/v1/overview', async route => {
    const { body } = fixtures.answer(route.request().url());
    const like = body.repositories.find(one => one.assetId === fixtures.REPOSITORIES[1].assetId);
    await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ...body, repositories: [...body.repositories, { ...like, assetId: added.assetId, fullName: added.fullName }] }) });
  });
  await tell(page, 'activity', { data: { events: [{ ...recorded, stage: 'select', reason: 'granted', scanId: null, assetId: added.assetId, fullName: added.fullName, eventId: 'e0a1b2c3-0000-4000-8000-0000000000b5' }] } });
  await expect(page.getByLabel('Selected repository').locator('option', { hasText: added.fullName })).toHaveCount(1);

  /* Too much missed to be told of: it reads once more and follows from now on, at once. */
  const opened = (await streams(page)).length;
  await tell(page, 'reset');
  await expect.poll(async () => (await streams(page)).length).toBe(opened + 1);
  expect((await streams(page)).at(-1)).toEqual({ url: FOLLOWING, readyState: CONNECTING });
});

test('the branch is checked when asked, and what it says is of that moment', async ({ page }, info) => {
  const sent = [];
  const assetId = fixtures.REPOSITORIES[0].assetId;
  const moved = { branch: 'main', sha: 'e'.repeat(40), checkedAt: '2026-12-20T11:30:00Z' };
  await openPopulated(page, '/workspace/security/code');
  let answer = { status: 503, body: { code: 'ASSETS_UNAVAILABLE', error: 'GitHub did not answer in time.' } };
  await page.route(url => url.pathname === `/api/code-security/v1/assets/${assetId}/head`, route => {
    sent.push(route.request().method());
    return route.fulfill({ status: answer.status, contentType: 'application/json', body: JSON.stringify(answer.body) });
  });
  await page.route(url => url.pathname === '/api/code-security/v1/findings', route => {
    const body = structuredClone(fixtures.STANDING);
    if (answer.status === 200) body.assets.find(one => one.assetId === assetId).head = moved;
    return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
  });
  const start = page.getByRole('region', { name: 'Start a scan' });
  await expect(start).toContainText(/main was at 3f9a1c2\w* when checked .+: the commit of the result shown\./);
  expect(sent, 'nothing is asked of GitHub until the button is pressed').toEqual([]);
  const check = start.getByRole('button', { name: 'Check for newer commits' });
  await check.click();
  await expect(start.getByRole('alert')).toContainText('GitHub did not answer in time.');
  await expect(start).toContainText('the commit of the result shown');
  answer = { status: 200, body: { assetId, head: moved } };
  await check.click();
  await expect(start.getByRole('alert')).toHaveCount(0);
  await expect(start).toContainText(/main was at eeeeeee\w* when checked .+start a scan to read it\./);
  await expect(page.getByRole('region', { name: 'Repositories' })).toContainText('newer commit when last checked');
  expect(sent).toEqual(['POST', 'POST']);
  /* One never checked is not known, and says so. */
  await page.getByLabel('Selected repository').selectOption({ label: `${fixtures.OWNER}/website` });
  await expect(start).toContainText('Whether main has newer commits than the result shown is not known: it has not been checked.');
  await noGraveViolation(page);
  await shoot(page, info, 'code-branch');
});

test('a repository is scanned on its own only once its owner asks, and what a push brought is shown and said without a reload', async ({ page }, info) => {
  const store = fixtures.watchStore();
  const sent = [];
  let refusal = null;
  /* How often the page has asked how automatic scans stand, and whether the service answers that. */
  let asked = 0;
  let silent = false;
  const assetId = fixtures.REPOSITORIES[0].assetId;
  await openPopulated(page, '/workspace');
  await page.route(url => url.pathname.startsWith('/api/code-security/v1/'), (route, request) => {
    const body = request.postDataJSON();
    const { pathname } = new URL(request.url());
    if (request.method() !== 'GET') sent.push([request.method(), pathname, body]);
    if (pathname.endsWith('/watches')) {
      asked += 1;
      if (silent) return route.fulfill({ status: 503, contentType: 'application/json', body: JSON.stringify({ code: 'ASSETS_UNAVAILABLE', error: 'Connected assets are unavailable right now.' }) });
    }
    const fixed = refusal && request.method() !== 'GET' ? refusal : store(request.url(), request.method(), body);
    return fixed ? route.fulfill({ status: fixed.status, contentType: 'application/json', body: JSON.stringify(fixed.body) }) : route.fallback();
  });
  /* The clock goes on, a look of the page at a time, until what is meant to be there is: while a read is on its way no timer stands for a jump to reach. */
  const looks = check => expect(async () => {
    await page.clock.fastForward(15_000);
    await check({ timeout: 1000 });
  }).toPass();
  const says = text => looks(quick => expect(page.locator('.ws-notice')).toHaveText(text, quick));
  await page.goto(`/workspace/security/code?asset=${assetId}`);
  const own = page.getByRole('region', { name: 'Continuous monitoring' });
  await expect(own).toContainText('Off. This repository is scanned only when you ask.');
  await expect(own.getByRole('button')).toHaveText(['Turn on for 90 days']);
  expect(sent, 'nothing is turned on by looking').toEqual([]);
  /* Neither a push nor a schedule is nothing to turn on. */
  await own.getByLabel('When its default branch moves').uncheck();
  await expect(own.getByRole('button', { name: 'Turn on for 90 days' })).toBeDisabled();
  await own.getByLabel('When its default branch moves').check();
  await own.getByLabel('And on a schedule').selectOption({ label: 'Yes, every day' });
  /* Refused, it says why in the service's words and stays off. */
  refusal = { status: 409, body: { code: 'WATCH_LIMIT', error: 'This workspace has automatic scans on for as many repositories as it may. Turn them off for one first.' } };
  await own.getByRole('button', { name: 'Turn on for 90 days' }).click();
  await expect(own.getByRole('alert')).toContainText('automatic scans on for as many repositories as it may');
  await expect(own).toContainText('Off. This repository');
  refusal = null;
  await own.getByRole('button', { name: 'Turn on for 90 days' }).click();
  await expect(own).toContainText(/Scanned when main moves, and every day, until .+\./);
  await expect(own, 'a schedule scans a commit again').not.toContainText('scanned once');
  await expect(own).toContainText('No push received yet. Until one is, main is checked about once an hour.');
  await expect(own.getByRole('alert')).toHaveCount(0);
  await expect(page.locator('.ws-notice')).toContainText('octo-owner/payments-api: Scanned when main moves, and every day');
  await expect(own.getByRole('button')).toHaveText(['Renew for 90 days', 'Pause', 'Turn off']);
  expect(sent.at(-1)).toEqual(['POST', `/api/code-security/v1/assets/${assetId}/watch`, { onPush: true, every: 'day' }]);
  /* A push arrives while the page is open: its scan is said and listed at the page's next read, with no reload, and the scan the reader has open stays open. */
  store.push(assetId);
  await says(/An automatic scan of octo-owner\/payments-api at e5a7c9b\w*, after a push: queued\./);
  const listed = page.getByRole('region', { name: 'Scans of octo-owner/payments-api' }).getByRole('listitem');
  await expect(listed).toHaveCount(3);
  await expect(listed.first()).toContainText(/Queued.*after a push/s);
  await expect(page.getByRole('region', { name: 'Findings' })).toBeVisible();
  await expect(own).toContainText('A scan is under way. main is looked at again once it ends.');
  /* What the service learned of, from which commit to which, what came of it, and the way to its scan. */
  await own.getByText('Changes the service learned of').click();
  const moved = own.getByRole('listitem');
  await expect(moved).toHaveCount(1);
  await expect(moved).toContainText(/main went from 3f9a1c2\w* to e5a7c9b\w*/);
  await expect(moved).toContainText(/Push received, .+\. A scan was queued, of the commit the branch was then at\./s);
  await noGraveViolation(page);
  await shoot(page, info, 'code-automatic');
  await moved.getByRole('button', { name: /^Show its scan/ }).click();
  await expect(page.getByRole('heading', { name: 'Scan of octo-owner/payments-api' })).toBeFocused();
  await expect(page.getByRole('region', { name: 'Scan of octo-owner/payments-api' })).toContainText('Queued on its own');
  await expect(page.getByRole('region', { name: 'Scan of octo-owner/payments-api' }), 'its state says it is queued; nothing repeats that as a reason').not.toContainText('recorded the reason');
  /* It ends while the reader has another scan open: said, and the list shows it. */
  await listed.nth(1).getByRole('button').click();
  await expect(page.getByRole('region', { name: 'Findings' })).toBeVisible();
  store.end(assetId);
  await says(/An automatic scan of octo-owner\/payments-api at e5a7c9b\w*, after a push: finished\./);
  await expect(listed.first()).toContainText('Finished');
  /* While the page is not seen it asks nothing. Seen again, it says what a push brought meanwhile, though its scan is over already, and the open list of changes has both. */
  const seen = state => page.evaluate(now => {
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => now });
    document.dispatchEvent(new Event('visibilitychange'));
  }, state);
  await seen('hidden');
  const before = asked;
  store.push(assetId, 'succeeded');
  await page.clock.fastForward(60_000);
  expect(asked, 'nothing is asked for a page nobody sees').toBe(before);
  await seen('visible');
  await says(/An automatic scan of octo-owner\/payments-api at a1c3e5f\w*, after a push: finished\./);
  await expect(listed).toHaveCount(4);
  await expect(moved).toHaveCount(2);
  await expect(moved.first()).toContainText(/main went from e5a7c9b\w* to a1c3e5f\w*/);
  /* A read that fails takes nothing from what is shown, is said, and is tried again on its own. */
  silent = true;
  const failed = page.getByRole('alert').filter({ hasText: 'What is shown of continuous monitoring is as last updated.' });
  await looks(quick => expect(failed).toBeVisible(quick));
  await expect(own).toContainText('Scanned when main moves, and every day');
  silent = false;
  await looks(quick => expect(failed).toHaveCount(0, quick));
  /* One that ends and one that begins between two reads are both said. */
  store.push(assetId);
  await says(/at b2d4f6a\w*, after a push: queued\./);
  store.end(assetId);
  store.push(assetId);
  await says(/at b2d4f6a\w*, after a push: finished\. .+ at c4e6a8b\w*, after a push: queued\./);
  /* Turned off elsewhere, a pause is refused; the page says why and reads again how things stand. */
  refusal = { status: 409, body: { code: 'WATCH_NOT_ON', error: 'This repository\'s automatic scans are off or have ended. Turn them on first.' } };
  const reads = asked;
  await own.getByRole('button', { name: 'Pause' }).click();
  await expect(own.getByRole('alert')).toContainText('off or have ended');
  await expect.poll(() => asked).toBe(reads + 1);
  refusal = null;
  /* Paused and resumed by keyboard, focus staying on the button; turned off, its button goes and focus goes to the heading. */
  await own.getByRole('button', { name: 'Pause' }).focus();
  await page.keyboard.press('Enter');
  await expect(own.getByRole('button', { name: 'Resume' })).toBeFocused();
  await expect(own).toContainText('Paused: nothing is scanned on its own until you resume it.');
  /* The scan under way goes on through the pause, and its end is said. */
  store.end(assetId);
  await says(/at c4e6a8b\w*, after a push: finished\./);
  await expect(listed.first()).toContainText('Finished');
  await page.keyboard.press('Enter');
  await expect(own.getByRole('button', { name: 'Pause' })).toBeFocused();
  await own.getByRole('button', { name: 'Turn off' }).click();
  await expect(own.getByRole('heading', { name: 'Continuous monitoring' })).toBeFocused();
  await expect(own).toContainText('Turned off by its owner. This repository is scanned only when you ask.');
  await expect(own.getByRole('button', { name: 'Turn on for 90 days' })).toBeVisible();
  expect(sent.slice(-3).map(([method, , body]) => [method, body]), 'a pause renews and changes nothing').toEqual([['POST', { paused: true }], ['POST', { paused: false }], ['DELETE', null]]);
});

test('an advisory recalls the result that rests on it and no other, and the patched build brings it back with its history kept', async ({ page }, info) => {
  const store = fixtures.assuranceStore();
  const [payments] = fixtures.REPOSITORIES;
  const sent = [];
  const asks = [];
  const details = () => asks.filter(path => path.endsWith(`/assets/${payments.assetId}/assurance`)).length;
  await followable(page);
  await openPopulated(page, '/workspace');
  await page.route(url => url.pathname.includes('/assurance'), (route, request) => {
    const body = request.postDataJSON();
    const { pathname } = new URL(request.url());
    if (request.method() !== 'GET') sent.push([request.method(), pathname]);
    else asks.push(pathname);
    const answer = store(request.url(), request.method(), body);
    return answer ? route.fulfill({ status: answer.status, contentType: 'application/json', body: JSON.stringify(answer.body) }) : route.fallback();
  });
  await page.goto(`/workspace/security/code/assurance?repo=${payments.assetId}`);
  await expect(heading(page)).toHaveText('Assurance');
  const card = page.getByRole('region', { name: payments.fullName, exact: true });
  /* What asks for something is laid open, and what still stands is counted and opened on request. */
  const results = card.getByRole('list', { name: `Results of ${payments.fullName}`, exact: true });
  const every = results.locator(':scope > .ws-result');
  const result = title => every.filter({ hasText: title });
  const server = result('The server\'s tests pass');
  const core = result('The native core\'s tests pass');
  const deployed = result('What is deployed is what was checked');
  const fold = card.locator('.ws-claims-fold .ws-fold');
  const openRow = one => one.locator('.ws-row-fold').click();
  await expect(every).toHaveCount(1);
  await expect(server).toHaveCount(0);
  await expect(fold).toHaveText('2 current results');
  await page.getByRole('button', { name: 'About Current assurance' }).click();
  await expect(page.getByRole('group', { name: 'About Current assurance' })).toContainText('What an earlier feed stated counts until it is taken back.');
  await page.keyboard.press('Escape');
  await expect(fold).toHaveAttribute('aria-expanded', 'false');
  await fold.click();
  await expect(fold).toHaveAttribute('aria-expanded', 'true');
  await expect(every).toHaveCount(3);
  await expect(server).toBeVisible();
  await expect(card.locator('.ws-card-head .ws-chip')).toHaveText('1 unknown');
  /* What a record says is told as its word, and not in the words, or the colour, of a check this service made. */
  await expect(server.locator('.ws-chip')).toHaveText('Current, author-stated');
  await expect(server.locator('.ws-chip')).toHaveAttribute('data-tone', 'neutral');
  await expect(server.locator('.ws-result-line')).toContainText(/Commit 3f9a1c2 · .*Nothing under it is known to have changed/);
  await expect(deployed.locator('.ws-result-line')).toContainText('Not observed: node, deployed');
  await expect(server.getByText('The record says that it passed on')).toBeHidden();
  await openRow(server);
  await expect(server.locator('.ws-row-fold')).toHaveAttribute('aria-expanded', 'true');
  await expect(server.getByText('The record says that it passed on')).toBeVisible();
  await expect(server).toContainText('at commit 3f9a1c2, by release gate 24. 464 programs.');
  await expect(server).toContainText('It is its author\'s word: nobody signed it, and this service did not check it. This service has scanned the commit that the record names: it is one of this repository.');
  await expect(deployed.locator('.ws-chip')).toHaveText('Unknown');
  await expect(deployed).toContainText('node, deployed, was not observed when this was checked. The record says: nobody looked at what is deployed');
  await expect(deployed).toContainText('What to do: Look at node, deployed, check again, and add the new record here.');
  await expect(server.getByText('What to do')).toHaveCount(0);
  /* What it rests on is read when it is asked for, and once for the whole card. */
  await server.getByText('Components it rests on', { exact: true }).click();
  await expect(server.getByRole('listitem')).toHaveText(['node (npm), installed: 26.15.0']);
  await openRow(core);
  await core.getByText('Components it rests on', { exact: true }).click();
  await expect(core.getByRole('listitem')).toHaveCount(2);
  await card.getByText('Result history', { exact: true }).click();
  const history = card.getByRole('list', { name: `Result history of ${payments.fullName}, the newest check first` });
  await expect(history.locator(':scope > li').first()).toContainText('The server\'s tests pass: current, author-stated');
  expect(details(), 'one read tells all of it').toBe(1);

  /* An advisory names the runtime. Until the service has asked about the results again, none is said to hold, not even one that will. */
  await expect.poll(async () => (await streams(page)).at(-1)?.url).toBe(FOLLOWING);
  store.affect();
  await page.getByRole('button', { name: 'Refresh assurance' }).click();
  const rests = core.getByText('Components it rests on', { exact: true });
  await rests.focus();
  await expect(server.locator('.ws-chip')).toHaveText('Pending reassessment');
  await expect(core.locator('.ws-chip')).toHaveText('Pending reassessment');
  await expect(card.locator('.ws-card-head .ws-chip')).toHaveText('Pending reassessment');
  await expect(history.locator(':scope > li').first(), 'nor is that read before').toContainText('The server\'s tests pass: pending reassessment');
  await expect(card).not.toContainText('Current,');
  /* It has: the open page is told, and one result changes. */
  store.review();
  await tell(page, 'activity', { data: { events: [{
    at: '2026-12-20T10:19:58Z', stage: 'assurance', decision: 'record', reason: 'claims_changed', actor: 'service', assetId: payments.assetId, fullName: payments.fullName, scanId: null,
    eventId: 'e0a1b2c3-0000-4000-8000-0000000000d1', scanStage: null, findingId: null, claims: { recalled: 1, restored: 0, changed: 1 }
  }] } });
  await expect(server.locator('.ws-chip')).toHaveText('Requalification required');
  await expect(card.locator('.ws-card-head .ws-chip')).toHaveText('1 requires requalification');
  await expect(server.locator('.ws-result-line')).toContainText(/GHSA-synt-hetc-node names node 26\.15\.0.*Add a new record/);
  await expect(server).toContainText('The record says that it passed on');
  await expect(server).toContainText('GHSA-synt-hetc-node names node 26.15.0, installed in the build, which it rests on. Fixed in 26.15.1.');
  await expect(server).toContainText('An advisory names a version. Whether the fault can be reached in this repository is not said here.');
  await expect(server).toContainText('What to do: Build with node 26.15.1 or later, check again, and add the new record here.');
  await expect(core.locator('.ws-chip'), 'what does not rest on it stands').toHaveText('Current, author-stated');
  await expect(core).not.toContainText('GHSA');
  await expect(results.locator(':scope > li').first(), 'what asks for something is read first').toContainText('The server\'s tests pass');
  /* It stood, was asked about and stands again: what the reader had opened in it is open, the fold is, and the focus is where it was. */
  await expect(fold).toHaveText('1 current result');
  await expect(fold).toHaveAttribute('aria-expanded', 'true');
  await expect(core.getByRole('listitem')).toHaveCount(2);
  await expect(rests).toBeFocused();

  /* What is declared, installed and deployed are three questions, and the one nobody asked says so. */
  await card.getByText('Build components', { exact: true }).click();
  const made = card.getByRole(isPhone(info) ? 'list' : 'table', { name: `What the build of ${payments.fullName} is made of` });
  await expect(made.getByRole(isPhone(info) ? 'listitem' : 'row').filter({ hasText: 'node' }))
    .toHaveText(isPhone(info) ? 'node npmDeclared: 26.15.0Resolved: Not statedInstalled: 26.15.0Deployed: Not observed' : 'node npm26.15.0Not stated26.15.0Not observed');
  await noGraveViolation(page);
  await shoot(page, info, 'assurance-recalled');

  /* A file that is no record is not sent, and one the service refuses is answered in its words. */
  await card.getByText('Add a record or revoke a policy').click();
  const choose = document => card.getByLabel(/^Add a qualification record, by itself or as its builder signed it/)
    .setInputFiles({ name: 'record.json', mimeType: 'application/json', buffer: Buffer.from(typeof document === 'string' ? document : JSON.stringify(document)) });
  await choose('{');
  await expect(card.getByRole('alert')).toHaveText('The file is not JSON.');
  expect(sent).toEqual([]);
  const patched = fixtures.qualification('2026-12-20T09:30:00Z', '26.15.1', 2);
  await choose({ ...patched, schema: 'another/1' });
  await expect(card.getByRole('alert')).toContainText('not a qualification record in the form that is read here');

  /* The patched build, of which only the server was checked again: its result holds, the core's own still does, and what is deployed is still not known. */
  await choose({ ...patched, claims: patched.claims.filter(one => one.key === 'server.tests') });
  await expect(page.locator('.ws-notice').first()).toContainText('the record was added. What it says is asked about now.');
  await expect(card.getByRole('alert')).toHaveCount(0);
  /* The page asks again by itself until it is known. */
  const comesTo = said => expect(async () => {
    await page.clock.fastForward(3000);
    await expect(server.locator('.ws-chip')).toHaveText(said, { timeout: 1000 });
  }).toPass();
  await comesTo('Current, author-stated');
  await expect(every).toHaveCount(3);
  await expect(server).toContainText('under policy release-gate 2');
  await expect(core).toContainText('under policy release-gate 1');
  await expect(deployed.locator('.ws-chip')).toHaveText('Unknown');

  /* From the claim to the change, and from the old evidence to the new: nothing of it is lost. */
  await expect(history.locator(':scope > li')).toHaveCount(4);
  const old = history.locator(':scope > li').filter({ hasText: 'The server\'s tests pass: another check took its place' });
  await expect(old).toContainText('The record says that it passed on');
  const steps = old.getByRole('listitem');
  await expect(steps).toHaveCount(3);
  await expect(steps.nth(0)).toContainText(': current, author-stated.');
  await expect(steps.nth(1)).toContainText(': requalification required. GHSA-synt-hetc-node names node 26.15.0');
  await expect(steps.nth(2)).toContainText(/: another check took its place\. The check of .+ took its place, record 2222222\./);
  await noGraveViolation(page);
  await shoot(page, info, 'assurance-history');
  const widths = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, view: window.innerWidth }));
  expect(widths.scroll, 'nothing runs off the page').toBeLessThanOrEqual(widths.view);
  const wide = await card.evaluate(box => [...box.children].filter(one => one.getBoundingClientRect().right > box.getBoundingClientRect().right).length);
  expect(wide, 'nor out of its card').toBe(0);

  /* A policy is taken back with a reason, and recalls what was made under it. */
  await card.getByRole('button', { name: 'Revoke policy release-gate 2' }).click();
  const dialog = page.getByRole('dialog', { name: 'Revoke policy release-gate 2?' });
  await expect(dialog.getByRole('button', { name: 'Revoke policy', exact: true }), 'not without a reason').toBeDisabled();
  await dialog.getByRole('button', { name: 'Cancel' }).click();
  await expect(dialog).toBeHidden();
  await card.getByRole('button', { name: 'Revoke policy release-gate 2' }).click();
  await dialog.getByLabel('Why').fill('It let a runtime by.');
  await dialog.getByRole('button', { name: 'Revoke policy' }).click();
  await comesTo('Requalification required');
  await expect(server).toContainText('The policy it was made under was revoked: release-gate 2.');
  await expect(core.locator('.ws-chip')).toHaveText('Current, author-stated');
  await expect(card.getByRole('button', { name: 'Revoke policy release-gate 2' })).toHaveCount(0);
  await expect(card.getByRole('heading', { level: 2 }), 'the button that was pressed is gone, and focus is not lost with it').toBeFocused();

  /* Checked again, it fails: the failure is what is said of it now, and what passed before stays what it was. */
  const third = fixtures.qualification('2026-12-20T10:00:00Z', '26.15.1', 3);
  await choose({ ...third, claims: third.claims.filter(one => one.key === 'server.tests').map(one => ({ ...one, outcome: 'fail' })) });
  await comesTo('Failed, author-stated');
  await expect(card.locator('.ws-card-head .ws-chip'), 'by the record\'s word alone').toHaveText('1 failed, author-stated');
  await expect(server).toContainText('The record says that it failed on');
  await expect(server.getByText('What to do')).toHaveCount(0);
  await expect(history.locator(':scope > li').filter({ hasText: 'The server\'s tests pass: another check took its place' })).toHaveCount(2);
  await expect(history.locator(':scope > li').filter({ hasText: 'The server\'s tests pass: failed' })).toHaveCount(1);
  expect(sent.map(([, path]) => path.split('/').slice(-1)[0])).toEqual(['records', 'records', 'revoke', 'records']);
});

test('what was checked here, what a builder signed and what a record only states are told apart by word and by mark, and a key taken back ends the second alone', async ({ page }, info) => {
  test.slow();
  await page.emulateMedia({ reducedMotion: 'reduce' });
  const store = fixtures.assuranceStore();
  /* The longest name that a builder may have here, in one word. */
  store.signer = 'Release-Builder-'.padEnd(80, 'x');
  const [payments, website] = fixtures.REPOSITORIES;
  await openPopulated(page, '/workspace');
  await page.route(url => url.pathname.includes('/assurance'), (route, request) => {
    const answer = store(request.url(), request.method(), request.postDataJSON());
    if (!answer) return route.fallback();
    for (const claim of answer.body.assets?.find(one => one.assetId === website.assetId)?.claims ?? []) claim.outcome = 'pass';
    return route.fulfill({ status: answer.status, contentType: 'application/json', body: JSON.stringify(answer.body) });
  });
  await page.goto('/workspace/security/code/assurance');
  const card = page.getByRole('region', { name: payments.fullName, exact: true });
  const summary = page.getByRole('region', { name: 'Current assurance' });
  const result = ({ fullName }, title) => page.getByRole('region', { name: fullName, exact: true }).locator('.ws-claims > li').filter({ hasText: title });
  const [checked, signed, stated] = [result(website, 'No critical or serious finding in the code'), result(payments, 'The native core\'s tests pass'), result(payments, 'The server\'s tests pass')];
  /* What still stands is folded away in each card. */
  const folds = page.locator('.ws-claims-fold .ws-fold[aria-expanded="false"]');
  const unfold = async () => { while (await folds.count()) await folds.first().click(); };
  const boundary = page.getByText('A signature says who wrote a record, and that nobody changed it since. It does not say that it is so, nor how the build was made, nor what is deployed.');
  await expect(card).toBeVisible();
  await expect(boundary, 'nothing here is signed, and nothing is said of signatures').toHaveCount(0);

  /* The record of a newer build in the envelope of its signature, which claims the one check. */
  const newer = fixtures.qualification('2026-12-20T09:30:00Z', '26.15.1', 2);
  const statement = { predicate: { record: { ...newer, claims: newer.claims.filter(one => one.key === 'native.tests') } } };
  const envelope = { payloadType: 'application/vnd.in-toto+json', payload: Buffer.from(JSON.stringify(statement)).toString('base64'), signatures: [{ keyid: '', sig: 'AA==' }] };
  await card.getByText('Add a record or revoke a policy').click();
  await card.getByLabel(/^Add a qualification record, by itself or as its builder signed it/).setInputFiles({ name: 'record.dsse.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(envelope)) });
  await expect(page.locator('.ws-notice').first()).toContainText(`the record was added, signed by ${store.signer}. What it says is asked about now.`);
  const kinds = summary.getByRole('group', { name: 'Results by standing' });
  const comesTo = counts => expect(async () => {
    await page.clock.fastForward(3000);
    await expect(kinds.getByRole('button')).toHaveText(counts, { timeout: 1000 });
  }).toPass();
  await comesTo(['All 4', 'Requalification required 0', 'Failed 0', 'Unknown 1', 'Author-stated 1', 'Signed 1', 'Current 1']);
  await expect(summary).toContainText('3 of 4 results are current, 1 of them signed by a trusted builder and 1 of them author-stated.');
  await unfold();

  const levels = [[checked, 'Current', 'good'], [signed, `Current, signed by ${store.signer}`, 'info'], [stated, 'Current, author-stated', 'neutral']];
  const marks = [];
  for (const [one, label, tone] of levels) {
    const chip = one.locator('.ws-chip');
    await expect(chip).toHaveText(label);
    await expect(chip).toHaveAttribute('data-tone', tone);
    marks.push(await chip.locator('svg path').first().getAttribute('d'));
  }
  expect(new Set(marks).size, 'the mark differs, and not the colour alone').toBe(3);
  await expect(signed).toContainText(`${store.signer} signed it with the key 5e5e5e5, and it was received on `);
  await expect(signed).toContainText('This service did not check what it says.');
  await expect(stated).toContainText('nobody signed it, and this service did not check it.');
  await expect(checked).not.toContainText('signed');
  await expect(boundary, 'what a signature proves is said once').toHaveCount(1);
  await page.setViewportSize({ width: isPhone(info) ? 390 : 1440, height: 900 });
  for (const colorScheme of ['dark', 'light']) {
    await page.emulateMedia({ colorScheme, reducedMotion: 'reduce' });
    await expect(page.locator('html')).toHaveAttribute('data-theme', colorScheme);
    await noSidewaysScroll(page);
    await noGraveViolation(page);
    await shoot(page, info, `assurance-signed-${colorScheme}`);
  }

  /* By keyboard: the kinds are three buttons after each other, and what was signed is shown by itself. */
  await kinds.getByRole('button', { name: /^Author-stated/ }).focus();
  await page.keyboard.press('Tab');
  await expect(kinds.getByRole('button', { name: /^Signed/ })).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page).toHaveURL(/\/assurance\?state=signed$/);
  await expect(page.locator('.ws-claims > li')).toHaveCount(1);
  await expect(signed).toBeVisible();
  await kinds.getByRole('button', { name: /^All/ }).click();

  /* The key is taken back as of before the record came: what passed by it is not known, and neither of the others changes. */
  store.takeBack('2026-12-19T00:00:00Z', 'The machine that held it was taken over.');
  await page.getByRole('button', { name: 'Refresh assurance' }).click();
  await comesTo(['All 4', 'Requalification required 0', 'Failed 0', 'Unknown 2', 'Author-stated 1', 'Signed 0', 'Current 1']);
  await unfold();
  await expect(signed.locator('.ws-chip')).toHaveText('Unknown');
  await expect(signed).toContainText(`It was signed with a key of ${store.signer} that was taken back as of before it was received here, so whose word it is is not known.`);
  await expect(signed).toContainText('That signature does not count now: that key was taken back as of ');
  await expect(signed).toContainText('What to do: Make the check again, have it signed by a key that is trusted for this repository, and add that here.');
  await expect(checked.locator('.ws-chip')).toHaveText('Current');
  await expect(stated.locator('.ws-chip')).toHaveText('Current, author-stated');
  /* What was said of it then is kept, by the name as the operator wrote it. */
  await card.getByText('Result history', { exact: true }).click();
  const became = card.getByRole('list', { name: `Result history of ${payments.fullName}, the newest check first` }).locator(':scope > li').first().getByRole('listitem');
  await expect(became.last()).toContainText(`: unknown. It was signed with a key of ${store.signer} that was taken back`);
  await expect(became.first()).toContainText(`: current, signed by ${store.signer}.`);
  await noSidewaysScroll(page);
});

test('a repository that one answer leaves out is not said to be unchecked, and a workspace that cannot be read is not said to be empty', async ({ page }) => {
  const [payments, website] = fixtures.REPOSITORIES;
  let whole = false;
  let overview = 200;
  /* What became of the one left out since: its result came, and nobody asked about it, and then somebody did. */
  let since = {};
  await openPopulated(page, '/workspace');
  await page.route(url => url.pathname === '/api/assets/v1/overview', route =>
    (overview === 200 ? route.fallback() : route.fulfill({ status: overview, contentType: 'application/json', body: JSON.stringify({ code: 'ASSETS_UNAVAILABLE', error: 'Connected assets are unavailable right now.' }) })));
  await page.route(url => url.pathname.includes('/assurance'), (route, request) => {
    const answer = fixtures.assuranceStore()(request.url());
    if (!answer) return route.fallback();
    const body = structuredClone(answer.body);
    if (new URL(request.url()).pathname === '/api/code-security/v1/assurance') {
      body.assets = whole ? [] : body.assets.filter(one => one.assetId === payments.assetId);
      body.truncated = !whole;
    }
    for (const one of body.assets.filter(({ assetId }) => assetId === website.assetId)) {
      Object.assign(one, since);
      Object.assign(one.claims[0], since.asked === false ? { state: null, since: null } : {}, since.reviewedAt ? { outcome: 'pass' } : {});
    }
    return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
  });
  await page.goto(`/workspace/security/code/assurance?repo=${website.assetId}`);
  const card = page.getByRole('region', { name: website.fullName, exact: true });
  await expect(card).toContainText('There are more repositories than one answer lists. What was checked of this one is not shown.');
  await expect(card).not.toContainText('Nothing was checked');
  /* Nor is it counted: no bar of noughts, whatever the address narrows it to. */
  const summary = page.getByRole('region', { name: 'Current assurance' });
  const untold = 'What was checked of this repository is not in this answer, and is not counted here.';
  await expect(summary).toContainText(untold);
  await expect(summary.getByRole('group', { name: 'Results by standing' })).toHaveCount(0);
  await page.goto(`/workspace/security/code/assurance?repo=${website.assetId}&state=failed`);
  await expect(summary).toContainText(untold);
  await expect(page.getByRole('main')).not.toContainText('is of that kind now');
  await card.getByRole('button', { name: `Read its results: ${website.fullName}` }).click();
  await expect(card.locator('.ws-card-head .ws-chip')).toHaveText('1 unknown');
  await expect(card).toContainText('No critical or serious finding in the code');
  await expect(card.getByRole('heading', { level: 2 }), 'the button that was pressed is gone').toBeFocused();
  await expect(page.getByRole('region', { name: payments.fullName, exact: true })).toHaveCount(0);

  /* Read once it is read again with the page, and then by itself until it is known. After minutes in which nobody could ask, that is said, and the page goes on asking. */
  const passes = async seconds => { for (let at = 0; at < seconds; at += 10) { await page.clock.runFor(10_000); await page.waitForTimeout(20); } };
  since = { asked: false };
  await page.getByRole('button', { name: 'Refresh assurance' }).click();
  await expect(card.locator('.ws-card-head .ws-chip')).toHaveText('Pending reassessment');
  await expect(card).not.toContainText('has not been able to ask');
  await passes(450);
  await page.clock.setFixedTime(new Date(POPULATED_AT.getTime() + 450_000));
  await passes(40);
  await expect(card).toContainText('for minutes the service has not been able to ask about them again. Until it has, none is said to hold.');
  /* A feed that nobody has compared its packages with yet has no result to say so: the repository does, and is not marked as well. */
  since = { asked: true, reviewedAt: '2026-12-20T10:30:00Z', uncompared: true };
  await passes(40);
  await expect(card.locator('.ws-card-head .ws-chip')).toHaveText('1 current, packages not compared yet');
  await expect(card).toContainText('have not been compared with the feed of advisories as it is now');
  since = { asked: true, reviewedAt: '2026-12-20T10:30:00Z' };
  await passes(40);
  await expect(card.locator('.ws-card-head .ws-chip'), 'the page asked again by itself').toHaveText('Current');
  await expect(card).not.toContainText('have not been compared');
  await expect(card).not.toContainText('has not been able to ask');
  since = {};

  /* Nothing has a result, and which repositories are selected cannot be read: that is no empty workspace. */
  whole = true;
  overview = 503;
  await page.goto('/workspace/security/code/assurance');
  await expect(page.getByRole('alert').first()).toContainText('unavailable right now');
  await expect(page.getByText('none is selected')).toHaveCount(0);
  overview = 200;
  await page.getByRole('button', { name: 'Try again' }).first().click();
  await expect(page.getByRole('region', { name: website.fullName, exact: true })).toContainText('Nothing was checked yet.');
});

test('a page of earlier results that stays open says what is so by now, and what it could not read can be asked for again', async ({ page }) => {
  const [payments, website, added] = fixtures.REPOSITORIES;
  const store = fixtures.assuranceStore();
  const named = (advisory, then) => ({ why: 'advisory_affects', layer: 'installed', kind: 'npm', name: 'lodash', then, advisory, fixed: '4.17.21' });
  const both = [named('GHSA-b', '4.17.15'), named('GHSA-b', '4.17.20')];
  /* What the service says now: the reasons of the first result, when it asked, whether its details can be read, and what is left out of them. */
  let because = both;
  let reviewedAt = '2026-12-20T10:05:00Z';
  let detail = 200;
  let cut = false;
  let selected = false;
  let lists = 0;
  let release = null;
  await followable(page);
  await openPopulated(page, '/workspace');
  await page.route(url => url.pathname === '/api/assets/v1/overview', route =>
    route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ...fixtures.OVERVIEW, repositories: fixtures.REPOSITORIES.filter(one => one !== added || selected).map(one => ({ ...one, selected: true, presence: 'listed' })) }) }));
  await page.route(url => /^\/api\/.+\/assurance$/.test(url.pathname), async (route, request) => {
    const { pathname } = new URL(request.url());
    const own = pathname.includes('/assets/');
    if (!own) lists += 1;
    if (own && release) await new Promise(resolve => { release = resolve; });
    if (own && detail !== 200) {
      await route.fulfill({ status: detail, contentType: 'application/json', body: JSON.stringify({ code: 'ASSETS_UNAVAILABLE', error: 'Connected assets are unavailable right now.' }) });
      return;
    }
    const body = structuredClone(store(request.url()).body);
    /* The other repository first, so that this one's card is not the first of the page. */
    body.assets.reverse();
    const one = body.assets.find(({ assetId }) => assetId === payments.assetId);
    one.reviewedAt = reviewedAt;
    Object.assign(one.claims[0], { state: 'stale', because });
    if (own && cut) { one.claims[1].changes = []; one.claims.pop(); }
    await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
  });
  await page.goto('/workspace/security/code/assurance');
  const card = page.getByRole('region', { name: payments.fullName, exact: true });
  const again = page.getByRole('button', { name: 'Refresh assurance' });
  const reasons = card.getByRole('list', { name: 'Why: The server\'s tests pass' }).getByRole('listitem');

  /* One advisory names two versions of a package, another comes before it, and the first is withdrawn: each time the reasons are those there are. */
  const doubted = card.locator('.ws-claims > li').filter({ hasText: 'The server\'s tests pass' });
  await expect(doubted.locator('.ws-result-why')).toHaveText('GHSA-b names lodash 4.17.15, and 1 more');
  await doubted.locator('.ws-row-fold').click();
  await expect(reasons).toHaveCount(2);
  because = [named('GHSA-a', '4.17.15'), ...both];
  await again.click();
  await expect(reasons).toHaveCount(3);
  because = because.slice(0, 1);
  await again.click();
  await expect(reasons).toHaveText([/^GHSA-a names lodash 4\.17\.15/]);

  /* An advisory that names what a scan listed is a result of its own: the page hears of it. The link of a reason that is another by then has the focus, which goes on at its card. */
  await expect.poll(async () => (await streams(page)).at(-1)?.url).toBe(FOLLOWING);
  await reasons.getByRole('link', { name: /^Investigate GHSA-a / }).focus();
  because = [named('GHSA-b', '4.17.20')];
  const before = lists;
  await tell(page, 'activity', { data: { events: [{
    at: '2026-12-20T10:19:58Z', stage: 'advisory', decision: 'record', reason: 'advisories_named', actor: 'service', assetId: payments.assetId, fullName: payments.fullName, scanId: null,
    eventId: 'e0a1b2c3-0000-4000-8000-0000000000d7', scanStage: null, findingId: null, advisories: { begun: 1, ended: 0 }
  }] } });
  await expect.poll(() => lists).toBeGreaterThan(before);
  await expect(reasons).toHaveText([/^GHSA-b names lodash 4\.17\.20/]);
  await expect(card.getByRole('heading', { level: 2 })).toBeFocused();

  /* A repository that was selected since is there once the page is read again. */
  await expect(page.getByRole('region', { name: added.fullName, exact: true })).toHaveCount(0);
  selected = true;
  await again.click();
  await expect(page.getByRole('region', { name: added.fullName, exact: true })).toContainText('Nothing was checked yet.');

  /* The dialog is named by its own question, wherever its card is on the page. */
  await card.getByText('Add a record or revoke a policy').click();
  await card.getByRole('button', { name: 'Revoke policy release-gate 1' }).click();
  const dialog = page.getByRole('dialog', { name: 'Revoke policy release-gate 1?' });
  await expect(dialog).toBeVisible();
  await dialog.getByRole('button', { name: 'Cancel' }).click();

  /* The details could not be read again: that is said beside what was read before, and they can be asked for. The button is there until they come, and the focus goes on from it. */
  const opener = card.getByText('Result history', { exact: true });
  await opener.click();
  const history = card.getByRole('list', { name: /^Result history of/ });
  await expect(history.locator(':scope > li')).toHaveCount(3);
  detail = 503;
  reviewedAt = '2026-12-20T10:06:00Z';
  await again.click();
  const failed = card.locator('details').filter({ has: page.getByText('Result history', { exact: true }) }).getByRole('alert');
  await expect(failed).toContainText('What is shown is as last updated.');
  await expect(history.locator(':scope > li')).toHaveCount(3);
  detail = 200;
  cut = true;
  release = () => {};
  const retry = failed.getByRole('button');
  await retry.click();
  await expect(retry).toHaveText('Trying again…');
  await expect(retry).toBeFocused();
  release();
  await expect(failed).toHaveCount(0);
  await expect(opener).toBeFocused();

  /* What is left out of them is said to be left out, and not that there is nothing. */
  await expect(history.locator(':scope > li')).toHaveCount(2);
  await expect(history.locator(':scope > li').nth(1)).toContainText('What was before is kept, and not listed here.');
  const deployed = card.getByRole('list', { name: `Results of ${payments.fullName}` }).locator(':scope > li').filter({ hasText: 'What is deployed is what was checked' });
  await deployed.locator('.ws-row-fold').click();
  await deployed.getByText('Components it rests on', { exact: true }).click();
  await expect(deployed).toContainText('Evidence unavailable: what it rests on is not in what was read of this repository, and is not listed here.');
  await expect(page.getByRole('region', { name: website.fullName, exact: true })).toBeVisible();
});

test('an export of everything reads what the answer was cut short of, and says so when it cannot', async ({ page }) => {
  await openPopulated(page, '/workspace/reports');
  const assetId = fixtures.REPOSITORIES[0].assetId;
  let whole = true;
  await page.route(url => url.pathname === '/api/code-security/v1/findings', route => {
    const only = new URL(route.request().url()).searchParams.get('assetId');
    const body = structuredClone(fixtures.STANDING);
    if (only && !whole) return route.fulfill({ status: 503, contentType: 'application/json', body: '{}' });
    if (only) { body.tracked = body.tracked.filter(one => one.assetId === only); body.assets = body.assets.filter(one => one.assetId === only); }
    else { body.tracked = body.tracked.filter(one => one.assetId !== assetId || one.severity === 'critical'); body.trackedTruncated = true; }
    return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
  });
  await page.goto('/workspace/reports');
  await expect(page.getByRole('region', { name: 'Assessment report' })).toContainText(/Open findings\s*at least \d/);
  const assessment = page.getByRole('group', { name: 'Export the assessment' });
  const all = JSON.parse((await downloaded(page, assessment.getByRole('button', { name: 'Assessment JSON' }))).text);
  expect(all.findings.map(one => one.findingId).sort()).toEqual(fixtures.STANDING.tracked.map(one => one.findingId).sort());
  expect(all.truncated.findings).toBe(false);
  whole = false;
  const cut = JSON.parse((await downloaded(page, assessment.getByRole('button', { name: 'Assessment JSON' }))).text);
  expect(cut.findings.length).toBeLessThan(all.findings.length);
  expect(cut.truncated.findings).toBe(true);
});

test('code review says when its summary of every repository could not be read, and asks again', async ({ page }) => {
  await openPopulated(page, '/workspace');
  await expect(heading(page)).toHaveText('Overview');
  let failing = true;
  await page.route(url => /^\/api\/code-security\/v1\/(findings|posture)$/.test(url.pathname), route => (failing
    ? route.fulfill({ status: 500, contentType: 'application/json', body: '{}' }) : route.fallback()));
  /* The overview's next steps: what could not be read is not counted as not done. */
  await page.goto('/workspace');
  await expect(page.getByRole('main')).toContainText('Findings: The request was not completed (status 500).');
  await expect(page.getByRole('main')).not.toContainText(/\d+ of \d+ done/);
  await page.goto('/workspace/security/code');
  const alert = page.getByRole('alert').filter({ has: page.getByRole('button', { name: 'Try again' }) });
  await expect(alert).toContainText('The request was not completed (status 500).');
  await expect(page.getByRole('region', { name: 'Repositories' })).toHaveCount(0);
  failing = false;
  await alert.getByRole('button', { name: 'Try again' }).click();
  await expect(page.getByRole('region', { name: 'Repositories' })).toBeVisible();
  await expect(alert).toHaveCount(0);
});

/* ---- Domains & sites, and Neural's Security Assessments (NX-6 continuation, ADR-119) ------------------------------- */

test('domains & sites: a name is registered, proven, monitored, observed and removed, and every refusal says what to do', async ({ page }, info) => {
  const sent = [];
  page.on('request', request => {
    const { pathname } = new URL(request.url());
    if (pathname.startsWith('/api/assets/v1/sites') && request.method() !== 'GET') sent.push(`${request.method()} ${pathname.split('/').at(-1)}`);
  });
  await openPopulated(page, '/workspace/assets/sites');
  await expect(heading(page)).toHaveText('Domains & sites');
  const list = page.getByRole('region', { name: 'Your sites' });
  await expect(list).toContainText('example-fixture.com');
  await expect(list).toContainText('2 medium, 4 low');
  await expect(list).toContainText('Not yet proven');
  await shoot(page, info, 'sites');
  /* The workspace's own sites come first; registering another waits behind its name, with what is and is not read. */
  await page.getByText('Register another site').click();
  await expect(page.getByText('No scan of arbitrary addresses is offered', { exact: false })).toBeVisible();

  /* A name that is an address is refused in the page's words, beside its field. */
  const name = page.getByRole('textbox', { name: 'Name' });
  await page.getByRole('combobox', { name: 'Kind' }).selectOption('host');
  await name.fill('https://www.new-fixture.com/shop');
  await page.getByRole('button', { name: 'Register', exact: true }).click();
  await expect(page.getByRole('alert')).toContainText('Enter the name alone, without https://');
  await expect(name).toHaveAttribute('aria-invalid', 'true');
  await name.fill('www.new-fixture.com');
  await page.getByRole('button', { name: 'Register', exact: true }).click();
  const site = page.getByRole('region', { name: 'www.new-fixture.com' });
  await expect(site.getByRole('heading', { name: 'www.new-fixture.com', level: 2 })).toBeFocused();
  await expect(page).toHaveURL(new RegExp(`\\?site=${siteFixtures.REGISTERED}$`));

  /* Nothing to verify until a challenge is issued; then its instructions are shown once, and gone once it is proven. */
  await expect(site.getByRole('combobox', { name: 'Method' }).locator('option')).toHaveText(['DNS TXT record', 'File served over HTTPS']);
  await expect(site.getByRole('button', { name: /^Observe now/ })).toHaveCount(0);
  await site.getByRole('button', { name: 'Verify' }).click();
  await expect(site.getByRole('alert')).toContainText('There is no open challenge to verify');
  await site.getByRole('button', { name: 'Issue a challenge' }).click();
  await expect(site.getByRole('heading', { name: 'Publish this DNS TXT record' })).toBeFocused();
  await expect(site).toContainText('_nebulavisory-challenge.www.new-fixture.com');
  await expect(site).toContainText(siteFixtures.TOKEN);
  await expect(site).toContainText('kept nowhere');
  await noGraveViolation(page);
  await shoot(page, info, 'sites-challenge');
  await site.getByRole('button', { name: 'Verify' }).click();
  await expect(site.getByText(siteFixtures.TOKEN, { exact: false })).toHaveCount(0);
  await expect(site).toContainText('Proof stands until');
  await expect(page.getByText('Prove you control it next.')).toHaveCount(0);

  /* No check is chosen for the owner: none is approved that was not. */
  const steps = site.getByRole('list', { name: 'Where www.new-fixture.com stands' });
  await expect(steps.getByRole('listitem').nth(1)).toContainText('Control proven, done');
  await expect(steps.locator('[aria-current="step"]')).toContainText('Policy approved');
  const checks = site.getByRole('group', { name: 'Checks it allows' }).getByRole('checkbox');
  await expect(checks).toHaveCount(3);
  for (const check of await checks.all()) await expect(check).not.toBeChecked();
  await site.getByRole('button', { name: 'Approve policy' }).click();
  await expect(site).toContainText('Choose at least one check.');
  await expect(checks.first()).toBeFocused();
  for (const check of await checks.all()) await check.check();
  /* A policy outside the plane's bounds never leaves the page; one within them is approved and said. */
  await site.getByRole('spinbutton', { name: /^Hours between reads/ }).fill('0');
  await site.getByRole('spinbutton', { name: /^Observations in any 24 hours/ }).fill('25');
  await site.getByRole('button', { name: 'Approve policy' }).click();
  await expect(site).toContainText('Enter a whole number from 1 to 168.');
  await expect(site).toContainText('Enter a whole number from 1 to 24.');
  await expect(site.getByRole('spinbutton', { name: /^Hours between reads/ })).toBeFocused();
  expect(sent.filter(one => one === 'POST policy')).toEqual([]);
  await site.getByRole('spinbutton', { name: /^Hours between reads/ }).fill('24');
  await site.getByRole('spinbutton', { name: /^Observations in any 24 hours/ }).fill('3');
  await site.getByRole('button', { name: 'Approve policy' }).click();
  await expect(site.getByRole('button', { name: 'Revoke policy' })).toBeVisible();
  await expect(site.getByRole('heading', { name: 'www.new-fixture.com', level: 2 })).toBeFocused();
  await expect(steps.locator('[aria-current="step"]')).toContainText('3 checks without a current reading. Choose Observe now.');

  /* Observed: what was read is shown and judged; what could not be read says so, and concludes nothing. */
  await site.getByRole('button', { name: 'Observe now: TLS certificate' }).click();
  await expect(site).toContainText('CN=www.new-fixture.com');
  await expect(site.getByRole('listitem').filter({ hasText: 'CN=www.new-fixture.com' })).toContainText('Last read');
  await expect(site).toContainText('The certificate last read ends within 14 days');
  /* Read, it is not offered again until its interval has passed, and the page says from when. */
  const again = site.getByRole('button', { name: 'Observe now: TLS certificate' });
  await expect(again).toHaveAttribute('aria-disabled', 'true');
  await expect(again).toHaveAccessibleDescription(/^It may be read again from /);
  const asked = sent.length;
  await again.click({ force: true });
  expect(sent.length, 'nothing is asked before then').toBe(asked);
  await site.getByRole('button', { name: 'Observe now: DNS email policy' }).click();
  await expect(site.getByRole('region', { name: 'Medium, 2' })).toContainText('No SPF record is published');
  await expect(site.getByRole('region', { name: 'Low, 1' })).toContainText('DMARC only monitors');
  await site.getByRole('button', { name: 'Observe now: Security headers' }).click();
  await expect(site).toContainText('Could not be read');
  await expect(site.getByRole('listitem').filter({ hasText: 'The security headers the site\'s home page sends.' })).toContainText('Last tried');
  /* What was tried is read when it is opened, a page at a time: each try with what came of it. */
  const history = site.locator('details').filter({ has: page.locator('summary[aria-label="History: TLS certificate"]') });
  await history.locator('summary').click();
  await expect(history).toContainText('Found: The certificate last read ends within 14 days.');
  await history.getByRole('button', { name: 'Show older' }).click();
  await expect(history).toContainText('Never finished: no answer was recorded');
  await expect(history).toContainText('Found: The certificate last read ends within 14 days.');
  await expect(history.getByRole('button', { name: 'Show older' })).toHaveCount(0);
  await noGraveViolation(page);
  await shoot(page, info, 'sites-observed');

  /* Removing asks first, and Escape sends nothing. */
  await site.getByRole('button', { name: 'Remove site' }).click();
  const dialog = page.getByRole('dialog', { name: 'Remove www.new-fixture.com?' });
  await expect(dialog.getByRole('button', { name: 'Cancel' })).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(dialog).toHaveCount(0);
  expect(sent.filter(one => one.startsWith('DELETE'))).toEqual([]);
  await site.getByRole('button', { name: 'Remove site' }).click();
  await dialog.getByRole('button', { name: 'Remove', exact: true }).click();
  await expect(site).toHaveCount(0);
  await expect(page.getByRole('heading', { name: 'Your sites' })).toBeFocused();
  await expect(list).not.toContainText('www.new-fixture.com');

  /* A host whose file is not there keeps the value it was shown, to publish and verify again; nothing is monitored before it is proven. */
  await page.getByRole('button', { name: 'Open shop.example-fixture.com' }).click();
  const shop = page.getByRole('region', { name: 'shop.example-fixture.com' });
  await shop.getByRole('combobox', { name: 'Method' }).selectOption('https_well_known');
  await shop.getByRole('button', { name: 'Issue a challenge' }).click();
  await expect(shop.getByRole('heading', { name: 'Serve this file over HTTPS' })).toBeFocused();
  await shop.getByRole('button', { name: 'Verify' }).click();
  await expect(shop.getByRole('alert')).toContainText('Nothing was found where the challenge asks. Publish its value exactly as it was shown');
  await expect(shop.getByText(siteFixtures.TOKEN, { exact: false })).toBeVisible();
  await expect(shop.getByRole('button', { name: 'Issue a new challenge' })).toBeVisible();
  await expect(shop.getByRole('button', { name: 'Approve policy' })).toHaveCount(0);
  /* Left and opened again: the challenge is still open, its value is not shown twice, and the page says both. */
  await shop.getByRole('button', { name: 'Close' }).click();
  await page.getByRole('button', { name: 'Open shop.example-fixture.com' }).click();
  await expect(shop).toContainText('A challenge (File served over HTTPS) is open until');
  /* On a phone the site is a page of its own: the system's Back returns to the list, not out of the page. */
  if (isPhone(info)) {
    await expect(list).toBeHidden();
    await page.goBack();
    await expect(list).toBeVisible();
    await page.getByRole('button', { name: 'Open shop.example-fixture.com' }).click();
  }
  await expect(shop).toContainText('Its value cannot be shown again');
  await expect(shop.getByText(siteFixtures.TOKEN, { exact: false })).toHaveCount(0);
});

/* The site routes answered by a test's own store, over whatever the page was opened with. */
const serveSites = (page, store) => page.route(url => url.pathname.startsWith('/api/assets/v1/sites'), route => {
  const request = route.request();
  const answer = store(request.url(), request.method(), request.postDataJSON());
  return route.fulfill({ status: answer.status, contentType: 'application/json', body: JSON.stringify(answer.body) });
});

test('domains & sites: an ended proof keeps what was last read, and what could not be judged is never a clean result', async ({ page }, info) => {
  await openPopulated(page, '/workspace');
  await serveSites(page, siteFixtures.siteStore({
    change: one => (one.assetId === siteFixtures.DOMAIN ? {
      ...one, state: 'expired', findings: one.findings.filter(found => found.class === 'dns_email_policy'),
      unjudged: [{ class: 'security_headers', reason: 'home_page_status' }],
      checks: one.checks.map(check => ({ ...check, current: false, reason: 'proof_ended', due: false }))
    } : one)
  }));
  await page.goto('/workspace/assets/sites');
  await expect(page.getByRole('region', { name: 'Your sites' })).toContainText('Proof expired. Last read: 1 medium, 1 low; 1 check not judged in full');
  await page.getByRole('button', { name: 'Open example-fixture.com' }).click();
  const site = page.getByRole('region', { name: 'example-fixture.com', exact: true });
  await expect(site.getByRole('list', { name: 'Where example-fixture.com stands' })).toContainText('The proof has ended, so nothing is read. Prove control again.');
  await expect(site).toContainText('Proof ended');
  await expect(site).toContainText('Anything shown below was last read while the proof stood.');
  await expect(site).toContainText('Security headers: Its headers were not judged');
  await expect(site).toContainText('Not all of this is what the site shows now.');
  await expect(site).toContainText('TLS certificate: The proof of control has ended, so what was read is history.');
  await expect(site.getByRole('button', { name: /^Observe now/ })).toHaveCount(0);
  await noGraveViolation(page);
  await shoot(page, info, 'sites-expired');

  await page.goto('/workspace/neural');
  await page.getByRole('group', { name: 'Experience' }).getByRole('button', { name: 'Security Assessments' }).click();
  const card = page.getByRole('region', { name: 'How this workspace\'s sites are assessed' });
  await expect(card).toContainText('2 sites, 1 not proven. 3 checks: 3 not current. 2 findings: 1 medium, 1 low.');
  await card.getByRole('button', { name: 'List', exact: true }).click();
  await expect(card.locator('.ws-neural-list')).toContainText('nothing found in what was read, not judged in full, not current');
});

test('domains & sites: reading on its own is the owner\'s to choose, and a suspension leaves only what was read', async ({ page }, info) => {
  await openPopulated(page, '/workspace');
  await serveSites(page, siteFixtures.siteStore());
  await page.goto(`/workspace/assets/sites?site=${siteFixtures.DOMAIN}`);
  const site = page.getByRole('region', { name: 'example-fixture.com', exact: true });
  await expect(site).toContainText('Read only when you choose Observe now.');
  await expect(site).toContainText('Prove it again before it ends');
  /* Off until it is chosen, and it says what stops it. */
  const own = site.getByRole('checkbox', { name: /^Read these checks on their own/ });
  await expect(own).not.toBeChecked();
  await expect(own).toHaveAccessibleDescription(/until the policy ends, you revoke it, you remove the site, or its proof ends/);
  await own.check();
  await site.getByRole('button', { name: 'Approve policy' }).click();
  await expect(site).toContainText('Read on its own as often as that, and when you choose Observe now.');
  await expect(site).toContainText('leave what you published in place');
  await expect(site).toContainText('From Mar 20, 2027');
  /* The form keeps the terms that stand, the choice among them. */
  await expect(own).toBeChecked();
  const history = site.locator('details').filter({ has: page.locator('summary[aria-label="History: TLS certificate"]') });
  await history.locator('summary').click();
  await history.getByRole('button', { name: 'Show older' }).click();
  await expect(history.getByText('on its own', { exact: true })).toHaveCount(1);
  await noGraveViolation(page);
  await shoot(page, info, 'sites-scheduled');

  await serveSites(page, siteFixtures.siteStore({ change: one => ({ ...one, suspended: one.assetId === siteFixtures.DOMAIN }) }));
  await page.reload();
  await expect(site).toContainText('The operator of this deployment has suspended reads of this site.');
  await expect(site.getByText('Suspended', { exact: true })).toBeVisible();
  for (const name of [/^Issue a/, /^Verify/, /^Observe now/]) await expect(site.getByRole('button', { name })).toHaveCount(0);
  await expect(site.getByRole('button', { name: 'Revoke policy' })).toBeVisible();
  await expect(site).toContainText('The certificate last read ends');
  await noGraveViolation(page);
  await shoot(page, info, 'sites-suspended');

  /* A deployment that reads only some sites says so of the others, and asks nobody to publish anything for them. */
  await serveSites(page, siteFixtures.siteStore({ change: one => ({ ...one, reads: one.assetId === siteFixtures.DOMAIN ? [] : ['control_proof', 'tls_certificate'] }) }));
  await page.reload();
  await expect(site).toContainText('This deployment does not read this site');
  for (const name of [/^Issue a/, /^Verify/, /^Observe now/]) await expect(site.getByRole('button', { name })).toHaveCount(0);
  await site.getByRole('button', { name: 'Close' }).click();
  await page.getByRole('button', { name: 'Open shop.example-fixture.com' }).click();
  await expect(page.getByRole('region', { name: 'shop.example-fixture.com' }).getByRole('button', { name: 'Issue a challenge' })).toBeVisible();
});

test('domains & sites: a refusal reads the site again, and a late read never draws over a newer answer', async ({ page }) => {
  await openPopulated(page, '/workspace');
  const store = siteFixtures.siteStore();
  const where = `/api/assets/v1/sites/${siteFixtures.DOMAIN}`;
  await serveSites(page, store);
  await page.goto(`/workspace/assets/sites?site=${siteFixtures.DOMAIN}`);
  const site = page.getByRole('region', { name: 'example-fixture.com', exact: true });
  await expect(site.getByRole('button', { name: 'Revoke policy' })).toBeVisible();

  /* The read asked for after a refusal is held, as it was answered before the revocation that overtakes it. */
  let release = null;
  await page.route(url => url.pathname === where, route => {
    if (route.request().method() !== 'GET' || release) return route.fallback();
    const { status, body } = store(where, 'GET');
    const answered = JSON.stringify(body);
    return new Promise(resolve => { release = () => resolve(route.fulfill({ status, contentType: 'application/json', body: answered })); });
  });
  await page.route(url => url.pathname === `${where}/observe`, route => {
    const { status, body } = siteFixtures.refuse(429, 'SITE_OBSERVATION_TOO_SOON');
    return route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
  });
  await site.getByRole('button', { name: 'Observe now: TLS certificate' }).click();
  await expect(site.getByRole('alert')).toContainText('a try counts whether or not it could be read');
  await expect.poll(() => release !== null).toBe(true);
  await site.getByRole('button', { name: 'Revoke policy' }).click();
  await expect(site).toContainText('No policy is approved');
  const late = page.waitForResponse(answer => new URL(answer.url()).pathname === where && answer.request().method() === 'GET');
  release();
  await late;
  await page.evaluate(() => new Promise(resolve => { requestAnimationFrame(() => requestAnimationFrame(resolve)); }));
  await expect(site).toContainText('No policy is approved');
  await expect(site.getByRole('button', { name: 'Revoke policy' })).toHaveCount(0);

  /* Nor does one asked for while an action is out: the challenge just issued stays shown, whatever an older answer says of it. */
  release = null;
  let issue = null;
  await page.route(url => url.pathname === `${where}/challenge`, route => {
    const { status, body } = store(`${where}/challenge`, 'POST', route.request().postDataJSON());
    return new Promise(resolve => { issue = () => resolve(route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) })); });
  });
  await site.getByRole('button', { name: 'Issue a challenge' }).click();
  await expect.poll(() => issue !== null).toBe(true);
  await comeBack(page);
  await expect.poll(() => release !== null).toBe(true);
  issue();
  await expect(site.getByText(siteFixtures.TOKEN, { exact: false })).toBeVisible();
  const older = page.waitForResponse(answer => new URL(answer.url()).pathname === where && answer.request().method() === 'GET');
  release();
  await older;
  await page.evaluate(() => new Promise(resolve => { requestAnimationFrame(() => requestAnimationFrame(resolve)); }));
  await expect(site.getByText(siteFixtures.TOKEN, { exact: false })).toBeVisible();
});

test('domains & sites: coming back reads the open site with the list, and a name being typed is kept', async ({ page }) => {
  await openPopulated(page, '/workspace');
  /* What the plane answers now: no site yet, then the fixture's, then the same with a proof that ended. */
  let store = () => ({ status: 200, body: { checks: 'on', sites: [] } });
  await serveSites(page, (...asked) => store(...asked));
  await page.goto('/workspace/assets/sites');
  await expect(page.getByText('Register a site', { exact: true })).toBeVisible();
  await page.getByRole('combobox', { name: 'Kind' }).selectOption('host');
  const name = page.getByRole('textbox', { name: 'Name' });
  await name.fill('www.half-');
  store = siteFixtures.siteStore();
  await comeBack(page);
  await expect(page.getByRole('button', { name: 'Open example-fixture.com' })).toBeVisible();
  await expect(page.getByText('Register another site', { exact: true })).toBeVisible();
  await expect(name).toBeFocused();
  await page.keyboard.type('typed');
  await expect(name).toHaveValue('www.half-typed');
  await expect(page.getByRole('combobox', { name: 'Kind' })).toHaveValue('host');
  /* Clearing it closes nothing; one registered with an answer that cannot be read is said, and read again with the rest. */
  await name.fill('');
  await expect(name).toBeVisible();
  await name.fill('www.new-fixture.com');
  const registered = store;
  store = (...asked) => { const answer = registered(...asked); return asked[1] === 'POST' ? { ...answer, body: {} } : answer; };
  await page.getByRole('button', { name: 'Register', exact: true }).click();
  await expect(page.getByRole('status').filter({ hasText: 'The site was registered, and the answer could not be read.' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Open www.new-fixture.com' })).toBeVisible();
  await expect(name).toHaveValue('');

  await page.goto(`/workspace/assets/sites?site=${siteFixtures.DOMAIN}`);
  const site = page.getByRole('region', { name: 'example-fixture.com', exact: true });
  await expect(site).toContainText('As read');
  await expect(site.getByRole('button', { name: /^Observe now/ }).first()).toBeVisible();
  store = siteFixtures.siteStore({ change: one => ({ ...one, state: one.state === 'verified' ? 'expired' : one.state }) });
  await page.clock.setFixedTime(POPULATED_AT);
  await page.reload();
  await expect(site.getByText('Proof expired', { exact: true })).toBeVisible();
  store = siteFixtures.siteStore();
  await comeBack(page);
  await expect(site.getByText('Proof expired', { exact: true })).toHaveCount(0);
  await expect(site.getByRole('button', { name: /^Observe now/ }).first()).toBeVisible();
  /* New terms open the form anew, so the focus goes to the site's name and not to nothing. */
  await site.getByRole('button', { name: 'Approve policy' }).press('Enter');
  await expect(site.getByRole('heading', { name: 'example-fixture.com', level: 2 })).toBeFocused();
});

test('domains & sites: where the deployment reads no site, it says so and asks nobody to publish anything', async ({ page }, info) => {
  await openPopulated(page, '/workspace');
  await serveSites(page, siteFixtures.siteStore({ checks: 'off' }));
  await page.goto('/workspace/assets/sites');
  const off = 'Site checks are off in this deployment.';
  await expect(page.getByText(off, { exact: false }).first()).toBeVisible();
  await page.getByText('Register another site').click();
  await page.getByRole('combobox', { name: 'Kind' }).selectOption('host');
  await page.getByRole('textbox', { name: 'Name' }).fill('www.new-fixture.com');
  await page.getByRole('button', { name: 'Register', exact: true }).click();
  const site = page.getByRole('region', { name: 'www.new-fixture.com' });
  await expect(site).toContainText(off);
  await expect(page.getByText('Prove you control it next.')).toHaveCount(0);
  for (const name of [/^Issue a/, /^Verify/, /^Observe now/]) await expect(site.getByRole('button', { name })).toHaveCount(0);
  await noGraveViolation(page);
  await shoot(page, info, 'sites-checks-off');
});

test('domains & sites: an outage, a lapsed session and an unknown site are each said, and nothing reads as empty', async ({ page }) => {
  await openPopulated(page, '/workspace');
  let failing = true;
  const outage = siteFixtures.refuse(503, 'ASSETS_UNAVAILABLE');
  await page.route(url => url.pathname === '/api/assets/v1/sites', route => (failing
    ? route.fulfill({ status: outage.status, contentType: 'application/json', body: JSON.stringify(outage.body) }) : route.fallback()));
  await page.goto('/workspace/assets/sites');
  const alert = page.getByRole('alert').filter({ has: page.getByRole('button', { name: 'Try again' }) });
  await expect(alert).toContainText('Sites cannot be reached just now, so it is not known whether anything changed.');
  failing = false;
  await alert.getByRole('button', { name: 'Try again' }).click();
  await expect(page.getByRole('region', { name: 'Your sites' })).toContainText('example-fixture.com');
  /* Read again and not answered, the list stays, and is said to be of the read before. */
  failing = true;
  await page.getByRole('button', { name: 'Refresh this workspace\'s sites' }).click();
  await expect(page.getByRole('alert')).toContainText('What is shown is as last updated');
  await expect(page.getByRole('region', { name: 'Your sites' })).toContainText('example-fixture.com');
  failing = false;
  await page.getByRole('button', { name: 'Refresh this workspace\'s sites' }).click();
  await expect(page.getByRole('alert')).toHaveCount(0);

  await page.route(url => url.pathname.endsWith('/challenge'), route => route.fulfill({
    status: 401, contentType: 'application/json', body: JSON.stringify(siteFixtures.refuse(401, 'ACCOUNT_SIGNED_OUT').body)
  }));
  await page.getByRole('button', { name: 'Open example-fixture.com' }).click();
  const site = page.getByRole('region', { name: 'example-fixture.com', exact: true });
  await expect(site.getByRole('combobox', { name: 'Method' }).locator('option')).toHaveText(['DNS TXT record']);
  await site.getByRole('button', { name: 'Issue a challenge' }).click();
  await expect.poll(() => page.evaluate(() => window.__calls.reauthenticate)).toBe(1);

  await page.goto('/workspace/assets/sites?site=7d1b2c3d-0000-4000-8000-0000000009ff');
  await expect(page.getByRole('alert')).toContainText('This workspace has no such site.');
});

/*
 * That there is nothing here for the reader any more is an answer and no failed read: nothing of what was shown before
 * is left on the page. A sign-in that is only to be confirmed again has ended nothing, and takes nothing away.
 */
const TO_CONFIRM = { status: 401, body: { code: 'ACCOUNT_REVERIFY', error: 'Confirm your sign-in to continue.' } };
const ENDED = [
  { status: 401, body: { code: 'ACCOUNT_SIGNED_OUT', error: 'You are signed out.' } },
  { status: 403, body: { code: 'ASSET_OWNER_ONLY', error: 'Only the owner can do this.' } },
  { status: 404, body: { code: 'ASSET_NOT_FOUND', error: 'No such asset.' } }
];
/* Answers one address with what `now.answer` holds, or as the fixture does while it holds nothing. */
async function answerWith(page, pathname) {
  const now = { answer: null, asked: 0 };
  await page.route(url => url.pathname === pathname, route => {
    now.asked += 1;
    return now.answer ? route.fulfill({ status: now.answer.status, contentType: 'application/json', body: JSON.stringify(now.answer.body) }) : route.fallback();
  });
  return now;
}

test('the overview, assurance and the sites keep nothing of an answer that has ended', async ({ page }) => {
  await openPopulated(page, '/workspace');
  const pages = [
    ['/api/code-security/v1/posture', '/workspace', 'Repositories', 'Refresh'],
    ['/api/code-security/v1/assurance', '/workspace/security/code/assurance', 'Current assurance', 'Refresh assurance'],
    ['/api/assets/v1/sites', '/workspace/assets/sites', 'Your sites', 'Refresh this workspace\'s sites']
  ];
  for (const [where, address, name, button] of pages) {
    const read = await answerWith(page, where);
    await page.goto(address);
    const part = page.getByRole('region', { name });
    const held = where.endsWith('sites') ? part.getByRole('listitem') : part;
    await expect(held.first()).toBeVisible();
    [read.answer] = ENDED.slice(-1);
    await page.getByRole('button', { name: button }).press('Enter');
    await expect(page.getByRole('main').getByRole('alert').filter({ hasText: 'What was shown before is not kept here.' }).first()).toBeVisible();
    await expect(held, `nothing of ${where} is left`).toHaveCount(0);
    expect(await page.evaluate(() => document.activeElement !== document.body), `the focus is not lost at ${address}`).toBe(true);
  }
});

test('the pages that read again by themselves keep nothing of an answer that has ended', async ({ page }) => {
  const [payments] = fixtures.REPOSITORIES;
  await followable(page);
  await openPopulated(page, '/workspace');
  const heard = () => tell(page, 'open');
  const region = name => page.getByRole('region', { name, exact: true });
  /* What is refused, the page, what of it is shown there, and what has the page read again: the reader, the service's own word, or a scan that is still going. */
  const pages = [
    ['/api/assets/v1/activity', '/workspace/activity', region('Recorded activity'), () => page.getByRole('button', { name: 'Refresh', exact: true }).press('Enter')],
    [`/api/code-security/v1/assets/${payments.assetId}/dependencies`, '/workspace/security/code/dependencies', region(payments.fullName).locator('summary').filter({ hasText: '3 packages' }), heard],
    ['/api/code-security/v1/scans', '/workspace/security/code/scans', page.getByRole('list', { name: 'Scans of octo-owner/infra, newest first' }), () => {}],
    ['/api/code-security/v1/scans', '/workspace/security/code', region(`Scans of ${payments.fullName}`).getByRole('listitem'), heard],
    ['/api/code-security/v1/findings', '/workspace/security/code', region('Repositories'), heard],
    ['/api/assets/v1/overview', '/workspace/security/code', page.getByRole('combobox', { name: 'Selected repository' }), heard]
  ];
  for (const [where, address, held, again] of pages) {
    const read = await answerWith(page, where);
    await page.goto(address);
    await expect(held.first(), `${where} is shown at ${address}`).toBeVisible();
    for (const [answer, isKept] of [[TO_CONFIRM, true], [ENDED.at(-1), false]]) {
      const before = read.asked;
      read.answer = answer;
      await again();
      await expect.poll(() => read.asked, `${where} is asked again at ${address}`).toBeGreaterThan(before);
      if (isKept) await expect(held.first(), 'a sign-in to be confirmed again takes nothing away').toBeVisible();
      else await expect(held, `nothing of ${where} is left at ${address}`).toHaveCount(0);
    }
    await expect(page.getByRole('main').getByRole('alert').filter({ hasText: 'What was shown before is not kept here.' }).first()).toBeVisible();
    read.answer = null;
  }
});

/* The older records are refused: the reader's access may have ended with them, so the page asks once more for what it shows. */
test('activity asks again for what it shows when older records are refused, and keeps nothing once that is refused too', async ({ page }) => {
  let ended = false;
  let whole = 0;
  await openPopulated(page, '/workspace');
  /* The first page reads the activity as well: what is still under way there is not to be counted here. */
  await leave(page);
  await page.route(url => url.pathname === '/api/assets/v1/activity', route => {
    const isOlder = new URL(route.request().url()).searchParams.has('before');
    if (!isOlder) whole += 1;
    if (isOlder || ended) return route.fulfill({ status: 403, contentType: 'application/json', body: JSON.stringify(ENDED[1].body) });
    return route.fulfill({ contentType: 'application/json', body: JSON.stringify({ ...fixtures.ACTIVITY, ...pagedActivity(route.request().url()) }) });
  });
  await page.goto('/workspace/activity');
  const card = page.getByRole('region', { name: 'Recorded activity' });
  await card.getByRole('button', { name: /older records/ }).click();
  await expect.poll(() => whole).toBe(2);
  await expect(card.getByRole('listitem').first(), 'what is still the reader\'s stays').toBeVisible();
  ended = true;
  await card.getByRole('button', { name: /older records/ }).click();
  await expect(page.getByRole('main').getByRole('alert')).toContainText('What was shown before is not kept here.');
  await expect(card).toHaveCount(0);
});

/*
 * A deployment that serves one half of the connected assets: every page of it works, nothing asks for the other half,
 * and the other half's pages are closed and say what they need. Drawn at 390 and 320 pixels too. Each is a test in a line
 * of its own, by which a report is held to have run it (scripts/qualification-record.js).
 */
function worksWithout(served, features, elsewhere, neural, closed) {
  return async ({ page }, info) => {
    const asked = [];
    page.on('request', request => { if (new URL(request.url()).pathname.startsWith('/api/')) asked.push(new URL(request.url()).pathname); });
    await openPopulated(page, '/workspace', workspaceContract({ ...FACTS, offered: features }));
    const steps = page.getByRole('region', { name: 'Setup' });
    const domains = page.getByRole('region', { name: 'Domains & sites' });
    if (served === 'sites') {
      await expect(steps.locator('.ws-stepper-title')).toHaveText([/^Add a domain or site/, /^Prove you control it/, /^Approve passive checks/]);
      await expect(domains).toContainText(/Control proven\s*\d of 2/);
      await expect(page.getByRole('region', { name: 'Repositories' })).toHaveCount(0);
    } else {
      await expect(domains).toHaveCount(0);
      await expect(page.getByRole('list', { name: 'Key figures' })).toBeVisible();
    }
    await noGraveViolation(page);
    await noSidewaysScroll(page);
    await shoot(page, info, `overview-${served}-only`);
    /* Neural opens on what is served, with no switch to what is not. */
    await page.goto('/workspace/neural');
    await expect(page.getByRole('region', { name: neural })).toBeVisible();
    await expect(page.getByRole('group', { name: 'Experience' })).toHaveCount(0);
    await noGraveViolation(page);
    await shoot(page, info, `neural-${served}-only`);
    await page.goto('/workspace/activity');
    await expect(heading(page)).toHaveText('Activity');
    await page.waitForLoadState('networkidle');
    for (const [address, label] of closed) {
      await page.goto(address);
      await expect(heading(page)).toHaveText(label);
      await expect(page.locator('.ws-closed')).toContainText('Not available');
      await expect(page.locator('.ws-closed')).toContainText(/opens? once this deployment/);
      if (label !== 'Integrations') await expect(page.locator('.ws-closed')).toContainText('That is not the same as a clean result');
    }
    expect(asked.filter(path => elsewhere.test(path)), 'nothing is asked of the half that is not served').toEqual([]);
    expect(asked.length).toBeGreaterThan(3);
    if (isPhone(info)) return;
    for (const width of [390, 320]) {
      await page.setViewportSize({ width, height: 740 });
      for (const [address, name] of [['/workspace', 'overview'], ['/workspace/neural', 'neural']]) {
        await page.goto(address);
        await page.waitForLoadState('networkidle');
        await noSidewaysScroll(page);
        await shoot(page, info, `${name}-${served}-only-${width}`);
      }
    }
  };
}
test('a deployment that serves sites alone works without the other half, and says what is closed', worksWithout('sites', fixtures.SITE_FEATURES,
  /\/api\/(connections|repositories|overview|code-security)|\/api\/assets\/v1\/(?!sites|activity)/, 'How this workspace\'s sites are assessed',
  [['/workspace/assets', 'Assets'], ['/workspace/findings', 'Findings'], ['/workspace/security/code', 'Code review'], ['/workspace/management/integrations', 'Integrations']]));
test('a deployment that serves repositories alone works without the other half, and says what is closed', worksWithout('repositories', fixtures.REPOSITORY_FEATURES,
  /\/api\/assets\/v1\/sites/, 'How this workspace connects', [['/workspace/assets/sites', 'Domains & sites']]));

/* Closing a record goes back over the step that opened it, so one Back after it leaves the page: on a phone at both widths, and on a desktop, where opening adds no step. */
for (const kind of ['a finding', 'a site', 'a record of Neural']) {
  test(`${kind} closed leaves no step behind for Back to cross`, async ({ page }, info) => {
    const phone = isPhone(info);
    await openPopulated(page, '/workspace');
    const steps = () => page.evaluate(() => window.history.length);
    /* On a desktop the record stands beside the list: a finding's own row closes it, and Neural shows everything again. */
    const finding = page.locator('[data-finding$="/f-key-website"]');
    const button = name => page.getByRole('button', { name, exact: true });
    const [address, row, close, gone] = {
      'a finding': ['/workspace/findings?severity=serious', finding, phone ? button('Back to the list') : finding, /finding=/],
      'a site': ['/workspace/assets/sites', button('Open shop.example-fixture.com'), button('Close'), /site=/],
      'a record of Neural': ['/workspace/neural?view=list', page.locator(`[data-record="repository:${fixtures.REPOSITORIES[0].assetId}"]`), button('Let go of it'), /node=/]
    }[kind];
    for (const width of phone ? [320, 390] : [null]) {
      if (width) await page.setViewportSize({ width, height: 800 });
      const what = `${address} at ${width ?? 'desktop'}`;
      const shut = async () => {
        /* Pressed twice in a hurry, it goes back once. */
        if (phone) await close.evaluate(one => { one.click(); one.click(); });
        else await close.click();
        await expect(page).not.toHaveURL(gone);
        await expect(row).toBeVisible();
      };
      await page.goto('/workspace');
      await page.goto(address);
      await expect(row).toBeVisible();
      const before = await steps();
      for (let time = 0; time < 2; time += 1) {
        await row.click();
        await expect(page).toHaveURL(gone);
        await shut();
        if (phone) {
          await expect(kind === 'a site' ? page.getByRole('heading', { name: 'Your sites' }) : row).toBeFocused();
          await expect(page.locator(':focus')).toBeInViewport();
        }
      }
      expect(await steps(), `${what}: at most the way forward is kept`).toBe(before + (phone ? 1 : 0));
      /* Forward opens it again, a reload keeps it, and closing it then goes back all the same. */
      if (phone) {
        await page.goForward();
        await expect(page).toHaveURL(gone);
        await page.reload();
        await shut();
      }
      await page.goBack();
      await expect(page, `${what}: one Back`).toHaveURL(/\/workspace$/);
      if (!phone) continue;
      /* From far down a long list: what takes the focus stays in view, for the browser does not scroll back on its own after it. */
      await page.goto(address);
      await page.addStyleTag({ content: 'main li{margin-top:1200px}' });
      await row.click();
      await expect(page).toHaveURL(gone);
      await shut();
      await page.evaluate(() => new Promise(resolve => { requestAnimationFrame(() => requestAnimationFrame(resolve)); }));
      await expect(page.locator(':focus'), `${what}: the way back from far down`).toBeInViewport();
      await page.goto('/workspace');
    }
  });
}

/* It has no list of this visit before it: closing it shows the list in its place, and Back leaves. */
test('a record that the address named shows the list in its place once it is closed', async ({ page }) => {
  await openPopulated(page, '/workspace');
  await page.goto(`/workspace/assets/sites?site=${siteFixtures.DOMAIN}`);
  await page.getByRole('button', { name: 'Close', exact: true }).click();
  await expect(page).toHaveURL(/\/workspace\/assets\/sites$/);
  await page.goBack();
  await expect(page).toHaveURL(/\/workspace$/);
});

test('domains & sites and the assessments neural reflow at 390 and 320 pixels', async ({ page }, info) => {
  test.skip(isPhone(info), 'the sizes are set here; once is enough');
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await openPopulated(page, '/workspace');
  for (const [width, height, size] of [[390, 844, '390'], [320, 640, '320']]) {
    await page.setViewportSize({ width, height });
    await page.goto(`/workspace/assets/sites?site=${siteFixtures.DOMAIN}`);
    await expect(page.getByRole('heading', { name: 'example-fixture.com', level: 2 })).toBeVisible();
    await expect(page.getByRole('banner').getByRole('link', { name: 'Nebulavisory', exact: true }), 'the brand link is named at any width').toBeVisible();
    await noSidewaysScroll(page);
    await shoot(page, info, `sites-${size}`);
    /* The first width's challenge is still open at the second. */
    await page.getByRole('button', { name: /^Issue a (new )?challenge$/ }).click();
    await expect(page.getByRole('heading', { name: 'Publish this DNS TXT record' })).toBeVisible();
    await noSidewaysScroll(page);
    await shoot(page, info, `sites-challenge-${size}`);
    await page.goto('/workspace/neural');
    await page.getByRole('group', { name: 'Experience' }).getByRole('button', { name: 'Security Assessments' }).click();
    await expect(page.getByRole('region', { name: 'How this workspace\'s sites are assessed' })).toBeVisible();
    await noSidewaysScroll(page);
    await shoot(page, info, `neural-assessments-${size}`);
  }
});

test('reports, activity and neural reflow at 320 pixels and on a phone held sideways, and keep still with reduced motion', async ({ page }, info) => {
  test.skip(isPhone(info), 'the sizes are set here; once is enough');
  await page.emulateMedia({ reducedMotion: 'reduce' });
  for (const [width, height, size] of [[320, 640, '320'], [844, 390, 'landscape']]) {
    await page.setViewportSize({ width, height });
    for (const [address, name] of [['/workspace/reports', 'reports'], ['/workspace/activity', 'activity'], ['/workspace/neural', 'neural']]) {
      await openPopulated(page, address);
      await expect(heading(page)).toBeFocused();
      await page.waitForLoadState('networkidle');
      const widths = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, view: window.innerWidth }));
      expect(widths.scroll, `nothing beside ${address} at ${width} to scroll to`).toBeLessThanOrEqual(widths.view);
      await shoot(page, info, `${name}-${size}`);
      await page.unrouteAll({ behavior: 'ignoreErrors' });
    }
  }
});
