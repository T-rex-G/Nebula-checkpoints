// @ts-check
'use strict';

/*
 * The signed-in workspace shell (NX-2) in a real browser, on desktop and on a
 * phone. The account page loads Clerk's scripts by their pinned digests, so a
 * stand-in Clerk cannot be served to it, and a sign-in cannot be completed
 * here. Instead the built shell -- the very chunk the page loads once the
 * server opens a workspace -- is mounted into the built account page, under
 * the account page's own Content Security Policy, at the workspace's own
 * addresses; the contract it reads is built by the contract's own code
 * (packages/contracts/src/workspace-contract.ts) and served where the API
 * serves it. What the account flow would do (sign out, look at the session
 * again) is counted. The server's side -- that the contract is the session's
 * own and refused without one -- is held by
 * test/account-route-policy-server.test.js.
 *
 * What is checked is what a person meets:
 *
 *   - the overview says who and what the workspace is, the session, and how
 *     many capabilities it has, with no critical or serious axe violation;
 *   - every other page of this release says it is not available, and that
 *     nothing was checked, never an empty result;
 *   - a direct address, a refresh, links, back and forward all land on the
 *     page they name, with its heading focused and its name in the title;
 *     an address that is no page says so;
 *   - the keyboard reaches the skip link, every page and Sign out, with
 *     focus seen; on a phone the menu opens, takes focus, and closes on
 *     Escape back to its button;
 *   - the server's word decides: a refused session is handed back to the
 *     flow once, a contract of another version says the page is out of date,
 *     an unreadable one shows nothing as available and can be asked again,
 *     and a workspace the contract does not recognise has only its session;
 *   - the shell reflows at 320 CSS pixels, menu open or not, and its controls
 *     do not animate with reduced motion.
 *
 * With NV_WORKSPACE_SCREENSHOTS set, the pages are captured there, for each
 * project, with synthetic data only.
 */
const fs = require('node:fs');
const path = require('node:path');
const { test, expect } = require('@playwright/test');
const { default: AxeBuilder } = require('@axe-core/playwright');
const { workspaceContract, WORKSPACE_CAPABILITIES } = require('../../packages/contracts/src/workspace-contract.ts');
const { PRODUCT_NAME } = require('../../packages/contracts/src/product.ts');
const { accountPagePolicy } = require('../../apps/api/src/modules/identity-access/http/account-page-route.ts');

test.use({ serviceWorkers: 'block' });

const ROOT = path.join(__dirname, '..', '..');
const SHOTS = process.env.NV_WORKSPACE_SCREENSHOTS;
const WORKSPACE_ID = '6f1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f90';
const FACTS = {
  workspace: { id: WORKSPACE_ID, kind: 'personal', role: 'owner', createdAt: '2026-12-14T10:00:00.000Z' },
  session: { expiresAt: '2026-12-14T22:00:00.000Z', verifiedUntil: '2026-12-14T10:10:00.000Z' },
  offered: []
};
const STATE = {
  kind: 'signed-in', email: 'fixture.person@example.test',
  body: {
    account: { provider: 'clerk', subject: 'user_fixture' },
    workspace: FACTS.workspace,
    session: { ...FACTS.session, providerSession: 'sess_fixture' }
  }
};
const RELEASE = workspaceContract(FACTS);
const SHELL = fs.readdirSync(path.join(ROOT, 'dist', 'web', 'build')).find(name => /^WorkspaceShell-[\w-]+\.js$/.test(name));

/*
 * The built account page at every workspace address, without its own script, with one that mounts the built shell for
 * the signed-in state as the page does; the contract answered as `answer` says, and each request for it counted.
 */
async function openShell(page, address, answer = () => ({ status: 200, body: RELEASE })) {
  if (!SHELL) throw new Error('No built WorkspaceShell chunk in dist/web/build: run node scripts/build-web.js');
  const built = fs.readFileSync(path.join(ROOT, 'dist', 'web', 'account.html'), 'utf8')
    .replace(/<script type="module"[^>]*><\/script>/g, '')
    .replace('__NV_CLERK_PUBLISHABLE_KEY__', '')
    .replace('</head>', '<script type="module" src="/__workspace-harness.js"></script></head>');
  const policy = accountPagePolicy('https://fixture-instance.clerk.accounts.dev', false);
  await page.route(url => url.pathname === '/workspace' || url.pathname.startsWith('/workspace/'), route => route.fulfill({
    status: 200, contentType: 'text/html', headers: { 'content-security-policy': policy, 'cache-control': 'no-cache' }, body: built
  }));
  await page.route('**/__workspace-harness.js', route => route.fulfill({ status: 200, contentType: 'text/javascript', body: `
    import { mountWorkspaceShell } from '/build/${SHELL}';
    const calls = window.__calls = { signOut: 0, reauthenticate: 0 };
    const api = async (method, where) => {
      const response = await fetch(where, { method, headers: { 'x-nv': '1' }, cache: 'no-store' });
      let body = null;
      try { body = await response.json(); } catch { body = null; }
      return { status: response.status, body };
    };
    const host = document.getElementById('nvWorkspace');
    document.body.dataset.view = 'workspace';
    host.hidden = false;
    window.__shell = mountWorkspaceShell(host, { api, signOut: () => { calls.signOut += 1; }, reauthenticate: () => { calls.reauthenticate += 1; } });
    window.__shell.update(${JSON.stringify(STATE)});
  ` }));
  const asked = { count: 0 };
  await page.route('**/api/workspaces/current/contract', route => {
    asked.count += 1;
    const { status, body } = answer(asked.count);
    return route.fulfill({ status, contentType: 'application/json', headers: { 'cache-control': 'no-store' }, body: JSON.stringify(body) });
  });
  await page.goto(address);
  return asked;
}

const heading = page => page.getByRole('heading', { level: 1 });
const nav = page => page.getByRole('navigation', { name: 'Workspace' });
const isPhone = info => info.project.name === 'mobile';

async function shoot(page, info, name) {
  if (!SHOTS) return;
  fs.mkdirSync(SHOTS, { recursive: true });
  await page.screenshot({ path: path.join(SHOTS, `workspace-${name}-${info.project.name}.png`), fullPage: true });
}

test('the overview says what the workspace is and can do, with no critical or serious accessibility violation', async ({ page }, info) => {
  await openShell(page, '/workspace');
  await expect(heading(page)).toHaveText('Overview');
  await expect(heading(page)).toBeFocused();
  await expect(page).toHaveTitle(`Overview — ${PRODUCT_NAME}`);
  await expect(page.getByRole('main')).toHaveCount(1);
  const workspace = page.getByRole('region', { name: 'Personal workspace' });
  await expect(workspace).toContainText(WORKSPACE_ID);
  await expect(workspace).toContainText('You alone');
  await expect(workspace).toContainText('Owner');
  const can = page.getByRole('region', { name: 'What this workspace can do' });
  await expect(can).toContainText(`2 of ${WORKSPACE_CAPABILITIES.length} capabilities are available in this workspace.`);
  /* What is not open is said once for each family that has it, and every page is still a link to what it would be for. */
  const closedFamilies = new Set(RELEASE.capabilities.filter(one => one.state !== 'available').map(one => one.family));
  await expect(can.getByText('Not available:', { exact: true })).toHaveCount(closedFamilies.size);
  await expect(can.getByRole('link')).toHaveCount(WORKSPACE_CAPABILITIES.length);
  await expect(page.getByRole('region', { name: 'Session' })).toContainText('fixture.person@example.test');
  await expect(page.locator('body')).not.toContainText(/coming soon|next release|trust score|0 findings|no findings/i);
  await expect(page.locator('.acct-shell')).toBeHidden();

  if (isPhone(info)) await page.getByRole('button', { name: 'Menu' }).click();
  await expect(nav(page).getByRole('link')).toHaveCount(WORKSPACE_CAPABILITIES.length);
  await expect(nav(page).getByRole('link', { name: 'Overview' })).toHaveAttribute('aria-current', 'page');
  /* A page that is not open is dimmed, with no badge beside it: its state is in its name for a screen reader, and one note says it. */
  await expect(nav(page).getByRole('link', { name: 'Findings, Not available' })).toHaveClass(/ws-nav-link-off/);
  await expect(nav(page).getByRole('link', { name: 'Overview' })).not.toHaveClass(/ws-nav-link-off/);
  await expect(nav(page).getByText('Dimmed pages are not open in this workspace. Each one says why.')).toBeVisible();
  if (isPhone(info)) await page.keyboard.press('Escape');

  const results = await new AxeBuilder({ page }).analyze();
  const blocking = results.violations.filter(violation => ['critical', 'serious'].includes(violation.impact || ''));
  expect(blocking.map(violation => `${violation.id}: ${violation.nodes.map(node => node.target.join(' ')).join(', ')}`)).toEqual([]);
  await shoot(page, info, 'overview');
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
  await shoot(page, info, 'findings');

  if (isPhone(info)) await page.getByRole('button', { name: 'Menu' }).click();
  await nav(page).getByRole('link', { name: /^Agent Center/ }).click();
  await expect(page).toHaveURL(/\/workspace\/agents$/);
  await expect(heading(page)).toHaveText('Agent Center');
  await expect(heading(page)).toBeFocused();
  await expect(page).toHaveTitle(`Agent Center — ${PRODUCT_NAME}`);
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

test('the keyboard reaches every page and Sign out, with focus seen; on a phone the menu opens and closes', async ({ page }, info) => {
  await openShell(page, '/workspace/account');
  await expect(heading(page)).toHaveText('Account');
  await expect(heading(page)).toBeFocused();
  if (isPhone(info)) {
    const menu = page.getByRole('button', { name: 'Menu' });
    await expect(nav(page)).toBeHidden();
    await menu.focus();
    await page.keyboard.press('Enter');
    await expect(menu).toHaveAttribute('aria-expanded', 'true');
    await expect(nav(page).getByRole('link').first()).toBeFocused();
    await page.keyboard.press('Escape');
    await expect(menu).toHaveAttribute('aria-expanded', 'false');
    await expect(menu).toBeFocused();
    await expect(nav(page)).toBeHidden();
    await shoot(page, info, 'account');
    await menu.click();
    await shoot(page, info, 'menu');
    await page.keyboard.press('Escape');
  }
  /* Once around the page from its heading, where focus starts: every stop seen. */
  const reached = [];
  for (let n = 0; n < 60; n += 1) {
    await page.keyboard.press('Tab');
    const focus = await page.evaluate(() => {
      const active = document.activeElement;
      if (!active || active === document.body) return null;
      const style = getComputedStyle(active);
      return { text: (active.textContent || '').trim(), outline: style.outlineStyle, shadow: style.boxShadow };
    });
    if (!focus) continue;
    if (focus.text === 'Skip to content' && reached.includes(focus.text)) break;
    expect(focus.outline !== 'none' || focus.shadow !== 'none', `focus on ${focus.text} is seen`).toBe(true);
    reached.push(focus.text);
  }
  expect(reached).toEqual(expect.arrayContaining(['Skip to content', 'Sign out']));
  if (!isPhone(info)) {
    for (const label of ['Overview', 'Assets', 'Code Security', 'Agent Center', 'Audit', 'Settings']) {
      expect(reached.some(text => text.startsWith(label)), `the keyboard reaches ${label}`).toBe(true);
    }
  }
  /* The skip link takes focus to the page's heading. */
  await page.getByRole('link', { name: 'Skip to content' }).focus();
  await page.keyboard.press('Enter');
  await expect(heading(page)).toBeFocused();
  await page.getByRole('main').getByRole('button', { name: 'Sign out' }).focus();
  await page.keyboard.press('Enter');
  expect(await page.evaluate(() => window.__calls.signOut)).toBe(1);
});

test('the server\'s word decides what the shell shows', async ({ page }) => {
  /* A refused session goes back to the flow once; a second refusal in a row is reported, not asked again. */
  await openShell(page, '/workspace', () => ({ status: 401, body: { code: 'ACCOUNT_SIGNED_OUT' } }));
  await expect.poll(() => page.evaluate(() => window.__calls.reauthenticate)).toBe(1);
  await expect(page.getByRole('status')).toHaveText('Reading what this workspace can do…');
  await expect(page.getByText('Not available')).toHaveCount(0);
  await page.evaluate(state => window.__shell.update({ ...state, body: { ...state.body, session: { ...state.body.session, verifiedUntil: '2026-12-14T10:20:00.000Z' } } }), STATE);
  await expect(page.getByRole('alert')).toContainText('could not be read, so nothing is shown as available');
  expect(await page.evaluate(() => window.__calls.reauthenticate)).toBe(1);
  await page.unrouteAll({ behavior: 'ignoreErrors' });

  /* Another version: this page is out of date. */
  await openShell(page, '/workspace', () => ({ status: 200, body: { ...RELEASE, version: 2 } }));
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
  /* Asked once: the same answer after the session is confirmed again is reported, not asked again. */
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
  await page.setViewportSize({ width: 320, height: 900 });
  await page.emulateMedia({ reducedMotion: 'reduce' });
  for (const address of ['/workspace', '/workspace/management/ai-providers', '/workspace/account']) {
    await openShell(page, address);
    await expect(heading(page)).toBeFocused();
    const widths = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, view: window.innerWidth }));
    expect(widths.scroll, `nothing beside ${address} to scroll to`).toBeLessThanOrEqual(widths.view);
    await page.unrouteAll({ behavior: 'ignoreErrors' });
  }
  await page.getByRole('button', { name: 'Menu' }).click();
  await expect(nav(page)).toBeVisible();
  const open = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, view: window.innerWidth }));
  expect(open.scroll, 'nor with the menu open').toBeLessThanOrEqual(open.view);
  await page.keyboard.press('Escape');
  const transition = await page.getByRole('main').getByRole('button', { name: 'Sign out' }).evaluate(button => getComputedStyle(button).transitionDuration);
  expect(transition.split(',').every(part => parseFloat(part) === 0), `no animated control (${transition})`).toBe(true);
  await shoot(page, info, '320');
});
