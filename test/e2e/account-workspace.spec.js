// @ts-check
'use strict';

/*
 * The account page's signed-in workspace (NX-2 S1) in a real browser, on
 * desktop and on a phone. The page loads Clerk's scripts by their pinned
 * digests, so a stand-in Clerk cannot be served to it: the built page's own
 * markup and stylesheet are served without its script, and the real view
 * module (apps/web/src/account/account-view.ts, its type-only imports
 * stripped by Node) draws the signed-in state into it. What is checked is
 * what a person meets there:
 *
 *   - no critical or serious axe violation;
 *   - the keyboard reaches every section link and Sign out, with focus seen,
 *     and Sign out signs out;
 *   - the body is a polite live region and the heading takes focus;
 *   - the page reflows at 320 CSS pixels with nothing beside it to scroll;
 *   - with reduced motion, the controls do not animate.
 *
 * With NV_S1_SCREENSHOTS set, the workspace is captured there, for each
 * project, with synthetic data only.
 */
const fs = require('node:fs');
const path = require('node:path');
const { stripTypeScriptTypes } = require('node:module');
const { test, expect } = require('@playwright/test');
const { default: AxeBuilder } = require('@axe-core/playwright');

test.use({ serviceWorkers: 'block' });

const ROOT = path.join(__dirname, '..', '..');
const STATE = {
  kind: 'signed-in', email: 'fixture.person@example.test',
  body: {
    account: { provider: 'clerk', subject: 'user_fixture' },
    workspace: { id: '6f1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f90', kind: 'personal', role: 'owner', createdAt: '2026-12-14T10:00:00.000Z' },
    session: { expiresAt: '2026-12-14T22:00:00.000Z', verifiedUntil: '2026-12-14T10:10:00.000Z', providerSession: 'sess_fixture' }
  }
};

/* The built account page, served without its script, and the view module it would run. */
async function openWorkspace(page) {
  const built = fs.readFileSync(path.join(ROOT, 'dist', 'web', 'account.html'), 'utf8')
    .replace(/<script type="module"[^>]*><\/script>/g, '')
    .replace('__NV_CLERK_PUBLISHABLE_KEY__', 'pk_test_fixture');
  const view = stripTypeScriptTypes(fs.readFileSync(path.join(ROOT, 'apps', 'web', 'src', 'account', 'account-view.ts'), 'utf8'));
  await page.route('**/account-preview', route => route.fulfill({ status: 200, contentType: 'text/html', body: built }));
  await page.route('**/__s1/account-view.js', route => route.fulfill({ status: 200, contentType: 'text/javascript', body: view }));
  await page.goto('/account-preview');
  await page.evaluate(async state => {
    const { createAccountView } = await import('/__s1/account-view.js');
    const view = createAccountView(document, { signOut: () => { window.__signedOut = (window.__signedOut || 0) + 1; }, retry: () => {} });
    view.render(state);
  }, STATE);
  await expect(page.getByRole('heading', { level: 1, name: 'Your workspace' })).toBeFocused();
}

test('the signed-in workspace says what it holds, and has no critical or serious accessibility violation', async ({ page }, info) => {
  await openWorkspace(page);
  const nav = page.getByRole('navigation', { name: 'Workspace' });
  await expect(nav.getByRole('link')).toHaveText(['Workspace', 'Assets', 'Integrations', 'Security', 'Account']);
  for (const name of ['Personal workspace', 'Assets', 'Integrations', 'Security checks', 'Account and session']) {
    await expect(page.getByRole('region', { name })).toBeVisible();
  }
  await expect(page.getByRole('region', { name: 'Integrations' })).toContainText('No integrations are connected. This workspace has no repository access.');
  await expect(page.getByRole('region', { name: 'Assets' })).toContainText('No assets yet.');
  await expect(page.getByRole('region', { name: 'Security checks' })).toContainText('No security checks run in this workspace.');
  await expect(page.locator('body')).not.toContainText(/next release|coming soon/i);
  await expect(page.locator('#acctBody')).toHaveAttribute('aria-live', 'polite');

  const results = await new AxeBuilder({ page }).analyze();
  const blocking = results.violations.filter(violation => ['critical', 'serious'].includes(violation.impact || ''));
  expect(blocking.map(violation => `${violation.id}: ${violation.nodes.map(node => node.target.join(' ')).join(', ')}`)).toEqual([]);

  if (process.env.NV_S1_SCREENSHOTS) {
    fs.mkdirSync(process.env.NV_S1_SCREENSHOTS, { recursive: true });
    await page.screenshot({ path: path.join(process.env.NV_S1_SCREENSHOTS, `account-workspace-${info.project.name}.png`), fullPage: true });
  }
});

test('the keyboard reaches every section and Sign out, with focus seen, and Sign out signs out', async ({ page }) => {
  await openWorkspace(page);
  const reached = [];
  for (let n = 0; n < 12; n += 1) {
    await page.keyboard.press('Tab');
    const focus = await page.evaluate(() => {
      const active = document.activeElement;
      const style = active ? getComputedStyle(active) : null;
      return active ? { text: (active.textContent || '').trim(), outline: style.outlineStyle, shadow: style.boxShadow } : null;
    });
    if (!focus) continue;
    reached.push(focus.text);
    if (['Workspace', 'Assets', 'Integrations', 'Security', 'Account', 'Sign out'].includes(focus.text)) {
      expect(focus.outline !== 'none' || focus.shadow !== 'none', `focus on ${focus.text} is seen`).toBe(true);
    }
    if (focus.text === 'Sign out') break;
  }
  expect(reached).toEqual(expect.arrayContaining(['Workspace', 'Assets', 'Integrations', 'Security', 'Account', 'Sign out']));
  await page.keyboard.press('Enter');
  expect(await page.evaluate(() => window.__signedOut)).toBe(1);
});

test('the workspace reflows at 320 CSS pixels and keeps still with reduced motion', async ({ page }, info) => {
  await page.setViewportSize({ width: 320, height: 900 });
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await openWorkspace(page);
  const widths = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, view: window.innerWidth }));
  expect(widths.scroll, 'nothing beside the page to scroll to').toBeLessThanOrEqual(widths.view);
  const transition = await page.getByRole('button', { name: 'Sign out' }).evaluate(button => getComputedStyle(button).transitionDuration);
  expect(transition.split(',').every(part => parseFloat(part) === 0), `no animated control (${transition})`).toBe(true);
  if (process.env.NV_S1_SCREENSHOTS) {
    await page.screenshot({ path: path.join(process.env.NV_S1_SCREENSHOTS, `account-workspace-320-${info.project.name}.png`), fullPage: true });
  }
});
