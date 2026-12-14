// @ts-check
'use strict';

/*
 * The account page's signed-in workspace (NX-2 S1) in a real browser, on
 * desktop and on a phone. The page loads Clerk's scripts by their pinned
 * digests, so a stand-in Clerk cannot be served to it. Instead the view module
 * (apps/web/src/account/account-view.ts) is imported here and draws the
 * signed-in state into a recording stand-in; the elements it made are then
 * built, as made, into the built page's own markup and stylesheet, served
 * without its script. Sign out's wiring is held by test/account-view.test.js;
 * here a press on it is counted. What is checked is what a person meets there:
 *
 *   - no critical or serious axe violation;
 *   - the keyboard reaches every section link and Sign out, with focus seen;
 *   - the body is a polite live region and the heading takes focus;
 *   - the page reflows at 320 CSS pixels with nothing beside it to scroll;
 *   - with reduced motion, the controls do not animate.
 *
 * With NV_S1_SCREENSHOTS set, the workspace is captured there, for each
 * project, with synthetic data only.
 */
const fs = require('node:fs');
const path = require('node:path');
const { test, expect } = require('@playwright/test');
const { default: AxeBuilder } = require('@axe-core/playwright');
const { createAccountView } = require('../../apps/web/src/account/account-view.ts');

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

/* The elements the view makes for a state, recorded as a tree: tag, id, class, text, attributes and children. */
function drawn(state) {
  const make = tag => ({
    tag, id: '', className: '', textContent: '', hidden: false, href: '', type: '', children: [], attributes: {},
    append(...nodes) { this.children.push(...nodes); }, replaceChildren(...nodes) { this.children = nodes; },
    setAttribute(name, value) { this.attributes[name] = String(value); }, addEventListener() {}, focus() {}
  });
  const nodes = Object.fromEntries(['acctTitle', 'acctLead', 'acctStatus', 'acctSignIn', 'acctBody'].map(id => [id, Object.assign(make('div'), { id })]));
  createAccountView({ createElement: make, getElementById: id => nodes[id] ?? null }, { signOut() {}, retry() {} }).render(state);
  const tree = node => ({
    tag: node.tag, id: node.id, className: node.className, text: node.children.length ? '' : node.textContent,
    attributes: { ...node.attributes, ...(node.href ? { href: node.href } : {}), ...(node.type ? { type: node.type } : {}) }, children: node.children.map(tree)
  });
  return { title: nodes.acctTitle.textContent, lead: nodes.acctLead.textContent, body: nodes.acctBody.children.map(tree) };
}

/* The built account page, served without its script, with the view's elements for the signed-in state built into it. */
async function openWorkspace(page) {
  const built = fs.readFileSync(path.join(ROOT, 'dist', 'web', 'account.html'), 'utf8')
    .replace(/<script type="module"[^>]*><\/script>/g, '')
    .replace('__NV_CLERK_PUBLISHABLE_KEY__', 'pk_test_fixture');
  await page.route('**/account-preview', route => route.fulfill({ status: 200, contentType: 'text/html', body: built }));
  await page.goto('/account-preview');
  await page.evaluate(view => {
    const build = spec => {
      const element = document.createElement(spec.tag);
      if (spec.id) element.id = spec.id;
      if (spec.className) element.className = spec.className;
      if (spec.text) element.textContent = spec.text;
      for (const [name, value] of Object.entries(spec.attributes)) element.setAttribute(name, value);
      element.append(...spec.children.map(build));
      return element;
    };
    document.getElementById('acctTitle').textContent = view.title;
    document.getElementById('acctLead').textContent = view.lead;
    document.getElementById('acctBody').replaceChildren(...view.body.map(build));
    for (const button of document.querySelectorAll('#acctBody button')) button.addEventListener('click', () => { window.__signedOut = (window.__signedOut || 0) + 1; });
    document.getElementById('acctTitle').focus({ preventScroll: true });
  }, drawn(STATE));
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

test('the keyboard reaches every section and Sign out, with focus seen, and a press on Sign out is taken', async ({ page }) => {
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
