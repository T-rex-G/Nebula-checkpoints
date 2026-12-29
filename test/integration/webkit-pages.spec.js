// @ts-check
/* global document -- what is given to page.evaluate runs in the page */
'use strict';

/*
 * The workspace in WebKit (playwright.webkit.config.js): every page opens there, stays within its sides with ordinary
 * letters and with letters twice as large, says nothing wrong and has no grave violation; the first page leads to the
 * list that a figure counts and back; and an investigation is read on the map, in the list and by its details.
 */
const { test, expect } = require('@playwright/test');
const { WORKSPACE_PAGES } = require('../../apps/web/src/account/workspace-routes.ts');
const { heading, noGraveViolation, noSidewaysScroll, openCounted } = require('../e2e/workspace-page.js');
const made = require('../e2e/neural-fixtures.js');
const { INVESTIGATION, openNeural } = require('../e2e/neural-page.js');

test.use({ serviceWorkers: 'block' });

const isPhone = info => info.project.name === 'iphone';
/* What the page itself did wrong, or its policy refused. An answer of 404 that a page expects is none. */
function mistakes(page) {
  const all = [];
  page.on('pageerror', error => all.push(`${new URL(page.url()).pathname}: ${error.message}`));
  page.on('console', message => { if (message.type() === 'error' && !/Failed to load resource/.test(message.text())) all.push(`${new URL(page.url()).pathname}: ${message.text()}`); });
  return all;
}

/* Nothing, or how wide the page is and what stands past its side: this engine is in CI alone, so a failure has to say what it saw. */
const past = page => page.evaluate(asked => {
  const wide = document.documentElement.scrollWidth;
  if (wide <= asked) return [];
  const parts = [...document.querySelectorAll('.ws *')].map(one => ({ one, box: one.getBoundingClientRect() })).filter(({ one, box }) => box.right > asked + 1 && !one.closest('.ws-sr'));
  return [`${wide} wide, asked ${asked}`, ...parts.slice(0, 12).map(({ one, box }) => `${one.tagName}.${one.getAttribute('class')} ${Math.round(box.left)} to ${Math.round(box.right)}: ${one.textContent.slice(0, 40)}`)];
}, page.viewportSize().width);

for (const { path: address } of WORKSPACE_PAGES) {
  test(`${address} opens, stays within its sides and says nothing wrong`, async ({ page }) => {
    const wrong = mistakes(page);
    await openCounted(page, address);
    await expect(heading(page)).toBeVisible();
    await page.waitForLoadState('networkidle');
    await expect(page.getByRole('main').getByRole('alert')).toHaveCount(0);
    expect(await past(page)).toEqual([]);
    await noGraveViolation(page);
    await page.evaluate(() => { document.documentElement.style.fontSize = '200%'; });
    expect(await past(page), 'with letters twice as large').toEqual([]);
    expect(wrong).toEqual([]);
  });
}

test('a figure leads to the list that it counts, and Back to the page as it was left', async ({ page }) => {
  const wrong = mistakes(page);
  await openCounted(page, '/workspace');
  await page.getByRole('link', { name: 'Critical & serious open: 32. See these findings' }).click();
  await expect(heading(page)).toHaveText('Findings');
  await expect(page.locator('[data-finding]').first()).toBeVisible();
  await page.goBack();
  await expect(heading(page)).toHaveText('Overview');
  await expect(page.getByRole('region', { name: 'Finding lifecycle' }).getByRole('slider')).toBeVisible();
  expect(wrong).toEqual([]);
});

test('an investigation is read on the map, in the list and by its details', async ({ page }, info) => {
  const wrong = mistakes(page), story = made.sized(100);
  await openNeural(page, `/workspace/neural?investigate=${encodeURIComponent(`advisory:${made.ADVISORY}`)}`, where => (where.pathname === INVESTIGATION ? story : undefined));
  const bench = page.locator('.ws-bench'), press = async one => { await (isPhone(info) ? one.tap() : one.click()); };
  const world = () => page.locator('.ws-map-world').evaluate(one => one.style.transform);
  await expect(page.locator('.ws-map-card').first()).toBeVisible();
  const before = await world();
  await press(bench.getByRole('button', { name: 'Zoom in', exact: true }));
  await expect.poll(world).not.toBe(before);
  await press(bench.getByRole('button', { name: 'List', exact: true }));
  await expect(page.locator('.ws-neural-list')).toBeVisible();
  await press(page.locator('.ws-neural-list [data-record]').first());
  await expect(page).toHaveURL(/node=/);
  const details = page.getByRole('complementary', { name: 'Details' });
  await expect(details).toContainText('How it is known');
  await noSidewaysScroll(page);
  await noGraveViolation(page);
  await press(details.getByRole('button', { name: 'Close the details' }));
  await expect(details).toHaveCount(0);
  await press(bench.getByRole('button', { name: 'Timeline', exact: true }));
  await expect(bench.getByRole('button', { name: 'Timeline', exact: true })).toHaveAttribute('aria-pressed', 'true');
  expect(wrong).toEqual([]);
});
