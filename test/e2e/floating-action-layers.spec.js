'use strict';

/*
 * The floating action and the layers drawn inside the page. The dock is the
 * body's, and the active page is a stacking context of its own, so a layer
 * inside the page -- the file drawer and its backdrop, Neural's card as a
 * sheet, the audit's export menu -- stacked beneath the button whatever its
 * z-index: the button was drawn bright over the drawer's dimmed backdrop and
 * its edge, and a press there reached the button, not the layer. While such a
 * layer is open the button steps aside, fading as it slides away, and comes
 * back when the layer closes.
 */

const { test, expect } = require('@playwright/test');
const { mockPublicAlphaApi } = require('./public-alpha-fixtures');

test.use({ serviceWorkers: 'block' });
test.skip(({ viewport }) => !viewport || viewport.width > 900, 'the dock is a phone surface');

const fab = page => page.locator('#paletteFab');
/* What a press at the middle of the button's place reaches. */
const reached = page => page.evaluate(() => {
  const box = document.querySelector('#paletteFab').getBoundingClientRect();
  const top = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
  return top ? (top.closest('#paletteFab') ? 'button' : top.closest('[id]') ? top.closest('[id]').id : top.tagName) : null;
});

test('the file drawer open, the button steps aside and a press there reaches the backdrop', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/#/sandbox/demo@main/files');
  await page.locator('#page-work.active').waitFor();
  await expect(fab(page)).toBeVisible();
  await expect.poll(() => reached(page)).toBe('button');
  await page.locator('#bottomNav button[data-nav="files"]').click();
  await expect(page.locator('#side')).toHaveClass(/open/);
  await expect(fab(page)).toBeHidden();
  expect(await reached(page)).toBe('sideScrim');
  await page.keyboard.press('Escape');
  await expect(page.locator('#side')).not.toHaveClass(/open/);
  await expect(fab(page)).toBeVisible();
  await expect.poll(() => reached(page)).toBe('button');
});

test('Neural\'s card as a sheet sends the button aside, and it comes back when the card closes', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.addInitScript(() => { window.__NV_HARNESS__ = true; });
  await page.goto('/#/sandbox/demo@main/neural');
  await page.locator('#neuralCanvas').waitFor({ state: 'visible' });
  await expect.poll(() => page.evaluate(() => (window.__NV_PROBE__.read('neural') || { nodes: [] }).nodes.filter(n => n.visible).length)).toBeGreaterThan(2);
  await page.locator('#neuralStage').scrollIntoViewIfNeeded();
  await page.waitForTimeout(900);
  await expect(fab(page)).toBeVisible();
  const target = await page.evaluate(() => {
    const s = window.__NV_PROBE__.read('neural');
    const rect = document.getElementById('neuralCanvas').getBoundingClientRect();
    for (const node of s.nodes) {
      if (!node.visible || node.folded || node.type === 'repo') continue;
      const x = rect.left + s.width / 2 + s.panX + node.x * s.zoom, y = rect.top + s.height / 2 + s.panY + node.y * s.zoom;
      if (document.elementFromPoint(x, y) === document.getElementById('neuralCanvas')) return { x, y };
    }
    return null;
  });
  expect(target).not.toBeNull();
  await page.mouse.click(target.x, target.y);
  await expect(page.locator('#neuralCard')).toHaveClass(/is-sheet/);
  await expect(fab(page)).toBeHidden();
  await page.keyboard.press('Escape');
  await expect(page.locator('#neuralCard')).toBeHidden();
  await expect(fab(page)).toBeVisible();
});

test('the audit\'s export menu open, the button steps aside', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/#/sandbox/demo@main/audit');
  const pane = page.locator('#tab-audit');
  await expect(pane).toBeVisible();
  await pane.getByRole('button', { name: 'Audit this branch' }).click();
  const exportButton = pane.locator('.audit-summary').getByRole('button', { name: 'Export', exact: true });
  await exportButton.waitFor();
  await expect(fab(page)).toBeVisible();
  await exportButton.click();
  await expect(page.locator('.audit-export-menu:not([hidden])')).toBeVisible();
  await expect(fab(page)).toBeHidden();
  await page.keyboard.press('Escape');
  await expect(page.locator('.audit-export-menu:not([hidden])')).toHaveCount(0);
  await expect(fab(page)).toBeVisible();
});

test('the button fades as it slides aside rather than vanishing at once', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/#/sandbox/demo@main/files');
  await expect(fab(page)).toBeVisible();
  const eased = await fab(page).evaluate(button => getComputedStyle(button).transitionProperty.split(',').map(name => name.trim()));
  expect(eased).toEqual(expect.arrayContaining(['transform', 'opacity']));
});
