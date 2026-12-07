'use strict';
const { test, expect } = require('@playwright/test');
const { mockPublicAlphaApi } = require('./public-alpha-fixtures');
const ui = require('./semantic');

test.use({ serviceWorkers: 'block' });

async function openOverview(page, motion = true) {
  await page.addInitScript(value => {
    if (!localStorage.getItem('nv_theme')) localStorage.setItem('nv_theme', 'light');
    if (!localStorage.getItem('nv_settings')) localStorage.setItem('nv_settings', JSON.stringify({ motion: value }));
  }, motion);
  await mockPublicAlphaApi(page);
  await page.goto('/');
  await expect(ui.screen(page, 'overview')).toBeVisible();
}

/*
 * The ribbon stops for the rest of a showing of the page where drawing it
 * makes frames late, and a machine that runs these tests can be such a
 * screen. Shown again, it is given another go: said here before a check that
 * the waves run, so that the check does not depend on how fast the machine is.
 */
const shownAgain = page => page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));

/* The ink of the ribbon: the colour of its strongest pixel, which is the ribbon's own where its lines cross. */
const inkOf = canvas => canvas.evaluate(el => {
  const data = el.getContext('2d').getImageData(0, 0, el.width, el.height).data;
  let best = [0, 0, 0, 0];
  for (let at = 3; at < data.length; at += 4) if (data[at] > best[3]) best = [data[at - 3], data[at - 2], data[at - 1], data[at]];
  return best;
});

test('the waves follow the real motion setting in either appearance and keep the page usable', async ({ page }, info) => {
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  await openOverview(page);
  const canvas = page.locator('#lightWaves');
  await expect(canvas).toBeVisible();
  await expect(canvas).toHaveAttribute('aria-hidden', 'true');
  await expect(canvas).toHaveCSS('pointer-events', 'none');
  await expect(canvas).toHaveAttribute('data-orientation', info.project.name === 'mobile' ? 'vertical' : 'horizontal');
  await shownAgain(page);
  await expect(canvas).toHaveAttribute('data-wave-state', 'running');
  const moving = await canvas.evaluate(el => el.toDataURL());
  await expect.poll(() => canvas.evaluate(el => el.toDataURL())).not.toBe(moving);
  await (await ui.action(page, 'Settings')).click();
  const settings = ui.dialog(page, 'Settings');
  const motion = ui.toggle(settings, 'Interface animations');
  await motion.uncheck();
  await expect(canvas).toHaveAttribute('data-wave-state', 'still');
  const frozen = await canvas.evaluate(el => el.toDataURL());
  // Deliberately sample across several possible animation frames: a paused
  // label is not proof that the pixels, or the work producing them, stopped.
  await page.waitForTimeout(200);
  expect(await canvas.evaluate(el => el.toDataURL())).toBe(frozen);
  await motion.check();
  await expect(canvas).toHaveAttribute('data-wave-state', 'running');
  await expect.poll(() => canvas.evaluate(el => el.toDataURL())).not.toBe(frozen);
  await motion.uncheck();
  await ui.button(settings, 'Done').click();
  await expect(settings).toBeHidden();
  await page.screenshot({ path: info.outputPath('light-waves-overview.png'), fullPage: false });
  await page.reload();
  await expect(canvas).toHaveAttribute('data-wave-state', 'still');
  /* On the light ground the ribbon is inked. */
  const inked = await inkOf(canvas);
  expect(inked[3], 'the ribbon is drawn').toBeGreaterThan(0);
  expect(Math.max(inked[0], inked[1], inked[2]), `the light ground's ribbon is ${inked}`).toBeLessThan(60);
  /* The dark ground has the same waves, held as the reader left them and drawn in light. */
  await (await ui.action(page, 'Settings')).click();
  await (await ui.settingsSection(page, 'Appearance')).getByRole('radio', { name: 'Dark', exact: true }).click();
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
  await expect(canvas).toBeVisible();
  await expect(canvas).toHaveAttribute('data-wave-state', 'still');
  await expect.poll(async () => Math.min(...(await inkOf(canvas)).slice(0, 3)), 'the dark ground\'s ribbon is light').toBeGreaterThan(200);
  await ui.toggle(ui.dialog(page, 'Settings'), 'Interface animations').check();
  await expect(canvas).toHaveAttribute('data-wave-state', 'running');
  const lit = await canvas.evaluate(el => el.toDataURL());
  await expect.poll(() => canvas.evaluate(el => el.toDataURL())).not.toBe(lit);
  expect(errors).toEqual([]);
});

test('reduced motion overrides an enabled setting and resizing preserves a still', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await openOverview(page);
  const canvas = page.locator('#lightWaves');
  await expect(canvas).toHaveAttribute('data-wave-state', 'still');
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(canvas).toHaveAttribute('data-orientation', 'vertical');
  await page.setViewportSize({ width: 1440, height: 900 });
  await expect(canvas).toHaveAttribute('data-orientation', 'horizontal');
  await expect(canvas).toHaveAttribute('data-wave-state', 'still');
  // The waves are the whole ground: the canvas is the viewport's own size. Wait for
  // ResizeObserver to repaint that new size before sampling a stopped frame.
  await expect(canvas).toHaveCSS('width', '1440px');
  const density = await page.evaluate(() => Math.min(window.devicePixelRatio, 1.5));
  await expect(canvas).toHaveAttribute('width', String(Math.round(1440 * density)));
  await expect(canvas).toHaveAttribute('height', String(Math.round(900 * density)));
  const frozen = await canvas.evaluate(el => el.toDataURL());
  await page.waitForTimeout(200);
  expect(await canvas.evaluate(el => el.toDataURL())).toBe(frozen);
  await page.emulateMedia({ reducedMotion: 'no-preference' });
  await expect(canvas).toHaveAttribute('data-wave-state', 'running');
});
