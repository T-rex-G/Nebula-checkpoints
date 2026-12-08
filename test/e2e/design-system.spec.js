'use strict';

/*
 * One design, two themes.
 *
 * The product once had two design presets, and a reader chose between them.
 * It has one design now, in a dark theme and a light one, and what a reader
 * chooses is the appearance: the device's, light or dark
 * (test/e2e/page-settings.spec.js holds that choice). What is held here is
 * what the one design draws in both themes: no preset is left on the
 * document, in what is kept or to be chosen; a change of theme is revealed
 * from the control that asked for it, and simply made with motion off; the
 * Trust core is one instrument, moving, on a black plate whatever the theme;
 * the landing bar; and a field focused on its own edge.
 */

const { test, expect } = require('@playwright/test');
const { mockPublicAlphaApi } = require('./public-alpha-fixtures');
const ui = require('./semantic');

test.use({ serviceWorkers: 'block' });

const theme = page => page.evaluate(() => document.documentElement.dataset.theme);

async function openOverview(page) {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/#/');
  await expect(ui.screen(page, 'overview')).toBeVisible();
}

/* Settings, at Appearance: the group a theme is chosen in. */
async function openAppearance(page) {
  await (await ui.action(page, 'Settings')).click();
  const group = (await ui.settingsSection(page, 'Appearance')).getByRole('radiogroup', { name: 'Theme' });
  await expect(group).toBeVisible();
  return group;
}

test('there is one design: no preset on the document, in what is kept, or to be chosen', async ({ page }) => {
  /* An older page kept a preset among the settings. It is read past, and not kept again. */
  await page.addInitScript(() => {
    if (!sessionStorage.getItem('seeded')) {
      localStorage.setItem('nv_settings', JSON.stringify({ fontSize: 16, wrap: true, motion: true, design: 'nebula' }));
      sessionStorage.setItem('seeded', '1');
    }
  });
  await openOverview(page);
  const said = () => page.evaluate(() => ({
    attribute: document.documentElement.hasAttribute('data-design'),
    kept: Object.keys(JSON.parse(localStorage.getItem('nv_settings'))).sort(),
    size: document.documentElement.style.getPropertyValue('--ed-font')
  }));
  expect(await said()).toEqual({ attribute: false, kept: ['editorFont', 'editorTheme', 'fontSize', 'motion', 'wrap'], size: '1rem' });
  const group = await openAppearance(page);
  await expect(group.getByRole('radio')).toHaveText(['System', 'Light', 'Dark']);
  await expect(ui.dialog(page, 'Settings').getByRole('radiogroup')).toHaveCount(1);
  await expect(ui.dialog(page, 'Settings')).not.toContainText(/Nebula\b(?!Visory)|Obsidian|preset/i);
  await group.getByRole('radio', { name: 'Light', exact: true }).click();
  await expect.poll(() => theme(page)).toBe('light');
  expect((await said()).attribute).toBe(false);
  await page.reload();
  await expect(ui.screen(page, 'overview')).toBeVisible();
  expect(await said()).toEqual({ attribute: false, kept: ['editorFont', 'editorTheme', 'fontSize', 'motion', 'wrap'], size: '1rem' });
});

test('a change of theme is revealed from the control that asked for it', async ({ page }) => {
  await openOverview(page);
  const supported = await page.evaluate(() => typeof document.startViewTransition === 'function');
  test.skip(!supported, 'this browser has no view transitions; the change is simply made');
  const group = await openAppearance(page);
  await page.evaluate(() => {
    window.__reveal = null;
    const original = Element.prototype.animate;
    Element.prototype.animate = function (frames, options) {
      if (options && options.pseudoElement === '::view-transition-new(root)') {
        window.__reveal = { frames: JSON.stringify(frames), classed: document.documentElement.classList.contains('vt-reveal') };
      }
      return original.call(this, frames, options);
    };
  });
  const light = group.getByRole('radio', { name: 'Light', exact: true });
  /* The dialog has arrived and holds still, so where the control is now is where it is when pressed. */
  await expect.poll(async () => { const a = await light.boundingBox(); await page.waitForTimeout(60); const b = await light.boundingBox(); return a.x === b.x && a.y === b.y; }).toBe(true);
  const box = await light.boundingBox();
  await light.click();
  await expect.poll(() => page.evaluate(() => window.__reveal)).not.toBeNull();
  const reveal = await page.evaluate(() => window.__reveal);
  /* The circle opens from the middle of the control that was pressed. */
  const [, x, y] = /circle\(0px at ([\d.]+)px ([\d.]+)px\)/.exec(reveal.frames).map(Number);
  expect(Math.abs(x - (box.x + box.width / 2)), `the reveal opens at ${x}, ${y}`).toBeLessThan(1);
  expect(Math.abs(y - (box.y + box.height / 2)), `the reveal opens at ${x}, ${y}`).toBeLessThan(1);
  expect(reveal.classed).toBe(true);
  await expect.poll(() => theme(page)).toBe('light');
  await expect.poll(() => page.evaluate(() => document.documentElement.classList.contains('vt-reveal'))).toBe(false);
  /* The system's theme is the device's, which is dark here: choosing it turns the theme, and is revealed as well. */
  await page.evaluate(() => { window.__reveal = null; });
  await group.getByRole('radio', { name: 'System', exact: true }).click();
  await expect.poll(() => page.evaluate(() => window.__reveal)).not.toBeNull();
  await expect.poll(() => theme(page)).toBe('dark');
  /* From the system's to Dark the theme does not turn, and there is nothing to reveal. */
  await page.evaluate(() => { window.__reveal = null; });
  await group.getByRole('radio', { name: 'Dark', exact: true }).click();
  await expect(group.getByRole('radio', { name: 'Dark', exact: true })).toBeChecked();
  expect(await page.evaluate(() => [window.__reveal, document.documentElement.dataset.appearance, document.documentElement.dataset.theme])).toEqual([null, 'dark', 'dark']);
});

test('with motion off the theme changes at once, with no reveal', async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem('nv_settings', JSON.stringify({ fontSize: 14, wrap: true, motion: false }));
  });
  await openOverview(page);
  const group = await openAppearance(page);
  await group.getByRole('radio', { name: 'Light', exact: true }).click();
  expect(await theme(page)).toBe('light');
  expect(await page.evaluate(() => document.documentElement.classList.contains('vt-reveal'))).toBe(false);
});

/* A colour the browser computed, as [r, g, b]; and how light it is, from 0 to 1. */
const channels = colour => colour.match(/[\d.]+/g).slice(0, 3).map(Number);
const lightness = colour => { const [r, g, b] = channels(colour); return (0.2126 * r + 0.7152 * g + 0.0722 * b) / 255; };

for (const chosen of ['dark', 'light']) {
  test(`in ${chosen}, the Trust core is the one instrument, moving, on a black plate`, async ({ page }) => {
    await page.addInitScript(value => localStorage.setItem('nv_theme', value), chosen);
    await page.emulateMedia({ reducedMotion: 'no-preference' });
    await openOverview(page);
    expect(await theme(page)).toBe(chosen);
    const core = () => page.evaluate(() => {
      const panel = document.querySelector('#page-overview .ov-core');
      const art = document.getElementById('ovCoreArt');
      const arc = art.querySelector('.oc-arc').getAttribute('d');
      const end = arc.trim().split(/[\s,A-Za-z]+/).filter(Boolean).slice(-2).map(Number);
      const node = art.querySelector('.oc-node');
      const running = el => (el ? getComputedStyle(el).animationName : 'missing');
      const glow = getComputedStyle(art.querySelector('.ov-core-glow'), '::before');
      return {
        webgl: art.querySelectorAll('canvas, nebula-mark-3d, nebula-galaxy').length,
        mark: getComputedStyle(art.querySelector('.oc-float')).display,
        gap: Math.hypot(Number(node.getAttribute('cx')) - end[0], Number(node.getAttribute('cy')) - end[1]),
        lens: panel.classList.contains('lens'),
        plate: getComputedStyle(panel).backgroundColor,
        stage: getComputedStyle(art).backgroundColor,
        words: getComputedStyle(panel.querySelector('#ovCoreLine')).color,
        label: getComputedStyle(panel.querySelector('#ovCoreTitle')).color,
        ink: getComputedStyle(node).fill,
        glow: { animation: glow.animationName, display: glow.display, paint: glow.backgroundImage },
        orbit: running(art.querySelector('.oc-orbit')), sweep: running(art.querySelector('.oc-sweep')), float: running(art.querySelector('.oc-float'))
      };
    });
    const drawn = await core();
    /* The instrument is drawn, not mounted: nothing of it needs WebGL. */
    expect(drawn.webgl).toBe(0);
    expect(drawn.mark).not.toBe('none');
    /* The node sits on the arc's leading end, not a step behind it. */
    expect(drawn.gap).toBeLessThan(1);
    /* It stands on the lens: a black plate and light ink, whatever the page around it wears. */
    expect(drawn.lens).toBe(true);
    expect(lightness(drawn.plate), `the panel is ${drawn.plate}`).toBeLessThan(0.07);
    expect(lightness(drawn.stage), `the plate is ${drawn.stage}`).toBeLessThan(0.01);
    expect(lightness(drawn.words), `its reading is ${drawn.words}`).toBeGreaterThan(0.85);
    /* Its quieter label is still read on black: lighter than mid-grey, which is where 4.5 to 1 against black begins. */
    expect(lightness(drawn.label), `its label is ${drawn.label}`).toBeGreaterThan(0.5);
    expect(lightness(drawn.ink), `its node is ${drawn.ink}`).toBeGreaterThan(0.9);
    /* A still pool of light under the mark -- never a turning wheel of colours -- and the instrument moving round it. */
    expect(drawn.glow.animation).toBe('none');
    expect(drawn.glow.display).not.toBe('none');
    expect(drawn.glow.paint).toMatch(/^radial-gradient/);
    for (const [, r, g, b] of drawn.glow.paint.matchAll(/rgba?\((\d+), (\d+), (\d+)/g)) expect([g, b], `the pool is rgb(${r}, ${g}, ${b})`).toEqual([r, r]);
    expect([drawn.orbit, drawn.sweep, drawn.float]).toEqual(['oc-turn', 'oc-sweep', 'oc-float']);

    await page.evaluate(() => { document.documentElement.dataset.motion = 'off'; });
    const still = await core();
    expect([still.orbit, still.sweep, still.float, still.glow.animation]).toEqual(['none', 'none', 'none', 'none']);
    expect([still.plate, still.stage, still.words, still.gap]).toEqual([drawn.plate, drawn.stage, drawn.words, drawn.gap]);
  });
}

test('the Trust core is drawn the same in both themes', async ({ page }) => {
  await openOverview(page);
  const drawn = () => page.evaluate(() => {
    const panel = document.querySelector('#page-overview .ov-core');
    const art = document.getElementById('ovCoreArt');
    const paint = el => { const s = getComputedStyle(el); return [s.fill, s.stroke, s.stopColor, s.color, s.backgroundColor].join('|'); };
    return [panel, art, ...art.querySelectorAll('svg *')].map(paint);
  });
  const dark = await drawn();
  expect(dark.length).toBeGreaterThan(20);
  const group = await openAppearance(page);
  await group.getByRole('radio', { name: 'Light', exact: true }).click();
  await expect.poll(() => theme(page)).toBe('light');
  await ui.button(ui.dialog(page, 'Settings'), 'Done').click();
  expect(await drawn()).toEqual(dark);
});

test('the landing bar has no ground at rest, and a full-width one once the page scrolls', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'required' });
  await page.goto('/');
  await expect(page.locator('.lp-nav')).toBeVisible();
  const scrim = () => page.evaluate(() => {
    const nav = document.querySelector('.lp-nav');
    const after = getComputedStyle(nav, '::after');
    return { stuck: nav.classList.contains('is-stuck'), opacity: Number(after.opacity), width: parseFloat(after.width), viewport: document.documentElement.clientWidth,
      ground: after.backgroundColor, page: getComputedStyle(document.body).backgroundColor };
  });
  const rest = await scrim();
  expect(rest.stuck).toBe(false);
  expect(rest.opacity).toBe(0);
  await page.mouse.wheel(0, 600);
  await expect.poll(async () => (await scrim()).stuck).toBe(true);
  await expect.poll(async () => (await scrim()).opacity).toBe(1);
  const stuck = await scrim();
  /* As wide as the window, not the content column: no lit strip down either side. */
  expect(stuck.width).toBeGreaterThanOrEqual(stuck.viewport - 1);
  /* And the page's own ground, solid: the copy passing under it does not show through, and the bar is not a strip of another colour. */
  expect(stuck.ground).toBe(stuck.page);
  expect(stuck.ground).toMatch(/^rgb\(/);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true);
  await page.evaluate(() => window.scrollTo(0, 0));
  await expect.poll(async () => (await scrim()).stuck).toBe(false);
});

test('a text field is focused on its own edge, not with a ring hung outside it', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'required' });
  await page.goto('/');
  const field = page.getByLabel('One-time invitation');
  await field.focus();
  await page.keyboard.type('x');
  /* The invitation shares one edge with its button, so that edge -- the row
     they sit in -- is the control's own, and is what lights. */
  const ring = await field.evaluate(node => {
    const style = getComputedStyle(node.closest('.lp-entry-row') || node);
    /* An outline whose style is none draws nothing, whatever width it
       reports: newer Chromium reports the initial 3px for it rather than 0. */
    const drawn = style.outlineStyle !== 'none';
    return { offset: drawn ? parseFloat(style.outlineOffset) : 0, width: drawn ? parseFloat(style.outlineWidth) : 0, shadow: style.boxShadow };
  });
  expect(ring.offset).toBe(0);
  expect(ring.width).toBeLessThanOrEqual(1.5);
  expect(ring.shadow).not.toBe('none');
});
