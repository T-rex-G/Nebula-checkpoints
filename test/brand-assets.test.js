'use strict';

/*
 * The brand assets are generated, so what has to hold is that they were
 * generated from the mark this product actually uses.
 *
 * They were not. The home-screen icon was still the previous brand -- a ring
 * with a teal dot, in two colours the interface no longer contains and a shape
 * that is not the N at all -- and nothing in the suite noticed, because
 * nothing looked. An icon is the one piece of a product a person sees before
 * they open it; it is worth a check.
 */

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '..');
const assets = path.join(root, 'apps', 'web', 'public', 'assets');
const icon = fs.readFileSync(path.join(assets, 'icon.svg'), 'utf8');
const html = fs.readFileSync(path.join(root, 'apps', 'web', 'account.html'), 'utf8');

/*
 * The four planes of the mark, as they appear in the sprite the rail and the
 * sign-in page draw from. The icon has to be the same geometry, not a
 * resemblance of it.
 */
const PLANES = [
  'M79 25 L40 217 L106 116 Z',
  'M79 25 L106 116 L171 112 Z',
  'M244 23 L178 124 L205 215 Z',
  'M178 124 L113 128 L205 215 Z'
];
for (const plane of PLANES) {
  assert.ok(icon.includes(plane), `the app icon is missing a plane of the mark: ${plane}`);
  assert.ok(html.includes(plane), `the interface sprite is missing a plane of the mark: ${plane}`);
}

/* The previous brands, in every form they were written in: the teal ring, and the violet mark after it. */
const RETIRED = ['#38e0c8', '#7c6cff', '56,224,200', '124,108,255', '#4c2fd6', '#1a1440', '#b9a8ff', '#6d54ff', '#3a1d8c', '#0b0720', '#c4b1fb', '#7c3aed', '#8b5cf6', '#4c1d95'];
const sprite = html.slice(html.indexOf('id="nvMarkLight"') - 200, html.indexOf('<symbol id="nvMark"'));
for (const colour of RETIRED) {
  assert.ok(!icon.toLowerCase().includes(colour.toLowerCase()),
    `the app icon still carries a retired brand colour: ${colour}`);
  assert.ok(!sprite.toLowerCase().includes(colour.toLowerCase()),
    `the interface sprite still carries a retired brand colour: ${colour}`);
}

/*
 * The mark is black and white: silver and graphite planes on a black tile.
 * Every colour the icon and the sprite are drawn in is a grey, so no hue can
 * come back into the brand through either.
 */
const colours = text => [...text.matchAll(/(?:stop-color|fill)="(#[0-9a-fA-F]{6})"/g)].map(match => match[1]);
const grey = hex => hex.slice(1, 3).toLowerCase() === hex.slice(3, 5).toLowerCase() && hex.slice(3, 5).toLowerCase() === hex.slice(5, 7).toLowerCase();
assert.equal(colours(icon).length, 6, 'the icon is two gradients for the planes and one for its tile');
assert.equal(colours(sprite).length, 4, 'the sprite is two gradients for the planes');
for (const colour of [...colours(icon), ...colours(sprite)]) assert.ok(grey(colour), `the mark is drawn in ${colour}, which is not a grey`);
/* And the stylesheet repaints the sprite's stops from the design tokens, for each theme. */
{
  const { rules } = require('./helpers/stylesheet');
  const tokens = Object.fromEntries(['light-a', 'light-b', 'deep-a', 'deep-b'].map(name => [name, rules().filter(rule => rule.decl[`--mark-${name}`]).map(rule => rule.decl[`--mark-${name}`])]));
  for (const [name, values] of Object.entries(tokens)) {
    assert.equal(values.length, 2, `--mark-${name} is declared for the dark theme and for the light`);
    for (const value of values) assert.ok(/^#[0-9a-f]{6}$/i.test(value) && grey(value), `--mark-${name} is ${value}`);
    assert.ok(rules().some(rule => /\.nvm-/.test(rule.selector) && rule.decl['stop-color'] === `var(--mark-${name})`), `nothing paints the mark's ${name} stop from its token`);
  }
}

/* The icon the page links, and the one a phone asks for by itself: neither is a leftover stub. */
assert.ok(html.includes('<link rel="icon" href="/assets/icon.svg" type="image/svg+xml">'), 'the page does not link its icon');
for (const name of ['icon.svg', 'apple-touch-icon.png']) {
  const { size } = fs.statSync(path.join(assets, name));
  assert.ok(size > 400, `${name} is ${size} bytes, which is too small to be the drawn mark`);
}

/*
 * The chrome a phone paints around the page matches the page it frames. These
 * drifted from the palette and left a strip of the previous background above
 * and below the page on a phone.
 */
const PAGE_DARK = '#0A0A0A';
const PAGE_LIGHT = '#F3F3F3';
assert.deepStrictEqual([...html.matchAll(/<meta name="theme-color" media="\(prefers-color-scheme: (dark|light)\)" content="(#[0-9A-Fa-f]{6})"/g)].map(match => [match[1], match[2].toUpperCase()]),
  [['dark', PAGE_DARK], ['light', PAGE_LIGHT]], 'the page declares its ground for a device that asks for dark and for one that asks for light');

/*
 * The same two colours are the page's ground in the design tokens, are
 * painted into the meta tag at boot, and again whenever the theme changes.
 * Four places say them; they say the same thing.
 */
{
  const { rules } = require('./helpers/stylesheet');
  const grounds = rules().filter(rule => rule.decl['--surface-canvas'] && /^#/.test(rule.decl['--surface-canvas'])).map(rule => [rule.selector.replace(/\s+/g, ''), rule.decl['--surface-canvas'].toUpperCase()]);
  assert.deepStrictEqual(grounds, [[':root,.lens', PAGE_DARK], [':root[data-theme="light"]', PAGE_LIGHT]], 'the design tokens do not hold the page\'s ground for each theme');
}
const bootSource = fs.readFileSync(path.join(__dirname, '..', 'apps', 'web', 'public', 'theme-boot.js'), 'utf8');
for (const colour of [PAGE_DARK, PAGE_LIGHT]) {
  assert.ok(bootSource.includes(`'${colour}'`), `theme-boot.js does not paint ${colour}`);
}
assert.deepStrictEqual([...bootSource.matchAll(/'(#[0-9A-Fa-f]{6})'/g)].map(match => match[1]).sort(), [PAGE_DARK, PAGE_LIGHT].sort(), 'theme-boot.js paints a colour that is not the page\'s ground');
/* Once the page runs, it paints them from features/shell/appearance.ts. */
const { themeColor } = require('../apps/web/src/features/shell/appearance.ts');
assert.deepStrictEqual([themeColor('dark'), themeColor('light')].map(colour => colour.toUpperCase()), [PAGE_DARK, PAGE_LIGHT], 'the page does not paint each theme\'s ground');

process.stdout.write('brand asset tests passed\n');
