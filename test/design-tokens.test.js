'use strict';

/*
 * The design tokens, asked directly (apps/web/src/styles/tokens.css).
 *
 * One file says what the interface is made of: its surfaces, its text, its
 * edges, its ink, the hues it keeps for meaning, its materials and its scales,
 * once for the dark theme and once for the light. Every rule of the page reads
 * those names and none says them again. What is held here is what makes that
 * true and keeps it true:
 *
 *   - the file's shape: the dark theme with the scales, the light theme, and
 *     the lens, which is the dark theme's values wherever an instrument
 *     stands, and one plate whatever the theme;
 *   - the two themes say the same things, so a rule that reads a name is
 *     dressed in either;
 *   - the identity is black and white: what is not a hue kept for meaning is
 *     a grey, measured, in both themes;
 *   - what is read is legible: text on every surface it is set on, ink under
 *     its lettering, the focus ring and a control's edge against their ground,
 *     each measured as a contrast ratio after its transparency is laid over
 *     the surface beneath it;
 *   - the scales are scales: each step larger than the last, spacing on a grid;
 *   - a surface is solid, and what stands behind a dialog dims the page and
 *     does not hide it;
 *   - hue is the tokens' alone: no rule of the page and no mark in its markup
 *     names a colour that is not a grey;
 *   - every name a rule reads is declared, every token is read, and nothing the
 *     product once had, its glass among them, is left to read or to say.
 */

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { pageFiles, parse: parseModule, walk, ts } = require('./helpers/page-syntax');
const { sheet, rules, declarations, atRules, varCalls, literals, PAGE_SHEETS } = require('./helpers/stylesheet');

const checks = [];
const check = (name, run) => checks.push([name, run]);
const squash = text => text.replace(/\s+/g, '');
/* What the page is dressed with beside the tokens. */
const PAGE_RULES = PAGE_SHEETS.filter(name => name !== 'tokens.css').flatMap(name => declarations(sheet(name)));

/* ---- The file ------------------------------------------------------------------------------ */

const tokenRules = rules(sheet('tokens.css'));
const scope = selector => Object.fromEntries(tokenRules.filter(rule => squash(rule.selector) === selector).flatMap(rule => rule.declarations.filter(d => d.prop.startsWith('--')).map(d => [d.prop, d.value])));
const DARK = scope(':root,.lens');
const LIGHT = scope(':root[data-theme="light"]');
const LENS = scope('.lens');
/* A theme as a rule reads it: the light theme's values over the dark theme's scales. */
const THEMES = { dark: DARK, light: { ...DARK, ...LIGHT } };

check('the file is the dark theme and the scales, the light theme, and the lens', () => {
  assert.deepEqual(tokenRules.map(rule => squash(rule.selector)), [':root,.lens', ':root[data-theme="light"]', '.lens'],
    'tokens.css holds a rule that is not one of its three scopes');
  assert.deepEqual(tokenRules.flatMap(rule => rule.within), [], 'a token is declared under a condition');
  for (const rule of tokenRules) {
    for (const declaration of rule.declarations) {
      assert.ok(declaration.prop.startsWith('--') || ['color-scheme', 'color'].includes(declaration.prop), `${rule.selector} sets ${declaration.prop}, which is not a token`);
      assert.ok(!declaration.important, `${declaration.prop} is forced, so no scope can re-declare it`);
    }
  }
  assert.equal(DARK['color-scheme'] ?? tokenRules[0].decl['color-scheme'], 'dark');
  assert.equal(tokenRules[1].decl['color-scheme'], 'light', 'the light theme does not tell the browser its own controls are light');
  /* The page loads account.css, which takes the others in before its own rules, the tokens first. */
  const taken = atRules('import', sheet('account.css')).map(({ params }) => params.replace(/^['"]\.\/|['"]$/g, ''));
  assert.deepEqual([...taken, 'account.css'], [...PAGE_SHEETS], 'the page does not load the tokens first, or loads a sheet these checks do not read');
});

check('the light theme says everything the dark theme says of colour, and nothing else', () => {
  assert.deepEqual(Object.keys(LIGHT).filter(name => !(name in DARK)), [], 'a token exists only in the light theme');
  /* What the dark scope alone declares is the same in either theme: the scales, and the lens's own always-dark values. */
  const shared = /^--(radius-|font-|space-|ease|duration-|lens(-|$))/;
  assert.deepEqual(Object.keys(DARK).filter(name => !(name in LIGHT) && !shared.test(name)), [], 'a colour of the dark theme has no light counterpart');
  assert.deepEqual(Object.keys(LIGHT).filter(name => shared.test(name)), [], 'a scale is re-declared for the light theme');
});

check('the lens is the dark theme wherever it stands', () => {
  /* .lens shares the dark scope, so every dark value is declared on it again; its own rule only turns the page's surfaces to its plate. */
  assert.deepEqual(Object.keys(LENS).sort(), ['--border-default', '--shadow-raised', '--surface-canvas', '--surface-raised', '--surface-sunken']);
  assert.deepEqual([LENS['--surface-canvas'], LENS['--surface-raised'], LENS['--surface-sunken'], LENS['--border-default']], ['var(--lens)', 'var(--lens-raised)', 'var(--lens)', 'var(--lens-edge)']);
  /* One plate in either theme: the light theme says nothing of the lens, so what stands on it is drawn once. */
  assert.deepEqual(Object.keys(LIGHT).filter(name => name.startsWith('--lens')), [], 'the light theme re-declares the lens');
  assert.ok(!tokenRules.some(rule => /data-theme/.test(rule.selector) && /\.lens/.test(rule.selector)), 'the lens is turned for a theme');
  assert.equal(DARK['--lens'].toUpperCase(), '#000000', 'the lens is not black');
  assert.ok(luminance(parse(DARK['--lens-raised'])) < 0.01 && luminance(parse(DARK['--lens-raised'])) > luminance(parse(DARK['--lens'])), 'the panel the plate is set in is not a step above it');
});

/* ---- Colour, measured ------------------------------------------------------------------------ */

/* A colour as [r, g, b, a], from #rgb, #rrggbb, rgb() or rgba(); null for anything else. */
function parse(value) {
  const text = String(value || '').trim().toLowerCase();
  if (text === 'transparent') return [0, 0, 0, 0];
  const hex = /^#([0-9a-f]{3}|[0-9a-f]{6})$/.exec(text);
  if (hex) {
    const full = hex[1].length === 3 ? hex[1].split('').map(c => c + c).join('') : hex[1];
    return [0, 2, 4].map(at => parseInt(full.slice(at, at + 2), 16)).concat(1);
  }
  const rgb = /^rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*(?:,\s*([\d.]+)\s*)?\)$/.exec(text);
  return rgb ? [Number(rgb[1]), Number(rgb[2]), Number(rgb[3]), rgb[4] === undefined ? 1 : Number(rgb[4])] : null;
}
/* One colour laid over another. */
const over = (top, under) => [0, 1, 2].map(i => top[i] * top[3] + under[i] * (1 - top[3])).concat(1);
const channel = value => { const c = value / 255; return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4; };
function luminance(colour) { return 0.2126 * channel(colour[0]) + 0.7152 * channel(colour[1]) + 0.0722 * channel(colour[2]); }
function contrast(a, b) { const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x); return (hi + 0.05) / (lo + 0.05); }
/* A token's colour in a theme, following one token that names another. */
function colourOf(theme, name) {
  let value = theme[name];
  for (let hops = 0; hops < 4 && /^var\(/.test(String(value)); hops += 1) value = theme[varCalls(value)[0].name];
  return parse(value);
}
/* The colour a token shows on a surface: its own, with its transparency laid over the surface. */
const shown = (theme, name, surface) => over(colourOf(theme, name), colourOf(theme, surface));
const isGrey = colour => colour[0] === colour[1] && colour[1] === colour[2];

check('the measure is right before anything is measured with it', () => {
  assert.ok(Math.abs(contrast(parse('#fff'), parse('#000')) - 21) < 1e-9);
  assert.ok(Math.abs(contrast(parse('#767676'), parse('#ffffff')) - 4.54) < 0.01, 'the lightest grey that reads on white is 4.54 to 1');
  assert.deepEqual(over(parse('rgba(255,255,255,.5)'), parse('#000000')), [127.5, 127.5, 127.5, 1]);
  assert.deepEqual([parse('rgba(10, 10, 10, .42)'), parse('#abc'), parse('teal'), parse('var(--x)')], [[10, 10, 10, 0.42], [170, 187, 204, 1], null, null]);
});

/* The names that are a single colour: everything a rule can put on a background, a border, text or a stroke. */
const COLOURS = Object.keys(LIGHT).filter(name => parse(LIGHT[name]) && parse(DARK[name]));
/* The hues the interface keeps, each for one meaning: where focus is, what state a thing is in, and what destroys. */
const HUED = /^--(focus-|status-(?!info$|pending$)|danger)/;

check('the identity is black and white: what is not a hue kept for meaning is a grey', () => {
  assert.ok(COLOURS.length >= 40, `only ${COLOURS.length} tokens were read as colours; the check has lost sight of the file`);
  for (const [themeName, theme] of Object.entries(THEMES)) {
    for (const name of COLOURS) {
      const colour = parse(theme[name]);
      if (HUED.test(name)) continue;
      assert.ok(isGrey(colour), `${themeName} ${name} is ${theme[name]}, which carries a hue`);
    }
  }
  /* And the kept hues are hues: a status drawn in grey would say nothing. */
  for (const name of ['--focus-ring', '--status-critical', '--status-serious', '--status-warning', '--status-good', '--status-critical-solid', '--status-serious-solid', '--status-good-solid', '--danger']) {
    for (const [themeName, theme] of Object.entries(THEMES)) assert.ok(!isGrey(parse(theme[name])), `${themeName} ${name} is a grey`);
  }
  /* No gradient or shadow of the tokens carries one either. */
  for (const [themeName, theme] of Object.entries(THEMES)) {
    for (const [name, value] of Object.entries(theme)) {
      if (HUED.test(name) || !name.startsWith('--')) continue;
      for (const [, r, g, b] of String(value).matchAll(/rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)/g)) assert.ok(r === g && g === b, `${themeName} ${name} holds rgb(${r},${g},${b})`);
      for (const [hex] of String(value).matchAll(/#[0-9a-f]{6}\b/gi)) assert.ok(isGrey(parse(hex)), `${themeName} ${name} holds ${hex}`);
    }
  }
});

const SURFACES = ['--surface-canvas', '--surface-raised', '--surface-overlay', '--surface-sunken'];

check('text is read on every surface it is set on', () => {
  for (const [themeName, theme] of Object.entries(THEMES)) {
    for (const surface of SURFACES) {
      for (const [name, floor] of [['--text-primary', 7], ['--text-secondary', 4.5], ['--text-tertiary', 4.5], ['--text-faint', 3]]) {
        const ratio = contrast(shown(theme, name, surface), colourOf(theme, surface));
        assert.ok(ratio >= floor, `${themeName}: ${name} on ${surface} is ${ratio.toFixed(2)} to 1, under ${floor}`);
      }
    }
    /* On the lens, which is black in either theme and whose text is the dark theme's. */
    for (const [name, floor] of [['--text-primary', 7], ['--text-secondary', 4.5], ['--text-tertiary', 4.5], ['--lens-ink', 7]]) {
      for (const plate of ['--lens', '--lens-raised']) {
        const ratio = contrast(colourOf(DARK, name), colourOf(theme, plate));
        assert.ok(ratio >= floor, `${themeName}: ${name} on the lens's ${plate} is ${ratio.toFixed(2)} to 1, under ${floor}`);
      }
    }
  }
});

check('ink carries its lettering, and a state its word', () => {
  for (const [themeName, theme] of Object.entries(THEMES)) {
    for (const ground of ['--ink', '--ink-hover']) {
      const ratio = contrast(colourOf(theme, '--ink-contrast'), colourOf(theme, ground));
      assert.ok(ratio >= 7, `${themeName}: lettering on ${ground} is ${ratio.toFixed(2)} to 1`);
    }
    for (const ground of ['--danger', '--danger-hover']) {
      const ratio = contrast(colourOf(theme, '--danger-contrast'), colourOf(theme, ground));
      assert.ok(ratio >= 4.5, `${themeName}: lettering on ${ground} is ${ratio.toFixed(2)} to 1`);
    }
    /* A state's tone is text; its solid is a mark, a dot or an edge. */
    for (const surface of ['--surface-canvas', '--surface-raised', '--surface-overlay']) {
      for (const tone of ['critical', 'serious', 'warning', 'good', 'info', 'pending']) {
        const ratio = contrast(colourOf(theme, `--status-${tone}`), colourOf(theme, surface));
        assert.ok(ratio >= 4.5, `${themeName}: the ${tone} tone on ${surface} is ${ratio.toFixed(2)} to 1`);
      }
      for (const solid of ['critical', 'serious', 'good']) {
        const ratio = contrast(colourOf(theme, `--status-${solid}-solid`), colourOf(theme, surface));
        assert.ok(ratio >= 3, `${themeName}: the ${solid} mark on ${surface} is ${ratio.toFixed(2)} to 1`);
      }
    }
  }
});

check('where focus is, and where a control ends, is seen against its ground', () => {
  for (const [themeName, theme] of Object.entries(THEMES)) {
    for (const surface of SURFACES) {
      const ring = contrast(colourOf(theme, '--focus-ring'), colourOf(theme, surface));
      assert.ok(ring >= 3, `${themeName}: the focus ring on ${surface} is ${ring.toFixed(2)} to 1`);
      const edge = contrast(shown(theme, '--border-control', surface), colourOf(theme, surface));
      assert.ok(edge >= 3, `${themeName}: a control's edge on ${surface} is ${edge.toFixed(2)} to 1`);
    }
    /* The quieter edges are in order: a divider under a surface's edge under an edge the pointer is on under a control's. */
    const edges = ['--border-subtle', '--border-default', '--border-strong', '--border-control'].map(name => contrast(shown(theme, name, '--surface-raised'), colourOf(theme, '--surface-raised')));
    assert.ok(edges.every((ratio, index) => index === 0 || ratio > edges[index - 1]), `${themeName}: the edges are not in order (${edges.map(n => n.toFixed(2)).join(', ')})`);
  }
});

/* ---- The scales ------------------------------------------------------------------------------- */

const px = value => { const m = /^([\d.]+)(px|rem)$/.exec(String(value)); return m ? Number(m[1]) * (m[2] === 'rem' ? 16 : 1) : NaN; };

check('each scale is a scale', () => {
  const radii = ['2xs', 'xs', 'sm', 'md', 'lg', 'xl', '2xl', 'full'].map(step => px(DARK[`--radius-${step}`]));
  assert.ok(radii.every(Number.isFinite) && radii.every((value, index) => index === 0 || value > radii[index - 1]), `the radii do not grow: ${radii.join(', ')}`);
  const sizes = ['2xs', 'xs', 'sm', 'md', 'lg', 'xl', '2xl', '3xl', '4xl', '5xl'].map(step => px(DARK[`--font-size-${step}`]));
  assert.ok(sizes.every(Number.isFinite) && sizes.every((value, index) => index === 0 || value > sizes[index - 1]), `the type sizes do not grow: ${sizes.join(', ')}`);
  assert.ok(sizes[0] >= 11, `the smallest type is ${sizes[0]}px`);
  assert.deepEqual(['regular', 'medium', 'semibold', 'bold'].map(step => DARK[`--font-weight-${step}`]), ['400', '500', '600', '700']);
  for (const [name, value] of Object.entries(DARK).filter(([name]) => name.startsWith('--space-'))) {
    assert.equal(px(value), Number(name.slice('--space-'.length)) * 4, `${name} is ${value}, off the 4px grid its name counts in`);
  }
  const durations = ['fast', 'base', 'slow'].map(step => Number(String(DARK[`--duration-${step}`]).replace('s', '')));
  assert.ok(durations.every((value, index) => value > 0 && value <= 0.5 && (index === 0 || value > durations[index - 1])), `the durations are ${durations.join(', ')}`);
});

/* ---- What is solid, and what is not ------------------------------------------------------------- */

check('a surface is solid, and what stands behind a dialog dims the page and does not hide it', () => {
  for (const [themeName, theme] of Object.entries(THEMES)) {
    for (const surface of SURFACES) assert.equal(colourOf(theme, surface)[3], 1, `${themeName}: what lies under ${surface} shows through it`);
    const scrim = colourOf(theme, '--surface-scrim');
    assert.ok(isGrey(scrim) && scrim[3] >= 0.2 && scrim[3] <= 0.7, `${themeName}: the scrim is ${theme['--surface-scrim']}`);
  }
});

/* ---- Hue is the tokens' -------------------------------------------------------------------------- */

check('the reading of a written colour is right before anything is read with it', () => {
  assert.deepEqual(literals('a #FFF b #0a0B0c c rgba(1, 2,3,.5) d rgb(9,9,9) e #12345678').map(found => found.colour), [[255, 255, 255], [10, 11, 12], [1, 2, 3], [9, 9, 9], [18, 52, 86]]);
  assert.deepEqual(literals('url(#nvMark) #fabric #deed-box var(--a)'), [], 'a name that begins with hex digits is not a colour');
  assert.deepEqual(literals("url(\"data:image/svg+xml,%3Csvg stroke='%2394a3b8'%3E\")").map(found => found.colour), [[148, 163, 184]], 'a colour inside a data URI is read');
  assert.ok(isGrey([18, 18, 18]) && !isGrey([18, 18, 19]));
});

check('no rule of the page names a hue: every colour it writes out is a grey', () => {
  const tinted = PAGE_RULES.flatMap(declaration => literals(declaration.value).filter(found => !isGrey(found.colour))
    .map(found => `${squash(declaration.selector)} { ${declaration.prop}: ${found.text} }`));
  assert.deepEqual(tinted, [], 'a rule writes out a colour that is not a grey: a hue is a token, kept for a meaning');
});

check('no mark in the page\'s markup names a hue', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'apps', 'web', 'account.html'), 'utf8');
  const painted = [...html.matchAll(/\s(style|fill|stroke|stop-color|flood-color|color)="([^"]*)"/g)];
  assert.ok(painted.length >= 8, 'the mark\'s painted attributes were not found');
  const tinted = painted.flatMap(match => literals(match[2]).filter(found => !isGrey(found.colour)).map(found => `${match[1]}="${found.text}"`));
  assert.deepEqual([...new Set(tinted)], [], 'the markup writes out a colour that is not a grey');
});

/* ---- The rules read the tokens, and say none of them again --------------------------------------- */

check('no rule of the page re-declares a token, but for a part that turns one for itself', () => {
  const names = new Set(Object.keys(DARK).filter(name => name.startsWith('--')));
  const again = PAGE_RULES.filter(declaration => names.has(declaration.prop)).map(declaration => `${squash(declaration.selector)} { ${declaration.prop} }`);
  /* What is neutral has no state to tint itself with: it turns the tint down for itself alone. */
  assert.deepEqual(again.sort(), ['.ws[data-tone="neutral"] { --status-edge }', '.ws[data-tone="neutral"] { --status-wash }']);
});

check('every name a rule reads is declared, every token is read, and none is a name the product left behind', () => {
  /* What the page's modules name is read too: the sign-in form is handed its colours by token (account/account-main.ts). */
  const handed = pageFiles().flatMap(file => {
    const texts = [];
    walk(parseModule(file), node => { if (ts.isStringLiteralLike(node)) texts.push(node.text); });
    return texts.flatMap(varCalls);
  });
  assert.ok(handed.length > 0, 'no module of the page names a token: the sign-in form is dressed by something else');
  const calls = [...declarations().flatMap(declaration => varCalls(declaration.value)), ...handed];
  const read = new Set(calls.map(call => call.name));
  /* A declaration that reads an undeclared name with no fallback is dropped whole, and nothing says so. */
  const declared = new Set(declarations().map(declaration => declaration.prop));
  assert.deepEqual([...new Set(calls.filter(call => !call.fallback && !declared.has(call.name)).map(call => call.name))], [], 'a rule reads a name nothing declares');
  /* A scale is whole whether or not every step of it is in use; everything else that is declared is read. */
  const scale = /^--(radius-|font-(size|weight)-|space-|duration-)/;
  const unread = Object.keys(DARK).filter(name => name.startsWith('--') && !scale.test(name) && !read.has(name));
  assert.deepEqual(unread, [], 'these tokens are declared and read by nothing');
  /* The names from before the tokens, and those only the retired page had: its glass, its editor, its charts' steps, its bars. */
  const RETIRED = /^--(wp-|accent|violet|brand|fg\d?$|bg\d?$|page$|bloom$|shell$|shellSolid$|glass|material-|stroke\d?$|muted$|surface-(card|veil)$|c-|ed-|fab-|topbar-h$|bnav-h$|vis-|rail-art$|art-)/;
  assert.deepEqual([...read, ...declared].filter(name => RETIRED.test(name)), [], 'a rule still has a name the product left behind');
  assert.deepEqual(PAGE_RULES.filter(({ prop }) => /backdrop-filter$/.test(prop)).map(({ selector }) => selector), [], 'glass is back');
  /* A comment that explains a rule by a name that no longer exists explains nothing. */
  const said = [];
  for (const name of PAGE_SHEETS) {
    sheet(name).walkComments(comment => {
      for (const token of comment.text.match(/--[a-zA-Z][a-zA-Z0-9-]*/g) || []) if (RETIRED.test(token)) said.push(`${name}: ${token}`);
    });
  }
  assert.deepEqual([...new Set(said)], [], 'a comment still names a token the product left behind');
});

process.exitCode = 1;
for (const [name, run] of checks) {
  try { run(); } catch (error) { console.error(`FAIL ${name}`); throw error; }
}
console.log(`design token tests passed (${checks.length} checks)`);
process.exitCode = 0;
