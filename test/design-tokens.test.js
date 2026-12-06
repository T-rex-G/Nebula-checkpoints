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
 *   - glass has a solid to fall back on, where it cannot be drawn or is not
 *     wanted;
 *   - hue is the tokens' alone: no rule of the page and no mark in its markup
 *     names a colour that is not a grey;
 *   - nothing of the preset the product once had is left to read or to say.
 */

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const ts = require('typescript');
const { sheet, rules, declarations, varCalls } = require('./helpers/stylesheet');

const checks = [];
const check = (name, run) => checks.push([name, run]);
const squash = text => text.replace(/\s+/g, '');

/* ---- The file ------------------------------------------------------------------------------ */

const everyTokenRule = rules(sheet('tokens.css'));
/* The scopes stand at the top of the file; what stands under a condition is a fallback, held further down. */
const tokenRules = everyTokenRule.filter(rule => !rule.within.length);
const fallbackRules = everyTokenRule.filter(rule => rule.within.length);
const scope = selector => Object.fromEntries(tokenRules.filter(rule => squash(rule.selector) === selector).flatMap(rule => rule.declarations.filter(d => d.prop.startsWith('--')).map(d => [d.prop, d.value])));
const DARK = scope(':root,.lens');
const LIGHT = scope(':root[data-theme="light"]');
const LENS = scope('.lens');
/* A theme as a rule reads it: the light theme's values over the dark theme's scales. */
const THEMES = { dark: DARK, light: { ...DARK, ...LIGHT } };

check('the file is the dark theme and the scales, the light theme, and the lens', () => {
  assert.deepEqual(tokenRules.map(rule => squash(rule.selector)), [':root,.lens', ':root[data-theme="light"]', '.lens'],
    'tokens.css holds a rule that is not one of its three scopes');
  for (const rule of tokenRules) {
    for (const declaration of rule.declarations) {
      assert.ok(declaration.prop.startsWith('--') || ['color-scheme', 'color'].includes(declaration.prop), `${rule.selector} sets ${declaration.prop}, which is not a token`);
      assert.ok(!declaration.important, `${declaration.prop} is forced, so no scope can re-declare it`);
    }
  }
  assert.equal(DARK['color-scheme'] ?? tokenRules[0].decl['color-scheme'], 'dark');
  assert.equal(tokenRules[1].decl['color-scheme'], 'light', 'the light theme does not tell the browser its own controls are light');
  /* The page loads the tokens before the rules that read them. */
  const entry = ts.createSourceFile('main.tsx', fs.readFileSync(path.join(__dirname, '..', 'apps', 'web', 'src', 'main.tsx'), 'utf8'), ts.ScriptTarget.Latest, false, ts.ScriptKind.TSX);
  const imports = entry.statements.filter(ts.isImportDeclaration).map(statement => statement.moduleSpecifier.text)
    .filter(specifier => /^\.\/styles\/[a-z-]+\.css$/.test(specifier)).map(specifier => specifier.slice('./styles/'.length));
  assert.deepEqual(imports.slice(0, 2), ['tokens.css', 'style.css'], 'the page does not load the tokens first');
});

check('the light theme says everything the dark theme says of colour, and nothing else', () => {
  assert.deepEqual(Object.keys(LIGHT).filter(name => !(name in DARK)), [], 'a token exists only in the light theme');
  /* What the dark scope alone declares is the same in either theme: the scales, the lens's own always-dark values, and what a material is made with. */
  const shared = /^--(radius-|font-|space-|ease|duration-|topbar-h$|bnav-h$|fab-|ed-|lens(-|$)|glass-filter$|rail-art$|art-(aura|blend)$)/;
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
/* The hues the interface keeps, each for one meaning: where focus is, what state a thing is in, what destroys, and who can see a repository. */
const HUED = /^--(focus-|status-(?!beam$|info$|pending$)|danger|vis-public$)/;

check('the identity is black and white: what is not a hue kept for meaning is a grey', () => {
  assert.ok(COLOURS.length >= 60, `only ${COLOURS.length} tokens were read as colours; the check has lost sight of the file`);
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
  /* No gradient, shadow or glass of the tokens carries one either. */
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

/* ---- Glass, where there is none ---------------------------------------------------------------- */

check('where glass cannot be drawn or is not wanted, it is the solid overlay', () => {
  const conditions = [...new Set(fallbackRules.map(rule => squash(rule.within.join(' | '))))];
  assert.deepEqual(conditions.sort(), ['media(prefers-reduced-transparency:reduce)', 'supportsnot((backdrop-filter:blur(1px))or(-webkit-backdrop-filter:blur(1px)))'],
    'a token is declared under a condition that is not one of the two glass fallbacks');
  for (const condition of conditions) {
    const under = fallbackRules.filter(rule => squash(rule.within.join(' | ')) === condition);
    /* Both appearances, and the lens: the light theme re-declares the fill, so it is turned there as well. */
    assert.deepEqual(under.map(rule => squash(rule.selector)), [':root,.lens', ':root[data-theme="light"]'], `${condition} does not reach both appearances`);
    for (const rule of under) {
      assert.equal(rule.decl['--glass-fill'], 'var(--surface-overlay)', `${rule.selector} under ${condition} leaves the glass see-through`);
      assert.deepEqual(Object.keys(rule.decl).filter(name => !['--glass-fill', '--glass-filter'].includes(name)), [], 'a fallback turns something that is not the glass');
    }
  }
  const reduced = fallbackRules.find(rule => /prefers-reduced-transparency/.test(rule.within.join(' ')) && squash(rule.selector) === ':root,.lens');
  assert.equal(reduced.decl['--glass-filter'], 'none', 'a reader who asked for less transparency still gets the blur');
  /* What the fallback stands on is opaque in both appearances. */
  for (const theme of ['dark', 'light']) assert.equal(colourOf(THEMES[theme], '--surface-overlay')[3], 1, `${theme}: the overlay surface is itself see-through`);
  /* The veil behind a floating layer dims the page and hides none of it. */
  for (const theme of ['dark', 'light']) {
    const veil = colourOf(THEMES[theme], '--surface-veil');
    assert.ok(isGrey(veil) && veil[3] >= 0.2 && veil[3] <= 0.6, `${theme}: the veil is ${THEMES[theme]['--surface-veil']}`);
  }
});

/* ---- Hue is the tokens' -------------------------------------------------------------------------- */

/* Every colour written out in a text: #rgb, #rrggbb(aa), rgb() and rgba(). */
function literals(text) {
  const found = [];
  /* An image written into a rule as a data URI spells its # as %23. */
  for (const match of String(text).replace(/%23/g, '#').matchAll(/#([0-9a-f]{8}|[0-9a-f]{6}|[0-9a-f]{3,4})(?![0-9a-z_-])|rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)/gi)) {
    if (match[1]) {
      const hex = match[1].length <= 4 ? match[1].slice(0, 3).split('').map(c => c + c).join('') : match[1].slice(0, 6);
      found.push({ text: match[0], colour: [0, 2, 4].map(at => parseInt(hex.slice(at, at + 2), 16)) });
    } else found.push({ text: `${match[0]})`, colour: [Number(match[2]), Number(match[3]), Number(match[4])] });
  }
  return found;
}

check('the reading of a written colour is right before anything is read with it', () => {
  assert.deepEqual(literals('a #FFF b #0a0B0c c rgba(1, 2,3,.5) d rgb(9,9,9) e #12345678').map(found => found.colour), [[255, 255, 255], [10, 11, 12], [1, 2, 3], [9, 9, 9], [18, 52, 86]]);
  assert.deepEqual(literals('url(#lpOrbV) #fabMenu #deed-box var(--a)'), [], 'a name that begins with hex digits is not a colour');
  assert.deepEqual(literals("url(\"data:image/svg+xml,%3Csvg stroke='%2394a3b8'%3E\")").map(found => found.colour), [[148, 163, 184]], 'a colour inside a data URI is read');
  assert.ok(isGrey([18, 18, 18]) && !isGrey([18, 18, 19]));
});

check('no rule of the page names a hue: every colour it writes out is a grey', () => {
  const tinted = declarations(sheet('style.css')).flatMap(declaration => literals(declaration.value).filter(found => !isGrey(found.colour))
    .map(found => `${squash(declaration.selector)} { ${declaration.prop}: ${found.text} }`));
  assert.deepEqual(tinted, [], 'a rule writes out a colour that is not a grey: a hue is a token, kept for a meaning');
});

check('no mark in the page\'s markup names a hue', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'apps', 'web', 'index.html'), 'utf8');
  const painted = [...html.matchAll(/\s(style|fill|stroke|stop-color|flood-color|color)="([^"]*)"/g)];
  assert.ok(painted.length > 50, 'the markup\'s painted attributes were not found');
  const tinted = painted.flatMap(match => literals(match[2]).filter(found => !isGrey(found.colour)).map(found => `${match[1]}="${found.text}"`));
  assert.deepEqual([...new Set(tinted)], [], 'the markup writes out a colour that is not a grey');
  /* The landing's map says which of its groups mean risk by naming the status, and names no colour for the rest. */
  const groups = [...html.matchAll(/--c:([^;"]+)/g)].map(match => match[1]);
  assert.ok(groups.length > 20, 'the landing map\'s groups were not found');
  assert.deepEqual([...new Set(groups)].sort(), ['var(--status-critical-solid)', 'var(--status-serious-solid)']);
});

/* ---- The rules read the tokens, and say none of them again --------------------------------------- */

check('no rule of the page re-declares a token, but for a part that turns one for itself', () => {
  const names = new Set(Object.keys(DARK).filter(name => name.startsWith('--')));
  const again = declarations(sheet('style.css')).filter(declaration => names.has(declaration.prop)).map(declaration => `${squash(declaration.selector)} { ${declaration.prop} }`);
  /* A neutral chip has no state to tint itself with: it turns the tint off for itself alone. */
  assert.deepEqual(again.sort(), ['.nv-chip[data-tone="neutral"] { --status-edge }', '.nv-chip[data-tone="neutral"] { --status-wash }'].sort());
});

check('every token is read, and nothing reads a name the preset left behind', () => {
  const read = new Set(declarations().flatMap(declaration => varCalls(declaration.value).map(call => call.name)));
  /* A scale is whole whether or not every step of it is in use; everything else that is declared is read. */
  const scale = /^--(radius-|font-(size|weight)-|space-|duration-)/;
  const unread = Object.keys(DARK).filter(name => name.startsWith('--') && !scale.test(name) && !read.has(name));
  assert.deepEqual(unread, [], 'these tokens are declared and read by nothing');
  const RETIRED = /^--(wp-|accent|violet|brand|fg\d?$|bg\d?$|page$|bloom$|shell$|shellSolid$|glass(?!-)|glass-blur-|material-blur$|stroke\d?$|muted$|surface-card$|c-)/;
  const stale = [...read].filter(name => RETIRED.test(name));
  assert.deepEqual(stale, [], 'a rule still reads a name from before the tokens');
  /* A comment that explains a rule by a name that no longer exists explains nothing. */
  const said = [];
  for (const name of ['tokens.css', 'style.css']) {
    sheet(name).walkComments(comment => {
      for (const token of comment.text.match(/--[a-zA-Z][a-zA-Z0-9-]*/g) || []) if (RETIRED.test(token)) said.push(`${name}: ${token}`);
    });
  }
  assert.deepEqual([...new Set(said)], [], 'a comment still names a token from before the tokens');
  const selectors = rules().filter(rule => /data-design|design-(choice|swatch|name|note)/.test(rule.selector)).map(rule => rule.selector);
  assert.deepEqual(selectors, [], 'a rule is still written for a design preset');
  for (const file of ['apps/web/index.html', 'apps/web/public/theme-boot.js']) {
    assert.ok(!/data-design|dataset\.design/.test(fs.readFileSync(path.join(__dirname, '..', file), 'utf8')), `${file} still names a design preset`);
  }
});

process.exitCode = 1;
for (const [name, run] of checks) {
  try { run(); } catch (error) { console.error(`FAIL ${name}`); throw error; }
}
console.log(`design token tests passed (${checks.length} checks)`);
process.exitCode = 0;
