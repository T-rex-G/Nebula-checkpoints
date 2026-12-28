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
 *   - the identity is graphite: what is not a hue kept for meaning is a grey,
 *     measured, in both themes; and the hues kept stand on scales of their own,
 *     how grave, how a thing works, what changed and which series, the steps
 *     of each told apart by a person who sees fewer hues as well;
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
/*
 * The scales a hue may stand on, each with its steps (ADR-131): how grave a thing would be, how it works, what changed
 * of it, and which series of a chart is meant. A step that is a grey is one on purpose: nobody gave a severity, a state
 * is not known, something came or went, the first series and the rest.
 */
const SCALES = Object.freeze({
  severity: { hues: ['critical', 'high', 'medium', 'low'], greys: ['none'] },
  state: { hues: ['failed', 'attention', 'good', 'info'], greys: ['unknown'] },
  change: { hues: ['changed', 'resolved'], greys: ['appeared', 'ended'] },
  series: { hues: ['2', '3', '4'], greys: ['1', 'other'] }
});
const steps = (scale, kind) => SCALES[scale][kind].map(step => `--${scale}-${step}`);
/* Beside them, where focus is and what destroys. Nothing else has a hue. */
const HUED = new Set(['--focus-ring', '--focus-halo', '--danger', '--danger-hover', ...Object.keys(SCALES).flatMap(scale => steps(scale, 'hues'))]);

check('the identity is graphite: what is not a hue kept for meaning is a grey', () => {
  assert.ok(COLOURS.length >= 40, `only ${COLOURS.length} tokens were read as colours; the check has lost sight of the file`);
  for (const [themeName, theme] of Object.entries(THEMES)) {
    for (const name of COLOURS) {
      const colour = parse(theme[name]);
      if (HUED.has(name)) continue;
      assert.ok(isGrey(colour), `${themeName} ${name} is ${theme[name]}, which carries a hue`);
    }
  }
  /* And the kept hues are hues: a severity drawn in grey would say nothing. */
  for (const name of HUED) {
    for (const [themeName, theme] of Object.entries(THEMES)) assert.ok(!isGrey(parse(theme[name])), `${themeName} ${name} is a grey`);
  }
  /* A scale is these steps and no other, so that none is added without a word on what it means. */
  for (const scale of Object.keys(SCALES)) {
    const declared = Object.keys(DARK).filter(name => name.startsWith(`--${scale}-`) && parse(DARK[name]));
    assert.deepEqual(declared.sort(), [...steps(scale, 'hues'), ...steps(scale, 'greys')].sort(), `the scale of ${scale} has a step that is not named here`);
  }
  /* No gradient or shadow of the tokens carries one either. */
  for (const [themeName, theme] of Object.entries(THEMES)) {
    for (const [name, value] of Object.entries(theme)) {
      if (HUED.has(name) || !name.startsWith('--')) continue;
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

check('ink carries its lettering, a state can be lettering, and every mark is seen where it is drawn', () => {
  for (const [themeName, theme] of Object.entries(THEMES)) {
    for (const ground of ['--ink', '--ink-hover']) {
      const ratio = contrast(colourOf(theme, '--ink-contrast'), colourOf(theme, ground));
      assert.ok(ratio >= 7, `${themeName}: lettering on ${ground} is ${ratio.toFixed(2)} to 1`);
    }
    for (const ground of ['--danger', '--danger-hover']) {
      const ratio = contrast(colourOf(theme, '--danger-contrast'), colourOf(theme, ground));
      assert.ok(ratio >= 4.5, `${themeName}: lettering on ${ground} is ${ratio.toFixed(2)} to 1`);
    }
    /* A state's tone is a number in a step as well; the others are shapes, bars and lines, whose words are in the text's colours. */
    for (const scale of Object.keys(SCALES)) {
      for (const name of [...steps(scale, 'hues'), ...steps(scale, 'greys')]) {
        for (const surface of SURFACES) {
          const floor = scale === 'state' && surface !== '--surface-sunken' ? 4.5 : 3;
          const ratio = contrast(colourOf(theme, name), colourOf(theme, surface));
          assert.ok(ratio >= floor, `${themeName}: ${name} on ${surface} is ${ratio.toFixed(2)} to 1, under ${floor}`);
        }
      }
    }
  }
});

/*
 * What a colour is to somebody who has no long, no middle or no short cones, in linear light: Machado, Oliveira and
 * Fernandes, "A Physiologically-based Model for Simulation of Color Vision Deficiency", IEEE TVCG 15 (6), 2009, table 1
 * at full severity. And how far two colours stand apart, in hundredths of OKLab: about 2 is hardly seen side by side.
 */
const EYES = Object.freeze({
  'all three kinds of cones': [[1, 0, 0], [0, 1, 0], [0, 0, 1]],
  'no long cones': [[0.152286, 1.052583, -0.204868], [0.114503, 0.786281, 0.099216], [-0.003882, -0.048116, 1.051998]],
  'no middle cones': [[0.367322, 0.860646, -0.227968], [0.280085, 0.672501, 0.047413], [-0.011820, 0.042940, 0.968881]],
  'no short cones': [[1.255528, -0.076749, -0.178779], [-0.078411, 0.930809, 0.147602], [0.004733, 0.691367, 0.303900]]
});
const times = (matrix, [x, y, z]) => matrix.map(([a, b, c]) => a * x + b * y + c * z);
function oklab(colour, eye) {
  const light = times(eye, colour.slice(0, 3).map(channel)).map(value => Math.min(1, Math.max(0, value)));
  const cones = times([[0.4122214708, 0.5363325363, 0.0514459929], [0.2119034982, 0.6806995451, 0.1073969566], [0.0883024619, 0.2817188376, 0.6299787005]], light).map(Math.cbrt);
  return times([[0.2104542553, 0.793617785, -0.0040720468], [1.9779984951, -2.428592205, 0.4505937099], [0.0259040371, 0.7827717662, -0.808675766]], cones);
}
const apart = (a, b, eye) => { const [one, other] = [oklab(a, eye), oklab(b, eye)]; return 100 * Math.hypot(...one.map((value, at) => value - other[at])); };
const APART = 8;

check('the steps of a scale are told apart, by whoever sees fewer hues too', () => {
  /* The measure first: black and white are as far apart as it goes, and red and green come close where the middle cones are missing. */
  assert.ok(Math.abs(apart(parse('#000'), parse('#fff'), EYES['no middle cones']) - 100) < 0.1);
  const [red, green] = [parse('#c04000'), parse('#608000')];
  assert.ok(apart(red, green, EYES['no middle cones']) < apart(red, green, EYES['all three kinds of cones']) / 2, 'the simulation simulates nothing');
  for (const [themeName, theme] of Object.entries(THEMES)) {
    for (const scale of Object.keys(SCALES)) {
      const names = [...steps(scale, 'hues'), ...steps(scale, 'greys')];
      for (const [eyes, matrix] of Object.entries(EYES)) {
        names.forEach((name, at) => names.slice(at + 1).forEach(other => {
          const distance = apart(colourOf(theme, name), colourOf(theme, other), matrix);
          assert.ok(distance >= APART, `${themeName}: ${name} and ${other} are ${distance.toFixed(1)} apart with ${eyes}`);
        }));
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
  assert.deepEqual(again.sort(), ['.ws[data-tone="neutral"] { --state-edge }', '.ws[data-tone="neutral"] { --state-wash }']);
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
  const scale = /^--(radius-|font-(size|weight)-|space-|duration-|severity-|change-|series-)/;
  const unread = Object.keys(DARK).filter(name => name.startsWith('--') && !scale.test(name) && !read.has(name));
  assert.deepEqual(unread, [], 'these tokens are declared and read by nothing');
  /* The names from before the tokens, those only the retired page had (its glass, its editor, its charts' steps, its bars), and the one scale that severity and state once shared. */
  const RETIRED = /^--(status-|chart-(?!track$)|wp-|accent|violet|brand|fg\d?$|bg\d?$|page$|bloom$|shell$|shellSolid$|glass|material-|stroke\d?$|muted$|surface-(card|veil)$|c-|ed-|fab-|topbar-h$|bnav-h$|vis-|rail-art$|art-)/;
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
