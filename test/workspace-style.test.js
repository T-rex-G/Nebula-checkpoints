'use strict';

/*
 * The workspace's stylesheet, asked directly (apps/web/src/styles/workspace.css).
 *
 * The signed-in workspace is ink on its ground, with hue only for a state, and
 * still unless something real happens. No rule stills what the others move:
 * they are written so that none is needed, and what is held here keeps them so:
 *
 *   - motion is opt-in: every transition and animation stands inside the one
 *     (prefers-reduced-motion:no-preference) block at the end of the file,
 *     none repeats forever, and each animation names keyframes the file holds;
 *   - every rule in that block also waits for the product's own motion switch
 *     not to be off (data-motion="off" on the root), so turning motion off in
 *     the product stills the workspace as the system's preference does;
 *   - every duration and easing is one of the design system's, never a time or
 *     a curve written into the rule; the one other thing a timing may read is
 *     a block's place in an arrival (--ws-i), a count the file declares, and
 *     only to delay that block's start;
 *   - hue is the tokens': every colour the file writes out is a grey;
 *   - every custom property it reads is declared, in the tokens or in the file;
 *   - no selector is written twice at the top level, so a later rule cannot
 *     quietly undo an earlier one;
 *   - the keyboard's ring reaches everything in the workspace, a selected or
 *     current row is ringed in the control edge, which holds 3:1, and the page
 *     in view has an ink mark at the rail's edge;
 *   - the sheets of the controls, the charts and the Overview move nothing.
 */

const assert = require('node:assert/strict');
const { sheet, rules, declarations, keyframes, varCalls, literals } = require('./helpers/stylesheet');

const checks = [];
const check = (name, run) => checks.push([name, run]);
/* Media conditions compared as written, whatever their spacing. */
const squash = text => text.replace(/\s+/g, '');
/* Selectors compared with their spacing collapsed, not removed: a space is a combinator. */
const tidy = text => text.replace(/\s+/g, ' ').trim();
const isGrey = colour => colour[0] === colour[1] && colour[1] === colour[2];
const said = one => `${tidy(one.selector)} { ${one.prop}: ${one.value} }`;

const WORKSPACE = sheet('workspace.css');
/* Neural's workbench has a sheet of its own, by the same rules. */
const SHEETS = [WORKSPACE, sheet('neural.css')];
const every = SHEETS.flatMap(one => declarations(one));
const ruled = SHEETS.flatMap(one => rules(one));
const topRules = ruled.filter(rule => !rule.within.length);

/* A declaration that moves something, by shorthand or longhand. Example: transition, animation-name, transition-duration. */
const MOVES = /^(transition|animation)(-|$)/i;
const moving = every.filter(one => MOVES.test(one.prop) && one.value.trim().toLowerCase() !== 'none');
const NO_PREFERENCE = 'media(prefers-reduced-motion:no-preference)';
const optedIn = one => one.within.some(at => squash(at).toLowerCase() === NO_PREFERENCE);

/* A value with each call to a function taken out, innermost first. Example: "calc(var(--duration-slow) * 4) ease" reads "  ease". */
const CALL = /[a-z-]*\([^()]*\)/gi;
const withoutCalls = value => { const next = value.replace(CALL, ' '); return next === value ? value : withoutCalls(next); };
/* The same, for var() alone. Example: "calc(var(--a,var(--b)) * 2)" reads "calc(  * 2)". */
const VAR_CALL = /var\([^()]*\)/gi;
const withoutVars = value => { const next = value.replace(VAR_CALL, ' '); return next === value ? value : withoutVars(next); };
/* Layers of a value, split at the commas that are not inside a call. Example: "a var(--x, y), b" reads ["a var(--x, y)", " b"]. */
const layers = value => value.split(/,(?![^()]*\))/);

/* What the animation shorthand may say beside its name. */
const ANIMATION_WORDS = new Set(['none', 'normal', 'reverse', 'alternate', 'alternate-reverse', 'forwards', 'backwards', 'both', 'running', 'paused',
  'infinite', 'ease', 'ease-in', 'ease-out', 'ease-in-out', 'linear', 'step-start', 'step-end', 'initial', 'inherit', 'unset']);
/* A count or a time. Example: "3", ".2s", "120ms". */
const FIGURE = /^\d*\.?\d+(m?s)?$/i;
/* The keyframes each animation declaration names. */
const animationNames = (prop, value) => {
  if (prop === 'animation-name') return layers(value).map(name => name.trim()).filter(name => name && name !== 'none');
  if (prop !== 'animation') return [];
  return layers(value).flatMap(layer => withoutCalls(layer).split(/\s+/).filter(word => word && !ANIMATION_WORDS.has(word.toLowerCase()) && !FIGURE.test(word)));
};

/* A time written out. Example: ".2s", "120ms", "0s"; not the 3 of an iteration count. */
const TIME = /(?<![\w-])\d*\.?\d+m?s\b/i;
/* A curve written out. Example: "ease-in-out", "linear", "cubic-bezier(", "steps(". */
const CURVE = /(?<![\w-])(ease(-in|-out|-in-out)?|linear|step-start|step-end)(?![\w-])|(cubic-bezier|steps|linear)\(/i;
/* A timing token. Example: --duration-fast, --ease, --ease-settle. */
const TIMING_TOKEN = /^--(duration-|ease(-|$))/;
/* A block's place in an arrival: a count, read only by a delay. */
const ORDER = '--ws-i';

check('the readers are right before anything is read with them', () => {
  assert.deepEqual(animationNames('animation', 'ws-live calc(var(--duration-slow) * 4) ease-in-out 3'), ['ws-live']);
  assert.deepEqual(animationNames('animation', 'ws-rise var(--duration-base) var(--ease) both, ws-fade .2s'), ['ws-rise', 'ws-fade']);
  assert.deepEqual(animationNames('animation-name', 'ws-a, none'), ['ws-a']);
  assert.deepEqual(animationNames('transition', 'color var(--duration-fast) var(--ease)'), []);
  assert.ok(TIME.test('opacity .2s') && TIME.test('opacity 120ms') && !TIME.test('ws-live  3') && !TIME.test('flex-grow'));
  assert.ok(CURVE.test('ease-in-out') && CURVE.test('cubic-bezier(0,0,1,1)') && !CURVE.test(withoutVars('box-shadow var(--duration-fast) var(--ease)')));
  assert.equal(squash(withoutVars('calc(var(--duration-slow) * 4)')), 'calc(*4)');
  assert.ok(optedIn({ within: ['media (prefers-reduced-motion: no-preference)'] }) && !optedIn({ within: ['media (prefers-reduced-motion:reduce)'] }));
  assert.ok(inKeyframes({ within: ['keyframes ws-rise', 'media (prefers-reduced-motion:no-preference)'] }) && !inKeyframes({ within: ['media (prefers-reduced-motion:no-preference)'] }));
  assert.ok(`${MOTION_ON}.ws-btn`.startsWith(MOTION_ON) && !'.ws-btn'.startsWith(MOTION_ON) && !':root .ws-btn'.startsWith(MOTION_ON));
});

check('everything that moves waits for a reader who has not asked for less motion', () => {
  assert.ok(moving.length > 0, 'the workspace moves nothing at all, so this check holds nothing');
  assert.deepEqual(moving.filter(one => !optedIn(one)).map(said), [], 'a transition or an animation plays for a reader who asked for reduced motion');
  SHEETS.forEach(({ nodes }) => {
    const blocks = nodes.filter(node => node.type === 'atrule' && squash(`${node.name}${node.params}`).toLowerCase() === NO_PREFERENCE);
    assert.equal(blocks.length, 1, 'the motion is not in one no-preference block');
    /* Compared as a yes or no: a failed comparison of two nodes would print the whole tree. */
    assert.ok(nodes.filter(node => node.type !== 'comment').at(-1) === blocks[0], 'the no-preference block is not the end of the file');
  });
});

/* A rule that waits for the product's motion switch not to be off. Example: ':root:not([data-motion="off"]) .ws-btn'; not '.ws-btn'. */
const MOTION_ON = ':root:not([data-motion="off"]) ';
const inKeyframes = rule => rule.within.some(at => /^keyframes\s/i.test(at));
check('nothing moves once the product\'s own motion switch is off', () => {
  const unswitched = moving.flatMap(one => one.decl.parent.selectors.map(tidy).filter(selector => !selector.startsWith(MOTION_ON)).map(selector => `${selector} { ${one.prop}: ${one.value} }`));
  assert.deepEqual(unswitched, [], 'a transition or an animation plays when the product\'s own motion switch is off');
  const block = ruled.filter(rule => rule.within.some(at => squash(at).toLowerCase() === NO_PREFERENCE) && !inKeyframes(rule));
  assert.ok(block.length > 0, 'the no-preference block holds no rule, so this check holds nothing');
  const loose = block.flatMap(rule => rule.selectors.map(tidy).filter(selector => !selector.startsWith(MOTION_ON)));
  assert.deepEqual(loose, [], 'a rule in the no-preference block applies whatever the product\'s motion switch says');
});

check('the controls, the charts and the Overview move nothing of their own', () => {
  const still = ['controls.css', 'charts.css', 'overview.css'].flatMap(name => declarations(sheet(name)).filter(one => /^(transition|animation)/.test(one.prop)).map(one => `${name}: ${said(one)}`));
  assert.deepEqual(still, [], 'what moves is not in the one block of workspace.css that waits for the reader');
});

check('nothing moves forever, and every animation names keyframes the file holds', () => {
  /* Example: "animation: ws-live 1s infinite". */
  assert.deepEqual(every.filter(one => /\binfinite\b/i.test(one.value)).map(said), [], 'something repeats for as long as the page is open');
  const unnamed = every.flatMap(one => animationNames(one.prop.toLowerCase(), one.value).filter(name => !keyframes(name, WORKSPACE)).map(name => `${said(one)} names ${name}`));
  assert.deepEqual(unnamed, [], 'an animation names keyframes the file does not hold');
});

check('every duration and easing is the design system\'s', () => {
  const written = moving.filter(one => TIME.test(withoutVars(one.value)) || CURVE.test(withoutVars(one.value))).map(said);
  assert.deepEqual(written, [], 'a time or a curve is written into a rule rather than read from the tokens');
  const ordered = call => call.name === ORDER;
  const other = moving.flatMap(one => varCalls(one.value).filter(call => !TIMING_TOKEN.test(call.name) && !(ordered(call) && one.prop === 'animation-delay'))
    .map(call => `${said(one)} reads ${call.name}`));
  assert.deepEqual(other, [], 'a transition or an animation reads a custom property that is not a duration or an easing');
  /* The place a delay reads is a whole number the file declares, so a block with none set starts at the first. */
  const declared = every.filter(one => one.prop === ORDER).map(one => one.value.trim());
  assert.ok(declared.length > 0 && declared.every(value => /^\d+$/.test(value)), `${ORDER} is not declared in the file as a count`);
});

check('every colour the file writes out is a grey: a hue is a token, kept for a meaning', () => {
  const tinted = every.flatMap(one => literals(one.value).filter(found => !isGrey(found.colour)).map(found => `${said(one)}: ${found.text}`));
  assert.deepEqual(tinted, []);
});

check('every custom property the file reads is declared, in the tokens or in the file', () => {
  const declared = new Set([...declarations(sheet('tokens.css')), ...every].map(one => one.prop).filter(prop => prop.startsWith('--')));
  assert.ok(declared.has('--tone') && declared.has('--ws-ground'), 'the file declares neither its tone nor its ground');
  const unknown = every.flatMap(one => varCalls(one.value).filter(call => !declared.has(call.name)).map(call => `${said(one)} reads ${call.name}`));
  assert.deepEqual(unknown, []);
});

/* Each selector and property a top-level rule sets, one key for each, wherever the selector stands in a list. Example: ".ws-x,.ws-table{width:auto}" sets ".ws-x | width" and ".ws-table | width". */
const settings = rule => rule.selectors.flatMap(selector => Object.keys(rule.decl).map(prop => `${tidy(selector)} | ${prop}`));
check('no selector is given the same property twice at the top level', () => {
  assert.deepEqual(settings({ selectors: ['.ws-x', ' .ws-table '], decl: { width: 'auto' } }), ['.ws-x | width', '.ws-table | width']);
  const seen = new Map();
  topRules.flatMap(settings).forEach(key => seen.set(key, (seen.get(key) || 0) + 1));
  assert.deepEqual([...seen].filter(([, count]) => count > 1).map(([key]) => key), [], 'a later rule for the same selector can quietly undo an earlier one');
});

/* An outline that draws nothing. Example: "none", "0"; not "2px solid var(--focus-ring)" or "none 2px". */
const NO_OUTLINE = /^(none|0)$/i;
/* The one focus that draws no ring: the page's heading, focused by the page (apps/web/src/account/WorkspaceShell.tsx). */
const HEADING_FOCUS = '.ws-title:focus-visible';
check('the keyboard\'s ring reaches the whole workspace, and a selected or current row is ringed in the control edge', () => {
  assert.ok(NO_OUTLINE.test('none') && NO_OUTLINE.test('0') && !NO_OUTLINE.test('') && !NO_OUTLINE.test('2px solid var(--focus-ring)') && !NO_OUTLINE.test('none 2px'));
  const ring = topRules.find(rule => rule.selectors.map(tidy).includes('.ws :focus-visible'));
  assert.ok(ring && /var\(--focus-ring\)/.test(ring.decl.outline || ''), 'no ring is drawn for whatever takes focus in the workspace');
  /* The page's heading is focused by the page so a screen reader says it, not by a key: it alone is let off the ring. */
  const unringed = topRules.filter(rule => NO_OUTLINE.test((rule.decl.outline || '').trim())).flatMap(rule => rule.selectors.map(tidy)).filter(selector => selector.includes(':focus'));
  assert.deepEqual(unringed, [HEADING_FOCUS],'the page\'s heading draws a ring, or something else that takes focus is let off it');
  /* A ring drawn is the focus ring's colour, wherever focus lands: never an edge's, which is not the ring the keyboard learns. */
  const offColour = topRules.filter(rule => rule.decl.outline && !NO_OUTLINE.test(rule.decl.outline.trim()) && !/var\(--focus-ring\)/.test(rule.decl.outline))
    .flatMap(rule => rule.selectors.map(tidy)).filter(selector => selector.includes(':focus'));
  assert.deepEqual(offColour, [], 'a focus ring is drawn in another colour than the focus ring');
  /* A rail list clips what slides, so the ring of an entry stands inside it: as far in as it is wide. */
  const px = value => parseFloat(/(-?[\d.]+)px/.exec(value || '')?.[1] ?? 'NaN');
  const reach = px(ring.decl.outline) + px(topRules.find(rule => rule.selectors.map(tidy).includes('.ws-rail-item:focus-visible'))?.decl['outline-offset']);
  assert.equal(topRules.find(rule => rule.selectors.map(tidy).includes('.ws-rail-fold>.ws-rail-list')).decl.overflow, 'hidden');
  assert.ok(reach <= 0, `the rail's ring (${reach}px out) is cut off by the list that clips it`);
  const SELECTED = ['.ws-finding-row[aria-pressed="true"]', '.ws-row-button[aria-current="true"]', '.ws-account-item[aria-current="page"]'];
  SELECTED.forEach(selector => {
    const own = topRules.filter(rule => rule.selectors.map(tidy).includes(selector));
    assert.ok(own.some(rule => /var\(--border-control\)/.test(rule.decl['box-shadow'] || '')), `${selector} is not ringed in the control edge`);
    assert.ok(own.every(rule => !Object.values(rule.decl).some(value => /--border-strong/.test(value))), `${selector} is edged in --border-strong, which is too faint to mark a state`);
  });
  /* The page in view: a mark in ink at the rail's edge, at the highest contrast the two allow (design-tokens.test.js), and its words in the first ink. */
  const [inView, mark] = ['', '::before'].map(part => topRules.filter(rule => rule.selectors.map(tidy).includes(`.ws-rail-item[aria-current="page"]${part}`)));
  assert.ok(mark.some(rule => (rule.decl.background || '').trim() === 'var(--ink)') && inView.some(rule => /var\(--text-primary\)/.test(rule.decl.color || '')), 'the page in view has no ink mark in the rail');
  /* And a high-contrast theme draws it in its own highlight, since it paints no ground. */
  const forced = rules(WORKSPACE).filter(rule => rule.within.some(at => /forced-colors:\s*active/.test(at)));
  ['.ws-rail-item[aria-current="page"]', '.ws-account-item[aria-current="page"]'].forEach(selector => {
    assert.ok(forced.some(rule => rule.selectors.map(tidy).includes(selector) && /Highlight/.test(rule.decl.outline || '')), `${selector}: the page in view is lost in a high-contrast theme`);
  });
});

check('a finger reaches every control that stands alone: 44px each way', () => {
  const coarse = ruled.filter(rule => rule.within.some(at => squash(at) === 'media(pointer:coarse)') && /^44px$/.test(rule.decl['min-height'] || ''));
  const held = coarse.flatMap(rule => rule.selectors.map(tidy));
  ['.ws-copy-chip', '.ws-copy-button', '.ws-ids summary', ':is(.ws-neural-relations,.ws-neural-path) .ws-link-button'].forEach(selector => {
    assert.ok(held.includes(selector), `${selector} is smaller than a finger on a touch screen`);
  });
});

/* A tone map entry. Example: ".ws [data-tone="critical"]" reads "critical"; ".ws-chip[data-tone="pending"]" is not one. */
const TONE_RULE = /^\.ws \[data-tone="([a-z]+)"\]$/;
/* And of how grave a thing would be. Example: ".ws :is([data-severity="serious"],[data-severity="high"])" reads both. */
const SEVERITY_RULE = /^\.ws (?:\[data-severity="[a-z]+"\]|:is\((?:\[data-severity="[a-z]+"\],?)+\))$/;
check('every severity somebody can give has its place in the map of severities, after the tones, so that it is drawn by that', () => {
  const { GRAVITIES } = require('../apps/web/src/features/assets/assets-model.ts');
  const maps = topRules.filter(rule => rule.decl['--tone']).map(rule => ({ selector: tidy(rule.selector), tone: rule.decl['--tone'] }));
  const severities = maps.filter(one => SEVERITY_RULE.test(one.selector));
  const named = severities.flatMap(one => [...one.selector.matchAll(/data-severity="([a-z]+)"/g)].map(match => match[1]));
  assert.deepEqual([...named].sort(), [...GRAVITIES].sort(), 'a severity has no colour in the stylesheet, or has two');
  assert.ok(severities.every(one => /^var\(--severity-[a-z]+\)$/.test(one.tone)), 'a severity is drawn in a colour of another scale');
  const states = maps.filter(one => TONE_RULE.test(one.selector));
  assert.ok(states.every(one => !one.tone.includes('--severity-')), 'a state is drawn as a severity');
  assert.ok(maps.indexOf(severities[0]) > maps.indexOf(states.at(-1)), 'a thing with a severity is drawn by its state');
});

check('every tone a status can be drawn in has its place in the one tone map', () => {
  const { TONES } = require('../apps/web/src/features/assets/assets-model.ts');
  const mapped = new Set(topRules.filter(rule => rule.decl['--tone']).flatMap(rule => rule.selectors.map(tidy).map(one => TONE_RULE.exec(one)?.[1]).filter(Boolean)));
  assert.deepEqual(TONES.filter(tone => !mapped.has(tone)), [], 'a tone the models name has no colour in the stylesheet');
});

process.exitCode = 1;
checks.forEach(([name, run]) => {
  try { run(); } catch (error) { console.error(`FAIL ${name}`); throw error; }
});
console.log(`workspace style tests passed (${checks.length} checks)`);
process.exitCode = 0;
