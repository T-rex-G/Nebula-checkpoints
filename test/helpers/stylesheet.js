'use strict';
/*
 * The page's stylesheet as its syntax tree, for the checks that hold its
 * cascade: rules by selector, declarations by property, the at-rules that
 * hold them, and keyframes by name. Parsed by postcss, as a browser would
 * read it, so a check asks the tree what a rule declares rather than
 * matching the text it happens to be written in -- a comment, a line break
 * or a second rule for the same selector no longer moves the answer.
 *
 * The page's stylesheet is seven files, read in the order account.css takes
 * them in (it is the one the page loads): the design tokens, the signed-in
 * workspace, Neural's workbench, the controls, the charts, the Overview, then
 * its own rules. Asked for no file by name, a check is given
 * all as one tree, so a token declared in the first resolves for a rule in the
 * others and a rule's place in the cascade counts the files before it.
 */
const fs = require('node:fs');
const path = require('node:path');
const postcss = require('postcss');

const STYLES = path.join(__dirname, '..', '..', 'apps', 'web', 'src', 'styles');
const parsed = new Map();

/* The files of the page's stylesheet, in the order the page loads them. */
const PAGE_SHEETS = Object.freeze(['tokens.css', 'workspace.css', 'neural.css', 'controls.css', 'charts.css', 'overview.css', 'account.css']);
/* One file of the stylesheet as its tree, handed straight to the parser and parsed once. */
function file(name) {
  if (!parsed.has(name)) parsed.set(name, postcss.parse(fs.readFileSync(path.join(STYLES, name), 'utf8'), { from: name }));
  return parsed.get(name);
}
/* Where each file starts in the page's stylesheet, so a place in a later file is after every place in an earlier one. */
const starts = new Map();
let length = 0;
for (const name of PAGE_SHEETS) { starts.set(name, length); length += file(name).source.input.css.length + 1; }

/* A stylesheet: one file of it by name, or the page's whole stylesheet, its files' rules in the order the page loads them. */
function sheet(name = '') {
  if (name) return file(name);
  if (!parsed.has('')) {
    const whole = postcss.root();
    /* Copies, so that a file asked for by name afterwards still holds its own rules. */
    for (const one of PAGE_SHEETS) whole.append(file(one).clone().nodes);
    parsed.set('', whole);
  }
  return parsed.get('');
}

/* Where a node stands in the stylesheet it was read from: in the page's, after everything in the files before its own. */
function placeOf(node) {
  const from = node.source && node.source.input ? path.basename(String(node.source.input.file || node.source.input.from || '')) : '';
  return (starts.get(from) || 0) + node.source.start.offset;
}

/* The at-rules a node sits inside, nearest first, as "name params". */
function within(node) {
  const out = [];
  for (let at = node.parent; at && at.type !== 'root'; at = at.parent) if (at.type === 'atrule') out.push(`${at.name} ${at.params}`.trim());
  return out;
}

/*
 * Every style rule, in source order: its selector, its declarations, where it
 * stands in the sheet, and the at-rules around it. Keyframe steps are rules
 * too, under their @keyframes.
 */
function rules(root = sheet()) {
  const out = [];
  root.walkRules(rule => {
    const declarations = rule.nodes.filter(node => node.type === 'decl');
    out.push({
      selector: rule.selector.trim(),
      selectors: rule.selectors.map(one => one.trim()).filter(Boolean),
      declarations,
      /* What it declares, property by property: the last of each wins, as in the cascade. */
      decl: Object.fromEntries(declarations.map(d => [d.prop.toLowerCase(), d.value + (d.important ? ' !important' : '')])),
      at: placeOf(rule),
      within: within(rule),
      rule
    });
  });
  return out;
}

/* Every declaration, with the rule and at-rules it sits in. */
function declarations(root = sheet()) {
  const out = [];
  root.walkDecls(decl => {
    out.push({ prop: decl.prop, value: decl.value, important: Boolean(decl.important), selector: decl.parent && decl.parent.type === 'rule' ? decl.parent.selector : '', within: within(decl), decl });
  });
  return out;
}

/* The steps of one @keyframes, by name: each step's selector (from, to, 50%) and what it declares. */
function keyframes(name, root = sheet()) {
  let found = null;
  root.walkAtRules(/keyframes$/i, at => { if (at.params.trim() === name) found = at; });
  if (!found) return null;
  return found.nodes.filter(node => node.type === 'rule').map(step => ({
    selector: step.selector.trim(),
    decl: Object.fromEntries(step.nodes.filter(node => node.type === 'decl').map(d => [d.prop.toLowerCase(), d.value]))
  }));
}

/* Every at-rule of a kind (media, supports, keyframes...), with what it holds. */
function atRules(kind, root = sheet()) {
  const out = [];
  root.walkAtRules(kind, at => out.push({ name: at.name, params: at.params, at: placeOf(at), node: at }));
  return out;
}

/* The custom properties each value calls for with var(): name, and whether a fallback follows. */
function varCalls(value) {
  const out = [];
  const parsedValue = String(value);
  let from = 0;
  for (;;) {
    const at = parsedValue.indexOf('var(', from);
    if (at < 0) return out;
    let depth = 0;
    let end = at + 4;
    for (; end < parsedValue.length; end += 1) {
      const ch = parsedValue[end];
      if (ch === '(') depth += 1;
      else if (ch === ')') { if (depth === 0) break; depth -= 1; }
    }
    const inner = parsedValue.slice(at + 4, end);
    const comma = inner.indexOf(',');
    out.push({ name: (comma < 0 ? inner : inner.slice(0, comma)).trim(), fallback: comma >= 0 });
    from = at + 4;
  }
}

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

module.exports = { sheet, rules, declarations, keyframes, atRules, varCalls, literals, PAGE_SHEETS };
