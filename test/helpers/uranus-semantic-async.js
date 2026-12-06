'use strict';
const assert = require('node:assert/strict');

// All strings are compiler input. Expectations describe the value at the final write.
const pick = 'export async function pick(row, show) { if (show) return row.title; return row.fallback; }';
const call = 'pick({title: input, fallback: "start"}, true)';
const cases = [
  ['selected-field', 'input', pick, 'await ' + call],
  ['fixed-field', 'fixed', pick, 'await ' + call.replace('true', 'false')],
  ['nested-adoption', 'input', 'async function first(x) { return x; } export async function pick(row) { return first(row.title); }', 'await ' + call],
  ['sync-forward', 'input', 'async function first(x) { return x; } export function pick(row) { return first(row.title); }', 'await ' + call],
  ['stored-promise', 'input', pick, 'await pending', 'const pending = ' + call + ';'],
  ['local-await', 'input', 'async function first(x) { return x; } export async function pick(row) { const label = await first(row.title); return label; }', 'await ' + call],
  ['split-settlement', 'input', 'async function first(x) { return x; } export async function pick(row, flag) { return flag ? row.title : first(row.title); }', 'await ' + call.replace('true', 'setting')],
  ['maybe-field', 'conditional', pick, 'await ' + call.replace('true', 'setting')],
  ['pending-object', 'opaque', pick, call],
  ['replaced-method', 'opaque', 'const table = { async get(x) { return x; } }; table.get = replacement; export function pick(row) { return table.get(row.title); }', 'await ' + call],
  ['rejected', 'opaque', 'export async function pick(row) { throw row.title; }', 'await ' + call],
  ['interrupted', 'opaque', 'async function fail() { throw 1; } export async function pick(row) { const skipped = await fail(); return row.title; }', 'await ' + call],
  ['finally', 'opaque', 'export async function pick(row) { try { return row.title; } finally { throw 1; } }', 'await ' + call],
  ['thenable', 'opaque', 'export async function pick(row) { return {then(resolve) { resolve(row.title); }}; }', 'await ' + call],
  ['escaped-promise', 'opaque', pick, 'await pending', 'const pending = ' + call + '; configure(pending);'],
  ['extra-modules', 'input', pick, 'await ' + call]
];
// Variations exercise exception evaluation order, method dispatch and branch feasibility.
const variations = [
  ['awaited-guard', 'fixed', 'async function visible() { return false; } export async function pick(row) { if (await visible()) return row.title; return "quiet"; }', 'await ' + call],
  ['method-field', 'input', 'const selectors = {async titleOf({title}) { return title; }}; export function pick(row) { return selectors.titleOf(row); }', 'await ' + call],
  ['discarded-await', 'opaque', 'async function stop() { throw 1; } export async function pick(row) { return (await stop(), row.title); }', 'await ' + call],
  ['rejected-argument', 'opaque', 'async function stop() { throw 1; } function keep(x,y) {return x;} export async function pick(row) { return keep(row.title, await stop()); }', 'await ' + call],
  ['catch-recovery', 'opaque', 'export async function pick(row) { try { return await other(); } catch { return row.title; } }', 'await ' + call],
  ['foreign-promise', 'opaque', 'export async function pick(row) { return Promise.resolve(row.title); }', 'await ' + call],
  ['guarded-rejection', 'input', 'export async function pick(row, show) { if (!show) throw 1; return row.title; }', 'await ' + call],
  ['stored-in-helper', 'input', 'async function first(x) { return x; } export async function pick(row) { const task = first(row.title); return await task; }', 'await ' + call],
  ['default-rejection', 'opaque', 'function stop() { throw 1; } export async function pick(row, flag, extra = stop()) { return row.title; }', 'await ' + call],
  ['intrinsic-exposed', 'opaque', 'configure(Promise.prototype); ' + pick, 'await ' + call],
  ['object-assimilation', 'opaque', 'export async function pick(row) { return row; }', '(await ' + call + ').title']
];
// A separate JavaScript consumer imports a renamed service and observes one
// value at two different kinds of operation. The filesystem contract stays review-only.
const consumers = [
  ['js-fresh-await', 'input', 'const title = await settings.label; return title;'],
  ['js-fresh-conditional', 'fixed', 'return settings.defaultName === "index" ? "fixed" : settings.label;'],
  ['js-fresh-rejection', 'opaque', 'await unknownWork(); return settings.label;'],
  ['js-display-and-open', 'input', 'return settings.label;'],
  ['js-static-name', 'fixed', 'return settings.defaultName;'],
  ['js-unknown-operation', 'opaque', 'return await external(settings.label);']
];
function fixture([name, , moduleText, expression, prelude = '']) {
  if (name.startsWith('js-')) return [
    { path: 'client.js', text: ['import { displayName as choose } from "./names.js";',
      'import {readFile} from "node:fs/promises";', 'const source = document.referrer;',
      'const name = await choose({label:source, defaultName:"index"});',
      'document.body.innerHTML = name;', 'readFile(name);'].join('\n') },
    { path: 'names.js', text: 'export const displayName = async (settings) => {' + moduleText + '};' }
  ];
  return [
    { path: 'view.ts', text: ['import { pick } from "./service.js";', 'export async function render(setting) {',
      'const input = location.hash;', prelude, 'const label = ' + expression + ';', 'document.body.innerHTML = label;', '}'].join('\n') },
    { path: 'service.ts', text: 'export { pick } from "./select.js";' },
    { path: 'select.ts', text: moduleText },
    ...Array.from({ length: name === 'extra-modules' ? 200 : 0 }, (_, i) => ({path: 'schema/t' + i + '.ts', text: 'export type Count = number;'}))
  ];
}
function verify(flows, spec) {
  const [name, expected] = spec;
  if (name.startsWith('js-')) {
    for (const [rule, line] of [['SEC-002', 5], ['SEC-022', 6]]) {
      const hits = flows.filter(f => f.rule === rule && f.path === 'client.js' && f.line === line);
      const evidence = hits.filter(f => f.trace?.[0]?.line === 3 && f.trace[0].path === 'client.js' && f.trace.some(s => s.path === 'names.js'));
      if (expected === 'input') assert(evidence.some(f => f.verdict === (rule === 'SEC-002' ? 'confirmed' : 'needs-validation')), name + rule);
      else if (expected === 'fixed') assert.equal(hits.length, 0, name + rule);
      else assert(!evidence.length && !hits.some(f => f.verdict === 'confirmed'), name + rule);
    }
    return;
  }
  const hits = flows.filter(f => f.rule === 'SEC-002' && f.path === 'view.ts' && f.line === 6);
  const trace = hits.filter(f => f.trace?.[0]?.path === 'view.ts' && f.trace[0].line === 3 && f.trace.some(s => s.path === 'select.ts'));
  if (expected === 'input' || expected === 'conditional') {
    assert(trace.some(f => f.verdict === (expected === 'input' ? 'confirmed' : 'needs-validation')), name);
  } else if (expected === 'fixed') assert.equal(hits.length, 0, name);
  else assert(!hits.some(f => f.verdict === 'confirmed') && !trace.length, name);
}
module.exports = { cases: [...cases, ...variations, ...consumers], fixture, verify };

module.exports.checkBindings = function checkBindings() {
  const ts = require('typescript');
  const { buildSemanticProject } = require('../../apps/api/src/modules/uranus/domain/uranus-ts-project.ts');
  const { globalName } = require('../../apps/api/src/modules/uranus/domain/uranus-ts-symbols.ts');
  for (const [prefix, ambient] of [['', true], ['let document = custom;', false], ['document = custom;', false],
    ['document.body = custom;', false], ['Object.defineProperty(document, "referrer", custom);', false]]) {
    const text = prefix + '\ndocument.body.innerHTML = "text";\ndocument.referrer;';
    const project = buildSemanticProject([{path: 'app.js', text}], () => false);
    const access = project.files[0].statements.at(-1).expression;
    assert(ts.isPropertyAccessExpression(access));
    assert.equal(globalName(access.expression, 'document', project.checker), ambient, prefix);
  }
};
