'use strict';
const assert = require('node:assert/strict');

module.exports = function checkQueryEvidence(analyseFlows) {
  function run(body, argument, extra = '') {
    const files = [
      { path: 'screen.ts', text: [
        'import {field} from "./project.js";',
        'function query() { return window.location.search; }',
        'const display = field(' + argument + ');',
        'document.body.innerHTML = display;',
        'field(window.location.search);'
      ].join('\n') },
      { path: 'project.ts', text: 'export function field(raw) { ' + body + ' }' },
      { path: 'changes.ts', text: extra }
    ];
    return analyseFlows(files).flows.filter(f => f.rule === 'SEC-002' && f.path === 'screen.ts' && f.line === 4);
  }

  const init = 'const params = new URLSearchParams(raw); ';
  const get = 'return params.get("note");';
  for (const [argument, entry] of [['window.location.search', 3], ['query()', 2]]) {
    const flows = run(init + get, argument);
    assert(flows.some(f => f.verdict === 'confirmed' && f.trace[0].path === 'screen.ts' && f.trace[0].line === entry &&
      f.trace.some(s => s.path === 'project.ts' && s.role === 'propagation')));
  }
  assert.deepEqual(run(init + get, '"note=fixed"'), []);
  for (const body of [init + 'change(params); ' + get, init + 'params.set("note","fixed"); ' + get,
    'const URLSearchParams = other; ' + init + get, init + 'params.get = other; ' + get]) {
    assert(run(body, 'window.location.search').every(f => f.verdict !== 'confirmed'));
  }
  for (const owner of ['URLSearchParams', 'globalThis.URLSearchParams']) {
    assert(run(init + get, 'window.location.search', owner + '.prototype.get = other;').every(f => f.verdict !== 'confirmed'));
  }
  assert(run(init + get, 'opaque()').every(f => f.verdict !== 'confirmed'));
  assert(run(init + get, '"fixed=1&other=" + location.search').every(f => f.verdict !== 'confirmed'));

  const types = Array.from({ length: 195 }, (_, i) => ({ path: 'types' + i + '.ts',
    text: 'import type { Marker } from "./ui"; export type Local = Marker;' }));
  const result = analyseFlows([
    { path: 'ui.ts', text: 'export interface Marker { name: string }\nexport const slot = "innerHTML";' },
    ...types,
    { path: 'z-use.ts', text: 'import {slot} from "./ui";\nimport {field} from "./spec";\ndocument.body[slot] = field(window.location.search);' },
    { path: 'spec.ts', text: 'export function field(raw) { return new URLSearchParams(raw).get("q"); }' }
  ]);
  assert.equal(result.stats.semantic.files, 192);
  assert.equal(result.stats.semantic.complete, false);
  assert(result.stats.semantic.skippedFiles > 0);
  assert(result.flows.some(f => f.rule === 'SEC-002' && f.verdict === 'confirmed' && f.path === 'z-use.ts' &&
    f.trace.some(s => s.path === 'spec.ts')));
};
