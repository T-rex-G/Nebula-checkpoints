'use strict';
const assert = require('node:assert/strict');

function fixture(options = {}) {
  const { body = 'return enabled ? record.label : record.caption;', member = 'take(record, enabled) {' + body + '}',
    side = '', flag = 'true', argument = 'origin()', key = 'take', siblings = 0 } = options;
  return [
    { path: 'app.ts', text: [
      'import { choose } from "./facade.js";',
      'import { readFile } from "node:fs/promises";',
      'function origin() { return location.hash; }',
      'const selected = choose({label:' + argument + ', caption:"fixed"}, ' + flag + ');',
      'document.body.innerHTML = selected;',
      'readFile(selected);'
    ].join('\n') },
    { path: 'facade.ts', text: 'export { choose } from "./pick.js";' },
    { path: 'pick.ts', text: [
      'import { project } from "./field.js";',
      'const table = {' + member + '};',
      side,
      'export function choose(record, enabled) { return table.' + key + '(record, enabled); }'
    ].join('\n') },
    { path: 'field.ts', text: 'export function project(record, flag) { return flag ? record.label : record.caption; }' },
    ...Array.from({ length: siblings }, (_, i) => ({ path: 'types/t' + i + '.ts', text: 'export type Count = number;' }))
  ];
}

module.exports = function checkDispatch(analyseFlows) {
  for (const options of [{}, { member: 'take: (record, flag) => project(record, flag)' },
    { member: 'take: project' }, { member: 'project', key: 'project' }, { siblings: 200 }]) {
    const { flows } = analyseFlows(fixture(options));
    for (const [rule, verdict] of [['SEC-002', 'confirmed'], ['SEC-022', 'needs-validation']]) {
      const f = flows.find(flow => flow.rule === rule && flow.verdict === verdict &&
        flow.trace[0]?.path === 'app.ts' && flow.trace[0].line === 3 && flow.trace.some(s => s.path === 'pick.ts'));
      assert(f, rule + ' retains the call-site source and resolved implementation');
    }
  }
  for (const options of [{ flag: 'false' }, { argument: '"fixed"' }, { side: 'use(table);' },
    { side: 'table.take = other;' }, { side: 'table[key] = other;' }, { side: 'export { table };' },
    { side: 'const copy = table; change(copy);' }, { side: 'const f = table.take; use(f);' },
    { member: '...other, take: project' }, { member: 'get take() { return project; }' },
    { member: 'take: project, leak() { return this; }', side: 'change(table.leak());' },
    { member: 'take: project, take: other' }]) {
    const { flows } = analyseFlows(fixture(options));
    assert(!flows.some(f => f.trace.some(s => s.path === 'pick.ts') && f.trace[0]?.path === 'app.ts'), JSON.stringify(options));
  }
};
module.exports.fixture = fixture;
