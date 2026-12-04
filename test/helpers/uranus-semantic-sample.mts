// Replay one inert compiler case per fresh process against a trusted Uranus checkout.
import { createRequire } from 'node:module';
import { resolve } from 'node:path';
import type { analyseOffThread as worker } from '../../apps/api/src/modules/uranus/application/audit-worker.ts';
const require = createRequire(import.meta.url);
const { cases, fixture, verify } = require('./uranus-semantic-async.js');
const [root, name, check] = process.argv.slice(2);
if (!root || !name) throw Error('Expected trusted engine checkout and case name');
const spec = cases.find(([id]: [string]) => id === name);
if (!spec) throw Error('Unknown fixture');
const analyse: typeof worker = require(resolve(root, 'apps/api/src/modules/uranus/application/audit-worker.ts')).analyseOffThread;
const files = fixture(spec);
const stages: string[] = [];
const start = performance.now(), cpu = process.cpuUsage();
const result = await analyse({files}, {onStage: stage => { stages.push(stage); }});
const usage = process.cpuUsage(cpu);
const elapsed = performance.now() - start, rss = process.resourceUsage().maxRSS;
const findings = result.findings.filter(f => f.rule === 'SEC-002' || f.rule === 'SEC-022');
if (check === '--check') {
  verify(findings, spec);
  if (stages.join() !== 'analysing') throw Error('Fallback worker execution');
}
console.log(JSON.stringify({name, ms: elapsed, cpu: (usage.user + usage.system) / 1000, rss, stages,
  semantic: result.engine.traced.semantic, findings: findings.map(f => ({
    id: f.id, path: f.path, line: f.line, rule: f.rule, verdict: f.verdict,
    trace: f.trace?.map(s => ({path: s.path, line: s.line, role: s.role}))
  }))}));
