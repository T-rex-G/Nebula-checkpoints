// Replay one inert compiler case per fresh process against a trusted Uranus checkout.
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';
import type { analyseOffThread as worker } from '../../apps/api/src/modules/uranus/application/audit-worker.ts';
const require = createRequire(import.meta.url);
const { cases, fixture, verify } = require('./uranus-semantic-async.js');
const [root, name, check] = process.argv.slice(2);
if (!root || !name) throw Error('Expected trusted engine checkout and case name');
const summaries = require('./uranus-return-summary.js');
const summary = name.startsWith('summary-') ? name.slice(8) : undefined;
const spec = cases.find(([id]: [string]) => id === name);
if (summary ? ![...summaries.names, 'cold', 'capacity'].includes(summary) : !spec) throw Error('Unknown fixture');
const analyse: typeof worker = require(resolve(root, 'apps/api/src/modules/uranus/application/audit-worker.ts')).analyseOffThread;
const files = summary ? summaries.fixture(summary) : fixture(spec);
const stages: string[] = [];
const start = performance.now(), cpu = process.cpuUsage();
const result = await analyse({files}, {onStage: stage => { stages.push(stage); }});
const usage = process.cpuUsage(cpu);
const elapsed = performance.now() - start, rss = process.resourceUsage().maxRSS;
const findings = result.findings.filter(f => f.rule === 'SEC-002' || f.rule === 'SEC-022');
if (check === '--check') {
  if (summary) summaries.verify(findings, result.engine.traced.semantic, summary);
  else verify(findings, spec);
  if (stages.join() !== 'analysing') throw Error('Fallback worker execution');
}
console.log(JSON.stringify({name, ms: elapsed, cpu: (usage.user + usage.system) / 1000, rss, stages,
  findingsDigest: summary ? createHash('sha256').update(JSON.stringify(result.findings)).digest('hex') : undefined,
  semantic: result.engine.traced.semantic, findings: findings.map(f => ({
    id: f.id, path: f.path, line: f.line, rule: f.rule, verdict: f.verdict,
    trace: f.trace?.map(s => ({path: s.path, line: s.line, role: s.role}))
  }))}));
