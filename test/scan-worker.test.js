'use strict';
/*
 * The NX-5 scan worker (ADR-113) against a broker of the test's own: it reads
 * only what the broker serves, runs Uranus 3.0.0 unchanged, publishes real
 * findings with an honest coverage, stops when the broker says stop, and ends
 * a scan it cannot finish with the reason. Every file is a synthetic fixture.
 */
const assert = require('node:assert/strict');
const { execFileSync, spawn } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const { createServer } = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { Worker } = require('node:worker_threads');
const { RULESET_DIGEST } = require('../apps/api/src/modules/uranus/domain/uranus-ruleset.ts');
const { analyse } = require('../apps/api/src/modules/uranus/application/audit-engine.ts');
const { auditRepository } = require('../apps/api/src/modules/uranus/application/audit-repository.ts');
const {
  advisoryClaims, MAX_ADVISORIES, boundPublication, brokerReader, coverageOf, createBroker, deadlineSeconds, findingRows, runOnce, evidenceOf, jsonbBytes, EVIDENCE_TEXT_BUDGET,
  heartbeatEvery, progressOf, PROGRESS_STAGES, DEFAULT_HEARTBEAT_MS, readLimits, readingReserveMs, notGiven, TIME_SKIP, MAX_TEXTS_PER_QUERY, scanBudget, SCAN_TRACE_HEAP_SHARE,
  SMALL_HOST_TRACE_HEAP_SHARE, SMALL_HOST_BYTES, traceHeapShareFor, memoryOf, releasedPaths, PUBLICATION_LIMIT_BYTES, MAX_PUBLISHED_FINDINGS, repositorySla
} = require('../apps/api/src/modules/uranus/application/scan-worker.ts');
const { componentInventory, lockUnread, lockWatch, MAX_COMPONENTS } = require('../apps/api/src/modules/uranus/application/scan-inventory.ts');
const { LOCK_PARSERS } = require('../apps/api/src/modules/uranus/domain/dependencies.ts');
const { isUnreadable } = require('../apps/api/src/modules/uranus/domain/ecosystems.ts');
const { plausibleSecret } = require('../apps/api/src/modules/quasar/domain.ts');
const { suppression } = require('../apps/api/src/modules/uranus/domain/audit-text.ts');
const { LIMITS } = require('../apps/api/src/modules/uranus/domain/audit-files.ts');
const { POLICY_PATHS: LICENCE_PATHS } = require('../apps/api/src/modules/uranus/domain/licences.ts');
const { BUDGET } = require('../apps/api/src/modules/uranus/application/audit-worker.ts');
const { POLICY_PATH } = require('../apps/api/src/modules/kepler/domain.ts');

const COMMIT = 'a'.repeat(40);
const sha = n => String(n).padStart(40, '0');
const FILES = {
  [sha(1)]: { path: 'src/server.js', text: [
    "const express = require('express');",
    "const { exec } = require('child_process');",
    'const app = express();',
    "app.get('/run', (req, res) => {",
    '  exec(req.query.cmd, (error, out) => res.send(out));',
    '});',
    'app.listen(3000);',
    ''
  ].join('\n') },
  [sha(2)]: { path: 'package.json', text: JSON.stringify({ name: 'fixture', dependencies: { express: '4.17.1' } }) },
  /* A source path whose content is not text: read, and counted as unreadable. */
  [sha(3)]: { path: 'src/packed.js', binary: true }
};

/* A broker of the test's own: what it was asked, and what it answers. */
function broker({ treeStatus = 200, heartbeat = 200, heartbeatBody = null, blobDelayMs = 0, publishStatus = 200, publishBody = null, componentsStatus = 200, componentsBody = { kept: true }, files = FILES, seconds = 600 } = {}) {
  const calls = [];
  const api = {
    calls,
    async call(method, path, lease, body) {
      calls.push({ method, path, lease, body });
      if (path.endsWith('/claim')) return { status: 200, body: { scanId: 's1', leaseToken: 'lease-token-0123456789abcdef0123456789', commit: COMMIT, budget: { files: 100, bytes: 1048576, seconds, attempts: 3 } } };
      if (path.endsWith('/heartbeat')) return { status: heartbeat, body: heartbeatBody };
      if (path.endsWith('/tree')) {
        if (treeStatus !== 200) return { status: treeStatus, body: null };
        return { status: 200, body: {
          entries: Object.entries(files).map(([id, file]) => ({ path: file.path, sha: id, size: 100 })),
          skipped: [{ path: 'link-to-secrets', reason: 'symlink' }, { path: 'vendor/sub', reason: 'submodule' }],
          truncated: false
        } };
      }
      const blob = path.match(/\/blob\/([0-9a-f]{40})$/);
      if (blob) {
        if (blobDelayMs) await new Promise(resolve => setTimeout(resolve, blobDelayMs));
        const file = files[blob[1]];
        return { status: 200, body: file && !file.binary ? { text: file.text } : { binary: true } };
      }
      if (path.endsWith('/components')) return { status: componentsStatus, body: componentsBody };
      if (path.endsWith('/publish')) return { status: publishStatus, body: publishBody };
      if (path.endsWith('/end')) return { status: 200, body: null };
      return { status: 404, body: null };
    }
  };
  return api;
}

(async () => {
  /* ---- A scan: read through the broker only, real findings, honest coverage ------------------ */
  const plain = broker();
  /* No egress of its own: every outbound path of this thread throws while the scan runs, and none is taken. */
  const egress = [];
  const outbound = [[globalThis, 'fetch'], ...['request', 'get'].flatMap(name => [[require('node:http'), name], [require('node:https'), name]]),
    [require('node:net'), 'connect'], [require('node:net'), 'createConnection'], [require('node:tls'), 'connect']];
  const originals = outbound.map(([owner, name]) => owner[name]);
  for (const [owner, name] of outbound) owner[name] = () => { egress.push(name); throw new Error(`egress: ${name}`); };
  try {
    assert.equal(await runOnce({ broker: plain, worker: 'test-worker' }), 'published');
  } finally {
    outbound.forEach(([owner, name], index) => { owner[name] = originals[index]; });
  }
  assert.deepEqual(egress, [], 'the scan reaches nothing but the broker it was given');
  assert(plain.calls.every(call => call.path.startsWith('/internal/scans/v1/')), 'the broker is the only thing asked');
  assert(plain.calls.filter(call => !call.path.endsWith('/claim')).every(call => call.lease === 'lease-token-0123456789abcdef0123456789'), 'every step carries the lease');
  const published = plain.calls.find(call => call.path.endsWith('/publish')).body;
  /* The inventory (ADR-114 §1): the engine's components, each with the file the broker released, before the findings. */
  const inventoried = plain.calls.findIndex(call => call.path === '/internal/scans/v1/s1/components');
  assert(inventoried > 0 && inventoried < plain.calls.findIndex(call => call.path.endsWith('/publish')), 'the inventory goes before the publication');
  assert.deepEqual(plain.calls[inventoried].body, { listed: 1, components: [
    { ecosystem: 'npm', name: 'express', version: '4.17.1', purl: 'pkg:npm/express@4.17.1', source: 'pin', direct: true, dev: false, path: 'package.json' }
  ] });
  assert.equal(published.engine.version, '3.3.0', 'Uranus 3.3.0');
  assert.match(RULESET_DIGEST, /^[0-9a-f]{64}$/);
  assert.equal(published.engine.ruleset, RULESET_DIGEST, 'the publication names the ruleset it ran');
  assert.deepEqual(plain.calls.find(call => call.path.endsWith('/claim')).body.engine, { name: 'Uranus', version: '3.3.0', ruleset: RULESET_DIGEST },
    'the claim declares the engine and ruleset the broker binds the scan to');
  assert(published.findings.some(finding => finding.path === 'src/server.js' && ['critical', 'serious'].includes(finding.severity)),
    `a command built from the request is found: ${JSON.stringify(published.findings.map(f => [f.ruleId, f.severity, f.path]))}`);
  for (const finding of published.findings) {
    assert(/^[A-Za-z0-9_-]{1,128}$/.test(finding.findingId) && ['critical', 'serious', 'warning'].includes(finding.severity));
    assert(!JSON.stringify(finding).includes('exec(req.query.cmd'), 'no source text is published');
  }
  /* Evidence (version 1): how the finding was reached, the places it names, never the source. */
  const traced = published.findings.find(finding => finding.path === 'src/server.js' && finding.evidence && finding.evidence.kind === 'traced');
  assert(traced, `a traced finding carries its evidence: ${JSON.stringify(published.findings.map(f => f.evidence && f.evidence.kind))}`);
  assert.equal(traced.evidence.v, 1);
  assert(traced.evidence.trace.length >= 2 && traced.evidence.trace.every(step => step.path === 'src/server.js' && step.line >= 1 && step.line <= 8),
    `every step names a released file and a line inside it: ${JSON.stringify(traced.evidence.trace)}`);
  assert(['entrypoint', 'sink'].every(role => traced.evidence.trace.some(step => step.role === role)), 'the flow runs from an entry point to a sink');
  assert.equal(traced.evidence.reach && traced.evidence.reach.route, '/run', 'and is reached from the route');
  /* A note in the scanned code decides nothing here: what it waives is published under the same id, and says that it was. */
  {
    const note = `// nv-audit-ignore ${traced.ruleId} -- operators alone reach this`;
    const text = FILES[sha(1)].text.replace('res.send(out));', `res.send(out)); ${note}`);
    const noted = broker({ files: { ...FILES, [sha(1)]: { ...FILES[sha(1)], text } } });
    assert.equal(await runOnce({ broker: noted, worker: 'test-worker' }), 'published');
    const { findings } = noted.calls.find(call => call.path.endsWith('/publish')).body;
    const ids = list => list.map(one => one.findingId).sort();
    assert.deepEqual(ids(findings), ids(published.findings), 'a note takes nothing out of a result');
    const waived = findings.find(one => one.findingId === traced.findingId);
    assert.deepEqual([waived.severity, waived.verdict, waived.evidence.waived], [traced.severity, traced.verdict, 'source']);
    assert(published.findings.every(one => !Object.hasOwn(one.evidence ?? {}, 'waived')), 'and of one that nobody waived nothing is said');
    assert.equal(published.coverage.waived, 'listed', 'the result says so: one from before it was is compared with none since');
    assert(!JSON.stringify(findings).includes('operators alone'), 'the words of the note are the source\'s, and stay there');
    /* What the repository's own policy file clears is told as that. */
    assert.equal(evidenceOf({ evidence: 'fact', rule: 'LIC-001', suppression: { reason: 'Legal said yes', line: null, policy: LICENCE_PATHS[0] } }).waived, 'policy');
  }
  /* No audit policy file in the whole tree: the defaults apply, and the result says so. */
  assert.deepEqual(published.coverage.sla, { critical: 7, serious: 30, warning: 90, source: 'default' });
  /* The repository's own clock (Kepler): its days by severity, an alias read as the severity it names. */
  const clocked = broker({ files: { ...FILES, [sha(9)]: { path: POLICY_PATH, text: JSON.stringify({ sla: { critical: 3, high: 14, warning: 60 } }) } } });
  assert.equal(await runOnce({ broker: clocked, worker: 'test-worker' }), 'published');
  assert.deepEqual(clocked.calls.find(call => call.path.endsWith('/publish')).body.coverage.sla, { critical: 3, serious: 14, warning: 60, source: 'repository' });
  /* The policy file is counted in the class the engine selects it in: first, with the manifests. */
  const clockedClasses = clocked.calls.find(call => call.path.endsWith('/publish')).body.coverage.classes;
  assert.deepEqual(clockedClasses.manifests, { inTree: 2, released: 2 }, 'the audit policy file counts with the manifests');
  assert.deepEqual(clockedClasses.scripts_and_config, published.coverage.classes.scripts_and_config, 'and not with the scripts and config');
  const tree = (paths = []) => ({ entries: paths.map((one, at) => ({ path: one, sha: sha(at), size: 1 })), released: new Set(), notFollowed: 0 });
  const slaOf = (policy, observed = tree(['src/server.js']), truncated = false) => repositorySla({ policy }, observed, truncated);
  assert.deepEqual(slaOf({ source: 'repository', sla: { critical: 1, serious: 365, warning: 90 } }), { sla: { critical: 1, serious: 365, warning: 90, source: 'repository' } });
  const defaults = { critical: 7, serious: 30, warning: 90 };
  assert.deepEqual(slaOf({ source: 'invalid', sla: defaults }), { sla: { ...defaults, source: 'invalid' } }, 'a file that could not be read: the defaults, said so');
  assert.deepEqual(slaOf({ source: 'default', sla: defaults }), { sla: { ...defaults, source: 'default' } }, 'a whole tree with no file: the defaults');
  /* Whose days apply is not known where the tree was cut short, or holds a policy file the run did not read. */
  assert.deepEqual(slaOf({ source: 'default', sla: defaults }, tree(['src/server.js']), true), {}, 'a tree cut short may hold the file');
  assert.deepEqual(slaOf({ source: 'default', sla: defaults }, tree(['src/server.js', POLICY_PATH])), {}, 'a file in the tree not read is not "none"');
  for (const policy of [
    { source: 'elsewhere', sla: { critical: 7, serious: 30, warning: 90 } },
    { source: 'repository', sla: { critical: 0, serious: 30, warning: 90 } },
    { source: 'repository', sla: { critical: 7, serious: 366, warning: 90 } },
    { source: 'repository', sla: { critical: 7.5, serious: 30, warning: 90 } },
    { source: 'repository', sla: { critical: 7, serious: 30 } },
    { source: 'repository' },
    null
  ]) assert.deepEqual(slaOf(policy), {}, JSON.stringify(policy));
  assert.deepEqual(repositorySla(null, tree(), false), {});
  /* Coverage by class, under the engine's own selection, named by its ruleset. */
  assert.deepEqual(published.coverage.policy, { name: 'uranus-selection', ruleset: RULESET_DIGEST });
  assert.deepEqual(published.coverage.classes.application_source, { inTree: 2, released: 1 }, 'two source files listed, one released as text');
  assert.deepEqual(published.coverage.classes.manifests, { inTree: 1, released: 1 });
  assert.equal(published.coverage.ineligible.not_followed, 2, 'the symlink and the submodule');
  assert.equal(published.coverage.complete, false, 'a symlink and a submodule not followed, and a binary file, leave it incomplete');
  for (const reason of ['skipped_symlink', 'skipped_submodule', 'unreadable_files', 'dependency_advisories_not_checked']) {
    assert(published.coverage.limits.includes(reason), `${reason} in ${published.coverage.limits}`);
  }
  /* The trace's own ledger: the one server file traced, nothing cut, and no analysis limit. */
  assert.deepEqual(published.coverage.analysis, { traced: { javascript: 1, python: 0, go: 0, java: 0, php: 0 }, cut: 0, truncated: 0, failed: 0 });
  assert(!published.coverage.limits.some(limit => limit.startsWith('analysis_')), `${published.coverage.limits}`);

  /*
   * ---- A scan with little time left traces what it can, and says the trace was cut ---------------------------
   * The trace's deadline is what is left of the scan's time less what the rest of the analysis, a rules-only rerun
   * and the publication may take: a 60-second scan has none to trace in. It still publishes what the rules found,
   * every file read, and says the trace stopped at its time limit, never complete.
   */
  {
    const short = broker({ seconds: 60 });
    assert.equal(await runOnce({ broker: short, worker: 'test-worker', log: () => {} }), 'published');
    const { coverage: cut, findings } = short.calls.find(call => call.path.endsWith('/publish')).body;
    assert.equal(cut.read, published.coverage.read, 'every file read as before');
    assert(cut.limits.includes('analysis_time_limit'), `the limit says why: ${cut.limits}`);
    assert.deepEqual(cut.analysis, { traced: { javascript: 0, python: 0, go: 0, java: 0, php: 0 }, cut: 1, truncated: 0, failed: 0 }, 'the server file cut, not traced');
    assert(!findings.some(finding => finding.evidence && finding.evidence.kind === 'traced'), 'no traced finding from a trace that never ran');
    assert(findings.some(finding => finding.path === 'src/server.js'), 'the rules still read the file');
  }

  /* ---- The broker says stop: nothing is published ---------------------------------------------- */
  const fenced = broker({ heartbeat: 409, blobDelayMs: 40 });
  assert.equal(await runOnce({ broker: fenced, worker: 'test-worker', heartbeatMs: 5 }), 'stopped');
  assert(!fenced.calls.some(call => call.path.endsWith('/publish')), 'a stopped scan publishes nothing');
  /* A publication the broker refuses at the last step (authority gone): stopped, nothing else sent. */
  const late = broker({ publishStatus: 409 });
  assert.equal(await runOnce({ broker: late, worker: 'test-worker' }), 'stopped');
  assert(!late.calls.some(call => call.path.endsWith('/end')));

  /*
   * ---- Lapsed or stopped: the plane's code says which --------------------------------------------
   * SCAN_LEASE_LAPSED is a lease that ran out; SCAN_STOPPED (or no code) is a scan cancelled, fenced or out of time.
   * Each is logged once, with the scan, the outcome, the code and the stage, and nothing else.
   */
  {
    const logged = [];
    const lapsedBeat = broker({ heartbeat: 409, heartbeatBody: { code: 'SCAN_LEASE_LAPSED', message: 'The scan is no longer held by this lease.' }, blobDelayMs: 40 });
    assert.equal(await runOnce({ broker: lapsedBeat, worker: 'test-worker', heartbeatMs: 5, log: line => logged.push(line) }), 'lapsed');
    assert(!lapsedBeat.calls.some(call => call.path.endsWith('/publish') || call.path.endsWith('/end')), 'a lapsed lease publishes and ends nothing');
    assert.deepEqual(logged.map(line => [line.event, line.outcome, line.code]),
      [['scan-heartbeat-refused', 'lapsed', 'SCAN_LEASE_LAPSED'], ['scan-worker-finished', 'lapsed', 'SCAN_LEASE_LAPSED']]);
    assert(logged.every(line => line.scanId === 's1' && PROGRESS_STAGES.includes(line.stage)));
    assert(logged.every(line => Object.keys(line).sort().join() === 'code,event,outcome,scanId,stage'), 'the log line holds those five and nothing else');
    const lapsedPublish = broker({ publishStatus: 409, publishBody: { code: 'SCAN_LEASE_LAPSED' } });
    assert.equal(await runOnce({ broker: lapsedPublish, worker: 'test-worker', log: () => {} }), 'lapsed');
    const stoppedPublish = broker({ publishStatus: 409, publishBody: { code: 'SCAN_STOPPED', reason: 'cancelled' } });
    const said = [];
    assert.equal(await runOnce({ broker: stoppedPublish, worker: 'test-worker', log: line => said.push(line) }), 'stopped');
    assert.deepEqual(said, [{ event: 'scan-worker-finished', scanId: 's1', outcome: 'stopped', code: 'SCAN_STOPPED', stage: 'publishing' }]);
  }

  /* ---- A scan it cannot finish ends with its reason ------------------------------------------- */
  const unreachable = broker({ treeStatus: 502 });
  assert.equal(await runOnce({ broker: unreachable, worker: 'test-worker' }), 'failed');
  assert.deepEqual(unreachable.calls.find(call => call.path.endsWith('/end')).body, { reason: 'source_unavailable' });
  /*
   * The plane's own unavailability (503 from its store, 408 from its request clock), or a broker that cannot be reached, says
   * nothing of the source: the attempt ends nothing and is left to lapse, and the plane gives the scan another attempt.
   */
  const gone = broker();
  const answerOf = gone.call;
  gone.call = async (method, route, ...rest) => { if (route.endsWith('/tree')) throw new TypeError('fetch failed'); return answerOf(method, route, ...rest); };
  for (const busy of [broker({ treeStatus: 503 }), broker({ treeStatus: 408 }), gone]) {
    const said = [];
    assert.equal(await runOnce({ broker: busy, worker: 'test-worker', log: line => said.push(line) }), 'lapsed');
    assert(!busy.calls.some(call => call.path.endsWith('/end') || call.path.endsWith('/publish')), 'a busy plane: nothing is ended or published');
    assert.equal(said.at(-1).code, 'BROKER_UNAVAILABLE');
  }
  const broken = broker();
  assert.equal(await runOnce({ broker: broken, worker: 'test-worker', audit: async () => { throw new Error('engine'); } }), 'failed');
  assert.deepEqual(broken.calls.find(call => call.path.endsWith('/end')).body, { reason: 'engine_error' });
  /*
   * The lookups end in time for the analysis and the publication: a first question that takes their time leaves the rest
   * unasked and unavailable, and the scan publishes with its advisories said to be unchecked.
   */
  {
    let clock = 0;
    const slow = broker();
    const answerOf = slow.call;
    slow.call = async (method, route, ...rest) => {
      if (route.endsWith('/lookups')) clock += 400_000;
      return answerOf(method, route, ...rest);
    };
    assert.equal(await runOnce({ broker: slow, worker: 'test-worker', now: () => clock, log: () => {} }), 'published');
    assert.equal(slow.calls.filter(call => call.path.endsWith('/lookups')).length, 1, 'no question is asked past the lookups\' time');
    assert(slow.calls.find(call => call.path.endsWith('/publish')).body.coverage.limits.includes('dependency_advisories_not_checked'));
  }
  /* What a scan learnt of KEV and EPSS is under its own owner's consent: the next scan, another owner's, starts with none. */
  const caches = [];
  const learning = async ({ intelCache }) => {
    caches.push({ cache: intelCache, held: intelCache.epss.size + (intelCache.kev ? 1 : 0) });
    intelCache.epss.set('CVE-2021-23337', { epss: 0.9, percentile: 0.99, at: Date.now() });
    intelCache.kev = { at: Date.now(), entries: new Map() };
    throw new Error('enough');
  };
  for (const other of [broker(), broker()]) assert.equal(await runOnce({ broker: other, worker: 'test-worker', audit: learning, log: () => {} }), 'failed');
  assert.deepEqual(caches.map(one => one.held), [0, 0]);
  assert.notEqual(caches[0].cache, caches[1].cache);

  const idle ={ async call() { return { status: 204, body: null }; } };
  assert.equal(await runOnce({ broker: idle, worker: 'test-worker' }), 'idle');
  /* A broker that will not run this engine or ruleset: refused, and nothing read. */
  const pinned = { calls: 0, async call() { this.calls += 1; return { status: 409, body: null }; } };
  assert.equal(await runOnce({ broker: pinned, worker: 'test-worker' }), 'refused');
  assert.equal(pinned.calls, 1);

  /* ---- The publication's bound, and the rows it holds ----------------------------------------- */
  const rows = findingRows([
    { id: 'abc', rule: 'r1', category: 'c', severity: 'warning', verdict: 'v', title: 't', why: 'w', fix: 'f', path: 'a.js', line: 3 },
    { id: 'not a safe id!', rule: 'r2', category: 'c', severity: 'critical', verdict: 'v', title: 't', why: 'w', fix: 'f', path: null, line: 0 },
    { id: 'x', severity: 'unknown' }
  ]);
  assert.equal(rows.length, 2, 'a severity Uranus does not have is not a finding');
  assert.match(rows[1].findingId, /^[0-9a-f]{64}$/, 'an id outside the stored shape is hashed');
  assert.equal(rows[1].line, null);
  assert.equal(rows[0].evidence, null, 'a finding that does not say how it was reached has no evidence');
  const kept = findingRows([{ id: 'e1', rule: 'r', category: 'c', severity: 'serious', verdict: 'v', title: 't', why: 'w', fix: 'f', path: 'a.js', line: 2, evidence: 'traced',
    trace: [...Array.from({ length: 40 }, (_, n) => ({ path: 'a.js', line: n + 1, role: 'propagation', note: 'n'.repeat(500) })), { path: '', line: 1, role: 'sink', note: '' }],
    reach: { method: 'POST', route: '/x', auth: 'maybe', framework: 'express' }, detail: { credential: 'AWS access key', value: 'AKIA-not-kept' } }])[0].evidence;
  assert.equal(kept.trace.length, 32, 'a trace keeps its first 32 steps');
  assert.equal(kept.traceTruncated, true, 'and says it was cut');
  assert(kept.trace.every(step => step.note.length <= 200));
  assert.equal(kept.reach, undefined, 'a guard Uranus does not name is not kept');
  assert.deepEqual(kept.subject, { credential: 'AWS access key' }, 'the kind of credential, never a value');
  /* A dependency finding's advisories (ADR-114 §5): the engine's list, sent as a claim beside the package version it names. */
  /* Fixtures: lodash 4.17.20's real advisory and its CVE alias (OSV GHSA-35jh-r3h4-6jhm), a malicious-package id, and ids out of grammar. */
  const PACKAGE = { ecosystem: 'npm', package: 'lodash', version: '4.17.20' };
  const GHSA = 'GHSA-35jh-r3h4-6jhm';
  const CVE = 'CVE-2021-23337';
  const MALICIOUS = 'MAL-2024-1';
  const lodash = { subject: PACKAGE };
  const claimsOf = (rule, advisories, evidence = lodash) => advisoryClaims({ rule, detail: { advisories } }, evidence);
  const listed = [{ id: GHSA, cve: CVE }, { id: GHSA, cve: null }, { id: '1bad-id' }, { id: MALICIOUS, cve: 'cve-2024-1' }, 'not an advisory'];
  assert.deepEqual(claimsOf('DEP-003', listed), [{ id: GHSA, cve: CVE }, { id: MALICIOUS, cve: null }],
    'each id once, an id out of grammar left out, a CVE out of grammar null');
  for (const rule of ['DEP-003', 'DEP-005', 'DEP-006']) assert.equal(claimsOf(rule, listed).length, 2, `${rule} names advisories`);
  assert.deepEqual(claimsOf('DEP-001', listed), [], 'a rule that names no advisories claims none');
  for (const field of ['ecosystem', 'package', 'version']) {
    const { [field]: _left, ...rest } = PACKAGE;
    assert.deepEqual(claimsOf('DEP-003', listed, { subject: rest }), [], `no claim without the ${field} it is bound to`);
    for (const blank of ['', null]) {
      assert.deepEqual(claimsOf('DEP-003', listed, { subject: { ...PACKAGE, [field]: blank } }), [], `no claim with the ${field} ${JSON.stringify(blank)}`);
    }
  }
  assert.deepEqual(claimsOf('DEP-003', listed, null), [], 'no claim without evidence');
  assert.deepEqual(claimsOf('DEP-005', []), [], 'an empty list claims nothing');
  assert.deepEqual(advisoryClaims({ rule: 'DEP-005', detail: {} }, lodash), [], 'no list claims nothing');
  const ids = count => Array.from({ length: count }, (_, n) => ({ id: `GHSA-aaaa-bbbb-${String(n).padStart(4, '0')}` }));
  assert.equal(claimsOf('DEP-006', ids(MAX_ADVISORIES)).length, MAX_ADVISORIES, 'exactly the cap is kept whole');
  assert.deepEqual(claimsOf('DEP-006', ids(MAX_ADVISORIES + 3)), ids(MAX_ADVISORIES).map(({ id }) => ({ id, cve: null })),
    'past the cap, the first ones the engine listed are kept');
  const cover = coverageOf({ coverage: { filesInTree: 3, eligible: 2, read: 2, unreadable: 0, skipped: {}, treeTruncated: false, complete: true } }, {});
  assert.equal(cover.complete, true);
  assert.equal(cover.analysis, undefined, 'no ledger from an audit that reports none');
  /* Read is not traced: the engine's own ledger, and a trace it stopped at a limit is not complete. */
  {
    const whole = { filesInTree: 3, eligible: 2, read: 2, unreadable: 0, skipped: {}, treeTruncated: false, complete: true };
    const ledger = limit => ({ coverage: whole, engine: { traced: { javascript: 3, python: 1, go: 0, java: 2, php: 0, functions: 40, cut: limit ? 5 : 0, truncated: 1, failed: 2, limit, deep: 7 } } });
    const traced = coverageOf(ledger(null), {});
    assert.equal(traced.complete, true, 'a trace no limit stopped');
    assert.deepEqual(traced.analysis, { traced: { javascript: 3, python: 1, go: 0, java: 2, php: 0 }, cut: 0, truncated: 1, failed: 2 }, 'files by language, and the counts the plane holds, nothing else');
    assert.deepEqual(traced.limits, ['dependency_advisories_not_checked']);
    for (const [limit, code] of [['time', 'analysis_time_limit'], ['memory', 'analysis_memory_limit']]) {
      const stopped = coverageOf(ledger(limit), {});
      assert.equal(stopped.complete, false, `${limit}: every file read, but not every file traced`);
      assert.deepEqual(stopped.limits, [code, 'dependency_advisories_not_checked'], limit);
      assert.equal(stopped.analysis.cut, 5);
    }
    assert.deepEqual(coverageOf({ coverage: whole, engine: { traced: { javascript: -1, cut: '4', limit: 'toString' } } }, {}).analysis,
      { traced: { javascript: 0, python: 0, go: 0, java: 0, php: 0 }, cut: 0, truncated: 0, failed: 0 }, 'only whole counts are kept');
    assert.equal(coverageOf({ coverage: whole, engine: { traced: { limit: 'toString' } } }, {}).complete, true, 'a limit the engine does not name is not one');
    /* Advisories are checked only as far as the plane answered OSV queries (ADR-114 §4). */
    const advised = (answered, missed) => ({ advisories: { answered, missed } });
    assert.deepEqual(coverageOf({ coverage: whole }, {}, advised(0, 2)).limits, ['dependency_advisories_not_checked'], 'asked, never answered');
    assert.deepEqual(coverageOf({ coverage: whole }, {}, advised(2, 0)).limits, [], 'every advisory query answered');
    assert.deepEqual(coverageOf({ coverage: whole }, {}, advised(1, 1)).limits, ['dependency_advisories_incomplete'], 'some answered, some not');
    /* Licences and registries are their own sources: what none of their answers could show is said, and only where they were asked. */
    const [all, some, no] = [{ answered: 2, missed: 0 }, { answered: 1, missed: 1 }, { answered: 0, missed: 3 }];
    assert.deepEqual(coverageOf({ coverage: whole }, {}, { advisories: all, licences: some, registry: no }).limits, ['dependency_licences_incomplete', 'dependency_registry_not_checked']);
    assert.deepEqual(coverageOf({ coverage: whole }, {}, { advisories: all, licences: no, registry: some }).limits, ['dependency_licences_not_checked', 'dependency_registry_incomplete']);
    const never = { answered: 0, missed: 0 };
    assert.deepEqual(coverageOf({ coverage: whole }, {}, { advisories: all, licences: all, registry: never }).limits, [], 'answered, or never asked');
    /* Past the engine's own bound on questions, a package is as little known as one nobody answered for. */
    const bounded = { coverage: { ...whole, packages: { declared: 130, checked: 120, unknown: 0, notChecked: 10 } }, licences: { status: { versions: 700, notAsked: 100 } } };
    assert.deepEqual(coverageOf(bounded, {}, { advisories: all, licences: all, registry: all }).limits, ['dependency_licences_incomplete', 'dependency_registry_incomplete']);
    assert.deepEqual(coverageOf(bounded, {}, { advisories: all, licences: never, registry: never }).limits, [], 'where a source was not asked at all, nothing was left');
    /* The engine's own account: versions never asked, left unknown, or from an inventory it could not read whole. */
    for (const gap of [{ notChecked: 3 }, { unknown: 1 }, { inventoryComplete: false }]) {
      const short = { coverage: { ...whole, advisories: { inventoryComplete: true, versions: 9, checked: 9, unknown: 0, notChecked: 0, ...gap } } };
      assert.deepEqual(coverageOf(short, {}, advised(2, 0)).limits, ['dependency_advisories_incomplete'], JSON.stringify(gap));
      assert.deepEqual(coverageOf(short, {}, advised(0, 0)).limits, ['dependency_advisories_not_checked'], 'nothing answered is not checked');
    }
    assert.deepEqual(coverageOf({ coverage: { ...whole, advisories: { inventoryComplete: true, versions: 9, checked: 9, unknown: 0, notChecked: 0 } } }, {}, advised(2, 0)).limits, [],
      'every version asked and answered');
    /* Nothing declared, nothing to ask: no advisory limit. Declared packages without versions, or an unread inventory, are not that. */
    const none = (packages, advisories) => coverageOf({ coverage: { ...whole, packages, advisories } }, {}, advised(0, 0)).limits;
    assert.deepEqual(none({ declared: 0 }, { inventoryComplete: true, versions: 0 }), [], 'no dependencies');
    assert.deepEqual(none({ declared: 3 }, { inventoryComplete: true, versions: 0 }), ['dependency_advisories_not_checked'], 'declared ranges never asked');
    assert.deepEqual(none({ declared: 0 }, { inventoryComplete: false, versions: 0 }), ['dependency_advisories_not_checked'], 'an inventory not read whole');
    assert.deepEqual(none(undefined, { inventoryComplete: true, versions: 0 }), ['dependency_advisories_not_checked'], 'an audit that does not say');
    /* A complete scan says apart whether it inventoried every manifest: one past the traced set is read for the rules alone. */
    const inventoried = advisories => coverageOf({ coverage: { ...whole, ...(advisories && { advisories }) } }, {});
    assert.deepEqual([{ inventoryComplete: true }, { inventoryComplete: false }, {}, null].map(one => {
      const { complete, inventoryComplete } = inventoried(one);
      return [complete, inventoryComplete];
    }), [[true, true], [true, false], [true, false], [true, undefined]]);

    /* A lockfile the engine has no reader for, or gets nothing out of, is one that it does not know it missed (ADR-125). */
    for (const [why, paths, unread] of [
      ['no lockfile at all', ['package.json'], false],
      ['ones that it reads', ['package.json', 'package-lock.json', 'Cargo.lock', 'go.mod', 'requirements.txt', 'requirements/requirements-dev.txt'], false],
      ['uv\'s, PDM\'s, Bun\'s and Python\'s own', ['package.json', 'bun.lock', 'a/uv.lock', 'b/pdm.lock', 'c/pylock.toml'], false],
      ['pins under a name of their own', ['requirements/base.txt', 'dev-requirements.txt'], false],
      ['Bun\'s older form', ['package.json', 'bun.lockb'], true],
      ['Deno\'s, below', ['a/deno.json', 'a/deno.lock'], true],
      ['Paket\'s', ['paket.dependencies', 'paket.lock'], true],
      ['one of several of Python\'s own', ['pyproject.toml', 'pylock.dev.toml'], true],
      ['one of Gradle\'s for each configuration', ['app/gradle/dependency-locks/compileClasspath.lockfile'], true],
      ['a file that is only called like one', ['pyproject.toml', 'my-pylock.dev.toml', 'pylock.toml.orig', 'docs/notes.txt', 'requirements/README.md', 'myrequirements.txt'], false],
      ['one of somebody else\'s, and one of a test', ['vendor/a/bun.lock', 'test/fixtures/bun.lock', 'package.json'], false]
    ]) assert.equal(lockUnread(paths), unread, why);
    assert.deepEqual([['package-lock.json'], ['test/fixtures/yarn.lock']].map(paths => lockUnread(paths, new Set(['package-lock.json', 'test/fixtures/yarn.lock']))), [true, false], 'one whose text does not give all');

    /* Which text does not, for each kind the engine reads: not one that is whole and names no package. */
    const lostOf = async files => {
      const { reader, lost } = lockWatch({ readTree: async () => ({ entries: files.map(([path, text]) => ({ path, sha: text })), skipped: [] }), readBlob: async ({ sha }) => ({ text: sha }) });
      await reader.readTree({});
      for (const [, text] of files) await reader.readBlob({ sha: text });
      return [...lost];
    };
    const namesNone = {
      'package-lock.json': '{"lockfileVersion":3,"packages":{"":{"name":"a"}}}', 'npm-shrinkwrap.json': '{"lockfileVersion":3,"packages":{}}', 'yarn.lock': '# THIS IS AN AUTOGENERATED FILE.\n# yarn lockfile v1\n\n',
      'pnpm-lock.yaml': "lockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n", 'poetry.lock': 'package = []\n\n[metadata]\nlock-version = "2.0"\n', 'Pipfile.lock': '{"_meta":{},"default":{},"develop":{}}',
      'go.mod': 'module example.test/a\n\ngo 1.22\n', 'gradle.lockfile': '# This is a Gradle generated file\nempty=compileClasspath\n', 'composer.lock': '{"packages":[],"packages-dev":[]}',
      'Gemfile.lock': 'GEM\n  specs:\n\nPLATFORMS\n  ruby\n', 'gems.locked': 'GEM\n  specs:\n', 'Cargo.lock': 'version = 4\n\n[[package]]\nname = "a"\nversion = "0.1.0"\n', 'packages.lock.json': '{"version":1,"dependencies":{}}',
      'uv.lock': 'version = 1\nrequires-python = ">=3.12"\n\n[[package]]\nname = "a"\nversion = "0.1.0"\nsource = { virtual = "." }\n', 'pdm.lock': '[metadata]\ngroups = ["default"]\nlock_version = "4.5.0"\ncontent_hash = "sha256:0"\n',
      'pylock.toml': 'lock-version = "1.0"\ncreated-by = "pip"\npackages = []\n', 'bun.lock': '{\n  "lockfileVersion": 1,\n  "workspaces": { "": { "name": "a" } },\n  "packages": {}\n}\n'
    };
    assert.deepEqual(Object.keys(namesNone).sort(), Object.keys(LOCK_PARSERS).sort(), 'every kind it reads');
    for (const [name, text] of Object.entries(namesNone)) {
      assert.deepEqual(await Promise.all([text, '404: Not Found', '{"message":"Not Found"}', `<<<<<<< HEAD\n${text}`, ''].map(one => lostOf([[name, one]]))), [[], [name], [name], [name], name === 'go.mod' ? [] : [name]], name);
    }
    /* Whole too: what a project has of its own code alone. */
    for (const [name, text] of [
      ['package-lock.json', '{"lockfileVersion":3,"packages":{"":{"workspaces":["a"]},"a":{"version":"1.0.0"},"node_modules/a":{"resolved":"a","link":true}}}'],
      ['yarn.lock', '__metadata:\n  version: 8\n\n"a@workspace:.":\n  version: 0.0.0-use.local\n  resolution: "a@workspace:."\n'],
      ['packages.lock.json', '{"version":1,"dependencies":{"net9.0":{"lib":{"type":"Project"}}}}'], ['go.mod', '// keeps this directory out of the module\n'],
      ['go.mod', 'module example.test/a\n\ngo 1.22\n\nrequire example.test/lib v0.0.0\n\nreplace example.test/lib => ../lib\n'],
      ['go.mod', 'module example.test/a\n\ngo 1.22\n\nrequire (\n\texample.test/lib v0.0.0 // indirect\n)\n\nreplace (\n\texample.test/lib v0.0.0 => ./lib\n)\n'],
      ['pnpm-lock.yaml', "lockfileVersion: '9.0'\n\npackages:\n\n  lib@file:../lib:\n    resolution: {directory: ../lib, type: directory}\n"],
      ['Gemfile.lock', 'PATH\n  remote: .\n  specs:\n    own (0.1.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n\nPLATFORMS\n  ruby\n']
    ]) assert.deepEqual(await lostOf([[name, text]]), [], `${name}: ${text.slice(0, 60)}`);
    /* Forms that 3.0.0 left a package out of, or named it wrongly, and that are read since 3.2.0; of a go.mod of before Go 1.17, what is not asked for directly is still not there. Beside each, its like that was read before. */
    for (const [why, name, text, read] of [
      ['an alias of Yarn\'s', 'yarn.lock', '__metadata:\n  version: 8\n\n"a-cjs@npm:a@^4.2.0, a@npm:^4.1.0":\n  version: 4.2.3\n  resolution: "a@npm:4.2.3"\n', '__metadata:\n  version: 8\n\n"@b/a@npm:^4.2.0, @b/a@npm:^4.1.0":\n  version: 4.2.3\n  resolution: "@b/a@npm:4.2.3"\n'],
      ['a key of Yarn\'s that is very long', 'yarn.lock', 'ms@^2.0.0:\n  version "2.1.3"\n? "a@npm:^7.0.0"\n:\n  version: 7.22.5\n', 'ms@^2.0.0:\n  version "2.1.3"\n'],
      ['a key of pnpm\'s with a registry\'s host', 'pnpm-lock.yaml', 'lockfileVersion: 5.3\npackages:\n  /ms/2.1.3:\n    resolution: {integrity: x}\n  registry.example.test/a/4.17.20:\n    resolution: {integrity: y}\n', 'lockfileVersion: 5.3\npackages:\n  /ms/2.1.3:\n    resolution: {integrity: x}\n'],
      ['one of version 6, beside one of a commit', 'pnpm-lock.yaml', "lockfileVersion: '6.0'\npackages:\n  /ms@2.1.3:\n    resolution: {integrity: x}\n  registry.example.test/@a/b@7.21.4:\n    resolution: {integrity: y}\n", 'lockfileVersion: 5.4\npackages:\n  /ms/2.1.3:\n    resolution: {integrity: x}\n  github.com/a/b/1d7e288222b53a0cab90a331f1865220ec29560c:\n    resolution: {tarball: https://codeload.example.test/a/b/tar.gz/1d7e288}\n'],
      ['an alias, beside a patch of a package with a scope', 'yarn.lock', '__metadata:\n  version: 6\n\n"c@npm:@a/b@1.0.0":\n  version: 1.0.0\n  resolution: "@a/b@npm:1.0.0"\n', '__metadata:\n  version: 6\n\n"@a/b@npm:1.0.0":\n  version: 1.0.0\n\n"@a/b@patch:@a/b@npm:1.0.0#.yarn/patches/@a-b-npm-1.0.0-0a1b2c3d4e.patch::locator=demo%40workspace%3A.":\n  version: 1.0.0\n'],
      ['a module that does not say of which Go', 'go.mod', 'module example.test/a\n\nrequire example.test/b v1.6.3\n', 'module example.test/a\n\ngo 1.22.1\n\nrequire example.test/b v1.6.3\n'],
      ['one with peers', 'pnpm-lock.yaml', 'lockfileVersion: 5.4\npackages:\n  /a/17.0.2_b@17.0.2:\n    resolution: {integrity: x}\n', "lockfileVersion: '9.0'\npackages:\n  a_b@17.0.2(b@17.0.2):\n    resolution: {integrity: x}\n"],
      ['an alias of npm 6', 'package-lock.json', '{"lockfileVersion":1,"dependencies":{"ms":{"version":"2.1.3"},"b":{"version":"npm:a@16.1.2"}}}', '{"lockfileVersion":2,"packages":{"node_modules/b":{"name":"a","version":"16.1.2"}},"dependencies":{"b":{"version":"npm:a@16.1.2"}}}'],
      ['a category of Pipenv\'s', 'Pipfile.lock', '{"_meta":{},"default":{"idna":{"version":"==3.4"}},"docs":{"sphinx":{"version":"==5.0.0"}}}', '{"_meta":{},"default":{"idna":{"version":"==3.4"}},"develop":{"sphinx":{"version":"==5.0.0"}}}'],
      ['a module of before Go 1.17', 'go.mod', 'module example.test/a\n\ngo 1.16\n\nrequire example.test/b v1.6.3\n', 'module example.test/a\n\ngo 1.17\n\nrequire example.test/b v1.6.3\n']
    ]) assert.deepEqual([await lostOf([[name, text]]), await lostOf([[name, read]])], [name === 'go.mod' ? [name] : [], []], why);
    /* And it takes no time to speak of over text made to hold it up: a pattern that starts again at each blank line would take minutes. */
    const began = performance.now();
    for (const name of Object.keys(namesNone)) for (const one of ['\n', '\r\n', ' ', '\t\n', '@npm:a', '/1a', '  a.b/c\n', 'a:', 'GEM\n', '<<<<<<\n']) await lostOf([[name, one.repeat(Math.floor(128 * 1024 / one.length))]]);
    assert.ok(performance.now() - began < 10_000, `the watch took ${Math.round(performance.now() - began)} ms`);
    const both = 'ms@^2.0.0:\n  version "2.0.0"\n<<<<<<< HEAD\nms@^2.1.0:\n  version "2.1.3"\n=======\nms@^2.1.1:\n  version "2.1.2"\n>>>>>>> theirs\n';
    assert.deepEqual(await lostOf([['yarn.lock', both]]), ['yarn.lock'], 'and one that gives the packages of both sides of a merge');
    assert.deepEqual(await lostOf([['a/yarn.lock', ''], ['a/Pipfile.lock', ''], ['b/yarn.lock', ''], ['vendor/a/yarn.lock', ''], ['test/fixtures/yarn.lock', ''], ['notes.txt', '']]),
      ['a/yarn.lock', 'a/Pipfile.lock', 'b/yarn.lock'], 'a text under many paths');
    const beside = coverageOf({ coverage: { ...whole, advisories: { inventoryComplete: true, versions: 1, checked: 1 } } }, {}, advised(1, 0), ['deno.json', 'deno.lock']);
    assert.deepEqual([beside.complete, beside.inventoryComplete, beside.limits], [true, false, ['dependency_advisories_incomplete']]);

    /* The same through the engine itself, which calls each of these read. */
    const lodash = JSON.stringify({ name: 'fixture', dependencies: { lodash: '^4.17.0' } });
    const anyLodash = JSON.stringify({ name: 'fixture', dependencies: { lodash: '*' } });
    const lock = JSON.stringify({ name: 'fixture', lockfileVersion: 3, packages: { '': { dependencies: { lodash: '^4.17.0' } }, 'node_modules/lodash': { version: '4.17.20' } } }, null, 2);
    const wholeWith = async (name, text, manifest = lodash, besides = {}) => {
      const files = { [sha(1)]: FILES[sha(1)], ...(manifest && { [sha(2)]: { path: 'package.json', text: manifest } }), [sha(4)]: { path: name, text } };
      Object.entries(besides).forEach(([path, held], index) => { files[sha(5 + index)] = { path, text: held }; });
      const one = broker({ files });
      assert.equal(await runOnce({ broker: one, worker: 'test-worker', log: () => {} }), 'published');
      return [one.calls.find(call => call.path.endsWith('/publish')).body.coverage.inventoryComplete, one.calls.find(call => call.path.endsWith('/components')).body.components.map(({ version, source }) => `${version} ${source}`)];
    };
    assert.deepEqual(await wholeWith('package-lock.json', lock), [true, ['4.17.20 lock']]);
    assert.deepEqual(await wholeWith('package-lock.json', `<<<<<<< ours\n${lock}`), [false, ['4.17.0 range']], 'a merge left unfinished');
    assert.deepEqual(await wholeWith('package-lock.json', `<<<<<<< ours\n${lock}`, anyLodash), [false, []], 'and beside a manifest that names no version');
    assert.deepEqual(await wholeWith('deno.lock', '{ "version": "5" }'), [false, ['4.17.0 range']], 'a lockfile it has no reader for');
    /* A manifest with a mistake in it gives nothing, and the scan says that something is not known. */
    assert.deepEqual([['package.json', '{"name": "a",}'], ['package.json', '{"name": "a"}'], ['Cargo.toml', '[dependencies\nserde = "1"\n'], ['Pipfile', '[packages]\nflask = "*"\n']].map(([name, text]) => [name, isUnreadable({ path: name, text })]),
      [['package.json', true], ['package.json', false], ['Cargo.toml', true], ['Pipfile', false]]);
    assert.deepEqual(await lostOf([['a/package.json', '{"name": "a",}'], ['b/package.json', '{"name": "b"}'], ['Cargo.toml', '[dependencies\n']]), ['a/package.json', 'Cargo.toml'], 'a manifest that cannot be read');
    const yarn = '# yarn lockfile v1\n\n\nlodash@^4.17.0:\n  version "4.17.20"\n';
    assert.deepEqual(await wholeWith('yarn.lock', yarn), [true, ['4.17.20 lock']]);
    assert.deepEqual(await wholeWith('package-lock.json', `<<<<<<< ours\n${lock}`, lodash, { 'yarn.lock': yarn }).then(([complete]) => complete), false, 'a broken one beside a good one');
    assert.deepEqual(await wholeWith('app/package-lock.json', `<<<<<<< ours\n${lock}`, lodash, { 'yarn.lock': yarn, 'app/package.json': lodash }).then(([complete]) => complete), false, 'and below one, of the same package');
    assert.deepEqual(await wholeWith('Pipfile.lock', '<<<<<<< ours\n{}', null), [false, []], 'and one that no manifest stands beside');
    assert.deepEqual(await wholeWith('package-lock.json', '{ "lockfileVersion": 3, "packages": { "": { "name": "fixture" } } }', '{ "name": "fixture" }'), [true, []], 'not one of a project that needs nothing');
  }
  const held = boundPublication(rows, cover, 300);
  assert(held.findings.length < rows.length && held.findings.every(row => row.severity === 'critical'), 'the least severe are held back first');
  assert.equal(held.coverage.complete, false);
  assert(held.coverage.limits.includes('findings_truncated'));
  /*
   * One pass: 5,000 rows of ~2 KB evidence are bounded in well under a heartbeat, where a stringify per row held
   * back took minutes. The most severe are kept, as many as fit and no fewer.
   */
  {
    const order = ['critical', 'serious', 'warning'];
    const many = Array.from({ length: 5000 }, (_, n) => ({ ...rows[0], findingId: `f${n}`, severity: order[(n * 7) % 3], evidence: { v: 1, kind: 'traced', note: 'e'.repeat(2048) } }));
    const started = performance.now();
    const bounded = boundPublication(many, cover);
    const elapsed = performance.now() - started;
    assert(elapsed < 2000, `bounded in ${Math.round(elapsed)} ms`);
    assert(bounded.findings.length > 0 && bounded.findings.every(row => row.severity === 'critical'), 'the most severe first');
    assert(bounded.coverage.limits.includes('findings_truncated') && bounded.coverage.complete === false);
    const { ENGINE } = require('../apps/api/src/modules/uranus/domain/audit-catalog.ts');
    const size = found => Buffer.byteLength(JSON.stringify({ engine: { name: ENGINE.name, version: ENGINE.version, ruleset: ENGINE.ruleset }, findings: found, coverage: cover }));
    const next = [...many].sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity))[bounded.findings.length];
    assert(size(bounded.findings) <= PUBLICATION_LIMIT_BYTES && size([...bounded.findings, next]) > PUBLICATION_LIMIT_BYTES, 'as many as fit, measured as published');
    assert.deepEqual(boundPublication(many.slice(0, 40), cover).findings.length, 40, 'what fits is all kept');
    /* Of one severity, what is only a lead goes first: a test file full of made-up tokens takes no confirmed finding's place. */
    const leads = many.map(row => ({ ...row, severity: 'serious', verdict: 'needs-validation' }));
    const sure = { ...leads[0], findingId: 'sure', verdict: 'confirmed' };
    assert.equal(boundPublication([...leads, sure], cover).findings[0].findingId, 'sure');
    /* The plane takes at most MAX_PUBLISHED_FINDINGS rows, however small: one more is held back, and the coverage says so. */
    const small = Array.from({ length: MAX_PUBLISHED_FINDINGS + 1 }, (_, n) => ({ ...rows[0], findingId: `s${n}`, severity: 'warning', evidence: null }));
    const capped = boundPublication(small, cover);
    assert.equal(capped.findings.length, MAX_PUBLISHED_FINDINGS);
    assert(capped.coverage.limits.includes('findings_truncated') && capped.coverage.complete === false);
    assert.equal(boundPublication(small.slice(0, MAX_PUBLISHED_FINDINGS), cover).coverage, cover, 'exactly the cap is all kept');
    assert.equal(boundPublication(many.slice(0, 40), cover).coverage, cover, 'and the coverage is unchanged');
  }

  /* ---- The broker is loopback only, with a real secret ---------------------------------------- */
  assert.throws(() => createBroker({ base: 'http://example.test:7810/', secret: 'x'.repeat(40) }), /loopback/);
  assert.throws(() => createBroker({ base: 'https://127.0.0.1:7810/', secret: 'x'.repeat(40) }), /loopback/);
  assert.throws(() => createBroker({ base: 'http://127.0.0.1:7810/', secret: 'short' }), /too short/);
  const seen = [];
  const http = createBroker({ base: 'http://127.0.0.1:7810/', secret: 'y'.repeat(40), fetch: async (url, init) => { seen.push([String(url), init.headers]); return new Response('{"ok":true}'); } });
  assert.deepEqual(await http.call('GET', '/internal/scans/v1/s1/tree', 'lease'), { status: 200, body: { ok: true } });
  assert.deepEqual(seen[0], ['http://127.0.0.1:7810/internal/scans/v1/s1/tree', { 'x-nv-worker': 'y'.repeat(40), 'x-nv-lease': 'lease' }]);

  /*
   * Evidence keeps the plane's rules before it leaves, so one odd value never refuses a whole publication: a
   * trace step whose path holds a control character is left out (and the trace marked cut), text loses its
   * control characters, every bound is in UTF-8 bytes, and evidence over the database's size drops its last
   * steps until it fits.
   */
  {
    const UTF8 = new TextEncoder();
    const bytes = text => UTF8.encode(text).length;
    const step = (path, note = 'a step') => ({ path, line: 1, role: 'propagation', note });
    const tabbed = evidenceOf({ evidence: 'traced', rule: 'SEC-001', trace: [step('src/a\tb.js'), step('src/ok.js', 'line\none')],
      reach: { method: 'GET\n', route: '/é'.repeat(400), auth: 'open', framework: 'express' }, blocker: 'needs\u0007 a check' });
    assert.deepEqual(tabbed.trace.map(one => one.path), ['src/ok.js'], 'a path with a control character is left out, not altered');
    assert.equal(tabbed.traceTruncated, true, 'and the trace says it was cut');
    assert.equal(tabbed.trace[0].note, 'line one', 'a note loses its control characters');
    assert.equal(tabbed.reach.method, 'GET');
    assert.ok(bytes(tabbed.reach.route) <= 512 && !tabbed.reach.route.includes('\uFFFD'), 'a route is cut in bytes, between characters');
    assert.equal(tabbed.blocker, 'needs  a check');
    const long = evidenceOf({ evidence: 'traced', rule: 'SEC-001', trace: Array.from({ length: 32 }, (_, n) => step(`src/${'d'.repeat(900)}/${n}.js`)) });
    assert.ok(long.trace.length < 32 && long.traceTruncated, 'evidence over the bound drops its last steps');
    assert.ok(jsonbBytes(long) <= EVIDENCE_TEXT_BUDGET, `and fits the budget: ${jsonbBytes(long)}`);
    const [row] = findingRows([{ id: 'f-1', severity: 'serious', rule: 'SEC-001', title: 'é'.repeat(300), path: `src/${'é'.repeat(3000)}.js`, line: 3 }]);
    assert.ok(bytes(row.title) <= 300, 'a title is bounded in bytes');
    assert.equal(row.path, null, 'a path past the plane\'s bound is left out, not cut');
  }

  /*
   * ---- The heartbeat follows the lease, and says how far the scan has got ------------------------
   * At least three renewals a lease, never more often than every 100 ms; without a lease, the default.
   */
  assert.equal(heartbeatEvery(undefined), DEFAULT_HEARTBEAT_MS);
  assert.equal(heartbeatEvery(null), DEFAULT_HEARTBEAT_MS);
  assert.equal(heartbeatEvery('sixty'), DEFAULT_HEARTBEAT_MS);
  assert.equal(heartbeatEvery(60), 20_000);
  assert.equal(heartbeatEvery(30), 10_000);
  assert.equal(heartbeatEvery(300), 20_000, 'a long lease keeps the default');
  assert.equal(heartbeatEvery(1.5), 500);
  assert.equal(heartbeatEvery(0.1), 100);
  assert.equal(heartbeatEvery(60, 5), 5, 'a shorter base stands');
  assert.deepEqual(progressOf('reading', { done: 3, total: 10 }), { stage: 'reading', done: 3, total: 10 });
  assert.deepEqual(progressOf('resolving'), { stage: 'reading' });
  assert.deepEqual(progressOf('rules', { done: 2, total: 4 }), { stage: 'scanning', done: 2, total: 4 });
  assert.deepEqual(progressOf('patterns', { limit: 'memory' }), { stage: 'scanning' });
  assert.deepEqual(progressOf('analysing', { files: 600 }), { stage: 'analysing' });
  assert.deepEqual(progressOf('reading', { done: 11, total: 10 }), { stage: 'reading' }, 'counts that do not hold together are not sent');
  assert.deepEqual(progressOf('reading', { done: 1, total: 2_000_000 }), { stage: 'reading' }, 'nor counts past the plane\'s bound');
  assert.equal(progressOf('something-new'), null, 'a stage the four do not name is not sent');

  /*
   * ---- A CPU-heavy analysis under a short lease ------------------------------------------------
   * The broker holds the lease 1.5 s and refuses any step after it lapses, as the plane does. The analysis
   * thread holds its own loop for 4 s before it analyses. Off the event loop, the renewals keep their time
   * (every 500 ms, a third of the lease) and say the scan is analysing, and the publication lands. The same
   * 4 s on the worker's own loop, as the worker ran it before, starves the renewals and the lease lapses.
   */
  const LEASE_SECONDS = 1.5;
  const BUSY_MS = 4000;
  function leasedBroker() {
    let until = 0;
    const steps = [];
    const plain = broker();
    return {
      steps,
      async call(method, target, lease, body) {
        await new Promise(resolve => setImmediate(resolve));
        const now = Date.now();
        if (target.endsWith('/claim')) {
          until = now + LEASE_SECONDS * 1000;
          steps.push({ at: now, target, body });
          const claimed = await plain.call(method, target, lease, body);
          return { status: 200, body: { ...claimed.body, leaseSeconds: LEASE_SECONDS } };
        }
        if (now > until) return { status: 409, body: { code: 'SCAN_LEASE_LAPSED' } };
        until = now + LEASE_SECONDS * 1000;
        steps.push({ at: now, target, body });
        return plain.call(method, target, lease, body);
      }
    };
  }
  const gapOf = steps => Math.max(...steps.slice(1).map((step, n) => step.at - steps[n].at));
  {
    const spawned = [];
    const thread = path.join(__dirname, 'helpers', 'busy-audit-thread.js');
    class BusyThread extends Worker {
      constructor(file, options) {
        spawned.push({ file, options });
        super(thread, { ...options, argv: [file, String(BUSY_MS)] });
      }
    }
    const leased = leasedBroker();
    const logged = [];
    const started = Date.now();
    assert.equal(await runOnce({ broker: leased, worker: 'test-worker', thread: { spawn: BusyThread }, log: line => logged.push(line) }), 'published',
      JSON.stringify(logged));
    assert(Date.now() - started >= BUSY_MS, 'the analysis took its time');
    assert.equal(spawned.length, 1, 'one analysis thread');
    assert.match(spawned[0].file, /audit-worker\.ts$/, 'the engine\'s own thread module');
    assert.deepEqual(spawned[0].options.env, {}, 'the thread starts with an empty environment');
    const beats = leased.steps.filter(step => step.target.endsWith('/heartbeat'));
    assert(beats.length >= 5, `renewals kept coming while the thread worked: ${beats.length}`);
    assert(gapOf(leased.steps) < LEASE_SECONDS * 1000, `no gap between renewals reached the lease: ${gapOf(leased.steps)} ms`);
    assert(beats.every(beat => beat.body && PROGRESS_STAGES.includes(beat.body.stage)), 'each renewal says the stage');
    assert(beats.some(beat => beat.body.stage === 'analysing'), 'and the analysis is said while it runs');
    assert(beats.every(beat => Object.keys(beat.body).every(key => ['stage', 'done', 'total'].includes(key))), 'stage and counts, nothing else');
    assert(leased.steps.some(step => step.target.endsWith('/publish')), 'the publication landed inside the lease');
    assert.deepEqual(logged.map(line => [line.event, line.outcome]), [['scan-worker-finished', 'published']]);
  }
  /* A stop while the thread works terminates it: the run ends at the next renewal, not when the analysis would have. */
  {
    const exited = [];
    const thread = path.join(__dirname, 'helpers', 'busy-audit-thread.js');
    class BusyThread extends Worker {
      constructor(file, options) {
        super(thread, { ...options, argv: [file, String(BUSY_MS)] });
        this.once('exit', () => exited.push(Date.now()));
      }
    }
    const leased = leasedBroker();
    const stopping = {
      async call(method, target, lease, body) {
        if (target.endsWith('/heartbeat') && body && body.stage === 'analysing') return { status: 409, body: { code: 'SCAN_STOPPED', reason: 'cancelled' } };
        return leased.call(method, target, lease, body);
      }
    };
    const started = Date.now();
    assert.equal(await runOnce({ broker: stopping, worker: 'test-worker', thread: { spawn: BusyThread }, log: () => {} }), 'stopped');
    const took = Date.now() - started;
    assert(took < BUSY_MS, `the run ended before the thread's work would have: ${took} ms`);
    assert.equal(exited.length, 1, 'and the thread was terminated');
    assert(!leased.steps.some(step => step.target.endsWith('/publish') || step.target.endsWith('/end')), 'nothing published, nothing ended');
  }
  {
    const leased = leasedBroker();
    const logged = [];
    /* The engine on the worker's own loop: the same hold, then the same analysis, with no thread between. */
    const inProcess = input => auditRepository({ ...input, analyser: analysed => {
      const until = Date.now() + BUSY_MS;
      while (Date.now() < until) { /* busy, on the event loop */ }
      return analyse(analysed);
    } });
    assert.equal(await runOnce({ broker: leased, worker: 'test-worker', audit: inProcess, log: line => logged.push(line) }), 'lapsed');
    assert(!leased.steps.some(step => step.target.endsWith('/publish')), 'nothing is published once the lease has lapsed');
    assert.deepEqual(logged.at(-1), { event: 'scan-worker-finished', scanId: 's1', outcome: 'lapsed', code: 'SCAN_LEASE_LAPSED', stage: logged.at(-1).stage });
  }

  /*
   * ---- A committed credential's id never carries its value -----------------------------------------
   * Uranus's own id for a credential in an .env or YAML file digests the line's tokens, the value among them.
   * The worker publishes SCR-001 under an id made from the rule, the path, the kind of credential and its
   * place in the file: two different values on the same line publish the same id, a repeated scan publishes
   * it again, and the value is nowhere in what is published. The values are made here, at random.
   */
  {
    /* One in some twenty thousand has a word in it that marks a placeholder, and is rightly not taken for a credential: it is drawn again. */
    const value = () => {
      const drawn = `${['sk', 'live'].join('_')}_${crypto.randomBytes(18).toString('base64url').replace(/[-_]/g, 'x').slice(0, 24)}`;
      return plausibleSecret(drawn) ? drawn : value();
    };
    const [first, second] = [value(), value()];
    const envFile = secret => ({ [sha(7)]: { path: 'config/app.env', text: `APP_NAME=fixture\nSTRIPE_SECRET_KEY=${secret}\n` },
      [sha(8)]: { path: 'deploy/app.yaml', text: `name: fixture\nstripe_key: ${secret}\nbackup_key: ${secret}\n` } });
    const engineIds = secret => analyse({ files: Object.values(envFile(secret)) }).findings.filter(finding => finding.rule === 'SCR-001').map(finding => finding.id);
    assert.notDeepEqual(engineIds(first), engineIds(second), 'the engine\'s own id moves with the value (why the worker does not publish it)');
    const publish = async secret => {
      const held = broker({ files: envFile(secret) });
      assert.equal(await runOnce({ broker: held, worker: 'test-worker', log: () => {} }), 'published');
      return held.calls.find(call => call.path.endsWith('/publish')).body;
    };
    const [one, again, other] = [await publish(first), await publish(first), await publish(second)];
    const secretsOf = body => body.findings.filter(finding => finding.ruleId === 'SCR-001').map(finding => [finding.path, finding.line, finding.findingId]);
    assert.deepEqual(secretsOf(one).map(([file, line]) => [file, line]), [['config/app.env', 2], ['deploy/app.yaml', 2], ['deploy/app.yaml', 3]],
      `each credential is found: ${JSON.stringify(secretsOf(one))}`);
    assert.deepEqual(secretsOf(again), secretsOf(one), 'a repeated scan names each the same');
    assert.deepEqual(secretsOf(other), secretsOf(one), 'another value on the same line is the same finding');
    assert.equal(new Set(secretsOf(one).map(([, , id]) => id)).size, 3, 'two of a kind in one file are two findings');
    assert(secretsOf(one).every(([, , id]) => /^[0-9a-f]{24}$/.test(id)));
    for (const [body, secret] of [[one, first], [other, second]]) {
      const text = JSON.stringify(body);
      assert(!text.includes(secret) && !text.includes(secret.slice(-16)), 'the value is nowhere in the publication');
    }
  }

  /*
   * ---- So is any secrets-class finding on a line whose value is not a quoted literal -----------------
   * SEC-006 on an .env line digests the unquoted value into Uranus's own id as SCR-001 would. The worker names it
   * by rule, path and place instead; in JavaScript, where the engine leaves a quoted value out, its own id stands.
   */
  {
    const value = () => `pw${crypto.randomBytes(12).toString('hex')}`;
    const [first, second] = [value(), value()];
    const files = secret => ({ [sha(7)]: { path: '.env.production', text: `NEXT_PUBLIC_DB_PASSWORD=${secret}\nNEXT_PUBLIC_API_SECRET=${secret}x\n` },
      [sha(8)]: { path: 'src/client.js', text: `export const db = process.env.NEXT_PUBLIC_DB_PASSWORD;\n` } });
    const engine = secret => analyse({ files: Object.values(files(secret)) }).findings.filter(finding => finding.rule === 'SEC-006');
    assert.notDeepEqual(engine(first).filter(f => f.path === '.env.production').map(f => f.id), engine(second).filter(f => f.path === '.env.production').map(f => f.id),
      'the engine\'s own id for the .env lines moves with the value');
    const publish = async secret => {
      const held = broker({ files: files(secret) });
      assert.equal(await runOnce({ broker: held, worker: 'test-worker', log: () => {} }), 'published');
      return held.calls.find(call => call.path.endsWith('/publish')).body;
    };
    const [one, other] = [await publish(first), await publish(second)];
    const leaksOf = body => body.findings.filter(finding => finding.ruleId === 'SEC-006').map(finding => [finding.path, finding.line, finding.findingId]);
    assert.deepEqual(leaksOf(one).map(([file, line]) => [file, line]), [['.env.production', 1], ['.env.production', 2], ['src/client.js', 1]], JSON.stringify(leaksOf(one)));
    assert.deepEqual(leaksOf(other), leaksOf(one), 'another value is the same finding, under the same id');
    assert.equal(new Set(leaksOf(one).map(([, , id]) => id)).size, 3, 'each finding its own id');
    const [script] = engine(first).filter(f => f.path === 'src/client.js');
    assert.equal(leaksOf(one)[2][2], script.id, 'in JavaScript the engine\'s own id stands');
    for (const [body, secret] of [[one, first], [other, second]]) assert(!JSON.stringify(body).includes(secret), 'the value is nowhere in the publication');
  }

  /* A secret baked into an image (IAC-003: a Dockerfile's ENV is unquoted) and one written as JSX text are named the same way. */
  {
    const value = () => `Zq${crypto.randomBytes(10).toString('hex')}`;
    const [first, second] = [value(), value()];
    const files = secret => ({ [sha(7)]: { path: 'Dockerfile', text: `FROM node:20\nENV DB_PASSWORD=${secret}\nUSER node\n` },
      [sha(8)]: { path: 'web/page.tsx', text: `export default () => <p>{process.env.NEXT_PUBLIC_API_SECRET} ${secret}</p>;\n` } });
    const publish = async secret => {
      const held = broker({ files: files(secret) });
      assert.equal(await runOnce({ broker: held, worker: 'test-worker', log: () => {} }), 'published');
      return held.calls.find(call => call.path.endsWith('/publish')).body.findings.filter(f => ['IAC-003', 'SEC-006'].includes(f.ruleId)).map(f => [f.ruleId, f.path, f.findingId]);
    };
    const [one, other] = [await publish(first), await publish(second)];
    assert.deepEqual(one.map(([rule, file]) => [rule, file]).sort(), [['IAC-003', 'Dockerfile'], ['SEC-006', 'web/page.tsx']], JSON.stringify(one));
    assert.deepEqual(other, one, 'another value, the same ids');
  }

  /*
   * ---- The attempt's deadline is what is left of the scan's time ---------------------------------------
   * The plane counts a scan's time from its first attempt's start, so a retry has only what is left: the claim
   * says how much (remainingSeconds). A scan whose time is spent ends at once as over budget, publishing nothing;
   * a broker that does not say gives the budget's seconds.
   */
  {
    assert.equal(deadlineSeconds({ remainingSeconds: 12, budget: { seconds: 600 } }), 12, 'the time left, not the whole budget');
    assert.equal(deadlineSeconds({ remainingSeconds: 0, budget: { seconds: 600 } }), 0);
    assert.equal(deadlineSeconds({ budget: { seconds: 60 } }), 60, 'a broker that does not say: the budget');
    assert.equal(deadlineSeconds({ remainingSeconds: -1, budget: {} }), 600, 'nothing usable: the default');
    assert.equal(deadlineSeconds({ remainingSeconds: '30', budget: { seconds: 90 } }), 90, 'only a whole number counts');
    const plain = broker();
    const spent = {
      calls: plain.calls,
      async call(method, path, lease, body) {
        const answer = await plain.call(method, path, lease, body);
        return path.endsWith('/claim') ? { ...answer, body: { ...answer.body, remainingSeconds: 0 } } : answer;
      }
    };
    assert.equal(await runOnce({ broker: spent, worker: 'test-worker', log: () => {} }), 'failed');
    assert(!plain.calls.some(call => call.path.endsWith('/publish')), 'nothing published');
    assert.deepEqual(plain.calls.find(call => call.path.endsWith('/end')).body, { reason: 'budget_exceeded' }, 'ended as over its time');
  }

  /*
   * ---- What an attempt may read is what the scan's budget has left ------------------------------------
   * The broker charges every attempt's reads to one budget and ends a scan that would pass it. The traced set takes its
   * share first, and the files past it the rest, each up to the engine's own ceiling.
   */
  {
    const MiB = 1024 * 1024;
    const limitsOf = claim => { const read = readLimits(claim); return [read.maxFiles, read.maxTotalBytes, read.maxOverflowFiles, read.maxOverflowBytes]; };
    assert.deepEqual(limitsOf({ remainingFiles: 5000, remainingBytes: 64 * MiB, budget: { files: 5000, bytes: 64 * MiB } }), [600, 12 * MiB, 4400, 52 * MiB], 'a first attempt');
    assert.deepEqual(limitsOf({ remainingFiles: 700, remainingBytes: 20 * MiB, budget: { files: 5000, bytes: 64 * MiB } }), [600, 12 * MiB, 100, 8 * MiB], 'what earlier attempts left');
    assert.deepEqual(limitsOf({ remainingFiles: 300, remainingBytes: MiB, budget: { files: 5000, bytes: 64 * MiB } }), [300, MiB, 0, 0], 'less than the traced set');
    assert.deepEqual(limitsOf({ remainingFiles: 0, remainingBytes: 0 }), [0, 0, 0, 0], 'nothing left');
    assert.deepEqual(limitsOf({ budget: { files: 100, bytes: MiB } }), [100, MiB, 0, 0], 'a broker that does not say: the whole budget');
    assert.deepEqual(limitsOf({}), [600, 12 * MiB, 6000, 64 * MiB], 'no budget at all: the engine\'s own');
    assert.deepEqual(limitsOf({ remainingFiles: '9', remainingBytes: -1, budget: { files: 50, bytes: 10 * MiB } }), [50, 10 * MiB, 0, 0], 'only a whole number counts');
    assert.equal(readLimits({}).readConcurrency, LIMITS.readConcurrency, 'the rest of the engine\'s limits stand');
    assert.equal(readingReserveMs(), BUDGET.rulesMs + BUDGET.hardMs + BUDGET.fallbackMs + 30_000);
    /*
     * A scan traces for what is left of its time, less the rest of the analysis, a rules-only rerun and the publication;
     * the hard stop follows the trace, and the heap ceiling is the scan's. The interactive audit's own budget is untouched.
     */
    const afterTrace = BUDGET.hardMs - BUDGET.traceMs;
    const margin = afterTrace + BUDGET.fallbackMs + 30_000;
    const roomy = scanBudget(570_000);
    assert.equal(roomy.traceMs, 570_000 - margin, 'what is left, less the margin');
    assert.equal(roomy.hardMs, roomy.traceMs + afterTrace, 'the hard stop moves with the trace');
    assert.equal(roomy.traceHeapShare, Math.min(BUDGET.traceHeapShare, SCAN_TRACE_HEAP_SHARE));
    assert.deepEqual([roomy.heapMb, roomy.youngMb, roomy.fallbackMs, roomy.rulesMs, roomy.queue], [BUDGET.heapMb, BUDGET.youngMb, BUDGET.fallbackMs, BUDGET.rulesMs, BUDGET.queue]);
    assert.equal(scanBudget(readingReserveMs() - BUDGET.rulesMs).traceMs, BUDGET.traceMs, 'once the reading window closes, the interactive audit\'s trace time is left');
    assert.equal(scanBudget(margin - 1).traceMs, 0, 'no time to trace: nothing is traced');
    /* A small host (the cgroup the host runs in says 640 MiB or less) traces a smaller share of the heap; unknown is not small. */
    assert.equal(traceHeapShareFor(512 * 1024 * 1024), SMALL_HOST_TRACE_HEAP_SHARE);
    assert.equal(traceHeapShareFor(SMALL_HOST_BYTES), SMALL_HOST_TRACE_HEAP_SHARE);
    assert.equal(traceHeapShareFor(SMALL_HOST_BYTES + 1), SCAN_TRACE_HEAP_SHARE);
    assert.equal(traceHeapShareFor(null), SCAN_TRACE_HEAP_SHARE);
    assert.equal(scanBudget(570_000, BUDGET, 512 * 1024 * 1024).traceHeapShare, Math.min(BUDGET.traceHeapShare, SMALL_HOST_TRACE_HEAP_SHARE));
    /* The heap is a quarter of the host's memory, between the interactive audit's cap and twice it; a host not known keeps the cap. */
    const GiB = 1024 * MiB;
    const heaps = [[null, BUDGET.heapMb], [512 * MiB, BUDGET.heapMb], [GiB, 256], [1.5 * GiB, 384], [4 * GiB, 2 * BUDGET.heapMb], [64 * GiB, 2 * BUDGET.heapMb]];
    assert.deepEqual(heaps.map(([memory]) => scanBudget(570_000, BUDGET, memory).heapMb), heaps.map(([, heap]) => heap));
    /*
     * And the thread is made with it, whatever flag the process was started with: V8 is asked, in a process of its own, what
     * a thread made after sizeAnalysisThreads may hold. A watch above that would never fire, and the thread would end with
     * the whole trace lost.
     */
    const heapOf = memory => Number(execFileSync(process.execPath, ['--max-old-space-size=128', '-e', `
      const { Worker } = require('node:worker_threads');
      require(${JSON.stringify(require.resolve('../apps/api/src/modules/uranus/application/scan-worker.ts'))}).sizeAnalysisThreads(${memory});
      new Worker("require('node:worker_threads').parentPort.postMessage(require('node:v8').getHeapStatistics().heap_size_limit)", { eval: true })
        .once('message', limit => { process.stdout.write(String(limit)); });`], { encoding: 'utf8' })) / MiB;
    for (const [memory, heap] of heaps.slice(0, 5)) {
      const made = heapOf(memory);
      assert(made >= heap && made < heap * 1.5, `a host of ${memory} bytes: a thread of ${made} MiB for a budget of ${heap}`);
    }
    /*
     * The worker's own thread is watched. Whatever holds it, nothing on that thread could end it, so another does, and
     * says so: here a text of the broker's that takes twenty seconds to read, whichever engine reads it. A worker that
     * only waits, for work or for its analysis thread, is left alone.
     */
    const pom = '<project></project>';
    const holding = 'const read = JSON.parse; JSON.parse = text => { const value = read(text); if (value?.text) { const until = Date.now() + 20_000; while (Date.now() < until); } return value; };';
    const asked = [];
    const plane = createServer((req, res) => {
      asked.push(req.url);
      const answer = req.url.endsWith('/claim') ? { scanId: 's1', leaseToken: 'lease-token-0123456789abcdef0123456789', commit: COMMIT, budget: { files: 100, bytes: 1048576, seconds: 600, attempts: 3 } }
        : req.url.endsWith('/tree') ? { entries: [{ path: 'pom.xml', sha: sha(1), size: pom.length }], skipped: [], truncated: false }
          : req.url.includes('/blob/') ? { text: pom } : {};
      req.resume();
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(answer));
    });
    await new Promise(resolve => plane.listen(0, '127.0.0.1', resolve));
    const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-stalled-'));
    const secret = path.join(folder, 'secret');
    fs.writeFileSync(secret, 's'.repeat(48));
    const worker = JSON.stringify(require.resolve('../apps/api/src/modules/uranus/application/scan-worker.ts'));
    const run = script => {
      const child = spawn(process.execPath, ['-e', script], { env: { ...process.env, NV_SCAN_BROKER_URL: `http://127.0.0.1:${plane.address().port}/`, NV_SCAN_WORKER_SECRET_FILE: secret } });
      const said = { out: '', err: '' };
      child.stdout.on('data', chunk => { said.out += chunk; });
      child.stderr.on('data', chunk => { said.err += chunk; });
      const late = setTimeout(() => child.kill('SIGTERM'), 25_000);
      return { child, said, ended: new Promise(resolve => child.once('exit', (code, signal) => { clearTimeout(late); resolve({ code, signal }); })) };
    };
    try {
      const held = run(`${holding} require(${worker}).main(process.env, 1500);`);
      const waiting = run(`require(${worker}).watchMainThread(1500); process.stdout.write('watched'); setTimeout(() => process.stdout.write(', still here'), 6000);`);
      /* And a machine that was paused for longer than that, and goes on. */
      while (!waiting.said.out) await new Promise(resolve => setTimeout(resolve, 50));
      await new Promise(resolve => setTimeout(resolve, 500));
      waiting.child.kill('SIGSTOP');
      await new Promise(resolve => setTimeout(resolve, 2500));
      waiting.child.kill('SIGCONT');
      assert.deepEqual(await held.ended, { code: null, signal: 'SIGKILL' }, `a held worker was not ended: ${held.said.err}`);
      assert.match(held.said.err, /\{"event":"scan-worker-stalled","ms":1500\}/);
      assert(asked.some(url => url.includes('/blob/')) && !asked.some(url => url.endsWith('/publish') || url.endsWith('/end')), `it was held by what it read, and published nothing: ${asked}`);
      assert.deepEqual([await waiting.ended, waiting.said.out], [{ code: 0, signal: null }, 'watched, still here'], waiting.said.err);
    } finally {
      await new Promise(resolve => { plane.closeAllConnections(); plane.close(resolve); });
      fs.rmSync(secret);
      fs.rmdirSync(folder);
    }
    assert.deepEqual([memoryOf({ NV_SCAN_MEMORY_BYTES: '536870912' }), memoryOf({}), memoryOf({ NV_SCAN_MEMORY_BYTES: 'lots' }), memoryOf({ NV_SCAN_MEMORY_BYTES: '-1' })],
      [536870912, null, null, null]);
    assert.equal(scanBudget(-5).hardMs, afterTrace);
    assert.equal(BUDGET.traceMs, 45_000, 'the interactive audit keeps its own');
    assert.equal(MAX_TEXTS_PER_QUERY, 100, 'the broker\'s own bound on a batch');
    const cut = notGiven({ findings: [], coverage: { read: 5, unreadable: 3, skipped: { budget: 1 }, complete: false } }, { [TIME_SKIP]: 2 });
    assert.deepEqual(cut.coverage, { read: 5, unreadable: 1, skipped: { budget: 1, time_budget: 2 }, complete: false }, 'files the time cut off are skipped for time');
    const whole = { coverage: { read: 1, unreadable: 0, skipped: {} } };
    assert.equal(notGiven(whole, { [TIME_SKIP]: 0 }), whole, 'nothing cut off: the audit as it was');
  }

  /*
   * ---- Past the traced set: batches through the broker, the time kept for the analysis ----------------------
   * Thirty files, each listed at 500,000 bytes: the traced set holds 25 (12 MiB), the other five are read in one batch
   * through the broker and checked against the rules, and a credential in one of them is found. Coverage is complete.
   * The same scan whose reading window has closed reads the five not at all and publishes what it read, said as
   * skipped for time, never as complete. A batch the broker found too large is asked again in halves; a lapsed lease
   * on a batch publishes nothing.
   */
  {
    const many = Array.from({ length: 30 }, (_, n) => ({ sha: (n + 100).toString(16).padStart(40, '0'), path: `src/f${String(n).padStart(2, '0')}.js`, text: `export const n${n} = ${n};\n` }));
    const credential = 'AKIA' + 'Z7QW3RT5YU8IOP2L';
    many[29].text = `export const awsKey = '${credential}';\n`;
    const listed = 500_000;
    const batchBroker = ({ batchLimit = Infinity, batchStatus = 200, batchBody = null, onTree = () => {} } = {}) => {
      const calls = [];
      return {
        calls,
        async call(method, path, lease, body) {
          calls.push({ method, path, lease, body });
          if (path.endsWith('/claim')) {
            return { status: 200, body: { scanId: 's2', leaseToken: 'lease-token-0123456789abcdef0123456789', commit: COMMIT, leaseSeconds: 60,
              budget: { files: 5000, bytes: 64 * 1024 * 1024, seconds: 600, attempts: 3 }, remainingSeconds: 600, remainingFiles: 5000, remainingBytes: 64 * 1024 * 1024 } };
          }
          if (path.endsWith('/heartbeat')) return { status: 200, body: { go: true } };
          if (path.endsWith('/tree')) {
            onTree();
            return { status: 200, body: { entries: many.map(file => ({ path: file.path, sha: file.sha, size: listed })), skipped: [], truncated: false } };
          }
          const one = path.match(/\/blob\/([0-9a-f]{40})$/);
          if (one) return { status: 200, body: { text: many.find(file => file.sha === one[1]).text } };
          if (path.endsWith('/blobs')) {
            if (batchStatus !== 200) return { status: batchStatus, body: batchBody };
            if (body.shas.length > batchLimit) return { status: 413, body: { code: 'SCAN_BATCH_TOO_LARGE' } };
            return { status: 200, body: { blobs: body.shas.map(sha => ({ sha, text: many.find(file => file.sha === sha).text })) } };
          }
          if (path.endsWith('/components')) return { status: 200, body: { kept: true } };
          if (path.endsWith('/publish')) return { status: 200, body: { state: 'succeeded' } };
          if (path.endsWith('/end')) return { status: 200, body: null };
          return { status: 404, body: null };
        }
      };
    };
    const batches = calls => calls.filter(call => call.path.endsWith('/blobs'));
    const publicationOf = calls => calls.find(call => call.path.endsWith('/publish')).body;

    const read = batchBroker();
    assert.equal(await runOnce({ broker: read, worker: 'test-worker', log: () => {} }), 'published');
    assert.equal(read.calls.filter(call => /\/blob\//.test(call.path)).length, 25, 'the traced set, a file at a time');
    assert.deepEqual(batches(read.calls).map(call => call.body.shas), [many.slice(25).map(file => file.sha)], 'the other five in one batch, by blob id');
    assert(batches(read.calls).every(call => call.method === 'POST' && call.lease === 'lease-token-0123456789abcdef0123456789'), 'held to the lease');
    const published = publicationOf(read.calls);
    assert.equal(published.coverage.read, 30);
    assert.equal(published.coverage.eligible, 30);
    assert.equal(published.coverage.complete, true, `every eligible file read: ${JSON.stringify(published.coverage)}`);
    assert.deepEqual(published.coverage.skipped, {});
    assert.deepEqual(published.coverage.classes.application_source, { inTree: 30, released: 30 }, 'the batch\'s files counted as released');
    assert(published.findings.some(finding => finding.ruleId === 'SCR-001' && finding.path === 'src/f29.js'), `a credential past the traced set is found: ${JSON.stringify(published.findings.map(f => [f.ruleId, f.path]))}`);
    assert(!JSON.stringify(published).includes(credential), 'its value is not published');

    let clock = 0;
    const late = batchBroker({ onTree: () => { clock = 1e12; } });
    assert.equal(await runOnce({ broker: late, worker: 'test-worker', log: () => {}, now: () => clock }), 'published', 'what was read is published');
    assert.equal(batches(late.calls).length, 0, 'past the window, no batch is asked for');
    const partial = publicationOf(late.calls).coverage;
    assert.equal(partial.read, 25);
    assert.equal(partial.unreadable, 0, 'not unreadable: never asked for');
    assert.deepEqual(partial.skipped, { time_budget: 5 });
    assert.equal(partial.complete, false, 'never complete');
    assert(partial.limits.includes('skipped_time_budget'), `the limit says why: ${partial.limits}`);

    const halved = batchBroker({ batchLimit: 2 });
    assert.equal(await runOnce({ broker: halved, worker: 'test-worker', log: () => {} }), 'published');
    assert.deepEqual(batches(halved.calls).map(call => call.body.shas.length), [5, 3, 2, 2, 1], 'too large: asked again in halves');
    assert.equal(publicationOf(halved.calls).coverage.read, 30);

    const lapsed = batchBroker({ batchStatus: 409, batchBody: { code: 'SCAN_LEASE_LAPSED' } });
    assert.equal(await runOnce({ broker: lapsed, worker: 'test-worker', log: () => {} }), 'lapsed');
    assert(!lapsed.calls.some(call => call.path.endsWith('/publish') || call.path.endsWith('/end')), 'a lapsed lease publishes and ends nothing');
    const busyBatch = batchBroker({ batchStatus: 503, batchBody: { code: 'ASSETS_UNAVAILABLE' } });
    assert.equal(await runOnce({ broker: busyBatch, worker: 'test-worker', log: () => {} }), 'lapsed');
    assert(!busyBatch.calls.some(call => call.path.endsWith('/publish') || call.path.endsWith('/end')), 'a batch the plane\'s store could not serve leaves the attempt to lapse');
    const unavailable = batchBroker({ batchStatus: 502 });
    assert.equal(await runOnce({ broker: unavailable, worker: 'test-worker', log: () => {} }), 'failed');
    assert.deepEqual(unavailable.calls.find(call => call.path.endsWith('/end')).body, { reason: 'source_unavailable' }, 'a batch GitHub could not serve fails the scan as a file would');
  }

  /* ---- The component inventory: only released files, 044's grammar, the engine's order, bounded ----------------------- */
  {
    const one = (name, extra = {}) => ({ ecosystem: 'npm', name, version: '1.0.0', purl: `pkg:npm/${name}@1.0.0`, source: 'lock', direct: false, dev: true,
      license: 'MIT', dependsOn: [], path: 'package-lock.json', ...extra });
    const released = new Set(['package-lock.json', 'requirements.txt']);
    const kept = componentInventory({ components: [
      one('kept'),
      one('unreleased', { path: 'never/given.json' }),
      one('hex', { ecosystem: 'hex' }),
      one('two words'),
      one('spaced', { version: ' 1.0' }),
      one('ranged', { ecosystem: 'pypi', version: '>=1.0, <2', source: 'range', purl: 'not a purl', path: 'requirements.txt' }),
      'not a component'
    ], componentsTruncated: 0 }, released, PUBLICATION_LIMIT_BYTES);
    assert.deepEqual(kept, { listed: 7, components: [
      { ecosystem: 'npm', name: 'kept', version: '1.0.0', purl: 'pkg:npm/kept@1.0.0', source: 'lock', direct: false, dev: true, path: 'package-lock.json' },
      { ecosystem: 'pypi', name: 'ranged', version: '>=1.0, <2', purl: null, source: 'range', direct: false, dev: true, path: 'requirements.txt' }
    ] }, 'a row the broker would refuse is held back here; licence and graph are not sent');
    assert.deepEqual(componentInventory(null, released, PUBLICATION_LIMIT_BYTES), { listed: 0, components: [] }, 'no audit, an empty inventory');
    const many = Array.from({ length: MAX_COMPONENTS + 10 }, (_, n) => one(`p${n}`));
    const capped = componentInventory({ components: many, componentsTruncated: 9000 }, released, PUBLICATION_LIMIT_BYTES);
    assert.equal(capped.listed, 9000, 'listed is what the engine counted before its bound');
    assert.equal(capped.components.length, MAX_COMPONENTS);
    assert.equal(capped.components.at(-1).name, `p${MAX_COMPONENTS - 1}`, 'in the engine order');
    const bounded = componentInventory({ components: many }, released, 4096);
    assert(bounded.components.length > 0 && Buffer.byteLength(JSON.stringify(bounded)) <= 4096, 'held under the body bound');
    assert.equal(bounded.components.at(-1).name, `p${bounded.components.length - 1}`, 'the last rows are held back first');
    const observed = { entries: [{ path: 'a.json', sha: 'x1' }, { path: 'b.json', sha: 'x2' }], released: new Set(['x2']), notFollowed: 0 };
    assert.deepEqual([...releasedPaths(observed)], ['b.json'], 'a path counts as released when its blob was');

    /* A refused inventory is logged and the findings still land; a stopped scan publishes nothing. */
    const lines = [];
    const refusing = broker({ componentsStatus: 422, componentsBody: { code: 'SCAN_COMPONENTS_REFUSED', reason: 'components_unreleased' } });
    assert.equal(await runOnce({ broker: refusing, worker: 'test-worker', log: line => lines.push(line) }), 'published');
    assert(lines.some(line => line.event === 'scan-components-refused' && line.code === 'SCAN_COMPONENTS_REFUSED'));
    assert(refusing.calls.find(call => call.path.endsWith('/publish')).body.coverage.limits.includes('dependency_advisories_not_checked'), 'nothing was looked up');
    const stopping = broker({ componentsStatus: 409, componentsBody: { code: 'SCAN_STOPPED', reason: 'cancelled' } });
    assert.equal(await runOnce({ broker: stopping, worker: 'test-worker', log: () => {} }), 'stopped');
    assert(!stopping.calls.some(call => call.path.endsWith('/publish') || call.path.endsWith('/end')), 'a scan stopped at its inventory publishes and ends nothing');
  }

  /*
   * Waiver lines. The engine is given the text that was committed. Only on a line made to be slow to read is a directive
   * that waives nothing unwritten, by a word of its own length, and the engine answers each line as it does the original.
   */
  {
    const given = async text => (await brokerReader({ call: async () => ({ status: 200, body: { text } }) }, 's1', 'lease', COMMIT, {}).readBlob({ sha: sha(1) })).text;
    /* A comment on a block's header, sixteen spaces deep: without them, the lines after it would be read as inside it. */
    const nested = [
      'import sqlite3', 'from flask import Flask, request', 'app = Flask(__name__)', "db = sqlite3.connect('x')", '', "@app.route('/find')", 'def find():',
      "    name = request.args.get('name')", '    for part in range(2):', '        if part:', '            with db:',
      '                if len(name) > 5:  # nv-audit-ignore SEC-009 -- reviewed', "                    name = 'fixed'",
      `                db.execute("SELECT * FROM users WHERE name = '" + name + "'")`, "    return 'ok'", ''
    ].join('\n');
    assert.equal(await given(nested), nested, 'indentation is the program, and stays');
    const python = broker({ files: { [sha(1)]: { path: 'src/app.py', text: nested } } });
    assert.equal(await runOnce({ broker: python, worker: 'test-worker' }), 'published');
    const injection = python.calls.find(call => call.path.endsWith('/publish')).body.findings.find(({ ruleId }) => ruleId === 'SEC-001');
    assert.deepEqual([injection.line, injection.verdict], [14, 'confirmed'], 'a comment about another rule does not weaken what is found under it');

    for (const [what, line] of Object.entries({
      'a waiver aligned to the right': `f();${' '.repeat(60)}// nv-audit-ignore SEC-005 -- a demo`,
      'one with many spaces of its own': `f(); // nv-audit-ignore SEC-005${' '.repeat(300)}-- a demo${' '.repeat(300)}`,
      'a literal': `const pad = 'nv-audit-ignore  b'; const wide = '${' '.repeat(12)}';`,
      'a reason that names the directive': `f(); // nv-audit-ignore SEC-005 -- see nv-audit-ignore in the guide${' '.repeat(40)}`
    })) assert.equal(await given(`${line}\n`), `${line}\n`, `${what} is not touched`);
    /* A reason has room for the directive thirteen times over; with a fourteenth it is too long to be one, for the engine too. */
    for (const [times, waived] of [[13, true], [14, false]]) {
      const line = `f(); // nv-audit-ignore SEC-005: ${'nv-audit-ignore'.repeat(times)}xxxxx${' '.repeat(40)}`;
      assert.equal(await given(line) === line, waived, `${times} times`);
      assert.equal(suppression([await given(line)], 1, 'SEC-005') !== null, waived);
    }

    /* As the engine answers, on lines short enough to ask it: the same waiver or none, and nothing moved. */
    const random = (state => () => { state = (state * 1103515245 + 12345) % 2147483648; return state / 2147483648; })(20261223);
    const pick = list => list[Math.floor(random() * list.length)];
    const pieces = ['nv-audit-ignore', 'nv-audit-ignore SEC-005', 'SEC-005', ' SEC-005, SEC-009', 'SEC-0051', '--', ':', '\u2014', '*/', '-->', '*', ',', 'x', 'why not', '\t', '\r', '\u2028', '\u00a0', ' ', '  ', ' '.repeat(16), ' '.repeat(18), 'y'.repeat(198), 'z'.repeat(60)];
    let waived = 0;
    let unwritten = 0;
    for (let n = 0; n < 20000; n += 1) {
      const line = Array.from({ length: 1 + Math.floor(random() * 9) }, () => pick(pieces)).join('');
      const read = await given(line);
      const before = suppression([line], 1, 'SEC-005');
      assert.deepEqual(suppression([read], 1, 'SEC-005'), before, JSON.stringify(line));
      assert.equal(read.replaceAll('nv-audit-passed', 'nv-audit-ignore'), line, 'only the directive\'s own word');
      waived += before ? 1 : 0;
      unwritten += read === line ? 0 : 1;
    }
    assert(waived > 1000 && unwritten > 1000, `both kinds were asked: ${waived} waivers, ${unwritten} unwritten`);

    /* And at once on the lines it is for: spaces by the thousand, directives by the thousand, and both. */
    const slow = [`const token = Math.random(); // nv-audit-ignore SEC-005:${' '.repeat(5000)}*x`,
      `const token = Math.random(); // ${`nv-audit-ignore SEC-005:${' '.repeat(15)}`.repeat(5000)}*x`,
      `const token = Math.random(); // ${`nv-audit-ignore SEC-005:${' '.repeat(400)}*`.repeat(500)} nv-audit-ignore SEC-005 -- a demo`];
    const held = broker({ files: { [sha(1)]: { path: 'src/token.js', text: `${slow.join('\n')}\n` } } });
    const from = performance.now();
    assert.equal(await runOnce({ broker: held, worker: 'test-worker' }), 'published');
    const took = Math.round(performance.now() - from);
    assert(took < 8000, `three lines held the worker for ${took} ms`);
    const found = held.calls.find(call => call.path.endsWith('/publish')).body.findings.filter(({ ruleId }) => ruleId === 'SEC-005').map(({ line, evidence }) => [line, evidence.waived ?? null]);
    assert.deepEqual(found, [[1, null], [2, null], [3, 'source']], 'the first two waive nothing, and the last one does');
  }

  console.log('scan worker tests passed');
})().catch(error => { console.error(error); process.exit(1); });
