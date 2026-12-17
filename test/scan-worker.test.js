'use strict';
/*
 * The NX-5 scan worker (ADR-113) against a broker of the test's own: it reads
 * only what the broker serves, runs Uranus 3.0.0 unchanged, publishes real
 * findings with an honest coverage, stops when the broker says stop, and ends
 * a scan it cannot finish with the reason. Every file is a synthetic fixture.
 */
const assert = require('node:assert/strict');
const { RULESET_DIGEST } = require('../apps/api/src/modules/uranus/domain/uranus-ruleset.ts');
const {
  boundPublication, coverageOf, createBroker, findingRows, runOnce, evidenceOf, jsonbBytes, EVIDENCE_TEXT_BUDGET
} = require('../apps/api/src/modules/uranus/application/scan-worker.ts');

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
function broker({ treeStatus = 200, heartbeat = 200, blobDelayMs = 0, publishStatus = 200 } = {}) {
  const calls = [];
  const api = {
    calls,
    async call(method, path, lease, body) {
      calls.push({ method, path, lease, body });
      if (path.endsWith('/claim')) return { status: 200, body: { scanId: 's1', leaseToken: 'lease-token-0123456789abcdef0123456789', commit: COMMIT, budget: { files: 100, bytes: 1048576, seconds: 60, attempts: 3 } } };
      if (path.endsWith('/heartbeat')) return { status: heartbeat, body: null };
      if (path.endsWith('/tree')) {
        if (treeStatus !== 200) return { status: treeStatus, body: null };
        return { status: 200, body: {
          entries: Object.entries(FILES).map(([id, file]) => ({ path: file.path, sha: id, size: 100 })),
          skipped: [{ path: 'link-to-secrets', reason: 'symlink' }, { path: 'vendor/sub', reason: 'submodule' }],
          truncated: false
        } };
      }
      const blob = path.match(/\/blob\/([0-9a-f]{40})$/);
      if (blob) {
        if (blobDelayMs) await new Promise(resolve => setTimeout(resolve, blobDelayMs));
        const file = FILES[blob[1]];
        return { status: 200, body: file && !file.binary ? { text: file.text } : { binary: true } };
      }
      if (path.endsWith('/publish')) return { status: publishStatus, body: null };
      if (path.endsWith('/end')) return { status: 200, body: null };
      return { status: 404, body: null };
    }
  };
  return api;
}

(async () => {
  /* ---- A scan: read through the broker only, real findings, honest coverage ------------------ */
  const plain = broker();
  assert.equal(await runOnce({ broker: plain, worker: 'test-worker' }), 'published');
  assert(plain.calls.every(call => call.path.startsWith('/internal/scans/v1/')), 'the broker is the only thing asked');
  assert(plain.calls.filter(call => !call.path.endsWith('/claim')).every(call => call.lease === 'lease-token-0123456789abcdef0123456789'), 'every step carries the lease');
  const published = plain.calls.find(call => call.path.endsWith('/publish')).body;
  assert.equal(published.engine.version, '3.0.0', 'Uranus 3.0.0, unchanged');
  assert.match(RULESET_DIGEST, /^[0-9a-f]{64}$/);
  assert.equal(published.engine.ruleset, RULESET_DIGEST, 'the publication names the ruleset it ran');
  assert.deepEqual(plain.calls.find(call => call.path.endsWith('/claim')).body.engine, { name: 'Uranus', version: '3.0.0', ruleset: RULESET_DIGEST },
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
  /* Coverage by class, under the engine's own selection, named by its ruleset. */
  assert.deepEqual(published.coverage.policy, { name: 'uranus-selection', ruleset: RULESET_DIGEST });
  assert.deepEqual(published.coverage.classes.application_source, { inTree: 2, released: 1 }, 'two source files listed, one released as text');
  assert.deepEqual(published.coverage.classes.manifests, { inTree: 1, released: 1 });
  assert.equal(published.coverage.ineligible.not_followed, 2, 'the symlink and the submodule');
  assert.equal(published.coverage.complete, false, 'a symlink and a submodule not followed, and a binary file, leave it incomplete');
  for (const reason of ['skipped_symlink', 'skipped_submodule', 'unreadable_files', 'dependency_advisories_not_checked']) {
    assert(published.coverage.limits.includes(reason), `${reason} in ${published.coverage.limits}`);
  }

  /* ---- The broker says stop: nothing is published ---------------------------------------------- */
  const fenced = broker({ heartbeat: 409, blobDelayMs: 40 });
  assert.equal(await runOnce({ broker: fenced, worker: 'test-worker', heartbeatMs: 5 }), 'stopped');
  assert(!fenced.calls.some(call => call.path.endsWith('/publish')), 'a stopped scan publishes nothing');
  /* A publication the broker refuses at the last step (authority gone): stopped, nothing else sent. */
  const late = broker({ publishStatus: 409 });
  assert.equal(await runOnce({ broker: late, worker: 'test-worker' }), 'stopped');
  assert(!late.calls.some(call => call.path.endsWith('/end')));

  /* ---- A scan it cannot finish ends with its reason ------------------------------------------- */
  const unreachable = broker({ treeStatus: 502 });
  assert.equal(await runOnce({ broker: unreachable, worker: 'test-worker' }), 'failed');
  assert.deepEqual(unreachable.calls.find(call => call.path.endsWith('/end')).body, { reason: 'source_unavailable' });
  const broken = broker();
  assert.equal(await runOnce({ broker: broken, worker: 'test-worker', audit: async () => { throw new Error('engine'); } }), 'failed');
  assert.deepEqual(broken.calls.find(call => call.path.endsWith('/end')).body, { reason: 'engine_error' });
  const idle = { async call() { return { status: 204, body: null }; } };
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
  const cover = coverageOf({ coverage: { filesInTree: 3, eligible: 2, read: 2, unreadable: 0, skipped: {}, treeTruncated: false, complete: true } }, {});
  assert.equal(cover.complete, true);
  const held = boundPublication(rows, cover, 300);
  assert(held.findings.length < rows.length && held.findings.every(row => row.severity === 'critical'), 'the least severe are held back first');
  assert.equal(held.coverage.complete, false);
  assert(held.coverage.limits.includes('findings_truncated'));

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

  console.log('scan worker tests passed');
})().catch(error => { console.error(error); process.exit(1); });
