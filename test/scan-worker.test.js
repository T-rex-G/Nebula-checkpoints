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
  boundPublication, coverageOf, createBroker, findingRows, runOnce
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

  console.log('scan worker tests passed');
})().catch(error => { console.error(error); process.exit(1); });
