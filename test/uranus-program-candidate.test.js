'use strict';

/*
 * The 3.2.0 candidate (scripts/uranus-program-candidate.js) stays a candidate: its patch applies to the commit that it was
 * made for, makes exactly the engine its record names, and changes nothing here. Its own tests pass in its own tree, it answers for the
 * held-out programs and lockfiles as it is recorded to, and the judge says so where an engine is worse than the release.
 * What it costs is measured by `compare` alone: a busy machine is no fault of an engine.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const { ENGINE } = require('../apps/api/src/modules/uranus/domain/audit-catalog.ts');
const { judgeBroken } = require('../scripts/uranus-lock-candidate');
const tool = require('../scripts/uranus-program-candidate');

const RELEASE = 'fe8424185bbd58c6ce6a2f390823911941eb9e15d88cf551da3c297d32de48c4';
const readJson = file => JSON.parse(fs.readFileSync(file, 'utf8'));
const [record, results] = [tool.RECORD, tool.RESULTS].map(readJson);
const ROOT = path.join(__dirname, '..');
const run = promisify(execFile);
/* Written for the candidate: what it says of small programs, of manifests, and of a repository that is large. */
const OWN = ['uranus-programs', 'uranus-inventory', 'uranus-program-parts', 'uranus-ruleset', 'uranus-finding-ids', 'code-audit-worker'];

/* An answer for each program, by whether it is weak. */
const side = (of, cost = { p50Ms: 5, p95Ms: 20, maxMs: 300, peakMib: 280 }) => ({
  rows: Object.keys(results.programs[0].pinned.classes).flatMap(weakness => [true, false].flatMap(weak => Array.from({ length: 10 }, (_, n) => {
    const said = of({ weakness, weak, n });
    return { id: `${weakness}/${weak}/${n}`, weakness, weak, reported: Boolean(said), confirmed: said === 'confirmed', evidence: Boolean(said) };
  }))), cost
});

async function main() {
  /* ---- The release is the pin, and the candidate is another engine --------------------------- */
  assert.deepEqual([ENGINE.version, ENGINE.ruleset], ['3.0.0', RELEASE], 'the release runs the pinned engine');
  assert.deepEqual([record.version, record.base.version, record.base.ruleset], ['3.2.0', '3.0.0', RELEASE]);
  assert.equal(record.patchSha256, crypto.createHash('sha256').update(fs.readFileSync(tool.PATCH)).digest('hex'));

  const { root, digest, dispose } = tool.candidateOf();
  /* All at once, and beside what follows: one after another they take as long as the matrix gives a whole program. */
  const own = Promise.allSettled(OWN.map(name => run(process.execPath, [path.join(root, 'test', `${name}.test.js`)], { cwd: root })));
  try {
    assert.equal(digest, record.ruleset);

    /* ---- Held out ------------------------------------------------------------------------------ */
    const now = tool.SETS.map(set => tool.judgeSet(set, { pinned: tool.readBy(ROOT, set), candidate: tool.readBy(root, set) }));
    const answers = ({ set, pinned, candidate, lost, gained, wrong }) => ({ set, pinned: [pinned.all, pinned.classes], candidate: [candidate.all, candidate.classes], lost, gained, wrong });
    assert.deepEqual(now.map(answers), results.programs.map(answers), 'the programs, as it is recorded');
    assert.deepEqual(await tool.judgeLocks(root), results.heldOut, 'the lockfiles, as it is recorded');
    assert.deepEqual(await judgeBroken(root), results.broken, 'and the broken ones');
    assert.deepEqual((await own).flatMap(({ reason }) => (reason ? [reason.message] : [])), [], 'its own tests pass');
  } finally {
    await own;
    dispose();
  }

  /* ---- The recorded comparison is of this candidate, and all of it holds ----------------------- */
  assert.deepEqual(results.engines, { pinned: record.base, candidate: { version: record.version, ruleset: record.ruleset, patchSha256: record.patchSha256 } });
  assert.deepEqual(results.failures, tool.failuresOf(results), 'and that follows from the figures beside it');
  assert.deepEqual([results.failures.programs, results.failures.regressions, Object.values(results.failures.locks).flat()], [[], [], []]);
  const decides = results.programs.find(({ set }) => set === tool.DECIDES);
  assert.deepEqual([decides.pinned.all.found, decides.candidate.all.found, decides.candidate.all.weak, decides.lost], [26, 52, 64, []]);

  /* ---- The judge ------------------------------------------------------------------------------- */
  const was = side(({ weak, n }) => (weak ? n < 4 : n < 2) && 'confirmed');
  const judged = (of, cost) => tool.judgeSet(1, { pinned: was, candidate: side(of, cost) }).misses;
  const better = ({ weak, n }) => (weak ? n < 8 : n < 2) && 'confirmed';
  assert.deepEqual(judged(better), []);
  assert.match(judged(was.rows && (({ weak, n }) => (weak ? n < 4 : n < 2) && 'confirmed')).join('; '), /^finds 28 of 70, and 39 were asked for; finds no weakness that much better$/, 'the release itself is not enough');
  assert.match(judged(one => (one.weak ? one.n > 1 : one.n < 2) && 'confirmed').join('; '), /^no longer finds CWE-22\/true\/0, CWE-22\/true\/1, /, 'one that was found and is not, however many are found besides');
  assert.match(judged(one => (one.weakness === 'CWE-78' ? one.weak && one.n < 3 : better(one)) && 'confirmed').join('; '), /finds less of CWE-78$/, 'a weakness of which less is found');
  assert.match(judged(one => (one.weak ? one.n < 8 : one.n < 3) && 'confirmed').join('; '), /^reports 21 programs that are right, and the release 14; confirms 21/);
  assert.match(judged(better, { p95Ms: 41, peakMib: 280 }).join('; '), /^takes 41 ms and 280 MiB, where 40 ms and 420 MiB were allowed$/);
  const silent = side(better);
  silent.rows.forEach(row => { row.evidence = false; });
  assert.match(tool.judgeSet(1, { pinned: was, candidate: silent }).misses.join('; '), /^begins 0 of its traces where the request is read$/);
  assert.ok(tool.failuresOf({ ...results, trees: { ...results.trees, one: { findings: { removed: [], added: [{ rule: 'SEC-003', path: 'a.js', line: 1, because: null }], changed: [] } } } }).regressions.length, 'a difference that nothing explains');
  console.log('uranus program candidate tests passed');
}

main().catch(error => { console.error(error); process.exitCode = 1; });
