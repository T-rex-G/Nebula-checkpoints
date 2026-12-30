'use strict';

/*
 * The 3.3.0 candidate (scripts/uranus-program-candidate.js, --of=3.3.0) is held as 3.2.0 is: its patch applies to the commit
 * that it was made for and makes exactly the engine its record names, its own tests pass in its own tree, and it answers for
 * the programs and lockfiles as it is recorded to. The first three sets were read before it was made, so they show only that
 * nothing is lost. The fourth decides, and on that it misses two lines of its gate: that is recorded, and is not to be read as
 * a pass by anybody. And nothing can write over what is recorded of 3.2.0.
 *
 * The owner put it in force on 30 December 2026, knowing that. So the engine of this tree is the one that was measured, to
 * the byte, and 3.0.0, which it was measured against, is what is left when its patch is taken out again.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { execFile, spawnSync } = require('node:child_process');
const { promisify } = require('node:util');
const { ENGINE } = require('../apps/api/src/modules/uranus/domain/audit-catalog.ts');
const { releaseOf, stage } = require('../scripts/uranus-candidate');
const { judgeBroken } = require('../scripts/uranus-lock-candidate');
const tool = require('../scripts/uranus-program-candidate');

const RELEASE = 'fe8424185bbd58c6ce6a2f390823911941eb9e15d88cf551da3c297d32de48c4';
/* The file that was sealed before the engine was asked: its programs are the ones kept here. */
const SEALED = '2eacb3b9a0ae507642aa18727a462ed86af91a313b390cdd9109c25fc41d1634';
const ROOT = path.join(__dirname, '..');
const readJson = file => JSON.parse(fs.readFileSync(file, 'utf8'));
const { '3.2.0': before, '3.3.0': of } = tool.CANDIDATES;
const [record, results, held] = [of.RECORD, of.RESULTS, of.PROGRAMS].map(readJson);
const run = promisify(execFile);
/* Written for the candidate: what it says of small programs, of manifests, and of a repository that is large. */
const OWN = ['uranus-programs', 'uranus-inventory', 'uranus-program-parts', 'uranus-ruleset', 'uranus-finding-ids', 'code-audit-worker'];

async function main() {
  assert.deepEqual([ENGINE.version, ENGINE.ruleset], [record.version, record.ruleset], 'the engine in force is the one that was measured');
  /* The way back: these files without the patch are 3.0.0 again. */
  const back = stage({ patch: null, base: RELEASE });
  back.dispose();
  assert.equal(back.digest, RELEASE);
  assert.deepEqual([record.version, record.base.version, record.base.ruleset], ['3.3.0', '3.0.0', RELEASE]);
  assert.equal(record.patchSha256, crypto.createHash('sha256').update(fs.readFileSync(of.PATCH)).digest('hex'));

  /* The set that decides: pairs, half of them weak, each label agreed by whoever did not see it. */
  assert.deepEqual([held.about.sealed, held.programs.length, held.programs.filter(one => one.weak).length], [{ 4: SEALED }, 128, 64]);
  assert(held.programs.every(one => one.set === 4 && one.judged.weak === one.weak));

  /* What is recorded of the one before stands, whoever asks. */
  const written = () => [before.RECORD, before.RESULTS].map(file => fs.readFileSync(file, 'utf8'));
  const was = written();
  for (const asked of [['record'], ['compare', ROOT, '--write'], ['record', '--of=3.2.0'], ['check', '--of=9.9.9']]) {
    const { status, stderr } = spawnSync(process.execPath, [path.join(ROOT, 'scripts/uranus-program-candidate.js'), ...asked], { encoding: 'utf8' });
    assert.equal(status, 1, asked.join(' '));
    assert.match(stderr, /^(?:What is recorded of this candidate stands as it is|There is no such candidate)/);
  }
  assert.deepEqual(written(), was);

  const { root, digest, dispose } = tool.candidateOf(of);
  const release = releaseOf(record);
  /* All at once, and beside what follows: one after another they take as long as the matrix gives a whole program. */
  const own = Promise.allSettled(OWN.map(name => run(process.execPath, [path.join(root, 'test', `${name}.test.js`)], { cwd: root })));
  try {
    assert.deepEqual([digest, release.digest], [record.ruleset, RELEASE]);
    const now = of.SETS.map(set => tool.judgeSet(set, { pinned: tool.readBy(release.root, set), candidate: tool.readBy(root, set) }, of.DECIDES));
    const answers = ({ set, decides, pinned, candidate, lost, gained, wrong }) => ({ set, decides, pinned: [pinned.all, pinned.classes], candidate: [candidate.all, candidate.classes], lost, gained, wrong });
    assert.deepEqual(now.map(answers), results.programs.map(answers), 'the programs, as it is recorded');
    assert.deepEqual(await tool.judgeLocks({ release: release.root, root }), results.heldOut, 'the lockfiles, as it is recorded');
    assert.deepEqual(await judgeBroken(root), results.broken, 'and the broken ones');
    assert.deepEqual((await own).flatMap(({ reason }) => (reason ? [reason.message] : [])), [], 'its own tests pass');
  } finally {
    await own;
    release.dispose();
    dispose();
  }

  assert.deepEqual(results.engines, { pinned: record.base, candidate: { version: record.version, ruleset: record.ruleset, patchSha256: record.patchSha256 } });
  assert.deepEqual(results.failures, tool.failuresOf(results), 'and that follows from the figures beside it');
  assert.deepEqual([results.failures.regressions, Object.values(results.failures.locks).flat()], [[], []]);
  assert.deepEqual(results.programs.map(({ lost }) => lost), of.SETS.map(() => []), 'nothing that the release finds is lost');
  /* The gate as it was written before the set was made, and what of it does not hold: whoever changes either has to say so here. */
  assert.deepEqual(results.failures.programs, ['reports 19 programs that are right, and the release 18', 'confirms 9 programs that are right, and the release 5']);
  console.log('uranus mended candidate tests passed: 3.3.0 is the one recorded and in force, and does not hold its gate');
}

main().catch(error => { console.error(error); process.exitCode = 1; });
