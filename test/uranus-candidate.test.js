'use strict';

/*
 * The candidate engine stays a candidate: its patch applies to this commit, makes exactly the engine its record names, and
 * changes nothing here. And the comparison says what it must: what was added, removed or changed, and every loss.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { releaseOf, staged, compareFindings, identityOf, regressionsOf, PATCH, RECORD, RESULTS } = require('../scripts/uranus-candidate');

/* The engine that was in force before 3.3.0, and the digest the owner approved for it: 3.0.0 on Node 26.15.1 (22 December 2026; ADR-095, last amendment). */
const RELEASE = 'fe8424185bbd58c6ce6a2f390823911941eb9e15d88cf551da3c297d32de48c4';
const RULESET = path.join(__dirname, '../apps/api/src/modules/uranus/domain/uranus-ruleset.ts');
const record = JSON.parse(fs.readFileSync(RECORD, 'utf8'));
const results = JSON.parse(fs.readFileSync(RESULTS, 'utf8'));

/* ---- It was measured against 3.0.0, which can still be made, and is another engine ------------- */
{
  const { root, digest, dispose } = releaseOf(record);
  assert.deepEqual([identityOf(root), digest], [{ version: '3.0.0', ruleset: RELEASE }, RELEASE]);
  dispose();
}
assert.deepEqual([record.base.version, record.base.ruleset], ['3.0.0', RELEASE]);
assert.equal(record.version, '3.0.1');
assert.notEqual(record.ruleset, RELEASE);

/* ---- Staged, it is the one recorded, outside this repository, and gone afterwards ------------- */
{
  const written = () => fs.statSync(RULESET, { bigint: true }).ctimeNs;
  const before = written();
  const { root, digest, dispose } = staged();
  assert.equal(digest, record.ruleset);
  assert(path.relative(path.join(__dirname, '..'), root).startsWith('..'));
  assert.equal(require(path.join(root, 'apps/api/src/modules/uranus/domain/audit-catalog.ts')).ENGINE.version, '3.0.1');
  dispose();
  assert(!fs.existsSync(root), 'nothing of it is left');
  assert.equal(written(), before, 'the pinned engine was not written to');
}

/* ---- Another patch is refused, by one byte ---------------------------------------------------- */
{
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'uranus-candidate-test-'));
  const other = path.join(directory, 'other.patch');
  fs.writeFileSync(other, `${fs.readFileSync(PATCH, 'utf8')}\n`);
  assert.throws(() => staged({ patch: other }), /not the one recorded/);
  fs.rmSync(directory, { recursive: true, force: true });
}

/* ---- Comparing two audits --------------------------------------------------------------------- */
{
  const finding = (rule, file, line, severity = 'serious', verdict = 'confirmed') => ({ rule, path: file, line, severity, verdict });
  const before = [finding('SEC-022', 'a.js', 1), finding('SEC-001', 'a.js', 2), finding('HYG-003', 'package.json', null), finding('SEC-002', 'b.js', 5), finding('SEC-002', 'b.js', 5)];
  const after = [finding('SEC-022', 'a.js', 1, 'warning', 'needs-validation'), finding('SEC-001', 'a.js', 3), finding('SEC-002', 'b.js', 5), finding('SCR-001', 'k.jks', null)];
  const { removed, added, changed } = compareFindings(before, after);
  assert.deepEqual(removed.map(one => [one.rule, one.line, one.family]), [['HYG-003', null, 'hygiene'], ['SEC-001', 2, 'static evidence'], ['SEC-002', 5, 'static evidence']], 'one of two findings at one place is one removed');
  assert.deepEqual(added.map(one => [one.rule, one.line, one.family]), [['SCR-001', null, 'secret'], ['SEC-001', 3, 'static evidence']], 'a moved line is one removed and one added');
  assert.deepEqual(changed.map(one => [one.rule, one.was, one.is]), [['SEC-022', { severity: 'serious', verdict: 'confirmed' }, { severity: 'warning', verdict: 'needs-validation' }]]);
  assert(changed[0].because);
  assert.deepEqual(compareFindings(before, before), { removed: [], added: [], changed: [] });

  /* A difference no change of the candidate's explains is a regression; so is anything labelled that is lost. */
  assert.equal(regressionsOf({ trees: { tree: { findings: { removed, added, changed } } } }).length, 2, 'the SEC-001 that moved, twice');
  const kept = { located: true, classified: true, confirmed: true };
  assert.deepEqual(regressionsOf({ expected: [{ id: 'sqli', pinned: kept, candidate: { ...kept, confirmed: false } }] }), ['sqli: no longer confirmed']);
  assert.deepEqual(regressionsOf({ expected: [{ id: 'sqli', pinned: { ...kept, confirmed: false }, candidate: kept }] }), [], 'a gain is none');
  const blind = (weak, was, is) => regressionsOf({ heldOut: { rows: [{ id: 'x', weak, was: { reported: was }, is: { reported: is } }] } }).length;
  assert.deepEqual([blind(true, true, false), blind(false, false, true), blind(true, false, true), blind(false, true, false)], [1, 1, 0, 0]);
  const score = (tp, fp) => ({ all: { tp, fp }, confirmed: { tp: 0, fp: 0 } });
  assert.equal(regressionsOf({ paired: { pinned: score(5, 1), candidate: score(4, 0) } }).length, 1);
  assert.equal(regressionsOf({ paired: { pinned: score(5, 1), candidate: score(5, 2) } }).length, 1);
  assert.equal(regressionsOf({ internal: { pinned: { fn: 1, fp: 0 }, candidate: { fn: 1, fp: 1 }, problems: ['UNEXPECTED x'] } }).length, 2);
}

/* ---- The committed comparison is of this candidate, and hides nothing -------------------------- */
{
  assert.deepEqual(results.engines, { pinned: record.base, candidate: { version: record.version, ruleset: record.ruleset, patchSha256: record.patchSha256 } }, 'written for the engine recorded');
  assert.deepEqual(results.regressions, []);
  assert.deepEqual(results.regressions, regressionsOf({ ...results, expected: results.expected.entries }), 'and that follows from the figures beside it');
  assert.equal(results.cases.length, require('./helpers/uranus-candidate-cases').length);
  assert.equal(results.heldOut.rows.length, 50);
  assert(results.cases.every(row => row.ok));
  assert.deepEqual(['false-positive', 'true-positive'].map(kind => results.cases.some(row => row.kind === kind)), [true, true], 'positives and negatives');
  const { pinned, candidate, entries } = results.expected;
  assert.deepEqual([pinned.places, pinned.distinctWeaknesses, pinned.located, pinned.locatedDistinct, pinned.classified, pinned.confirmed], [17, 16, 8, 7, 7, 4], 'the release scores what it is recorded to score');
  assert(entries.filter(row => !row.candidate.located).every(row => row.missed), 'every miss that remains says why');
  assert.equal(entries.length, candidate.places);
}
console.log('uranus candidate tests passed');
