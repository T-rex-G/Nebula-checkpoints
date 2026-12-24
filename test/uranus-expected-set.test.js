'use strict';

/*
 * The Juice Shop expected-set scorer: how it reads the upstream markers, when it refuses the set,
 * and what it counts.
 *
 * The set is adjudicated by hand before the engine runs, so the scorer must refuse a set that no
 * longer matches the tree: a marker no entry owns, or a listed line that is not its entry's marker.
 * An entry is located by a finding in its file within the window of a marked line, classified when
 * that finding's rule carries the entry's CWE, and confirmed when that classified finding is
 * confirmed. A finding on no marker is unadjudicated, never false. No engine runs here.
 */

const assert = require('node:assert/strict');
const { markersOf, checkSet, adjudicate } = require('../scripts/uranus-expected-set');
const { CORPORA } = require('../scripts/uranus-framework-inputs');
const committed = require('../docs/qualification/juice-shop-expected-set.json');

const set = {
  window: 3,
  entries: [
    { id: 'sqli', keys: ['a', 'b'], locations: [{ path: 'routes/login.ts', lines: [34] }], cwe: 'CWE-89', inScope: true },
    { id: 'redirect', keys: ['c'], locations: [{ path: 'lib/insecurity.ts', lines: [136] }], cwe: 'CWE-601', inScope: true },
    { id: 'snippets', keys: ['d'], locations: [{ path: 'data/static/web3', lines: [] }], cwe: null, inScope: false }
  ]
};
const grep = [
  'rev:routes/login.ts:34:    query(`...`) // vuln-code-snippet vuln-line a b',
  'rev:lib/insecurity.ts:136:    allowed = x // vuln-code-snippet vuln-line c',
  'rev:data/static/web3/A.sol:9:  // vuln-code-snippet vuln-line d'
].join('\n') + '\n';

/* Reading git grep: path, line and every key after the marker. */
const markers = markersOf(grep);
assert.deepStrictEqual(markers[0], { path: 'routes/login.ts', line: 34, keys: ['a', 'b'] });
assert.deepStrictEqual(markers[2], { path: 'data/static/web3/A.sol', line: 9, keys: ['d'] });
assert.deepStrictEqual(checkSet(set, markers), [], 'a set that matches the tree is accepted');

/* Refusals: the set must say something about every marker, and its lines must be markers. */
const stray = markersOf(grep + 'rev:server.ts:771:app.get() // vuln-code-snippet vuln-line e\n');
assert.ok(checkSet(set, stray).some(problem => problem.includes('unadjudicated marker server.ts:771 e')));
const moved = structuredClone(set);
moved.entries[0].locations[0].lines = [35];
assert.ok(checkSet(moved, markers).some(problem => problem.includes('routes/login.ts:35 is not its marker')));
const unnamed = structuredClone(set);
unnamed.entries[1].cwe = null;
assert.ok(checkSet(unnamed, markers).some(problem => problem.startsWith('redirect:')), 'an entry in scope names its CWE');
const vague = structuredClone(set);
vague.entries[1].locations[0].lines = [];
assert.ok(checkSet(vague, markers).some(problem => problem.includes('names its lines')));
const orphan = structuredClone(set);
orphan.entries[2].keys.push('z');
assert.ok(checkSet(orphan, markers).some(problem => problem.includes('no marker for z')));

/* Counting. */
const cweOf = rule => ({ 'SEC-001': 'CWE-89', 'SEC-020': 'CWE-601', 'SEC-002': 'CWE-79' })[rule] ?? null;
const findings = [
  { path: 'routes/login.ts', line: 37, rule: 'SEC-001', verdict: 'confirmed' },
  { path: 'lib/insecurity.ts', line: 140, rule: 'SEC-020', verdict: 'confirmed' },
  { path: 'data/static/web3/B.sol', line: 1, rule: 'SEC-002', verdict: 'needs-validation' },
  { path: 'routes/search.ts', line: 23, rule: 'SEC-001', verdict: 'needs-validation' }
];
const result = adjudicate(set, findings, cweOf);
assert.strictEqual(result.inScope, 2, 'only entries in scope are scored');
assert.deepStrictEqual([result.located, result.classified, result.confirmed], [1, 1, 1], 'line 37 is within the window of 34');
assert.deepStrictEqual(result.missed, ['redirect'], 'line 140 is outside the window of 136');
assert.strictEqual(result.onOutOfScopeMarkers, 1, 'a finding anywhere under an out-of-scope location is claimed, not scored');
assert.deepStrictEqual(result.unadjudicated, { findings: 2, byVerdict: { confirmed: 1, 'needs-validation': 1 } },
  'findings on no marker are left unadjudicated, not counted as false');

/* One finding in two entries' windows locates both, but counts once when each finding is credited to one entry. */
{
  const overlapping = { window: 3, entries: [
    { id: 'injection', keys: ['a'], locations: [{ path: 'r.ts', lines: [18] }], cwe: 'CWE-943', inScope: true },
    { id: 'ownership', keys: ['b'], locations: [{ path: 'r.ts', lines: [16] }], cwe: 'CWE-639', inScope: true }
  ] };
  const shared = adjudicate(overlapping, [{ path: 'r.ts', line: 17, rule: 'SEC-029', verdict: 'needs-validation' }], rule => (rule === 'SEC-029' ? 'CWE-943' : null));
  assert.deepEqual([shared.located, shared.locatedDistinct, shared.classified], [2, 1, 1], 'the classified entry takes the finding');
}

/* The findings themselves: each once, by where it lies, and the parts make the whole. */
{
  const { accounted } = result;
  assert.deepEqual([accounted.total, accounted.onEntriesInScope, accounted.onOtherMarkers, accounted.unadjudicated].map(part => part.findings), [4, 1, 1, 2]);
  assert.deepEqual(accounted.total.byVerdict, { confirmed: 2, 'needs-validation': 2 });
  for (const verdict of Object.keys(accounted.total.byVerdict)) {
    const parts = [accounted.onEntriesInScope, accounted.onOtherMarkers, accounted.unadjudicated];
    assert.equal(parts.reduce((sum, part) => sum + (part.byVerdict[verdict] ?? 0), 0), accounted.total.byVerdict[verdict], verdict);
  }
  const twice = adjudicate({ window: 3, entries: [
    { id: 'one', keys: ['a'], locations: [{ path: 'r.ts', lines: [18] }], cwe: 'CWE-89', inScope: true },
    { id: 'two', keys: ['b'], locations: [{ path: 'r.ts', lines: [16] }], cwe: 'CWE-89', inScope: true, sameAs: 'one' },
    { id: 'data', keys: ['c'], locations: [{ path: 'r.ts', lines: [] }], cwe: null, inScope: false }
  ] }, [{ path: 'r.ts', line: 17, rule: 'SEC-001', verdict: 'confirmed' }], cweOf);
  assert.deepEqual([twice.located, twice.accounted.onEntriesInScope.findings, twice.accounted.onOtherMarkers.findings, twice.distinctWeaknesses], [2, 1, 0, 1],
    'one finding near two entries and another marker is one finding, in scope');
}
/* An entry that repeats another names one that is in scope and repeats nothing. */
const repeating = structuredClone(set);
repeating.entries[1].sameAs = 'nothing';
assert.ok(checkSet(repeating, markers).some(problem => problem.startsWith('redirect: it repeats nothing')));
repeating.entries[1].sameAs = 'sqli';
assert.deepEqual(checkSet(repeating, markers), []);
const inScopeEntries = committed.entries.filter(entry => entry.inScope);
assert.deepEqual([inScopeEntries.length, inScopeEntries.filter(entry => entry.sameAs === undefined).length], [17, 16], 'seventeen places of sixteen weaknesses');

/* A located finding of another CWE is not classified; one that needs validation is not confirmed. */
const other = adjudicate(set, [{ path: 'routes/login.ts', line: 34, rule: 'SEC-002', verdict: 'confirmed' }], cweOf);
assert.deepStrictEqual([other.located, other.classified, other.confirmed], [1, 0, 0]);
const unsure = adjudicate(set, [{ path: 'routes/login.ts', line: 31, rule: 'SEC-001', verdict: 'needs-validation' }], cweOf);
assert.deepStrictEqual([unsure.located, unsure.classified, unsure.confirmed], [1, 1, 0]);

/* The committed set: pinned to the corpus revision the benchmarks share, and well formed. */
assert.strictEqual(committed.revision, CORPORA['juice-shop'].revision);
assert.strictEqual(committed.window, 3);
const ids = committed.entries.map(entry => entry.id);
assert.strictEqual(new Set(ids).size, ids.length);
for (const entry of committed.entries) {
  assert.strictEqual(entry.inScope, typeof entry.cwe === 'string', `${entry.id}: CWE only in scope`);
  if (entry.inScope) assert.ok(entry.locations.every(at => at.lines.length > 0), `${entry.id}: lines in scope`);
  assert.ok(entry.why.length > 0, `${entry.id}: a reason`);
}

console.log('uranus-expected-set: ok');
