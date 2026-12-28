'use strict';

/*
 * The two editions of the CWE Top 25 that a reader is told of (packages/contracts/src/cwe-top25.ts): each is whole, the one
 * of 2025 is the one that the engine's stored ranks are of, and what is said of a weakness has its year and no trend.
 */
const assert = require('node:assert/strict');
const { CWE_TOP25, top25Of, top25Words } = require('../packages/contracts/src/cwe-top25.ts');
const { CWE_TOP25_2025 } = require('../apps/api/src/modules/posture/domain.ts');

const lists = Object.values(CWE_TOP25);
for (const list of lists) {
  assert.deepEqual([list.length, new Set(list).size, Object.isFrozen(list)], [25, 25, true]);
  for (const cwe of list) assert.match(cwe, /^CWE-[1-9]\d*$/);
}
const [older, newer] = lists;
assert.deepEqual(Object.fromEntries(older.map((cwe, at) => [cwe.slice(4), at + 1])), { ...CWE_TOP25_2025 }, 'a stored rank is of this list');
/* What MITRE's page of 2026 says itself of the change: these left, and these came. */
const only = (list, other) => list.filter(cwe => !other.includes(cwe)).sort();
assert.deepEqual(only(older, newer), ['CWE-120', 'CWE-352', 'CWE-476', 'CWE-639', 'CWE-770']);
assert.deepEqual(only(newer, older), ['CWE-269', 'CWE-287', 'CWE-288', 'CWE-693', 'CWE-98']);

assert.deepEqual(top25Of('CWE-78'), [{ edition: '2026', rank: 2 }, { edition: '2025', rank: 9 }], 'the newest first');
for (const [cwe, words] of [
  ['CWE-78', 'CWE Top 25: 2026 #2, 2025 #9'], ['CWE-79', 'CWE Top 25: 2026 #1, 2025 #1'],
  ['CWE-639', 'CWE Top 25: 2025 #24, not in 2026\'s list'], ['CWE-287', 'CWE Top 25: 2026 #14, not in 2025\'s list'],
  ['CWE-1', null], ['', null], ['79', null], ['constructor', null]
]) assert.equal(top25Words(cwe), words, cwe);
for (const cwe of new Set(lists.flat())) assert.match(top25Words(cwe), /^CWE Top 25: (?:20\d\d #\d+, 20\d\d #\d+|20\d\d #\d+, not in 20\d\d's list)$/, 'a year at each rank, and no word of a rise or a fall');

console.log('CWE Top 25 tests passed (2 editions, 30 weaknesses)');
