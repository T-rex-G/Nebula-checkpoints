'use strict';

/*
 * What the engine says of small server programs (helpers/uranus-program-cases.js): a weakness stays reported whatever test
 * or change stands beside the value, a proof that holds is taken, and a request is followed to its sink in every usual way
 * of writing it. A value it hides that does harm is the worse mistake of the two, so those come first.
 */
const assert = require('node:assert/strict');
const { analyse } = require('../apps/api/src/modules/uranus/index.ts');
const { weak, right, stillSaid, traces, ways } = require('./helpers/uranus-program-cases');

const PACKAGE = { path: 'package.json', text: '{"name":"program","version":"1.0.0"}' };
/* The rules of one weakness: a page is markup that is sent, or markup that is written into one. */
const SAME = { 'SEC-033': ['SEC-033', 'SEC-002'] };
function said(rule, given) {
  const files = [PACKAGE, ...Object.entries(given).map(([path, text]) => ({ path, text }))];
  return analyse({ files, paths: files.map(({ path }) => path) }).findings.filter(finding => (SAME[rule] ?? [rule]).includes(finding.rule));
}
const wrong = (cases, of) => Object.entries(cases).filter(([, one]) => of(one)).map(([id]) => id);

assert.deepEqual(wrong(weak, ([rule, files]) => !said(rule, files).length), [], 'a weakness that is no longer said');
assert.deepEqual(wrong(right, ([rule, files]) => said(rule, files).length), [], 'right, and reported');
const now = Object.fromEntries(Object.entries(stillSaid).map(([id, [, rule, files]]) => [id, [...new Set(said(rule, files).map(({ severity, verdict }) => `${severity}, ${verdict}`))].join(' and ')]));
assert.deepEqual(now, Object.fromEntries(Object.entries(stillSaid).map(([id, [how]]) => [id, how])), 'what is right and still said: a change is to be written in the list and on the page');

/* A finding shows where the request is read, and says no more than it has seen. */
const begins = Object.fromEntries(Object.entries(traces).map(([id, [, rule, files]]) => [id, said(rule, files).map(({ verdict, trace }) => (trace?.[0] ? `${verdict} from ${trace[0].path}:${trace[0].line}` : `${verdict}, and no trace`)).join(' and ')]));
assert.deepEqual(begins, Object.fromEntries(Object.entries(traces).map(([id, [how]]) => [id, how])), 'where a trace begins');

/* One is rightly silent: only a text can be trimmed, and a text in a filter is no other question to the database. */
const missed = ways().filter(([, rule, at, files]) => !said(rule, files).some(({ path }) => path === at)).map(([id]) => id);
assert.deepEqual(missed, ['filter, trimmed'], 'a way of a request to its sink that is not followed');

/* A name that is a constant first and something else later is no constant, where only the rules of lines look. */
const spliced = (before, use = 'db.query(`SELECT ${columns} FROM t`);') => said('SEC-001', { 'a.js': `${before}\n${use}\n` }).length > 0;
for (const before of ['let columns = "id"; if (wide) columns = pick();', 'let columns = "id"; columns += more;', 'let columns = "id"; for (const one of rules) { columns = one.sort; }', 'let columns = "id"; ({ columns } = options);', 'const columns = options.columns;']) assert(spliced(before), before);
assert(spliced('const columns = "id";', 'function list(columns) { return db.query(`SELECT ${columns} FROM t`); }'), 'another value of that name');
assert(!spliced('const columns = "id, name";'), 'a constant');

console.log(`uranus program tests passed (${Object.keys(weak).length} weak, ${Object.keys(right).length} right, ${Object.keys(stillSaid).length} still said, ${ways().length} ways)`);
