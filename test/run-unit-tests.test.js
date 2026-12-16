'use strict';

/*
 * The unit gate's runner (scripts/run-unit-tests.js). What is pinned:
 *
 *   - its programs are every test/*.test.js on disk, sorted, but those left by
 *     name to another script; nothing else under test/ is a program;
 *   - an exclusion that names a program not on disk, or a script that does not
 *     run it, is refused rather than shrinking the gate;
 *   - every program runs even after one fails, and each failure is named with
 *     how it ended: its exit code, or that it was stopped for not finishing;
 *   - from the command line it lists the gate, and refuses an argument it does
 *     not know before running anything.
 */

const assert = require('assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { RUN_ELSEWHERE, scriptPrograms, strayPrograms, unitPrograms, runPrograms } = require('../scripts/run-unit-tests');

const repository = path.resolve(__dirname, '..');
const write = (root, file, text) => {
  fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
  fs.writeFileSync(path.join(root, file), text);
};

/* ---- A script's programs ------------------------------------------------- */
assert.deepStrictEqual(scriptPrograms({ db: 'node test/a.test.js && node --check b.js && echo hi &&  node test/c.test.js' }, 'db'),
  ['test/a.test.js', 'test/c.test.js'], 'a program is a bare `node <file>` step');
assert.deepStrictEqual(scriptPrograms({}, 'missing'), [], 'a script that does not exist runs nothing');

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-unit-gate-'));
try {
  write(root, 'package.json', JSON.stringify({ name: 'fixture', private: true, scripts: { 'test:db': 'node test/db.test.js' } }));
  write(root, 'test/b.test.js', 'process.exitCode = 3;\n');
  write(root, 'test/a.test.js', 'console.log("a passed");\n');
  write(root, 'test/c.test.js', 'setInterval(() => {}, 1000);\n');
  write(root, 'test/db.test.js', 'process.exit(9);\n');
  write(root, 'test/helper.js', 'module.exports = {};\n');
  write(root, 'test/nested/d.test.js', 'process.exit(1);\n');

  /* ---- Which programs ---------------------------------------------------- */
  const elsewhere = { 'test/db.test.js': 'test:db' };
  assert.deepStrictEqual(unitPrograms(root, elsewhere), ['test/a.test.js', 'test/b.test.js', 'test/c.test.js'],
    'every test/*.test.js on disk, sorted, but the one left to its script; no helper and nothing nested');
  assert.deepStrictEqual(unitPrograms(root, {}), ['test/a.test.js', 'test/b.test.js', 'test/c.test.js', 'test/db.test.js']);
  assert.throws(() => unitPrograms(root, { 'test/gone.test.js': 'test:db' }), /test\/gone\.test\.js is left to test:db but is not a test program on disk/);
  assert.throws(() => unitPrograms(root, { 'test/a.test.js': 'test:db' }), /test\/a\.test\.js is left to test:db, which does not run it/);
  assert.throws(() => unitPrograms(root, { 'test/db.test.js': 'test:other' }), /left to test:other, which does not run it/);
  /* ---- Programs no runner finds (audit R6) -------------------------------- */
  write(root, 'test/e2e/flow.spec.js', '\n');
  write(root, 'test/integration/journey.spec.js', '\n');
  write(root, 'test/tools/check.spec.js', '\n');
  write(root, 'test/x.test.cjs', '\n');
  assert.deepStrictEqual(strayPrograms(root), ['test/nested/d.test.js', 'test/tools/check.spec.js', 'test/x.test.cjs'],
    'a test named where no runner looks is named, and the browser suites keep theirs');

  /* ---- Running them ------------------------------------------------------ */
  const reported = [];
  const { failures, durations } = runPrograms(unitPrograms(root, elsewhere), { root, timeoutMs: 1500, stdio: 'ignore', report: line => reported.push(line) });
  assert.deepStrictEqual(durations.map(entry => entry.program), ['test/a.test.js', 'test/b.test.js', 'test/c.test.js'],
    'a failing program does not stop the ones after it');
  assert.deepStrictEqual(failures, [
    { program: 'test/b.test.js', how: 'exited with 3' },
    { program: 'test/c.test.js', how: 'did not finish within 1.5s and was stopped' }
  ]);
  assert.deepStrictEqual(reported, ['unit gate: test/b.test.js exited with 3\n', 'unit gate: test/c.test.js did not finish within 1.5s and was stopped\n'],
    'each failure is named as it happens');
  assert.ok(durations[2].ms < 10_000, 'a program that does not finish is stopped at its limit');
  assert.deepStrictEqual(runPrograms(['test/a.test.js'], { root, stdio: 'ignore', report: () => assert.fail('nothing failed') }).failures, []);
} finally {
  fs.rmSync(root, { recursive: true, force: true });
}

/* ---- This repository's gate -------------------------------------------- */
const gate = unitPrograms();
assert.ok(gate.includes('test/run-unit-tests.test.js'), 'this program is in the gate it pins');
assert.deepStrictEqual(strayPrograms(), [], 'every test program in this repository is where a runner finds it');
for (const program of Object.keys(RUN_ELSEWHERE)) assert.ok(!gate.includes(program), `${program} is left to its script`);
const listed = spawnSync(process.execPath, ['scripts/run-unit-tests.js', '--list'], { cwd: repository, encoding: 'utf8' });
assert.strictEqual(listed.status, 0, listed.stderr);
assert.deepStrictEqual(listed.stdout.trim().split('\n'), gate, '--list names the gate, in the order it runs');
const refused = spawnSync(process.execPath, ['scripts/run-unit-tests.js', '--list', '--fast'], { cwd: repository, encoding: 'utf8' });
assert.strictEqual(refused.status, 1);
assert.match(refused.stderr, /Unknown argument: --fast/);
assert.strictEqual(refused.stdout, '', 'nothing is listed or run when an argument is refused');
console.log('unit gate runner tests passed');
