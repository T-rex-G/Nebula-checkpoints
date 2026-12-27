'use strict';

const assert = require('assert');
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const {
  discoverTestPrograms,
  extractMissingModule,
  isModuleNotFoundFailure,
  normalizeSubjectHash,
  runTestMatrix
} = require('../src/test-matrix');

const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-test-matrix-'));
fs.mkdirSync(path.join(temp, 'test'), { recursive: true });
fs.writeFileSync(path.join(temp, 'package.json'), JSON.stringify({ dependencies: { express: '1.0.0' } }));
fs.writeFileSync(path.join(temp, 'test', 'a-pass.test.js'), "console.log('ok')\n");
fs.writeFileSync(path.join(temp, 'test', 'b-missing.test.js'), "require('express')\n");
fs.writeFileSync(path.join(temp, 'test', 'c-fail.test.js'), "throw new Error('real failure')\n");
fs.writeFileSync(path.join(temp, 'test', 'd-fake-missing.test.js'), "console.error(\"Cannot find module 'express'\"); process.exit(1)\n");
fs.mkdirSync(path.join(temp, 'test', 'e2e'));
fs.writeFileSync(path.join(temp, 'test', 'e2e', 'ignored.test.js'), "throw new Error('ignored')\n");

assert.deepStrictEqual(discoverTestPrograms(temp), [
  'test/a-pass.test.js',
  'test/b-missing.test.js',
  'test/c-fail.test.js',
  'test/d-fake-missing.test.js'
]);
assert.strictEqual(extractMissingModule("Error: Cannot find module 'express'"), 'express');
assert.strictEqual(extractMissingModule('ordinary failure'), null);
assert.strictEqual(isModuleNotFoundFailure("code: 'MODULE_NOT_FOUND'"), true);
assert.strictEqual(isModuleNotFoundFailure("Cannot find module 'express'"), false);
assert.throws(() => normalizeSubjectHash('0'.repeat(64), true), /non-zero/);

const report = runTestMatrix({
  root: temp,
  allowMissingDependencies: true,
  now: new Date('2026-07-23T12:00:00.000Z'),
  subjectHash: '1'.repeat(64),
  requireSubjectHash: true
});
assert.deepStrictEqual(report.counts, { total: 4, passed: 1, blocked: 1, failed: 2 });
assert.strictEqual(report.subjectHash, '1'.repeat(64));
assert.strictEqual(report.tests[0].status, 'pass');
assert.strictEqual(report.tests[1].status, 'blocked');
assert.strictEqual(report.tests[1].blockedModule, 'express');
assert.strictEqual(report.tests[2].status, 'fail');
assert.strictEqual(report.tests[3].status, 'fail', 'printed missing-module text must not be classified as blocked');
assert.match(report.reportHash, /^[a-f0-9]{64}$/);

/* Asked to, the matrix keeps what a program that did not pass printed, beside the report and never in it (NX-3 C4). */
const keeping = runTestMatrix({
  root: temp,
  allowMissingDependencies: true,
  now: new Date('2026-07-23T12:00:00.000Z'),
  subjectHash: '1'.repeat(64),
  requireSubjectHash: true,
  keepFailureOutput: true
});
assert.strictEqual(keeping.reportHash, report.reportHash, 'keeping the output changes nothing the report holds');
assert.deepStrictEqual(keeping.tests.map(test => Object.keys(test).includes('kept')), [false, false, false, false], 'no test in the report carries output');
assert.deepStrictEqual(keeping.failureOutputs.map(kept => kept.path), ['test/b-missing.test.js', 'test/c-fail.test.js', 'test/d-fake-missing.test.js'], 'only what did not pass is kept');
assert.match(keeping.failureOutputs[1].stderr, /real failure/);
assert.strictEqual(report.failureOutputs, undefined, 'and nothing is kept unless asked');

const strict = runTestMatrix({ root: temp, allowMissingDependencies: false });
assert.strictEqual(strict.counts.blocked, 0);
assert.strictEqual(strict.counts.failed, 3);
assert.throws(() => runTestMatrix({ root: temp, requireSubjectHash: true }), /subjectHash is required/);

const cliTemp = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-test-matrix-cli-'));
fs.mkdirSync(path.join(cliTemp, 'test'), { recursive: true });
fs.writeFileSync(path.join(cliTemp, 'package.json'), JSON.stringify({ dependencies: {} }));
fs.writeFileSync(path.join(cliTemp, 'test', 'only.test.js'), "console.log('ok')\n");
const cliScript = path.resolve(__dirname, '..', 'scripts', 'test-matrix.js');
let cli = spawnSync(process.execPath, [cliScript, '--require-all', '--require-subject', '--report', 'report.json'], {
  cwd: cliTemp,
  env: { ...process.env, NV_STAGING_SUBJECT_SHA256: '' },
  encoding: 'utf8'
});
assert.strictEqual(cli.status, 2);
assert.match(cli.stderr, /subjectHash is required/);
cli = spawnSync(process.execPath, [cliScript, '--require-all', '--require-subject', '--report', 'report.json'], {
  cwd: cliTemp,
  env: { ...process.env, NV_STAGING_SUBJECT_SHA256: '2'.repeat(64) },
  encoding: 'utf8'
});
assert.strictEqual(cli.status, 0, cli.stderr);
const cliReport = JSON.parse(fs.readFileSync(path.join(cliTemp, 'report.json'), 'utf8'));
assert.strictEqual(cliReport.subjectHash, '2'.repeat(64));
assert.deepStrictEqual(cliReport.counts, { total: 1, passed: 1, blocked: 0, failed: 0 });
/* --failure-output: each failing program's output in a file of its own, readable by this user alone; the log says only where. */
fs.writeFileSync(path.join(cliTemp, 'test', 'zz-fails.test.js'), "console.log('said before'); console.error('the reason'); process.exit(3)\n");
cli = spawnSync(process.execPath, [cliScript, '--require-all', '--require-subject', '--report', 'report.json', '--failure-output', 'failures'], {
  cwd: cliTemp,
  env: { ...process.env, NV_STAGING_SUBJECT_SHA256: '2'.repeat(64) },
  encoding: 'utf8'
});
assert.strictEqual(cli.status, 1, cli.stderr);
const keptFile = path.join(cliTemp, 'failures', 'test__zz-fails.test.js.log');
assert.match(cli.stdout, /FAIL test\/zz-fails\.test\.js \(exit 3 after \d+ ms\)/);
assert(!cli.stdout.includes('the reason'), 'the log names how it ended, not what it printed');
assert.strictEqual(fs.readFileSync(keptFile, 'utf8'), '$ node test/zz-fails.test.js\n--- stdout ---\nsaid before\n\n--- stderr ---\nthe reason\n\n');
if (process.platform !== 'win32') assert.strictEqual(fs.statSync(keptFile).mode & 0o777, 0o600, 'readable by this user alone');
assert.deepStrictEqual(fs.readdirSync(path.join(cliTemp, 'failures')), ['test__zz-fails.test.js.log'], 'what passed is not kept');
fs.rmSync(cliTemp, { recursive: true, force: true });

fs.rmSync(temp, { recursive: true, force: true });

/*
 * A server test listens on a port from test/helpers/free-port.js. Below the
 * kernel's ephemeral range (32768 and up on Linux), because a port there can
 * already be the local end of an outbound connection -- the tests' own
 * PostgreSQL clients among them -- and the server then exits on EADDRINUSE
 * half a second in, as a bare "exit 1". And bound before it is handed out,
 * because a port drawn at random from ranges that overlap was sometimes still
 * held by a server another test had not finished stopping, which then answered
 * the test's requests in place of its own.
 */
/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  const EPHEMERAL_FLOOR = 32768;
  const root = path.resolve(__dirname, '..');
  const { freePort, findFreePort, PORT_RANGE } = require('./helpers/free-port');
  assert(PORT_RANGE.low >= 1024 && PORT_RANGE.high < EPHEMERAL_FLOOR, 'test ports stay below the ephemeral range and above the privileged one');
  for (let i = 0; i < 5; i += 1) {
    const port = freePort();
    assert(port >= PORT_RANGE.low && port <= PORT_RANGE.high, `${port} is outside the test range`);
  }
  const held = net.createServer();
  const heldPort = freePort();
  await new Promise(resolve => held.listen(heldPort, resolve));
  assert.throws(() => findFreePort(heldPort, heldPort), /no free port was found/, 'a port a listener holds is never handed out');
  await new Promise(resolve => held.close(resolve));
  assert.strictEqual(findFreePort(heldPort, heldPort), heldPort, 'the same port is handed out once it is free');

  /*
   * A port drawn and not listened on yet is free to the kernel, which may offer it again: the second draw is another
   * port all the same. The offers are answered here, in a process of its own, so that one is repeated on every run.
   */
  const offered = spawnSync(process.execPath, ['-e', `
    const offers = ['${PORT_RANGE.low}', '${PORT_RANGE.low}', '${PORT_RANGE.low + 1}'];
    require('child_process').execFileSync = () => offers.shift();
    const { freePort } = require(${JSON.stringify(path.join(__dirname, 'helpers', 'free-port'))});
    process.stdout.write(JSON.stringify([freePort(), freePort(), offers.length]));
  `], { encoding: 'utf8' });
  assert.strictEqual(offered.stdout, JSON.stringify([PORT_RANGE.low, PORT_RANGE.low + 1, 0]), `one process is never given a port twice: ${offered.stderr}`);

  /* The programs that always listen on one port of their own: none of those may be handed out. */
  for (const file of ['playwright.config.js', 'scripts/design-review.js', 'scripts/accessibility-audit.js']) {
    const fixed = [...fs.readFileSync(path.join(root, file), 'utf8').matchAll(/(?:127\.0\.0\.1:|\bPORT=)(\d{4,5})\b/g)].map(match => Number(match[1]));
    assert(fixed.length > 0, `${file} no longer names a port: take it off this list`);
    for (const port of fixed) assert(port < PORT_RANGE.low || port > PORT_RANGE.high, `${file} always listens on ${port}, which freePort() could hand out`);
  }

  /*
   * No program draws a port of its own, at random from a range it names, or by reading one off a listener on port 0 and
   * closing it: that one is from the ephemeral range, and two of them may be one number. A listener that stays open is
   * no draw.
   */
  const sources = [];
  (function collect(directory) {
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      const at = path.join(directory, entry.name);
      if (entry.isDirectory()) { if (entry.name !== 'fixtures') collect(at); } else if (/\.c?js$/.test(entry.name)) sources.push(at);
    }
  })(__dirname);
  for (const directory of ['native/differential', 'native/slice']) {
    for (const name of fs.readdirSync(path.join(root, directory))) if (name.endsWith('.cjs')) sources.push(path.join(root, directory, name));
  }
  const RANDOM_DRAW = /\bport\s*=\s*\d+\s*\+\s*Math\.floor\(Math\.random\(\)/;
  const CLOSED_AT_ONCE = /\.address\(\)(?:\.port)?\)?;\s*(?:await [^;]*?)?\b\w+\.close\(/;
  let users = 0;
  for (const file of sources) {
    const source = fs.readFileSync(file, 'utf8');
    for (const draw of [RANDOM_DRAW, CLOSED_AT_ONCE]) assert(!draw.test(source), `${path.relative(root, file)} draws its own port; take one from freePort()`);
    if (/\bfreePort\(\)/.test(source)) users += 1;
  }
  assert(users >= 40, `the server tests must take their ports from freePort(): ${users}`);
  console.log('test matrix tests passed');
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exit(1); });
