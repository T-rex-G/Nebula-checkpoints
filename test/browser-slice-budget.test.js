'use strict';

/*
 * The browser suite against its slices' bound. The CI workflow's browser job
 * and the qualification workflow's browser matrix each run the suite in
 * slices side by side, one worker a slice, each inside an 18-minute step. On
 * e593bc9 the matrix's fourth slice ran its 302 tests in 18 minutes and 4
 * seconds -- every one passed -- and was cut off; and a runner has been
 * measured 40% slower than an ordinary one. So no slice may hold more than
 * SLICE_BUDGET tests: about twelve minutes on an ordinary runner, and under
 * the bound on a slow one. Each slice is listed as Playwright makes it --
 * by groups of tests, so slices are not equal -- and a suite that outgrows
 * its slices fails here, in the unit gate, before it fails as a timeout.
 */

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const { listedBrowserTests } = require('../scripts/qualify-candidate-archive.js');

const SLICE_BUDGET = 200;
const root = path.join(__dirname, '..');
const workflow = name => fs.readFileSync(path.join(root, '.github', 'workflows', name), 'utf8');

/* The job named `name` in a workflow's text, up to the next job. */
function job(source, name) {
  const start = source.indexOf(`\n  ${name}:\n`);
  assert(start >= 0, `the workflow has no ${name} job`);
  const rest = source.slice(start + name.length + 4);
  const next = rest.search(/^ {2}[a-zA-Z0-9_-]+:\n/m);
  return next === -1 ? rest : rest.slice(0, next);
}

/* How many slices a job declares, and the total its command splits into: they must be one number. */
function slicesOf(source, name, divisor) {
  const text = job(source, name);
  const declared = /shard:\s*\[([^\]]+)\]/.exec(text);
  assert(declared, `${name} declares no slices`);
  const total = divisor.exec(text);
  assert(total, `${name} names no total for its slices`);
  const count = declared[1].split(',').length;
  assert.strictEqual(count, Number(total[1]), `${name} declares ${count} slices but splits the suite into ${total[1]}`);
  return count;
}

/* Every test of a listing by name: its project, its file and Playwright's own id for it. */
function identities(report) {
  const names = [];
  (function walk(suites) {
    for (const suite of suites || []) {
      for (const spec of suite.specs || []) for (const test of spec.tests) names.push(`${test.projectName} ${spec.file} ${spec.id}`);
      walk(suite.suites);
    }
  })(report.suites);
  return names;
}

/*
 * What the slices together leave out, and what they hold twice, by name: a count that adds up can hide one test lost
 * and another run twice.
 */
function misplaced(whole, shares) {
  const held = shares.flat();
  const once = new Set(held);
  return { missing: whole.filter(name => !once.has(name)), unknown: held.filter(name => !whole.includes(name)), twice: held.filter((name, at) => held.indexOf(name) !== at) };
}
{
  const nothing = { missing: [], unknown: [], twice: [] };
  assert.deepStrictEqual(misplaced(['a', 'b', 'c', 'd'], [['a', 'b'], ['c', 'd']]), nothing);
  assert.deepStrictEqual(misplaced(['a', 'b', 'c', 'd'], [['a', 'b'], ['b', 'd']]), { ...nothing, missing: ['c'], twice: ['b'] }, 'four tests in all, and not the suite\'s four');
  assert.deepStrictEqual(misplaced(['a', 'b'], [['a'], ['e']]), { missing: ['b'], unknown: ['e'], twice: [] });
}

/*
 * The tests Playwright lists for `shard` ('i/n'), or for the whole suite, by name.
 *
 * Every listing compiles the spec files through one transform cache, which
 * Playwright writes in place: a listing that reads an entry while another
 * writes it reads it empty, and that spec then lists no tests -- with no
 * error and a zero exit. So the cache is this check's own, and filled by the
 * whole suite's listing, alone, before the slices are listed side by side
 * from it, reading only.
 */
function listed(scratch, shard) {
  const file = path.join(scratch, `${shard ? shard.replace('/', '-of-') : 'all'}.json`);
  const args = [require.resolve('@playwright/test/cli'), 'test', '--config', path.join(root, 'playwright.config.js'), '--list', '--reporter=json'];
  if (shard) args.push(`--shard=${shard}`);
  return new Promise((resolve, reject) => {
    /* The whole suite or the slice asked for, whatever slice the environment names. */
    const child = spawn(process.execPath, args, { cwd: root, env: { ...process.env, NV_E2E_SHARD: '', PLAYWRIGHT_JSON_OUTPUT_FILE: file, PWTEST_CACHE_DIR: path.join(scratch, 'transform-cache') }, stdio: ['ignore', 'ignore', 'pipe'] });
    let errors = '';
    child.stderr.on('data', chunk => { errors += chunk; });
    child.on('error', reject);
    child.on('close', code => {
      if (code !== 0 || !fs.existsSync(file)) { reject(new Error(`listing ${shard || 'the suite'} failed (${code}): ${errors.slice(0, 400)}`)); return; }
      const report = fs.readFileSync(file, 'utf8');
      const names = identities(JSON.parse(report));
      /* The qualifier's own reading of the same listing refuses one with errors or none: the two agree on how many. */
      if (listedBrowserTests(report) !== names.length) { reject(new Error(`${shard || 'the suite'} lists ${names.length} tests by name and another number by count`)); return; }
      resolve(names);
    });
  });
}

const sliced = {
  'ci.yml browser': slicesOf(workflow('ci.yml'), 'browser', /NV_E2E_SHARD: \$\{\{ matrix\.shard \}\}\/(\d+)/),
  'public-alpha-alpha17.yml browser-matrix': slicesOf(workflow('public-alpha-alpha17.yml'), 'browser-matrix', /--shard=\$\{\{\s*matrix\.shard\s*\}\}\/(\d+)/)
};

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-slice-budget-'));
  try {
    const totals = [...new Set(Object.values(sliced))];
    const tests = await listed(scratch, null);
    const shares = await Promise.all(totals.map(total => Promise.all(Array.from({ length: total }, (_, i) => listed(scratch, `${i + 1}/${total}`)))));
    assert(tests.length > 0, 'the browser suite lists no tests');
    assert.strictEqual(new Set(tests).size, tests.length, 'every test has a name of its own');
    const largest = {};
    totals.forEach((total, at) => {
      assert.deepStrictEqual(misplaced(tests, shares[at]), { missing: [], unknown: [], twice: [] }, `the ${total} slices together hold every test once`);
      largest[total] = Math.max(...shares[at].map(share => share.length));
    });
    for (const [where, slices] of Object.entries(sliced)) {
      assert(largest[slices] <= SLICE_BUDGET,
        `${where}: its largest of ${slices} slices holds ${largest[slices]} of the suite's ${tests.length} tests, over the ${SLICE_BUDGET} that fit its 18 minutes on a slow runner; give it more slices`);
    }
    console.log(`browser slice budget: ${tests.length} tests, each in one slice by name, the largest slice ${Math.max(...Object.values(largest))} of ${SLICE_BUDGET}`);
    process.exitCode = 0;
  } finally {
    fs.rmSync(scratch, { recursive: true, force: true });
  }
})().catch(error => { console.error(error); process.exit(1); });
