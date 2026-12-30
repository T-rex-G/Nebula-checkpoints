'use strict';

/*
 * The aggregate gates (ci/aggregate-gate.js): one verdict for each workflow
 * run, which a branch rule can require instead of naming every job and slice.
 *
 *  - The verdict: every job must have succeeded; a missing, unknown or
 *    malformed result fails it, and so does an event or a job the gate does
 *    not know.
 *  - The workflows: each gate job runs last and whatever happened, needs
 *    every other job of its workflow, and hands the script what it judges by.
 *    No job has a condition of its own, or takes an input, that would let it
 *    be skipped.
 *  - The names the branch rule required before the gates are still reported.
 */

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { GATES, RESULTS, verdict, summary, main } = require('../ci/aggregate-gate.js');

const root = path.resolve(__dirname, '..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const all = (gate, result = 'success') => Object.fromEntries(gate.jobs.map(job => [job, { result, outputs: {} }]));

/* ---- The verdict ------------------------------------------------------------------------------- */
{
  const { ci, alpha17 } = GATES;
  assert.deepEqual(RESULTS, ['success', 'failure', 'cancelled', 'skipped']);

  /* Every job succeeded: the only way a run passes. */
  for (const gate of [ci, alpha17]) for (const event of gate.events) assert.equal(verdict(gate, all(gate), event).ok, true, `${gate.job} passes on ${event} when every job succeeded`);

  /* One job not as owed fails it, whichever job and whichever way. */
  for (const [gate, job] of [ci, alpha17].flatMap(one => one.jobs.map(name => [one, name]))) {
    for (const result of ['failure', 'cancelled', 'skipped']) {
      const outcome = verdict(gate, { ...all(gate), [job]: { result } }, 'pull_request');
      assert.equal(outcome.ok, false, `${job} ${result} fails the gate`);
      assert.deepEqual(outcome.problems, [`${job}: ${result}, and it must succeed`]);
      assert.deepEqual(outcome.rows.filter(row => !row.ok).map(row => row.job), [job]);
    }
  }

  /* A result that is missing, malformed or not one a job can have. */
  const without = { ...all(ci) }; delete without.browser;
  assert.deepEqual(verdict(ci, without, 'push').problems, ['browser: no result was reported']);
  for (const broken of [{ result: 'neutral' }, { result: '' }, { result: null }, {}, null, 'success', ['success']]) {
    assert.equal(verdict(ci, { ...all(ci), release: broken }, 'push').ok, false, `a result of ${JSON.stringify(broken)} fails the gate`);
  }
  for (const nothing of [undefined, null, '', 'success', [], 7]) {
    const outcome = verdict(ci, nothing, 'push');
    assert.equal(outcome.ok, false);
    assert(outcome.problems.includes('the results of the jobs were not given'));
  }

  /* A job the gate does not know, and an event it does not know. */
  assert.deepEqual(verdict(ci, { ...all(ci), extra: { result: 'success' } }, 'push').problems, ['extra: the gate does not know this job']);
  for (const event of ['', 'schedule', 'merge_group', 'workflow_dispatch', 'PUSH']) {
    assert.equal(verdict(ci, all(ci), event).ok, false, `ci does not know the event ${JSON.stringify(event)}`);
  }
  assert.equal(verdict(alpha17, all(alpha17), 'push').ok, false, 'the qualification does not run on a push');

  /* What is written: each job and what it did. */
  const failed = verdict(ci, { ...all(ci), browser: { result: 'failure' }, release: { result: 'skipped' } }, 'pull_request');
  const text = summary('ci-gate', failed);
  assert(text.startsWith('### ci-gate: FAILED\n'));
  assert(text.includes('| `browser` | failure | **not as owed** |'));
  assert(text.includes('| `verify` | success | ok |'));
  assert(text.includes('- release: skipped, and it must succeed'));
  assert(summary('ci-gate', verdict(ci, all(ci), 'push')).startsWith('### ci-gate: passed\n'));
  console.log('  ok  the verdict: every job as owed, and nothing missing, unknown or malformed');
}

/* ---- The command -------------------------------------------------------------------------------- */
{
  const run = (argv, env) => { const out = []; return { code: main(argv, env, text => out.push(text)), out: out.join('') }; };
  const needs = JSON.stringify(all(GATES.ci));
  assert.equal(run(['ci'], { NV_GATE_NEEDS: needs, NV_GATE_EVENT: 'push' }).code, 0);
  assert.equal(run(['ci'], { NV_GATE_NEEDS: needs }).code, 1, 'no event is not a pass');
  assert.equal(run(['ci'], { NV_GATE_EVENT: 'push' }).code, 1, 'no results is not a pass');
  assert.equal(run(['ci'], { NV_GATE_NEEDS: '{not json', NV_GATE_EVENT: 'push' }).code, 1, 'unreadable results are not a pass');
  assert.equal(run(['ci'], { NV_GATE_NEEDS: needs.replace('"success"', '"failure"'), NV_GATE_EVENT: 'push' }).code, 1);
  assert.equal(run(['alpha17'], { NV_GATE_NEEDS: JSON.stringify(all(GATES.alpha17)), NV_GATE_EVENT: 'workflow_dispatch' }).code, 0);
  for (const argv of [[], ['other'], ['constructor'], ['__proto__']]) assert.equal(run(argv, { NV_GATE_NEEDS: needs, NV_GATE_EVENT: 'push' }).code, 2, `no gate named ${argv[0]}`);

  /* As a process: the exit code and the run's summary file. */
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-aggregate-gate-'));
  try {
    const file = path.join(scratch, 'summary.md');
    const spawned = env => spawnSync(process.execPath, [path.join(root, 'ci', 'aggregate-gate.js'), 'ci'], { encoding: 'utf8', env: { PATH: process.env.PATH, GITHUB_STEP_SUMMARY: file, ...env } });
    const passed = spawned({ NV_GATE_NEEDS: needs, NV_GATE_EVENT: 'pull_request' });
    assert.equal(passed.status, 0, passed.stderr);
    const refused = spawned({ NV_GATE_NEEDS: needs.replace('"success"', '"cancelled"'), NV_GATE_EVENT: 'pull_request' });
    assert.equal(refused.status, 1);
    assert.match(refused.stdout, /verify: cancelled, and it must succeed/);
    const written = fs.readFileSync(file, 'utf8');
    assert(written.includes('### ci-gate: passed') && written.includes('### ci-gate: FAILED'), 'both runs are in the summary');
  } finally { fs.rmSync(scratch, { recursive: true, force: true }); }
  console.log('  ok  the command: 0 only for a pass, and the summary written');
}

/* ---- The workflows ------------------------------------------------------------------------------ */

/* A workflow's jobs, by id, each with its text; read by indentation, and refused when the file is not laid out so. */
function jobsOf(source) {
  const at = source.indexOf('\njobs:\n');
  assert(at >= 0, 'the workflow has a jobs section');
  const body = source.slice(at + 7);
  const starts = [...body.matchAll(/^ {2}([A-Za-z0-9_-]+):[ \t]*$/gm)];
  assert(starts.length > 0, 'the workflow has jobs');
  for (const line of body.split('\n')) assert(line === '' || /^ {2}/.test(line), `nothing follows the jobs section but jobs: ${JSON.stringify(line)}`);
  return new Map(starts.map((match, index) => [match[1], body.slice(match.index, index + 1 < starts.length ? starts[index + 1].index : body.length)]));
}
/* A job's own setting (four spaces in), folded over its continuation lines; null when it has none. */
function setting(block, key) {
  const lines = block.split('\n');
  const found = lines.flatMap((line, index) => (new RegExp(`^ {4}${key}:(.*)$`).exec(line) ? [index] : []));
  assert(found.length <= 1, `${key} is set once`);
  if (!found.length) return null;
  let value = new RegExp(`^ {4}${key}:(.*)$`).exec(lines[found[0]])[1].trim();
  if (value === '>-' || value === '>') {
    const parts = [];
    for (let index = found[0] + 1; index < lines.length && /^ {6}\S/.test(lines[index]); index += 1) parts.push(lines[index].trim());
    value = parts.join(' ');
  }
  return value;
}
/* What a workflow runs on, and whether a dispatch of it takes inputs. */
function triggersOf(source) {
  const on = /\non:\n((?: {2}.*\n|\n)+)/.exec(source);
  assert(on, 'the workflow says what it runs on');
  return { events: [...on[1].matchAll(/^ {2}([a-z_]+):/gm)].map(match => match[1]), inputs: /^ +inputs:/m.test(on[1]) };
}

for (const [id, gate] of Object.entries(GATES)) {
  const source = read(gate.workflow);
  const jobs = jobsOf(source);
  const owed = gate.jobs;

  /* The gate knows every job of its workflow, and only those. */
  assert(jobs.has(gate.job), `${gate.workflow} has the ${gate.job} job`);
  assert.deepEqual([...jobs.keys()].filter(job => job !== gate.job).sort(), [...owed].sort(), `${gate.job} names every job of ${gate.workflow}, and no other`);

  /* The gate job: last to run, whatever happened, on everything, with what the script judges by. */
  const block = jobs.get(gate.job);
  assert.equal(setting(block, 'if'), 'always()', `${gate.job} runs whatever happened before it`);
  const needs = /^\[(.*)\]$/.exec(setting(block, 'needs') || '');
  assert(needs, `${gate.job} lists what it needs on one line`);
  assert.deepEqual(needs[1].split(',').map(job => job.trim()).sort(), [...owed].sort(), `${gate.job} needs every job it judges`);
  assert.equal(setting(block, 'name'), `${gate.job}\${{ github.event_name != 'pull_request' && format(' ({0})', github.event_name) || '' }}`,
    `${gate.job} reports under its own name on a pull request, and says which event otherwise`);
  assert.match(setting(block, 'timeout-minutes') || '', /^\d+$/, `${gate.job} is bounded`);
  assert(!block.includes('continue-on-error'), `${gate.job} cannot fail quietly`);
  assert(block.includes(`      - run: node ci/aggregate-gate.js ${id}\n`), `${gate.job} runs the gate named ${id}`);
  assert(block.includes('          NV_GATE_NEEDS: ${{ toJSON(needs) }}\n'), `${gate.job} hands over the jobs' results`);
  assert(block.includes('          NV_GATE_EVENT: ${{ github.event_name }}\n'), `${gate.job} hands over the event`);
  assert(block.includes('          sparse-checkout: ci/aggregate-gate.js\n'), `${gate.job} checks out the script it runs`);
  assert.equal((block.match(/^ {6}- /gm) || []).length, 2, `${gate.job} has two steps: the checkout and the verdict`);

  /* The triggers are the ones the gate knows, and a dispatch asks for nothing else than the whole. */
  const triggers = triggersOf(source);
  assert.deepEqual([...triggers.events].sort(), [...gate.events].sort(), `${gate.job} knows every event ${gate.workflow} runs on`);
  assert.equal(triggers.inputs, false, `${gate.workflow} takes no input`);

  /* Each job always runs: it has no condition that would skip it, and needs only jobs the gate judges too. */
  for (const job of owed) {
    const text = jobs.get(job);
    assert.equal(setting(text, 'continue-on-error'), null, `${job} cannot fail and count as a success`);
    assert.equal(setting(text, 'name'), null, `${job} reports under its own id`);
    assert.equal(setting(text, 'if'), null, `${job} always runs`);
    const needed = /^\[(.*)\]$/.exec(setting(text, 'needs') || '') || /^([A-Za-z0-9_-]+)$/.exec(setting(text, 'needs') || '');
    for (const other of needed ? needed[1].split(',').map(name => name.trim()) : []) {
      assert(owed.includes(other), `${job} needs ${other}, a job of this workflow`);
    }
  }
}
console.log('  ok  the workflows: each gate needs every job and runs whatever happened, and no job can be skipped');

/* ---- The names the branch rule required before the gates ---------------------------------------- */
{
  /*
   * The ruleset on main required these 29 checks by name on 6 December 2026, and
   * requires the two gates since. The names stay reported: the records of earlier
   * runs speak of them, and a rule may name one again.
   */
  const slices = Array.from({ length: 12 }, (_, index) => index + 1);
  const REQUIRED = {
    '.github/workflows/ci.yml': { plain: ['verify', 'integration', 'release', 'server-compiled'], sliced: 'browser' },
    '.github/workflows/public-alpha-alpha17.yml': { plain: ['automated'], sliced: 'browser-matrix' }
  };
  let names = 0;
  for (const [file, required] of Object.entries(REQUIRED)) {
    const jobs = jobsOf(read(file));
    for (const job of [...required.plain, required.sliced]) {
      assert(jobs.has(job), `${file} still has the ${job} job`);
      assert.equal(setting(jobs.get(job), 'name'), null, `${job} still reports under its id`);
    }
    const declared = /^ {8}shard: \[([^\]]+)\]$/m.exec(jobs.get(required.sliced));
    assert(declared, `${required.sliced} declares its slices`);
    assert.deepEqual(declared[1].split(',').map(value => Number(value.trim())), slices, `${required.sliced} still reports slices 1 to 12`);
    names += required.plain.length + slices.length;
  }
  assert.equal(names, 29);
  console.log('  ok  the 29 names the branch rule required before the gates are still reported');
}

console.log('aggregate gate tests passed');
