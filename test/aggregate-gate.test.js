'use strict';

/*
 * The aggregate gates (ci/aggregate-gate.js): one verdict for each workflow
 * run, which a branch rule can require instead of naming every job and slice.
 *
 *  - The verdict: a job that always runs must have succeeded; a live job must
 *    have succeeded when a dispatch asked for it and been skipped otherwise;
 *    a missing, unknown or malformed result fails it, and so does an event or
 *    a job the gate does not know.
 *  - The workflows: each gate job runs last and whatever happened, needs
 *    every other job of its workflow, and hands the script what it judges by.
 *    Each job's own condition is evaluated here, for every event and every
 *    choice of inputs, against what the gate expects of it, so a condition
 *    cannot change without the gate.
 *  - The names the branch rule required before the gates are still reported.
 */

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { GATES, RESULTS, expectations, verdict, summary, main } = require('../ci/aggregate-gate.js');

const root = path.resolve(__dirname, '..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const all = (gate, result = 'success') => Object.fromEntries(Object.keys(gate.jobs).map(job => [job, { result, outputs: {} }]));
const INPUT_CHOICES = [0, 1, 2, 3, 4, 5, 6, 7].map(bits => ({ run_github: Boolean(bits & 1), run_hosted: Boolean(bits & 2), run_drills: Boolean(bits & 4) }));

/* ---- The verdict ------------------------------------------------------------------------------- */
{
  const { ci, alpha17 } = GATES;
  assert.deepEqual(RESULTS, ['success', 'failure', 'cancelled', 'skipped']);

  /* Every job succeeded: the only way a run with no live job passes. */
  for (const event of ci.events) assert.equal(verdict(ci, all(ci), event, null).ok, true, `ci passes on ${event} when every job succeeded`);

  /* One job not as owed fails it, whichever job and whichever way. */
  for (const job of Object.keys(ci.jobs)) {
    for (const result of ['failure', 'cancelled', 'skipped']) {
      const outcome = verdict(ci, { ...all(ci), [job]: { result } }, 'pull_request', null);
      assert.equal(outcome.ok, false, `${job} ${result} fails the gate`);
      assert.deepEqual(outcome.problems, [`${job}: ${result}, and it must succeed`]);
      assert.deepEqual(outcome.rows.filter(row => !row.ok).map(row => row.job), [job]);
    }
  }

  /* A result that is missing, malformed or not one a job can have. */
  const without = { ...all(ci) }; delete without.browser;
  assert.deepEqual(verdict(ci, without, 'push', null).problems, ['browser: no result was reported']);
  for (const broken of [{ result: 'neutral' }, { result: '' }, { result: null }, {}, null, 'success', ['success']]) {
    assert.equal(verdict(ci, { ...all(ci), release: broken }, 'push', null).ok, false, `a result of ${JSON.stringify(broken)} fails the gate`);
  }
  for (const nothing of [undefined, null, '', 'success', [], 7]) {
    const outcome = verdict(ci, nothing, 'push', null);
    assert.equal(outcome.ok, false);
    assert(outcome.problems.includes('the results of the jobs were not given'));
  }

  /* A job the gate does not know, and an event it does not know. */
  assert.deepEqual(verdict(ci, { ...all(ci), extra: { result: 'success' } }, 'push', null).problems, ['extra: the gate does not know this job']);
  for (const event of ['', 'schedule', 'merge_group', 'workflow_dispatch', 'PUSH']) {
    assert.equal(verdict(ci, all(ci), event, null).ok, false, `ci does not know the event ${JSON.stringify(event)}`);
  }
  assert.equal(verdict(alpha17, all(alpha17), 'push', null).ok, false, 'the qualification does not run on a push');

  /* On a pull request the live jobs are owed as skipped. */
  const live = ['authorize-live', 'github-live', 'hosted-live', 'hosted-drills'];
  const quiet = { ...all(alpha17), ...Object.fromEntries(live.map(job => [job, { result: 'skipped' }])) };
  assert.equal(verdict(alpha17, quiet, 'pull_request', null).ok, true);
  assert.equal(verdict(alpha17, quiet, 'pull_request', { run_github: true, run_hosted: true, run_drills: true }).ok, true, 'inputs mean nothing outside a dispatch');
  for (const job of live) {
    for (const result of ['success', 'failure', 'cancelled']) {
      const outcome = verdict(alpha17, { ...quiet, [job]: { result } }, 'pull_request', null);
      assert.deepEqual(outcome.problems, [`${job}: ${result}, and it must not run here`], `${job} must not run on a pull request`);
    }
  }
  for (const job of ['automated', 'browser-matrix']) {
    assert.deepEqual(verdict(alpha17, { ...quiet, [job]: { result: 'skipped' } }, 'pull_request', null).problems, [`${job}: skipped, and it must succeed`]);
  }

  /* On a dispatch each live job is owed as the inputs asked: all eight choices, and each job answering the other way. */
  for (const inputs of INPUT_CHOICES) {
    const any = inputs.run_github || inputs.run_hosted || inputs.run_drills;
    const owed = { 'authorize-live': any, 'github-live': inputs.run_github, 'hosted-live': inputs.run_hosted, 'hosted-drills': inputs.run_drills };
    const { expected, problems } = expectations(alpha17, 'workflow_dispatch', inputs);
    assert.deepEqual(problems, []);
    assert.deepEqual(expected, { automated: 'success', 'browser-matrix': 'success', ...Object.fromEntries(live.map(job => [job, owed[job] ? 'success' : 'skipped'])) });
    const asOwed = Object.fromEntries(Object.entries(expected).map(([job, result]) => [job, { result }]));
    assert.equal(verdict(alpha17, asOwed, 'workflow_dispatch', inputs).ok, true);
    for (const job of live) {
      const other = { ...asOwed, [job]: { result: owed[job] ? 'skipped' : 'success' } };
      assert.equal(verdict(alpha17, other, 'workflow_dispatch', inputs).ok, false, `${job} against ${JSON.stringify(inputs)}`);
    }
  }
  /* A dispatch whose inputs cannot be read is owed nothing live, and fails. */
  for (const inputs of [null, undefined, {}, { run_github: 'true', run_hosted: false, run_drills: false }, { run_github: true, run_hosted: true }, 'x', []]) {
    const outcome = verdict(alpha17, quiet, 'workflow_dispatch', inputs);
    assert.equal(outcome.ok, false, `inputs ${JSON.stringify(inputs)}`);
    assert(outcome.problems.some(problem => problem.startsWith('the dispatch input ')));
  }

  /* What is written: each job, what it owed, what it did. */
  const failed = verdict(ci, { ...all(ci), browser: { result: 'failure' }, release: { result: 'skipped' } }, 'pull_request', null);
  const text = summary('ci-gate', failed);
  assert(text.startsWith('### ci-gate: FAILED\n'));
  assert(text.includes('| `browser` | success | failure | **not as owed** |'));
  assert(text.includes('| `verify` | success | success | ok |'));
  assert(text.includes('- release: skipped, and it must succeed'));
  assert(summary('ci-gate', verdict(ci, all(ci), 'push', null)).startsWith('### ci-gate: passed\n'));
  console.log('  ok  the verdict: every job as owed, and nothing missing, unknown or malformed');
}

/* ---- The command -------------------------------------------------------------------------------- */
{
  const run = (argv, env) => { const out = []; return { code: main(argv, env, text => out.push(text)), out: out.join('') }; };
  const needs = JSON.stringify(all(GATES.ci));
  assert.equal(run(['ci'], { NV_GATE_NEEDS: needs, NV_GATE_EVENT: 'push' }).code, 0);
  assert.equal(run(['ci'], { NV_GATE_NEEDS: needs, NV_GATE_EVENT: 'pull_request', NV_GATE_INPUTS: 'null' }).code, 0);
  assert.equal(run(['ci'], { NV_GATE_NEEDS: needs }).code, 1, 'no event is not a pass');
  assert.equal(run(['ci'], { NV_GATE_EVENT: 'push' }).code, 1, 'no results is not a pass');
  assert.equal(run(['ci'], { NV_GATE_NEEDS: '{not json', NV_GATE_EVENT: 'push' }).code, 1, 'unreadable results are not a pass');
  assert.equal(run(['ci'], { NV_GATE_NEEDS: needs.replace('"success"', '"failure"'), NV_GATE_EVENT: 'push' }).code, 1);
  assert.equal(run(['alpha17'], { NV_GATE_NEEDS: JSON.stringify(all(GATES.alpha17)), NV_GATE_EVENT: 'workflow_dispatch', NV_GATE_INPUTS: '{not json' }).code, 1);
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
/* The events a workflow runs on, and the inputs a dispatch takes. */
function triggersOf(source) {
  const on = /\non:\n((?: {2}.*\n|\n)+)/.exec(source);
  assert(on, 'the workflow says what it runs on');
  const events = [...on[1].matchAll(/^ {2}([a-z_]+):/gm)].map(match => match[1]);
  const inputs = [...on[1].matchAll(/^ {6}([a-z_]+):\n((?: {8}.*\n)+)/gm)].map(match => ({ name: match[1], boolean: /^ {8}type: boolean$/m.test(match[2]) }));
  return { events, inputs };
}
/* A job's condition, evaluated: only the event's name, the dispatch's inputs, ==, &&, || and brackets may appear. */
function holds(condition, event, inputs) {
  const tokens = condition.match(/github\.event_name|inputs\.[a-z_]+|'[a-z_]+'|==|&&|\|\||[()]|\s+|./g);
  const script = tokens.map(token => {
    if (/^\s+$/.test(token)) return ' ';
    if (token === 'github.event_name') return 'event';
    if (/^inputs\.[a-z_]+$/.test(token)) return `inputs[${JSON.stringify(token.slice(7))}]`;
    if (/^'[a-z_]+'$/.test(token)) return JSON.stringify(token.slice(1, -1));
    if (token === '==') return '===';
    if (['&&', '||', '(', ')'].includes(token)) return token;
    throw new assert.AssertionError({ message: `a job's condition uses ${JSON.stringify(token)}, which this check cannot evaluate: ${condition}` });
  }).join('');
  return Boolean(new Function('event', 'inputs', `return (${script});`)(event, inputs));
}

for (const [id, gate] of Object.entries(GATES)) {
  const source = read(gate.workflow);
  const jobs = jobsOf(source);
  const owed = Object.keys(gate.jobs);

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
  assert.equal(block.includes('          NV_GATE_INPUTS: ${{ toJSON(inputs) }}\n'), gate.inputs.length > 0, `${gate.job} hands over the inputs exactly when its jobs depend on them`);
  assert(block.includes('          sparse-checkout: ci/aggregate-gate.js\n'), `${gate.job} checks out the script it runs`);
  assert.equal((block.match(/^ {6}- /gm) || []).length, 2, `${gate.job} has two steps: the checkout and the verdict`);

  /* The triggers and the inputs are the ones the gate knows. */
  const triggers = triggersOf(source);
  assert.deepEqual([...triggers.events].sort(), [...gate.events].sort(), `${gate.job} knows every event ${gate.workflow} runs on`);
  assert.deepEqual(triggers.inputs.map(input => input.name).sort(), [...gate.inputs].sort(), `${gate.job} knows every input of a dispatch`);
  for (const input of triggers.inputs) assert(input.boolean, `the input ${input.name} is true or false`);

  /* Each job runs exactly when the gate expects it to have, for every event and every choice of inputs. */
  for (const job of owed) {
    const text = jobs.get(job);
    assert.equal(setting(text, 'continue-on-error'), null, `${job} cannot fail and count as a success`);
    assert.equal(setting(text, 'name'), null, `${job} reports under its own id`);
    const condition = setting(text, 'if');
    if (gate.jobs[job].when === 'always') assert.equal(condition, null, `${job} always runs`);
    else assert(condition, `${job} says when it runs`);
    for (const event of gate.events) {
      for (const inputs of (gate.inputs.length ? INPUT_CHOICES : [{}])) {
        const { expected } = expectations(gate, event, inputs);
        const runs = condition === null ? true : holds(condition, event, event === 'workflow_dispatch' ? inputs : {});
        assert.equal(runs, expected[job] === 'success', `${job} on ${event} with ${JSON.stringify(inputs)}: the workflow ${runs ? 'runs' : 'skips'} it`);
      }
    }
    /* A job that needs another runs only if that one does: the gate's expectations already say so. */
    const needed = /^\[(.*)\]$/.exec(setting(text, 'needs') || '') || /^([A-Za-z0-9_-]+)$/.exec(setting(text, 'needs') || '');
    for (const other of needed ? needed[1].split(',').map(name => name.trim()) : []) {
      assert(owed.includes(other), `${job} needs ${other}, a job of this workflow`);
      for (const event of gate.events) {
        for (const inputs of (gate.inputs.length ? INPUT_CHOICES : [{}])) {
          const { expected } = expectations(gate, event, inputs);
          if (expected[job] === 'success') assert.equal(expected[other], 'success', `${job} is owed on ${event}, so ${other}, which it needs, is too`);
        }
      }
    }
  }
}
console.log('  ok  the workflows: each gate needs every job, runs whatever happened, and expects what each job\'s condition says');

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
