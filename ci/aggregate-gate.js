#!/usr/bin/env node
'use strict';

/*
 * One verdict for a workflow run: every job it owes, as it was owed.
 *
 * A branch rule that names jobs one by one is only as complete as its list.
 * A thirteenth browser slice is not on it, so its failure would block
 * nothing; and a job that was skipped because the job before it failed is
 * reported as skipped, which a rule reads as passed. The gate job runs last,
 * whatever happened before it, and passes only when each job this file names
 * ended as this file expects:
 *
 *  - a job that always runs must have succeeded. Failed, cancelled, timed
 *    out or skipped, it fails the gate. A matrix job succeeds only when
 *    every one of its slices did, however many there are.
 *  - a job that runs only on a dispatch that asks for it must have succeeded
 *    when asked for, and must have been skipped otherwise. A live job that
 *    ran on a pull request fails the gate as surely as one that failed.
 *  - a job the workflow has and this file does not name, or the reverse,
 *    fails the gate: a new job is owed before it can be forgotten.
 *  - an event this file does not name fails the gate.
 *
 * test/aggregate-gate.test.js holds this file to the two workflows: their
 * jobs, their conditions and their triggers are the ones named here.
 */

const always = Object.freeze({ when: 'always' });
const dispatched = asked => Object.freeze({ when: 'dispatch', asked });

const GATES = Object.freeze({
  ci: Object.freeze({
    workflow: '.github/workflows/ci.yml',
    job: 'ci-gate',
    events: Object.freeze(['push', 'pull_request']),
    inputs: Object.freeze([]),
    jobs: Object.freeze({
      verify: always,
      browser: always,
      release: always,
      integration: always,
      'server-compiled': always,
      native: always,
      'native-slice': always
    })
  }),
  alpha17: Object.freeze({
    workflow: '.github/workflows/public-alpha-alpha17.yml',
    job: 'alpha17-gate',
    events: Object.freeze(['pull_request', 'workflow_dispatch']),
    inputs: Object.freeze(['run_github', 'run_hosted', 'run_drills']),
    jobs: Object.freeze({
      automated: always,
      'browser-matrix': always,
      'authorize-live': dispatched(inputs => inputs.run_github || inputs.run_hosted || inputs.run_drills),
      'github-live': dispatched(inputs => inputs.run_github),
      'hosted-live': dispatched(inputs => inputs.run_hosted),
      'hosted-drills': dispatched(inputs => inputs.run_drills)
    })
  })
});

const RESULTS = Object.freeze(['success', 'failure', 'cancelled', 'skipped']);

function record(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value : null;
}

/* What each job of a gate owes for this event: 'success' or 'skipped'. Problems are returned, never thrown. */
function expectations(gate, event, inputs) {
  const problems = [];
  const expected = {};
  if (!gate.events.includes(event)) problems.push(`the event ${JSON.stringify(event)} is not one this gate knows`);
  const dispatch = event === 'workflow_dispatch';
  const given = {};
  if (dispatch) {
    const read = record(inputs);
    for (const name of gate.inputs) {
      if (!read || typeof read[name] !== 'boolean') problems.push(`the dispatch input ${name} is not true or false`);
      else given[name] = read[name];
    }
  }
  for (const [job, rule] of Object.entries(gate.jobs)) {
    if (rule.when === 'always') expected[job] = 'success';
    else expected[job] = dispatch && problems.length === 0 && rule.asked(given) ? 'success' : 'skipped';
  }
  return { expected, problems };
}

function verdict(gate, needs, event, inputs) {
  const { expected, problems } = expectations(gate, event, inputs);
  const results = record(needs);
  const rows = [];
  if (!results) problems.push('the results of the jobs were not given');
  for (const job of Object.keys(gate.jobs)) {
    const entry = results ? record(results[job]) : null;
    const result = entry && typeof entry.result === 'string' ? entry.result : null;
    let problem = '';
    if (!results || !Object.prototype.hasOwnProperty.call(results, job)) problem = 'no result was reported';
    else if (!RESULTS.includes(result)) problem = `the result ${JSON.stringify(entry ? entry.result : entry)} is not one a job can have`;
    else if (result !== expected[job]) {
      problem = expected[job] === 'success' ? `${result}, and it must succeed` : `${result}, and it must not run here`;
    }
    rows.push({ job, expected: expected[job], result: result || 'missing', ok: !problem });
    if (problem) problems.push(`${job}: ${problem}`);
  }
  for (const job of Object.keys(results || {})) {
    if (!Object.prototype.hasOwnProperty.call(gate.jobs, job)) problems.push(`${job}: the gate does not know this job`);
  }
  return { ok: problems.length === 0, rows, problems };
}

function summary(name, outcome) {
  const lines = [`### ${name}: ${outcome.ok ? 'passed' : 'FAILED'}`, '', '| Job | Owed | Result | |', '|---|---|---|---|'];
  for (const row of outcome.rows) lines.push(`| \`${row.job}\` | ${row.expected} | ${row.result} | ${row.ok ? 'ok' : '**not as owed**'} |`);
  if (outcome.problems.length) lines.push('', ...outcome.problems.map(problem => `- ${problem}`));
  return `${lines.join('\n')}\n`;
}

function json(text, fallback) {
  if (typeof text !== 'string' || !text.trim()) return fallback;
  try { return JSON.parse(text); } catch { return undefined; }
}

function main(argv, env, write) {
  const gate = Object.prototype.hasOwnProperty.call(GATES, argv[0] || '') ? GATES[argv[0]] : null;
  if (!gate) {
    write(`usage: aggregate-gate.js <${Object.keys(GATES).join('|')}>\n`);
    return 2;
  }
  const outcome = verdict(gate, json(env.NV_GATE_NEEDS, undefined), String(env.NV_GATE_EVENT || ''), json(env.NV_GATE_INPUTS, null));
  const text = summary(gate.job, outcome);
  write(text);
  if (env.GITHUB_STEP_SUMMARY) require('node:fs').appendFileSync(env.GITHUB_STEP_SUMMARY, text);
  return outcome.ok ? 0 : 1;
}

if (require.main === module) process.exitCode = main(process.argv.slice(2), process.env, text => process.stdout.write(text));

module.exports = { GATES, RESULTS, expectations, verdict, summary, main };
