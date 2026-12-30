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
 *  - a job must have succeeded. Failed, cancelled, timed out or skipped, it
 *    fails the gate. A matrix job succeeds only when every one of its slices
 *    did, however many there are.
 *  - a job the workflow has and this file does not name, or the reverse,
 *    fails the gate: a new job is owed before it can be forgotten.
 *  - an event this file does not name fails the gate.
 *
 * test/aggregate-gate.test.js holds this file to the two workflows: their
 * jobs and their triggers are the ones named here.
 */

const GATES = Object.freeze({
  ci: Object.freeze({
    workflow: '.github/workflows/ci.yml',
    job: 'ci-gate',
    events: Object.freeze(['push', 'pull_request']),
    jobs: Object.freeze(['verify', 'browser', 'release', 'integration', 'server-compiled', 'native', 'native-slice'])
  }),
  alpha17: Object.freeze({
    workflow: '.github/workflows/public-alpha-alpha17.yml',
    job: 'alpha17-gate',
    events: Object.freeze(['pull_request', 'workflow_dispatch']),
    jobs: Object.freeze(['automated', 'browser-matrix'])
  })
});

const RESULTS = Object.freeze(['success', 'failure', 'cancelled', 'skipped']);

function record(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value : null;
}

function verdict(gate, needs, event) {
  const problems = gate.events.includes(event) ? [] : [`the event ${JSON.stringify(event)} is not one this gate knows`];
  const results = record(needs);
  const rows = [];
  if (!results) problems.push('the results of the jobs were not given');
  for (const job of gate.jobs) {
    const entry = results ? record(results[job]) : null;
    const result = entry && typeof entry.result === 'string' ? entry.result : null;
    let problem = '';
    if (!results || !Object.prototype.hasOwnProperty.call(results, job)) problem = 'no result was reported';
    else if (!RESULTS.includes(result)) problem = `the result ${JSON.stringify(entry ? entry.result : entry)} is not one a job can have`;
    else if (result !== 'success') problem = `${result}, and it must succeed`;
    rows.push({ job, result: result || 'missing', ok: !problem });
    if (problem) problems.push(`${job}: ${problem}`);
  }
  for (const job of Object.keys(results || {})) {
    if (!gate.jobs.includes(job)) problems.push(`${job}: the gate does not know this job`);
  }
  return { ok: problems.length === 0, rows, problems };
}

function summary(name, outcome) {
  const lines = [`### ${name}: ${outcome.ok ? 'passed' : 'FAILED'}`, '', '| Job | Result | |', '|---|---|---|'];
  for (const row of outcome.rows) lines.push(`| \`${row.job}\` | ${row.result} | ${row.ok ? 'ok' : '**not as owed**'} |`);
  if (outcome.problems.length) lines.push('', ...outcome.problems.map(problem => `- ${problem}`));
  return `${lines.join('\n')}\n`;
}

function json(text) {
  if (typeof text !== 'string') return undefined;
  try { return JSON.parse(text); } catch { return undefined; }
}

function main(argv, env, write) {
  const gate = Object.prototype.hasOwnProperty.call(GATES, argv[0] || '') ? GATES[argv[0]] : null;
  if (!gate) {
    write(`usage: aggregate-gate.js <${Object.keys(GATES).join('|')}>\n`);
    return 2;
  }
  const outcome = verdict(gate, json(env.NV_GATE_NEEDS), String(env.NV_GATE_EVENT || ''));
  const text = summary(gate.job, outcome);
  write(text);
  if (env.GITHUB_STEP_SUMMARY) require('node:fs').appendFileSync(env.GITHUB_STEP_SUMMARY, text);
  return outcome.ok ? 0 : 1;
}

if (require.main === module) process.exitCode = main(process.argv.slice(2), process.env, text => process.stdout.write(text));

module.exports = { GATES, RESULTS, verdict, summary, main };
