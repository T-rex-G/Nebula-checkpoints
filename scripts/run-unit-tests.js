#!/usr/bin/env node
'use strict';

/*
 * The unit gate: every program in test/ that a unit run can settle, found on
 * disk, each run as its own node process in one fixed order.
 *
 * The list used to be kept by hand in package.json, as nearly four hundred
 * `&&` steps spread over four scripts, and a separate check had to follow it to
 * catch a program that was written and never wired in. Found on disk, a new
 * program runs because it exists. A program the unit run cannot settle -- each
 * needs a live PostgreSQL, which the unit run does without -- is named below
 * with the script that runs it instead. An entry that names a missing program,
 * or a script that does not run it, stops the gate rather than shrinking it.
 *
 * Every program runs even after one fails, so one run names every failure.
 * A program that has not finished within PROGRAM_TIMEOUT_MS is stopped and
 * named, rather than holding the job until its own limit with nothing said.
 */

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const { discoverTestPrograms } = require('../src/test-matrix');

const ROOT = path.resolve(__dirname, '..');
const PROGRAM_TIMEOUT_MS = 120_000;

/* Each program the unit run leaves to another script, with that script; CI runs each of these scripts (test/package-contract.test.js). */
const RUN_ELSEWHERE = Object.freeze({
  'test/account-session-lifecycle-postgres.test.js': 'test:multi-instance',
  'test/account-route-policy-server.test.js': 'test:multi-instance',
  'test/account-session-server.test.js': 'test:multi-instance',
  'test/account-workspaces-postgres.test.js': 'test:multi-instance',
  'test/alpha-access-outage-server.test.js': 'test:multi-instance',
  'test/alpha-disconnect-replay-server.test.js': 'test:multi-instance',
  'test/code-audit-history.test.js': 'test:code-audit-history',
  'test/code-audit-triage-store.test.js': 'test:code-audit-history',
  'test/composition-alpha.test.js': 'test:composition-postgres',
  'test/composition-exposure.test.js': 'test:composition-postgres',
  'test/composition-governance.test.js': 'test:composition-postgres',
  'test/composition-lifecycle.test.js': 'test:composition-postgres',
  'test/composition-postgres.test.js': 'test:composition-postgres',
  'test/connection-isolation-postgres.test.js': 'test:multi-instance',
  'test/corona-safety-persistence-server.test.js': 'test:multi-instance',
  'test/database-readiness-server.test.js': 'test:multi-instance',
  'test/database-upkeep-postgres.test.js': 'test:database-resilience',
  'test/event-feed-postgres.test.js': 'test:database-resilience',
  'test/exposure-recording-postgres.test.js': 'test:exposure-store',
  'test/exposure-store.test.js': 'test:exposure-store',
  'test/governance-activation-postgres.test.js': 'test:governance-lifecycle',
  'test/governance-lifecycle-postgres.test.js': 'test:governance-lifecycle',
  'test/identity-directory-postgres.test.js': 'test:multi-instance',
  'test/runtime-role-postgres.test.js': 'test:multi-instance',
  'test/rate-admission-server.test.js': 'test:multi-instance',
  'test/rate-limit-store-postgres.test.js': 'test:multi-instance',
  'test/identity-isolation-server.test.js': 'test:multi-instance',
  'test/migrations-baseline-postgres.test.js': 'test:migrations',
  'test/migrations-postgres.test.js': 'test:migrations',
  'test/migrations-upgrade-postgres.test.js': 'test:migrations',
  'test/multi-instance-contract.test.js': 'test:multi-instance',
  'test/session-account-selection-server.test.js': 'test:multi-instance',
  'test/transaction-safety-postgres.test.js': 'test:multi-instance',
  'test/transaction-outcome-postgres.test.js': 'test:multi-instance',
  'test/workspace-security-posture-postgres.test.js': 'test:code-audit-history'
});

/* The programs a script runs, as `node <program>` steps of its `&&` chain. */
function scriptPrograms(scripts, name) {
  return String(scripts[name] || '').split('&&').map(step => step.trim())
    .filter(step => /^node \S+$/.test(step)).map(step => step.slice('node '.length));
}

/*
 * The unit gate's programs under root, in the order they run: every
 * test/*.test.js but those run elsewhere. Throws when an exclusion names a
 * program that is not there, or a script that does not run it.
 */
function unitPrograms(root = ROOT, runElsewhere = RUN_ELSEWHERE) {
  const discovered = discoverTestPrograms(root);
  const { scripts = {} } = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  const problems = [];
  for (const [program, script] of Object.entries(runElsewhere)) {
    if (!discovered.includes(program)) problems.push(`${program} is left to ${script} but is not a test program on disk`);
    else if (!scriptPrograms(scripts, script).includes(program)) problems.push(`${program} is left to ${script}, which does not run it`);
  }
  if (problems.length > 0) throw new Error(`The unit gate's exclusions are wrong:\n  ${problems.join('\n  ')}`);
  return discovered.filter(program => !Object.hasOwn(runElsewhere, program));
}

/*
 * Files named as tests that no runner finds (audit R6): the unit gate takes only test/*.test.js, and the two
 * browser suites take test/e2e/ and test/integration/. Anything else so named would never run, so the gate stops.
 */
function strayPrograms(root = ROOT) {
  const stray = [];
  const visit = relative => {
    for (const entry of fs.readdirSync(path.join(root, relative), { withFileTypes: true })) {
      const file = `${relative}/${entry.name}`;
      if (entry.isDirectory()) {
        if (entry.name !== 'node_modules' && file !== 'test/e2e' && file !== 'test/integration') visit(file);
      } else if (/\.(?:test|spec)\.[cm]?[jt]sx?$/.test(entry.name) && !/^test\/[^/]+\.test\.js$/.test(file)) {
        stray.push(file);
      }
    }
  };
  visit('test');
  return stray.sort();
}

/* How a program ended, as one line: null when it passed. */
function ending(result, timeoutMs) {
  if (result.error && result.error.code === 'ETIMEDOUT') return `did not finish within ${timeoutMs / 1000}s and was stopped`;
  if (result.error) return `could not be started (${result.error.message})`;
  if (result.signal) return `was killed by ${result.signal}`;
  if (result.status !== 0) return `exited with ${result.status}`;
  return null;
}

/* Run each program in order, its output passed straight through; returns what failed and how long each took. */
function runPrograms(programs, { root = ROOT, timeoutMs = PROGRAM_TIMEOUT_MS, stdio = 'inherit', report = line => process.stderr.write(line) } = {}) {
  const failures = [];
  const durations = [];
  for (const program of programs) {
    const started = process.hrtime.bigint();
    const result = spawnSync(process.execPath, [program], { cwd: root, stdio, timeout: timeoutMs, killSignal: 'SIGKILL' });
    const ms = Number(process.hrtime.bigint() - started) / 1e6;
    durations.push({ program, ms });
    const how = ending(result, timeoutMs);
    if (how) {
      failures.push({ program, how });
      report(`unit gate: ${program} ${how}\n`);
    }
  }
  return { failures, durations };
}

function main(argv) {
  const unknown = argv.filter(arg => arg !== '--list' && arg !== '--reverse');
  if (unknown.length > 0) throw new TypeError(`Unknown argument: ${unknown.join(' ')}`);
  const stray = strayPrograms();
  if (stray.length > 0) throw new Error(`Test programs no runner finds:\n  ${stray.join('\n  ')}`);
  const programs = unitPrograms();
  /* --list names the programs and runs none; --reverse runs them last to first, since none may depend on what another left behind. */
  if (argv.includes('--list')) {
    process.stdout.write(`${programs.join('\n')}\n`);
    return 0;
  }
  const order = argv.includes('--reverse') ? [...programs].reverse() : programs;
  const started = Date.now();
  const { failures, durations } = runPrograms(order);
  const seconds = Math.round((Date.now() - started) / 1000);
  const slowest = [...durations].sort((a, b) => b.ms - a.ms).slice(0, 3)
    .map(({ program, ms }) => `${program} ${(ms / 1000).toFixed(1)}s`).join(', ');
  if (failures.length > 0) {
    process.stderr.write(`unit gate: ${failures.length} of ${programs.length} programs failed in ${seconds}s:\n`);
    for (const { program, how } of failures) process.stderr.write(`  ${program} ${how}\n`);
    return 1;
  }
  process.stdout.write(`unit gate: ${programs.length} programs passed in ${seconds}s (slowest: ${slowest})\n`);
  return 0;
}

if (require.main === module) {
  try {
    process.exitCode = main(process.argv.slice(2));
  } catch (error) {
    process.stderr.write(`${error.message}\n`);
    process.exitCode = 1;
  }
}

module.exports = { PROGRAM_TIMEOUT_MS, RUN_ELSEWHERE, scriptPrograms, strayPrograms, unitPrograms, runPrograms };
