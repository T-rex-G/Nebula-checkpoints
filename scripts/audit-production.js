'use strict';

/*
 * The dependency audit gate. Production dependencies are the default; the
 * candidate qualifier can explicitly include development dependencies and
 * request a sanitized JSON count report.
 *
 * CI ran `npm audit --omit=dev --audit-level=high` directly, and it went red on
 * runs where nothing about the dependencies had changed. The log says what
 * happened: the step spent 6m51s before failing, which is npm exhausting its
 * retries against the bulk advisory endpoint and then falling back to
 * /-/npm/v1/security/audits/quick -- an endpoint the registry is retiring and
 * now answers with 400.
 *
 * The 400's body reads "Invalid package tree, run npm install to rebuild your
 * package-lock.json", which sounds like a statement about this repository and
 * is not one: it is that endpoint's generic refusal. The same lockfile audits
 * clean on the same npm and the same node locally, and a sibling pull request
 * passed the identical step inside the same window. What varies is whether the
 * runner can reach the bulk endpoint, not what is in the tree.
 *
 * So the gate retries instead of trusting one attempt. What it must never do
 * is pass because the audit could not be obtained. An unreachable registry is
 * an unknown, and an unknown is not a clean bill of health -- this project
 * already refuses that reading elsewhere, in the dependency-audit capability
 * whose stated reason is "OSV unavailability is reported as incomplete, never
 * clean". An audit that never arrives fails the build, and says that is what
 * happened rather than implying a vulnerability that was never found.
 *
 * Node itself is a dependency no lockfile names, so npm audit never asked
 * about it: on 21 December 2026 this gate passed on a runtime that had had a
 * critical advisory for four days (CVE-2026-143945). The production gate now
 * asks about the pinned runtime too, of two sources, because each missed
 * something the other had:
 *
 *  - the registry's advisories, through the same npm audit, over a lock that
 *    names the pinned Node and nothing else. It has CVE-2026-143945, and says
 *    nothing of what the security release of 7 December 2026 fixed;
 *  - the project's release index: a later release of the pinned line marked as
 *    a security release. It marks 7 December's, and not 26.15.1.
 *
 * An npm that asks nobody answers zero for everything: `npm audit --offline`,
 * or a mirror with no advisories, is clean about 26.15.0 as well. So the
 * registry is asked about that one first, and only an npm that knows what is
 * wrong with it is believed when it says nothing.
 *
 * What neither sees: the packages of the container images, PostgreSQL, Caddy
 * and the Rust toolchain (docs/operations/DEPLOY_VPS.md 4).
 */

const { spawnSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const BLOCKING_SEVERITIES = Object.freeze(['high', 'critical']);
const VULNERABILITY_COUNT_KEYS = Object.freeze([
  'info', 'low', 'moderate', 'high', 'critical', 'total'
]);
const DEFAULT_ATTEMPTS = 3;
const DEFAULT_BACKOFF_MS = 5000;
const DEFAULT_ATTEMPT_TIMEOUT_MS = 75 * 1000;
const MAX_TOTAL_BUDGET_MS = 270 * 1000;

/*
 * Severity is decided here rather than by --audit-level, because this needs to
 * tell three outcomes apart and npm's exit code tells only two. A non-zero exit
 * from npm means "vulnerabilities at or above the level" OR "I could not
 * produce a report at all", and reading the second as the first is how a
 * registry outage would come to look like a security finding.
 */
function runAudit(options = {}) {
  const timeoutMs = options.timeoutMs == null
    ? DEFAULT_ATTEMPT_TIMEOUT_MS
    : options.timeoutMs;
  const args = ['audit'];
  /* Said either way: with NODE_ENV=production, or a setting of the shell's, npm would leave the development packages out and count none of them. */
  args.push(options.includeDev === true ? '--include=dev' : '--omit=dev');
  if (options.registry) args.push(`--registry=${options.registry}`);
  args.push('--json');
  const result = spawnSync('npm', args, {
    cwd: options.cwd,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
    shell: process.platform === 'win32',
    timeout: timeoutMs
  });
  if (result.error && result.error.code === 'ETIMEDOUT') {
    return { ok: false, reason: `npm audit timed out after ${timeoutMs} ms` };
  }
  if (result.error) return { ok: false, reason: `npm could not be started: ${result.error.message}` };
  if (result.status !== 0 && result.status !== 1) {
    const reason = result.signal
      ? `npm audit terminated by signal ${result.signal}`
      : `npm audit exited with unexpected status ${String(result.status)}`;
    return { ok: false, reason };
  }
  let parsed = null;
  try {
    parsed = JSON.parse(String(result.stdout || ''));
  } catch {
    return { ok: false, reason: 'npm audit did not return JSON' };
  }
  /*
   * A report npm could not build carries an error object instead of the
   * metadata counts. That is the registry-unreachable case, and it is the one
   * that must not be mistaken for a clean tree: an audit with no advisories
   * still reports metadata.vulnerabilities with zeroes in it.
   */
  if (parsed && parsed.error) {
    /*
     * `message` first, because that is where npm actually puts the reason --
     * it names the endpoint and the transport failure. error.summary and
     * error.detail are present but empty on a registry failure, so reading
     * them first produced "unspecified" and threw away the one line that says
     * which endpoint refused and why.
     */
    const detail = parsed.message
      || parsed.error.summary || parsed.error.detail || parsed.error.code || 'unspecified';
    return { ok: false, reason: `the registry refused the audit request: ${String(detail).slice(0, 300)}` };
  }
  const counts = parsed && parsed.metadata && parsed.metadata.vulnerabilities;
  if (
    !counts || typeof counts !== 'object' ||
    !VULNERABILITY_COUNT_KEYS.every(key => Number.isInteger(counts[key]) && counts[key] >= 0) ||
    VULNERABILITY_COUNT_KEYS
      .filter(key => key !== 'total')
      .reduce((total, key) => total + counts[key], 0) !== counts.total
  ) {
    return { ok: false, reason: 'npm audit returned no vulnerability counts' };
  }
  return { ok: true, counts, advisories: (parsed && parsed.vulnerabilities) || {} };
}

/* The repository's .npmrc names it for the packages; the runtime's audit runs outside the repository, so it says so itself. */
const REGISTRY = 'https://registry.npmjs.org/';
/* It has CVE-2026-143945, for good: a published version does not change. */
const KNOWN_VULNERABLE = '26.15.0';
const RELEASE_INDEX = 'https://nodejs.org/dist/index.json';
const EXACT_VERSION = /^(\d+)\.(\d+)\.(\d+)$/;

/* The one Node this repository runs on: package.json names it exactly, and every other pin is held to it (test/package-contract.test.js). */
function pinnedNode(root = path.resolve(__dirname, '..')) {
  const pinned = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')).engines.node;
  if (!EXACT_VERSION.test(pinned)) throw new TypeError(`engines.node must name one exact version, not ${pinned}`);
  return pinned;
}

/* The registry's advisories about the runtime: npm audit, in a directory of its own, over a lock that names it alone. */
function runRuntimeAudit(version, timeoutMs) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-runtime-audit-'));
  try {
    const root = { name: 'runtime', version: '0.0.0', dependencies: { node: version } };
    fs.writeFileSync(path.join(directory, 'package.json'), JSON.stringify({ ...root, private: true }));
    fs.writeFileSync(path.join(directory, 'package-lock.json'), JSON.stringify({
      ...root, dependencies: undefined, lockfileVersion: 3, requires: true, packages: { '': root, 'node_modules/node': { version } }
    }));
    return runAudit({ cwd: directory, registry: REGISTRY, timeoutMs });
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
}

/* Whether the registry, as this npm asks it, knows of a critical advisory that is certainly there. */
function runControl(timeoutMs) {
  const report = runRuntimeAudit(KNOWN_VULNERABLE, timeoutMs);
  return !report.ok || report.counts.critical > 0 ? report
    : { ok: false, reason: `npm audit finds nothing critical in Node ${KNOWN_VULNERABLE}, which has CVE-2026-143945, so its silence says nothing` };
}

/* The later releases of a version's own line that the project marked as security releases; null when the index is not one that names the version. */
function laterSecurityReleases(version, index) {
  const parts = text => (EXACT_VERSION.exec(String(text).replace(/^v/, '')) || []).slice(1).map(Number);
  if (!Array.isArray(index) || !index.every(release => release && typeof release.security === 'boolean') || !index.some(release => release.version === `v${version}`)) return null;
  const [major, minor, patch] = parts(version);
  return index.filter(release => {
    const [theirs, itsMinor, itsPatch] = parts(release.version);
    return release.security === true && theirs === major && (itsMinor > minor || (itsMinor === minor && itsPatch > patch));
  }).map(release => String(release.version).slice(1));
}

function readReleases(version, timeoutMs) {
  /* -q, which has to come first: no setting of whoever runs it, such as one that trusts any certificate, applies. */
  const result = spawnSync('curl', ['-q', '--fail', '--silent', '--show-error', '--proto', '=https', '--max-time', String(Math.ceil(timeoutMs / 1000)), RELEASE_INDEX], {
    encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: timeoutMs
  });
  if (result.error) return { ok: false, reason: `the release index could not be read: ${result.error.message}` };
  if (result.status !== 0) return { ok: false, reason: `the release index could not be read: ${String(result.stderr || `curl exited with ${result.status}`).trim().slice(0, 300)}` };
  let index = null;
  try { index = JSON.parse(result.stdout); } catch { /* Not JSON: said below, as an index that does not name the version. */ }
  const later = laterSecurityReleases(version, index);
  /* When the project last released anything, by which an old copy of the index is told. */
  return later ? { ok: true, later, newest: index.map(release => String(release.date ?? '')).sort().at(-1) || null }
    : { ok: false, reason: `the release index does not name ${version}` };
}

/* What a source answers, asked again as the settings say and never past the gate's one budget; or why it never did. */
function obtain(look, settings, deadline) {
  const failures = [];
  for (let attempt = 1; attempt <= settings.attempts; attempt += 1) {
    const left = deadline - Date.now();
    if (left <= 0) { failures.push('the gate\'s time was spent'); break; }
    const report = look(Math.min(settings.attemptTimeoutMs, left));
    if (report.ok) return { report, failures };
    failures.push(`attempt ${attempt}: ${report.reason}`);
    if (attempt < settings.attempts) sleep(settings.backoffMs * attempt);
  }
  return { report: null, failures };
}

function unavailable(what, failures) {
  process.stderr.write(
    `${what} audit UNAVAILABLE — the build fails because the audit could not be `
    + 'obtained, not because a vulnerability was found.\n'
    + failures.map(line => `  ${line}\n`).join('')
    + 'An audit that cannot be read is an unknown, and an unknown is not clean.\n'
  );
  process.exitCode = 2;
}

const blockingCounts = counts => BLOCKING_SEVERITIES.map(severity => [severity, Number(counts[severity] || 0)]).filter(([, count]) => count > 0);
const countsText = counts => Object.entries(counts)
  .filter(([severity, count]) => severity !== 'total' && Number(count) > 0)
  .map(([severity, count]) => `${count} ${severity}`)
  .join(', ');

/* The pinned runtime, by both sources: what stands against it, or why one of them could not be asked. `control` is given by who asked the registry already. */
function runtimeReport(settings, deadline, control = obtain(runControl, settings, deadline)) {
  const version = pinnedNode();
  const [advisories, releases] = [
    timeoutMs => runRuntimeAudit(version, timeoutMs),
    timeoutMs => readReleases(version, timeoutMs)
  ].map(look => obtain(look, settings, deadline));
  const missing = [control, advisories, releases].find(answer => !answer.report);
  if (missing) return { version, failures: missing.failures };
  const { counts } = advisories.report;
  const found = [
    ...(blockingCounts(counts).length ? Object.values(advisories.report.advisories)
      .flatMap(entry => (Array.isArray(entry.via) ? entry.via : []))
      .filter(advisory => advisory && BLOCKING_SEVERITIES.includes(advisory.severity))
      .map(advisory => `${advisory.severity}: ${advisory.title} (${advisory.url}), affected ${advisory.range}`) : []),
    ...releases.report.later.map(later => `security release ${later} is newer`)
  ];
  return { version, counts, found, blocked: found.length > 0 || blockingCounts(counts).length > 0, newest: releases.report.newest };
}

/* The same as the gate says it: what the registry counts against the runtime when nothing is in the way, else null. */
function auditRuntime(settings, deadline) {
  const { version, failures, counts, found, blocked } = runtimeReport(settings, deadline);
  if (failures) { unavailable(`Node ${version} runtime`, failures); return null; }
  if (!blocked) return counts;
  process.stderr.write(`runtime audit FAILED — the pinned Node ${version} is not patched\n${found.map(line => `  ${line}\n`).join('')}`);
  process.exitCode = 1;
  return null;
}

function sleep(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function readBoundedInteger(raw, name, fallback, minimum, maximum) {
  if (raw == null || raw === '') return fallback;
  const value = Number(raw);
  if (!Number.isInteger(value) || value < minimum || value > maximum) {
    throw new TypeError(`${name} must be an integer from ${minimum} to ${maximum}`);
  }
  return value;
}

function auditSettings(env = process.env) {
  const attempts = readBoundedInteger(env.NV_AUDIT_ATTEMPTS, 'NV_AUDIT_ATTEMPTS', DEFAULT_ATTEMPTS, 1, 5);
  const backoffMs = readBoundedInteger(
    env.NV_AUDIT_BACKOFF_MS,
    'NV_AUDIT_BACKOFF_MS',
    DEFAULT_BACKOFF_MS,
    0,
    60 * 1000
  );
  const attemptTimeoutMs = readBoundedInteger(
    env.NV_AUDIT_ATTEMPT_TIMEOUT_MS,
    'NV_AUDIT_ATTEMPT_TIMEOUT_MS',
    DEFAULT_ATTEMPT_TIMEOUT_MS,
    1,
    4 * 60 * 1000
  );
  const totalBudgetMs = attempts * attemptTimeoutMs
    + backoffMs * ((attempts - 1) * attempts / 2);
  if (totalBudgetMs > MAX_TOTAL_BUDGET_MS) {
    throw new TypeError(`audit retry budget must not exceed ${MAX_TOTAL_BUDGET_MS} ms`);
  }
  return Object.freeze({ attempts, backoffMs, attemptTimeoutMs });
}

function parseOptions(args) {
  const allowed = new Set(['--include-dev', '--json']);
  const unknown = args.filter(arg => !allowed.has(arg));
  if (unknown.length || new Set(args).size !== args.length) {
    throw new TypeError(`unsupported audit option${unknown.length === 1 ? '' : 's'}: ${unknown.join(', ') || 'duplicate option'}`);
  }
  /* The counts are of packages alone: beside a runtime that failed, they would read as a pass. scripts/self-audit.js says both in one answer. */
  if (args.includes('--json') && !args.includes('--include-dev')) throw new TypeError('--json is for --include-dev only: the production pass also judges the runtime, which its counts do not name');
  return Object.freeze({
    includeDev: args.includes('--include-dev'),
    json: args.includes('--json')
  });
}

function main(args = process.argv.slice(2), environment = process.env) {
  let options;
  let settings;
  try {
    options = parseOptions(args);
    settings = auditSettings(environment);
  } catch (error) {
    process.stderr.write(`dependency audit CONFIGURATION ERROR — ${error.message}\n`);
    process.exitCode = 2;
    return;
  }
  const scope = options.includeDev ? 'development' : 'production';
  const deadline = Date.now() + MAX_TOTAL_BUDGET_MS;
  const { report, failures } = obtain(timeoutMs => runAudit({ includeDev: options.includeDev, timeoutMs }), settings, deadline);
  if (!report) { unavailable(`${scope} dependency`, failures); return; }

  const blocking = blockingCounts(report.counts);

  if (options.json) {
    process.stdout.write(`${JSON.stringify({ metadata: { vulnerabilities: report.counts } })}\n`);
  }

  if (blocking.length) {
    const named = Object.entries(report.advisories)
      .filter(([, entry]) => BLOCKING_SEVERITIES.includes(String(entry && entry.severity)))
      .map(([name, entry]) => `  ${name} (${entry.severity})`)
      .sort();
    if (!options.json) {
      process.stderr.write(
        `${scope} dependency audit FAILED — ${blocking.map(([s, c]) => `${c} ${s}`).join(', ')}\n`
        + (named.length ? `${named.join('\n')}\n` : '')
      );
    }
    process.exitCode = 1;
    return;
  }

  /* The runtime is production's: the development pass, which CI and the qualifier run beside this one, asks only about its own packages. */
  const runtime = options.includeDev ? {} : auditRuntime(settings, deadline);
  if (!runtime) return;

  if (!options.json) {
    const below = counts => (countsText(counts) ? ` (${countsText(counts)})` : '');
    process.stdout.write(
      `${scope} dependency audit passed — no high or critical advisories${below(report.counts)}\n`
      + (options.includeDev ? '' : `runtime audit passed — Node ${pinnedNode()} has no high or critical advisory${below(runtime)}, and no later security release\n`)
    );
  }
}

if (require.main === module) main();

module.exports = Object.freeze({
  runAudit,
  runtimeReport,
  runControl,
  REGISTRY,
  obtain,
  blockingCounts,
  countsText,
  pinnedNode,
  laterSecurityReleases,
  parseOptions,
  auditSettings,
  MAX_TOTAL_BUDGET_MS,
  BLOCKING_SEVERITIES,
  VULNERABILITY_COUNT_KEYS
});
