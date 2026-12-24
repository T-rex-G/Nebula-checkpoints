'use strict';

const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

/*
 * The gate has three outcomes and npm's exit code carries only two, so the
 * distinction this asserts is the whole point of the script existing: an audit
 * that could not be obtained must fail the build AND must not be reported as a
 * vulnerability, and must never, under any transport failure, come back clean.
 *
 * The registry is stubbed rather than called. A test that needed the real
 * registry would be flaky for exactly the reason the script was written.
 */
const script = path.join(__dirname, '..', 'scripts', 'audit-production.js');
const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-audit-gate-'));
const binDir = path.join(workspace, 'bin');
fs.mkdirSync(binDir);
fs.writeFileSync(path.join(binDir, 'npm'), `#!/usr/bin/env bash
printf '%s\\n' "$*" >> "$NV_FAKE_AUDIT_ARGS_FILE"
if [ "$NV_FAKE_AUDIT_HANG" = "1" ]; then
  end=$((SECONDS + 3))
  while (( SECONDS < end )); do :; done
fi
# The runtime's own audit runs where a lock names Node and nothing else. As npm does, it exits 1 with what it found.
if grep -qs '"name":"runtime"' package-lock.json; then
  grep -o '"node_modules/node":{"version":"[^"]*"' package-lock.json >> "$NV_FAKE_AUDIT_ARGS_FILE"
  answer="$NV_FAKE_RUNTIME_JSON"
  if grep -q '"node_modules/node":{"version":"26.15.0"' package-lock.json; then answer="$NV_FAKE_CONTROL_JSON"; fi
  cat "$answer"
  if grep -q '"total":0' "$answer"; then exit 0; fi
  exit 1
fi
cat "$NV_FAKE_AUDIT_JSON"
exit "\${NV_FAKE_AUDIT_EXIT:-0}"
`);
fs.chmodSync(path.join(binDir, 'npm'), 0o755);
fs.writeFileSync(path.join(binDir, 'curl'), `#!/usr/bin/env bash
printf 'curl %s\\n' "\${@: -1}" >> "$NV_FAKE_AUDIT_ARGS_FILE"
cat "$NV_FAKE_RELEASES_JSON"
exit "\${NV_FAKE_RELEASES_EXIT:-0}"
`);
fs.chmodSync(path.join(binDir, 'curl'), 0o755);

const { pinnedNode, laterSecurityReleases } = require('../scripts/audit-production.js');
const PINNED = pinnedNode();
const [MAJOR, MINOR, PATCH] = PINNED.split('.').map(Number);
const LATER = `${MAJOR}.${MINOR}.${PATCH + 1}`;
const NOTHING = { vulnerabilities: {}, metadata: { vulnerabilities: { info: 0, low: 0, moderate: 0, high: 0, critical: 0, total: 0 } } };
const RELEASES = [{ version: `v${PINNED}`, security: false }];
/* What a registry that answers says of 26.15.0. */
const CONTROL = { vulnerabilities: {}, metadata: { vulnerabilities: { info: 0, low: 0, moderate: 0, high: 0, critical: 1, total: 1 } } };
/* What the runtime's part asks, in order, once the packages are clean: about a version that is certainly vulnerable, about the pin, and the index. */
const ASKED = 'audit --omit=dev --registry=https://registry.npmjs.org/ --json';
const RUNTIME_LOOKS = [ASKED, '"node_modules/node":{"version":"26.15.0"', ASKED, `"node_modules/node":{"version":"${PINNED}"`, 'curl https://nodejs.org/dist/index.json'];

function runGate(payload, options = {}) {
  const file = path.join(workspace, `${Math.random().toString(36).slice(2)}.json`);
  const argsFile = path.join(workspace, `${Math.random().toString(36).slice(2)}.args`);
  const written = value => (typeof value === 'string' ? value : JSON.stringify(value));
  const [runtimeFile, releasesFile, controlFile] = [`${file}.runtime`, `${file}.releases`, `${file}.control`];
  fs.writeFileSync(file, written(payload));
  fs.writeFileSync(controlFile, written(options.control ?? CONTROL));
  fs.writeFileSync(runtimeFile, written(options.runtime ?? NOTHING));
  fs.writeFileSync(releasesFile, written(options.releases ?? RELEASES));
  fs.writeFileSync(argsFile, '');
  try {
    const stdout = execFileSync(process.execPath, [script, ...(options.args || [])], {
      encoding: 'utf8',
      timeout: options.outerTimeoutMs || 5000,
      env: {
        ...process.env,
        PATH: `${binDir}${path.delimiter}${process.env.PATH}`,
        NV_FAKE_AUDIT_JSON: file,
        NV_FAKE_RUNTIME_JSON: runtimeFile,
        NV_FAKE_CONTROL_JSON: controlFile,
        NV_FAKE_RELEASES_JSON: releasesFile,
        NV_FAKE_RELEASES_EXIT: String(options.releasesExitCode || 0),
        NV_FAKE_AUDIT_ARGS_FILE: argsFile,
        NV_FAKE_AUDIT_HANG: options.hang ? '1' : '0',
        NV_FAKE_AUDIT_EXIT: String(options.npmExitCode || 0),
        NV_AUDIT_ATTEMPTS: String(options.attempts || 2),
        NV_AUDIT_BACKOFF_MS: String(options.backoffMs || 1),
        NV_AUDIT_ATTEMPT_TIMEOUT_MS: String(options.attemptTimeoutMs || 1000)
      }
    });
    return {
      code: 0,
      stdout,
      stderr: '',
      invocations: fs.readFileSync(argsFile, 'utf8').trim().split('\n').filter(Boolean)
    };
  } catch (error) {
    return {
      code: error.status,
      stdout: String(error.stdout || ''),
      stderr: String(error.stderr || ''),
      invocations: fs.readFileSync(argsFile, 'utf8').trim().split('\n').filter(Boolean)
    };
  }
}

function counts(extra) {
  return { info: 0, low: 0, moderate: 0, high: 0, critical: 0, total: 0, ...extra };
}

/* A tree with nothing at or above high passes, and still names what it found. */
{
  const result = runGate({ vulnerabilities: {}, metadata: { vulnerabilities: counts({ moderate: 3, total: 3 }) } });
  assert.equal(result.code, 0, 'a tree with no high or critical advisories must pass');
  assert.match(result.stdout, /no high or critical advisories/);
  assert.match(result.stdout, /3 moderate/, 'the moderates it did find must still be reported');
  assert.deepEqual(result.invocations, ['audit --omit=dev --json', ...RUNTIME_LOOKS],
    'the default gate must remain production-only, and then asks about the runtime');
  assert.match(result.stdout, new RegExp(`runtime audit passed — Node ${PINNED.replaceAll('.', '\\.')} `));
}

/*
 * The runtime, which no lockfile names. CVE-2026-143945 as the registry answered it on 22 December 2026, with the release
 * index that did not mark its fix as a security release; and then the other way round, as on 7 December. Either one fails.
 */
{
  const clean = { vulnerabilities: {}, metadata: { vulnerabilities: counts({}) } };
  const advisory = severity => ({
    vulnerabilities: { node: { name: 'node', severity, via: [{ title: 'V8\'s JSON parser has a use-after-free', url: 'https://github.com/advisories/GHSA-x786-6gw9-p85p', severity, range: '>=26.0.0 <26.15.1' }] } },
    metadata: { vulnerabilities: counts({ [severity]: 1, total: 1 }) }
  });
  const named = runGate(clean, { runtime: advisory('critical'), releases: [{ version: `v${LATER}`, security: false }, ...RELEASES] });
  assert.equal(named.code, 1, 'a critical advisory about the pinned Node must fail the build');
  assert.match(named.stderr, new RegExp(`runtime audit FAILED — the pinned Node ${PINNED.replaceAll('.', '\\.')}`));
  assert.match(named.stderr, /critical: V8's JSON parser has a use-after-free \(https:\/\/github\.com\/advisories\/GHSA-x786-6gw9-p85p\)/);

  const released = runGate(clean, { releases: [{ version: `v${LATER}`, security: true }, ...RELEASES] });
  assert.equal(released.code, 1, 'a later security release of the pinned line must fail the build, whatever the registry knows');
  assert.match(released.stderr, new RegExp(`security release ${LATER.replaceAll('.', '\\.')} is newer`));

  /* Counted and not named is still not clean; below high is not blocking, as for a package. */
  assert.equal(runGate(clean, { runtime: { ...advisory('high'), vulnerabilities: {} } }).code, 1);
  const moderate = runGate(clean, { runtime: advisory('moderate') });
  assert.equal(moderate.code, 0);
  assert.match(moderate.stdout, /runtime audit passed — .* no high or critical advisory \(1 moderate\)/, 'and is said');

  /* Neither source may be missing: an answer that is not one is an unknown, and the build says so. */
  for (const [what, options] of [
    /* `npm audit --offline` on 22 December 2026: no error, exit 0, and zero for a version with a critical advisory. */
    ['npm asks nobody and finds nothing', { control: NOTHING }],
    ['a later release says nothing of its security', { releases: [{ version: `v${LATER}` }, ...RELEASES] }],
    ['the registry refuses', { runtime: { message: 'socket hang up', error: { summary: '' } } }],
    ['the registry answers with no counts', { runtime: { vulnerabilities: {} } }],
    ['the index is a page', { releases: '<html>502 Bad Gateway</html>' }],
    ['the index does not name the pin', { releases: [{ version: `v${LATER}`, security: false }] }],
    ['the index no longer says what is a security release', { releases: [{ version: `v${PINNED}` }] }],
    ['the index cannot be reached', { releasesExitCode: 22 }]
  ]) {
    const result = runGate(clean, options);
    assert.equal(result.code, 2, `${what}: an unknown must not pass`);
    assert.match(result.stderr, /runtime audit UNAVAILABLE/, what);
  }

  /* A later release counts by its number on the pinned line alone, and only when it is marked. */
  const index = [['v26.15.1', false], ['v26.15.0', true], ['v26.14.0', false], ['v26.9.0', true], ['v27.0.0', true], ['v24.24.0', true]].map(([version, security]) => ({ version, security }));
  assert.deepEqual(['26.15.1', '26.15.0', '26.14.0', '26.9.0', '24.24.0'].map(version => laterSecurityReleases(version, index)), [[], [], ['26.15.0'], ['26.15.0'], []]);
  assert.equal(laterSecurityReleases('26.13.0', index), null, 'a version the index does not name is not judged');
}

/* The candidate can request the same three-state gate for all dependencies. */
{
  const expected = counts({ moderate: 3, total: 3 });
  const result = runGate(
    { vulnerabilities: {}, metadata: { vulnerabilities: expected } },
    { args: ['--include-dev', '--json'] }
  );
  assert.equal(result.code, 0, 'a development tree with no high or critical advisories must pass');
  assert.deepEqual(JSON.parse(result.stdout), { metadata: { vulnerabilities: expected } });
  assert.deepEqual(result.invocations, ['audit --include=dev --json'],
    'the development gate must include development dependencies, and say so: npm leaves them out for some settings of the shell');
}

/* Counts of the packages alone would read as a pass beside a runtime that is not patched, so the production pass gives none. */
{
  const result = runGate({ vulnerabilities: {}, metadata: { vulnerabilities: counts({}) } }, { args: ['--json'], runtime: CONTROL });
  assert.deepEqual([result.code, result.stdout, result.invocations], [2, '', []]);
  assert.match(result.stderr, /CONFIGURATION ERROR — --json is for --include-dev only/);
}

/* High and critical fail, and are named rather than merely counted. */
for (const severity of ['high', 'critical']) {
  const result = runGate({
    vulnerabilities: { 'some-package': { name: 'some-package', severity } },
    metadata: { vulnerabilities: counts({ [severity]: 1, total: 1 }) }
  });
  assert.equal(result.code, 1, `a ${severity} advisory must fail the build`);
  assert.match(result.stderr, /audit FAILED/);
  assert.match(result.stderr, /some-package/, 'the failing package must be named');
}

/*
 * The failure the script was written for. npm answers with an error envelope
 * and empty summary/detail; the reason lives in `message`, which is the line
 * that says which endpoint refused.
 */
{
  const result = runGate({
    message: 'request to https://registry.npmjs.org/-/npm/v1/security/audits/quick failed, reason: socket hang up',
    error: { summary: '', detail: '' }
  });
  assert.equal(result.code, 2, 'an unreachable registry must fail with the unavailable status');
  assert.match(result.stderr, /UNAVAILABLE/);
  assert.match(result.stderr, /not because a vulnerability was found/,
    'an outage must not be reported as a security finding');
  assert.match(result.stderr, /security\/audits\/quick/,
    'the endpoint that refused must survive into the message');
  assert.doesNotMatch(result.stderr, /unspecified/,
    'npm puts the reason in message; reading summary first threw it away');
}

/* Output that is not JSON at all is an unknown, not a clean tree. */
{
  const result = runGate('<html>502 Bad Gateway</html>');
  assert.equal(result.code, 2, 'a non-JSON response must fail with the unavailable status');
  assert.match(result.stderr, /UNAVAILABLE/);
}

/*
 * The one that matters most. A report with no metadata is missing the counts,
 * and an absent count must never be read as a zero count -- that is precisely
 * how a broken audit would come back green.
 */
{
  const result = runGate({ vulnerabilities: {} });
  assert.equal(result.code, 2, 'a report with no vulnerability counts must not pass');
  assert.match(result.stderr, /UNAVAILABLE/);
}

/* A hung npm process must be cut off, retried, and classified as unavailable. */
{
  const startedAt = Date.now();
  const result = runGate(
    { vulnerabilities: {}, metadata: { vulnerabilities: counts({}) } },
    { hang: true, attempts: 2, attemptTimeoutMs: 100, outerTimeoutMs: 1500 }
  );
  assert.equal(result.code, 2, 'a timed-out registry must fail as unavailable');
  assert.match(result.stderr, /UNAVAILABLE/);
  assert.match(result.stderr, /timed out after 100 ms/);
  assert.equal(result.invocations.length, 2, 'a timed-out audit must consume the bounded retry count');
  assert(Date.now() - startedAt < 1500, 'the gate must finish before its parent timeout');
}

/* Valid-looking output from an abnormally exited npm process is still unknown. */
{
  const result = runGate(
    { vulnerabilities: {}, metadata: { vulnerabilities: counts({}) } },
    { npmExitCode: 42, attempts: 1 }
  );
  assert.equal(result.code, 2, 'an unexpected npm exit must fail as unavailable');
  assert.match(result.stderr, /UNAVAILABLE/);
  assert.match(result.stderr, /unexpected status 42/);
}

fs.rmSync(workspace, { recursive: true, force: true });
process.stdout.write('production audit gate tests passed\n');
