'use strict';

const assert = require('assert');
const childProcess = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const {
  AUTHORIZATION_SCHEMA_VERSION,
  encodeAuthorizationEnvelope,
  fileClaimLedger,
  hashLiveTarget,
  verifyLiveTargetBinding,
  verifyAuthorizationEnvelope
} = require('../ci/verify-alpha17-authorization');

const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
const publicKeyBase64 = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
const now = new Date('2026-07-29T20:00:00.000Z');
function expectedTargetHash(jobName, target) {
  return crypto.createHash('sha256').update(JSON.stringify({
    apiUrl: target.apiUrl,
    jobName,
    repository: target.repository
  })).digest('hex');
}
const targets = {
  github: {
    repository: 'fixture-owner/nvx-alpha17-github-qualification',
    apiUrl: 'https://api.github.com'
  }
};
const targetHashes = Object.fromEntries(
  Object.entries(targets).map(([jobName, target]) => [jobName, expectedTargetHash(jobName, target)])
);
for (const [jobName, target] of Object.entries(targets)) {
  assert.strictEqual(hashLiveTarget(jobName, target), targetHashes[jobName]);
}
const payload = {
  schemaVersion: '1.3.0',
  workflow: '.github/workflows/public-alpha-alpha17.yml',
  repository: 'fixture-owner/fixture-repository',
  ref: 'refs/heads/sandbox/alpha17-live-qualification',
  event: 'workflow_dispatch',
  sourceParent: 'c'.repeat(40),
  sourceCommit: 'b'.repeat(40),
  subjectSha256: 'a'.repeat(64),
  authorizedJobs: ['github'],
  targetHashes,
  authorizationId: 'approval-2048',
  expiresAt: '2026-07-29T20:15:00.000Z'
};
assert.strictEqual(AUTHORIZATION_SCHEMA_VERSION, payload.schemaVersion);

/*
 * Every activation envelope is spendable exactly once, so a verification that
 * shares a ledger with another verification is a different test from one that
 * does not. Each assertion below therefore gets its own ledger unless it is
 * deliberately probing replay, and the replay assertions name their shared
 * ledger explicitly.
 */
function memoryClaimLedger() {
  const spent = new Set();
  return {
    spent,
    record(id) {
      assert.match(id, /^[0-9a-f]{64}$/, 'the ledger must receive an opaque fixed-width claim identifier');
      if (spent.has(id)) return false;
      spent.add(id);
      return true;
    }
  };
}

function verifyOptions(overrides = {}) {
  return {
    publicKeyBase64,
    expectedWorkflow: payload.workflow,
    expectedRepository: payload.repository,
    expectedRef: payload.ref,
    expectedEvent: payload.event,
    expectedSourceParent: payload.sourceParent,
    expectedSourceCommit: payload.sourceCommit,
    expectedSubjectHash: payload.subjectSha256,
    requestedJobs: ['github'],
    expectedTargets: targets,
    claims: memoryClaimLedger(),
    now,
    ...overrides
  };
}

const token = encodeAuthorizationEnvelope(payload, privateKey);
const verified = verifyAuthorizationEnvelope(token, verifyOptions());
assert.deepStrictEqual(verified.authorizedJobs, ['github']);
assert.deepStrictEqual(verified.targetHashes, targetHashes);
assert.match(verified.envelopeHash, /^[0-9a-f]{64}$/);
assert(!JSON.stringify(verified).includes(token));

for (const apiUrl of ['https://gitlab.com', 'https://gitea.example', 'https://evil.invalid',
  'http://api.github.com', 'https://user:password@api.github.com', 'https://api.github.com/path',
  'https://api.github.com?redirect=evil', 'https://api.github.com#fragment', 'https://api.github.com:8443']) {
  const target = { ...targets.github, apiUrl };
  assert.throws(() => hashLiveTarget('github', target), error => error.code === 'ALPHA17_AUTHORIZATION_TARGET_INVALID');
  const signed = encodeAuthorizationEnvelope({ ...payload, targetHashes: { github: expectedTargetHash('github', target) } }, privateKey);
  assert.throws(() => verifyAuthorizationEnvelope(signed, verifyOptions({ expectedTargets: { github: target } })),
    error => error.code === 'ALPHA17_AUTHORIZATION_TARGET_INVALID');
}
assert.strictEqual(hashLiveTarget('github', { ...targets.github, apiUrl: 'https://api.github.com/' }), targetHashes.github);

assert.deepStrictEqual(
  verifyLiveTargetBinding({
    jobName: 'github',
    target: targets.github,
    signedTargetHash: targetHashes.github
  }),
  { ok: true, jobName: 'github', targetHash: targetHashes.github }
);

const hostedTarget = {
  baseUrl: 'https://alpha17.example.test',
  renderServiceId: 'fixture-owner/nvx-alpha17-render',
  neonProjectId: 'quiet-rain-12345678',
  cohortNeonBranchId: 'br-cohort-111111',
  restoreNeonProjectId: 'quiet-rain-12345678',
  restoreNeonBranchId: 'br-restore-222222',
  restoreTargetKind: 'isolated-neon-branch',
  restoreTargetFingerprint: 'f'.repeat(64),
  restoreAppBaseUrl: 'https://restore-alpha17.example.test',
  restoreAppDeployId: 'deploy-restore-alpha17'
};
const hostedTargetHash = crypto.createHash('sha256').update(JSON.stringify({
  baseUrl: hostedTarget.baseUrl,
  cohortNeonBranchId: hostedTarget.cohortNeonBranchId,
  jobName: 'hosted',
  neonProjectId: hostedTarget.neonProjectId,
  renderServiceId: hostedTarget.renderServiceId,
  restoreAppBaseUrl: hostedTarget.restoreAppBaseUrl,
  restoreAppDeployId: hostedTarget.restoreAppDeployId,
  restoreNeonBranchId: hostedTarget.restoreNeonBranchId,
  restoreNeonProjectId: hostedTarget.restoreNeonProjectId,
  restoreTargetFingerprint: hostedTarget.restoreTargetFingerprint,
  restoreTargetKind: hostedTarget.restoreTargetKind
})).digest('hex');
assert.strictEqual(hashLiveTarget('hosted', hostedTarget), hostedTargetHash);
assert.deepStrictEqual(
  verifyLiveTargetBinding({ jobName: 'hosted', target: hostedTarget, signedTargetHash: hostedTargetHash }),
  { ok: true, jobName: 'hosted', targetHash: hostedTargetHash }
);
assert.throws(
  () => verifyLiveTargetBinding({
    jobName: 'hosted',
    target: { ...hostedTarget, restoreTargetFingerprint: 'e'.repeat(64) },
    signedTargetHash: hostedTargetHash
  }),
  error => error && error.code === 'ALPHA17_AUTHORIZATION_TARGET_MISMATCH'
);
assert.throws(
  () => hashLiveTarget('hosted', {
    ...hostedTarget,
    restoreAppBaseUrl: hostedTarget.baseUrl
  }),
  error => error && error.code === 'ALPHA17_AUTHORIZATION_TARGET_INVALID',
  'the restore-backed application must not reuse the cohort application origin'
);

assert.throws(
  () => verifyAuthorizationEnvelope(token, verifyOptions({
    expectedSubjectHash: 'd'.repeat(64)
  })),
  error => error && error.code === 'ALPHA17_AUTHORIZATION_SUBJECT_MISMATCH'
);
assert.throws(
  () => verifyAuthorizationEnvelope(token, verifyOptions({
    now: new Date('2026-07-29T20:16:00.000Z')
  })),
  error => error && error.code === 'ALPHA17_AUTHORIZATION_EXPIRED'
);
assert.throws(
  () => verifyAuthorizationEnvelope(token, verifyOptions({
    expectedTargets: {
      ...targets,
      github: { ...targets.github, repository: 'fixture-owner/nvx-alpha17-a-different-repository' }
    }
  })),
  error => error && error.code === 'ALPHA17_AUTHORIZATION_TARGET_MISMATCH'
);
assert.throws(
  () => verifyAuthorizationEnvelope(token, verifyOptions({
    requestedJobs: ['hosted'],
    expectedTargets: { hosted: hostedTarget }
  })),
  error => error && error.code === 'ALPHA17_AUTHORIZATION_JOBS_INVALID'
);
assert.throws(
  () => verifyLiveTargetBinding({
    jobName: 'github',
    target: { ...targets.github, repository: 'fixture-owner/nvx-alpha17-a-different-repository' },
    signedTargetHash: targetHashes.github
  }),
  error => error && error.code === 'ALPHA17_AUTHORIZATION_TARGET_MISMATCH'
);
const duplicateJobsToken = encodeAuthorizationEnvelope({
  ...payload,
  authorizedJobs: ['github', 'github']
}, privateKey);
assert.throws(
  () => verifyAuthorizationEnvelope(duplicateJobsToken, verifyOptions()),
  error => error && error.code === 'ALPHA17_AUTHORIZATION_JOBS_INVALID'
);

/*
 * Single use.
 *
 * The envelope is a workflow_dispatch input, so it is recorded in the run's
 * event payload and readable by anyone who can read the run. It is therefore
 * not a secret after its first use, and every field it binds -- workflow,
 * repository, ref, event, source parent and commit, subject, jobs, targets --
 * is identical across repeated dispatches of the same candidate. Expiry alone
 * leaves a window in which a captured envelope activates the live targets
 * again. The signer's authorizationId is the nonce that closes it, and these
 * assertions are what make it one.
 */
const sharedLedger = memoryClaimLedger();
assert.strictEqual(
  verifyAuthorizationEnvelope(token, verifyOptions({ claims: sharedLedger })).authorizationId,
  payload.authorizationId
);
assert.throws(
  () => verifyAuthorizationEnvelope(token, verifyOptions({ claims: sharedLedger })),
  error => error && error.code === 'ALPHA17_AUTHORIZATION_REPLAYED',
  'the same envelope must not activate live targets twice'
);

/*
 * The claim is on the signer's identifier, not on the bytes that carry it.
 * Re-signing the same approval with a later expiry produces different bytes,
 * and a byte-keyed ledger would admit it.
 */
const resignedToken = encodeAuthorizationEnvelope(
  { ...payload, expiresAt: '2026-07-29T20:20:00.000Z' },
  privateKey
);
assert.notStrictEqual(resignedToken, token);
assert.throws(
  () => verifyAuthorizationEnvelope(resignedToken, verifyOptions({ claims: sharedLedger })),
  error => error && error.code === 'ALPHA17_AUTHORIZATION_REPLAYED',
  're-signing a spent approval identifier must not mint a second activation'
);

const freshApprovalToken = encodeAuthorizationEnvelope(
  { ...payload, authorizationId: 'approval-2049' },
  privateKey
);
assert.strictEqual(
  verifyAuthorizationEnvelope(freshApprovalToken, verifyOptions({ claims: sharedLedger })).authorizationId,
  'approval-2049',
  'a distinct approval must still activate'
);

/*
 * A rejected envelope must not spend its identifier. Otherwise any reader of
 * the run could burn a pending approval by dispatching it against the wrong
 * subject, and the operator would have to re-sign to recover.
 */
const survivingLedger = memoryClaimLedger();
assert.throws(
  () => verifyAuthorizationEnvelope(token, verifyOptions({
    claims: survivingLedger,
    expectedSubjectHash: 'd'.repeat(64)
  })),
  error => error && error.code === 'ALPHA17_AUTHORIZATION_SUBJECT_MISMATCH'
);
assert.strictEqual(survivingLedger.spent.size, 0, 'a rejected envelope must not spend its approval identifier');
assert.strictEqual(
  verifyAuthorizationEnvelope(token, verifyOptions({ claims: survivingLedger })).authorizationId,
  payload.authorizationId
);

/*
 * Fail closed. A verifier that cannot record the spend cannot claim the
 * envelope is unspent, so an absent or broken ledger is a refusal and not a
 * silent downgrade to expiry-only checking.
 */
for (const [label, claims] of [
  ['an absent ledger', undefined],
  ['a ledger with no record method', {}],
  ['a throwing ledger', { record() { throw new Error('cache unavailable'); } }],
  ['a ledger that does not report novelty', { record() { return 'yes'; } }]
]) {
  assert.throws(
    () => verifyAuthorizationEnvelope(token, verifyOptions({ claims })),
    error => error && error.code === 'ALPHA17_AUTHORIZATION_LEDGER_UNAVAILABLE',
    `${label} must refuse activation`
  );
}

/*
 * The dispatch ref is bound because the ledger is only durable within one
 * cache scope. Without this, the same commit pushed to a second branch would
 * be dispatched against a ledger that has never seen the approval.
 */
assert.throws(
  () => verifyAuthorizationEnvelope(token, verifyOptions({ expectedRef: 'refs/heads/other-branch' })),
  error => error && error.code === 'ALPHA17_AUTHORIZATION_SCOPE_MISMATCH',
  'an envelope must not activate on a ref it does not name'
);
for (const badRef of ['', 'sandbox/alpha17-live-qualification', 'refs/heads/../../etc', 'refs/heads/a//b']) {
  assert.throws(
    () => verifyAuthorizationEnvelope(
      encodeAuthorizationEnvelope({ ...payload, ref: badRef }, privateKey),
      verifyOptions({ expectedRef: badRef })
    ),
    error => error && error.code === 'ALPHA17_AUTHORIZATION_SCOPE_MISMATCH',
    `ref ${JSON.stringify(badRef)} must be rejected`
  );
}

/*
 * An envelope signed under the previous schema must not verify. Only the
 * schema value differs: an envelope that also dropped `ref` would be refused
 * by the completeness check below, which raises the same code, and the
 * assertion would pass without the schema comparison ever running.
 */
assert.throws(
  () => verifyAuthorizationEnvelope(
    encodeAuthorizationEnvelope({ ...payload, schemaVersion: '1.2.0' }, privateKey),
    verifyOptions()
  ),
  error => error && error.code === 'ALPHA17_AUTHORIZATION_INVALID',
  'an envelope declaring the previous schema must not verify'
);

/*
 * An omitted field is malformed, not a scope failure. Without an explicit
 * completeness check an absent ref reaches the ref comparison and is reported
 * as a mismatched ref, which sends an operator looking for a branch problem
 * that does not exist. Each field is deleted from an otherwise valid envelope
 * so the check cannot be satisfied by whichever downstream check happens to
 * notice first.
 */
for (const field of Object.keys(payload)) {
  const incomplete = { ...payload };
  delete incomplete[field];
  assert.throws(
    () => verifyAuthorizationEnvelope(
      encodeAuthorizationEnvelope(incomplete, privateKey),
      verifyOptions()
    ),
    error => error && error.code === 'ALPHA17_AUTHORIZATION_INVALID',
    `an envelope omitting ${field} must be rejected as malformed`
  );
}

/*
 * The shipped ledger. It claims by exclusive create, so the record and the
 * novelty answer are one filesystem operation rather than a check followed by
 * a write that a concurrent dispatch could interleave with.
 */
const ledgerRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'alpha17-claims-'));
const fileLedger = fileClaimLedger(ledgerRoot);
const sampleClaim = 'a1'.repeat(32);
assert.strictEqual(fileLedger.record(sampleClaim), true);
assert.strictEqual(fileLedger.record(sampleClaim), false, 'a recorded claim must report itself as spent');
assert.strictEqual(fs.readdirSync(ledgerRoot).length, 1);
assert.throws(() => fileLedger.record('not-a-claim-identifier'), TypeError);
assert.throws(
  () => fileClaimLedger(path.join(ledgerRoot, 'absent')).record(sampleClaim),
  error => error && error.code === 'ENOENT',
  'an unwritable ledger must surface as unavailable rather than as an unspent claim'
);
assert.throws(() => fileClaimLedger(''), TypeError);
const claimedIdentifiers = new Set();
for (const approvalId of ['approval-2048', 'approval-2049', '........']) {
  const ledger = { record(id) { claimedIdentifiers.add(id); return true; } };
  verifyAuthorizationEnvelope(
    encodeAuthorizationEnvelope({ ...payload, authorizationId: approvalId }, privateKey),
    verifyOptions({ claims: ledger })
  );
}
assert.strictEqual(claimedIdentifiers.size, 3);
for (const id of claimedIdentifiers) {
  assert.match(id, /^[0-9a-f]{64}$/, 'approval identifiers must never reach the ledger as path segments');
}

/*
 * The command line is what the workflow actually runs, so the refusal is
 * exercised through it rather than only through the exported function. The
 * two runs below differ in nothing but the ledger they share.
 */
const cliLedgerRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'alpha17-cli-claims-'));
/* main() reads the real clock, so this envelope expires against it. */
const cliToken = encodeAuthorizationEnvelope({
  ...payload,
  authorizationId: 'approval-cli-1',
  expiresAt: new Date(Date.now() + 10 * 60 * 1000).toISOString()
}, privateKey);
function runVerifierCli(input, env = {}) {
  return childProcess.spawnSync(
    process.execPath,
    [path.join(__dirname, '..', 'ci', 'verify-alpha17-authorization.js')],
    {
      input,
      encoding: 'utf8',
      env: {
        PATH: process.env.PATH,
        NV_ALPHA17_AUTHORIZATION_PUBLIC_KEY_BASE64: publicKeyBase64,
        NV_ALPHA17_AUTHORIZATION_CLAIM_DIR: cliLedgerRoot,
        NV_ALPHA17_EXPECTED_WORKFLOW: payload.workflow,
        NV_ALPHA17_EXPECTED_REPOSITORY: payload.repository,
        NV_ALPHA17_EXPECTED_REF: payload.ref,
        NV_ALPHA17_EXPECTED_EVENT: payload.event,
        NV_ALPHA17_EXPECTED_SOURCE_PARENT: payload.sourceParent,
        NV_ALPHA17_EXPECTED_SOURCE_COMMIT: payload.sourceCommit,
        NV_ALPHA17_EXPECTED_SUBJECT_SHA256: payload.subjectSha256,
        NV_ALPHA17_REQUESTED_JOBS: 'github',
        NV_ALPHA17_GITHUB_REPOSITORY: targets.github.repository,
        NV_ALPHA17_GITHUB_API_URL: targets.github.apiUrl,
        ...env
      }
    }
  );
}
const firstCliRun = runVerifierCli(cliToken);
assert.strictEqual(firstCliRun.status, 0, `first activation must succeed: ${firstCliRun.stderr}`);
assert.strictEqual(JSON.parse(firstCliRun.stdout).authorizationId, 'approval-cli-1');
const replayedCliRun = runVerifierCli(cliToken);
assert.strictEqual(replayedCliRun.status, 1, 'a replayed activation must exit non-zero');
assert(
  replayedCliRun.stderr.includes('ALPHA17_AUTHORIZATION_REPLAYED'),
  `a replayed activation must name the replay: ${replayedCliRun.stderr}`
);
const unconfiguredCliRun = runVerifierCli(cliToken, { NV_ALPHA17_AUTHORIZATION_CLAIM_DIR: '' });
assert.strictEqual(unconfiguredCliRun.status, 1);
assert(
  unconfiguredCliRun.stderr.includes('ALPHA17_AUTHORIZATION_LEDGER_UNAVAILABLE'),
  `an unconfigured ledger must refuse before verifying: ${unconfiguredCliRun.stderr}`
);
assert(
  !unconfiguredCliRun.stdout.trim(),
  'a refused activation must not emit an authorization result'
);

const workflowPath = path.join(__dirname, '..', '.github', 'workflows', 'public-alpha-alpha17.yml');
const workflow = fs.readFileSync(workflowPath, 'utf8');
const ciWorkflow = fs.readFileSync(
  path.join(__dirname, '..', '.github', 'workflows', 'ci.yml'),
  'utf8'
);

function remoteActionReferences(source) {
  return [...source.matchAll(/^\s*(?:-\s*)?uses:\s*([^\s#]+)(?:\s+#.*)?$/gm)]
    .map(match => match[1])
    .filter(reference => !reference.startsWith('./'));
}

function assertImmutableActionReference(reference, workflowName) {
  if (reference.startsWith('docker://')) {
    assert.match(
      reference,
      /^docker:\/\/[^\s@]+@sha256:[0-9a-f]{64}$/,
      `${workflowName} Docker action ${reference} must use an immutable SHA-256 digest`
    );
    return;
  }
  const separator = reference.lastIndexOf('@');
  assert(separator > 0, `${workflowName} remote action ${reference} must include a ref`);
  assert.match(
    reference.slice(separator + 1),
    /^[0-9a-f]{40}$/,
    `${workflowName} remote action ${reference} must use a full immutable commit SHA`
  );
}

for (const [name, source] of [
  ['CI', ciWorkflow],
  ['alpha.17 qualification', workflow]
]) {
  for (const reference of remoteActionReferences(source)) {
    assertImmutableActionReference(reference, name);
  }
  /*
   * Checked without parsing the workflow.
   *
   * Three consecutive reviews found a valid YAML spelling that the previous
   * step-parser skipped -- a named step, then a bare dash, then a comment after
   * the dash -- and each time the contract reported a pass it had never made.
   * The lesson is not to parse better; a fourth regular expression still owes
   * flow mappings, quoted keys, anchors and block scalars. It is to assert a
   * property that does not depend on where a step begins.
   *
   * Two facts give that property. actions/checkout defaults persist-credentials
   * to true, so an omitted setting is the dangerous state, not a neutral one --
   * which the count catches. And every setting present must read false, which
   * the value check catches. No layout can satisfy both while leaving a
   * checkout persisting credentials.
   *
   * What it deliberately does not prove: which false belongs to which checkout.
   * Two on one step and none on another would pass. That limit is visible in
   * four lines, which is the whole point -- the parser's limits were invisible
   * and surprised us three times.
   */
  const checkouts = source.match(/uses:[ \t]*actions\/checkout@/g) || [];
  const persistSettings = [...source.matchAll(/persist-credentials:[ \t]*(\S*)/g)];
  for (const [, value] of persistSettings) {
    assert.strictEqual(value, 'false',
      `${name} must never set persist-credentials to anything but false`);
  }
  assert.strictEqual(persistSettings.length, checkouts.length,
    `${name} must set persist-credentials: false on every checkout, including omitted ones`);
}
assert.doesNotThrow(() => assertImmutableActionReference(
  `docker://example.invalid/qualifier@sha256:${'a'.repeat(64)}`,
  'fixture'
));
assert.throws(
  () => assertImmutableActionReference('docker://example.invalid/qualifier:latest', 'fixture'),
  /immutable SHA-256 digest/i
);

assert(/^on:\n(?:[\s\S]*\n)?  pull_request:/m.test(workflow), 'pull_request trigger is required');
assert(/^  workflow_dispatch:/m.test(workflow), 'workflow_dispatch trigger is required');
assert(!/^\s{2}push:/m.test(workflow), 'qualification must not run on push');
assert(/^permissions:\n  contents: read$/m.test(workflow), 'default permissions must be contents: read');
assert(/node-version:\s*['"]?26\.15\.1['"]?/m.test(workflow), 'exact Node 26.15.1 setup is required');
assert(!/group:[^\n]*github\.run_id/.test(workflow), 'live runs must not use a run-unique concurrency group');
assert(workflow.includes('live-shared-targets'), 'all live dispatches must share one concurrency group');
/*
 * A dispatched run acts on shared targets, and one that has begun is never ended; of those that wait, GitHub keeps the
 * newest alone. A pull request's newer head ends the older one's, on its first attempt alone.
 */
const cancels = text => (/^concurrency:\n(?:  .*\n)*?  cancel-in-progress: (.*)$/m.exec(text) || [])[1];
assert.strictEqual(cancels(workflow), "${{ github.event_name == 'pull_request' && github.run_attempt == 1 }}");
assert.strictEqual((workflow.match(/^ *cancel-in-progress:/gm) || []).length, 1, 'no job has a group of its own that could end another');
/* Its longest job is bounded above what a slow runner needs (121 minutes, by 1.4) and below GitHub's 360. */
const automatedMinutes = Number((/^  automated:\n(?:    .*\n)*?    timeout-minutes: (\d+)$/m.exec(workflow) || [])[1]);
assert(automatedMinutes >= 170 && automatedMinutes <= 240, `automated is bounded: ${automatedMinutes} minutes`);
/*
 * The claim is "every job", so count every job rather than a number that has
 * to be edited each time one is added -- a hardcoded 6 fails on a new job that
 * pins the runner correctly, and would keep passing if someone swapped one of
 * the six for a different image while adding a seventh on ubuntu-24.04.
 */
const runnerPins = workflow.match(/^\s*runs-on:\s*\S+/gm) || [];
assert(runnerPins.length >= 5, `expected at least five jobs, found ${runnerPins.length}`);
assert(
  runnerPins.every(line => /runs-on:\s*ubuntu-24\.04$/.test(line.trim())),
  `every job must pin ubuntu-24.04, found: ${runnerPins.map(l => l.trim()).join(', ')}`
);
const actionPins = {
  'actions/checkout': '3d3c42e5aac5ba805825da76410c181273ba90b1',
  'actions/setup-node': '8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce',
  'actions/upload-artifact': 'cf430e030ddbb5b0abf93d22962f4752f3646cd9',
  'actions/download-artifact': '9000827ccba6bdab643e8b6fd33ac0654aef8333',
  'actions/cache/restore': '55cc8345863c7cc4c66a329aec7e433d2d1c52a9',
  'actions/cache/save': '55cc8345863c7cc4c66a329aec7e433d2d1c52a9'
};
for (const [action, commit] of Object.entries(actionPins)) {
  assert(workflow.includes(`uses: ${action}@${commit}`), `${action} must use its reviewed immutable commit`);
}
for (const input of [
  'run_github', 'run_hosted', 'run_drills'
]) {
  assert(new RegExp(`^      ${input}:`, 'm').test(workflow), `missing dispatch input ${input}`);
}

for (const retired of ['gitlab', 'gitea']) {
  assert(!workflow.toLowerCase().includes(retired), `${retired} must have no live job, target, secret or dispatch input`);
  assert.throws(() => verifyAuthorizationEnvelope(encodeAuthorizationEnvelope({
    ...payload, authorizedJobs: [retired], targetHashes: { [retired]: 'f'.repeat(64) }
  }, privateKey), verifyOptions({ requestedJobs: [retired] })),
  error => error.code === 'ALPHA17_AUTHORIZATION_JOBS_INVALID');
}

function job(name) {
  const marker = `\n  ${name}:\n`;
  const start = workflow.indexOf(marker);
  assert(start >= 0, `missing workflow job ${name}`);
  const contentStart = start + marker.length;
  const remainder = workflow.slice(contentStart);
  const next = remainder.search(/^  [a-zA-Z0-9_-]+:\n/m);
  return next < 0 ? remainder : remainder.slice(0, next);
}

const automated = job('automated');
assert(!automated.includes('${{ secrets.'), 'credential-free job must not reference secrets');
assert(
  new RegExp(`uses: actions/checkout@${actionPins['actions/checkout']}[\\s\\S]*?fetch-depth:\\s*0`).test(automated),
  'automated continuity verification requires a full-history checkout'
);
for (const command of [
  'npm ci',
  'node scripts/resume-work.js --require-clean --json',
  'npm run check:syntax',
  'npm run check:secrets',
  /*
   * The production gate runs through a script rather than `npm audit
   * --audit-level=high` directly. npm's exit code cannot tell "a high
   * advisory exists" apart from "I could not reach the registry", and CI
   * failed on the second while reporting the first. The script keeps the
   * high/critical threshold and adds the outcome npm has no way to express:
   * an audit that could not be obtained fails the build as unavailable
   * rather than passing as clean.
  */
  'node scripts/audit-production.js',
  'node scripts/audit-production.js --include-dev --json',
  'npm run test:runtime:matrix'
]) assert(automated.includes(command), `automated job omits ${command}`);
/*
 * The checkout browser matrix is not in this job any more, and that is the
 * contract rather than an omission. Measured, the two browser matrices were
 * 93.5% of this job -- 14m06s for the checkout one and 15m11s for
 * build-and-qualify -- and running them one after the other in a single job
 * meant neither could start until the other finished. The checkout matrix is
 * a sibling job now, asserted below. Both still run on every pull request.
 */
assert(
  !automated.includes('npm run test:e2e'),
  'the checkout browser matrix belongs in its own job, not in front of the qualifier'
);
assert(
  !automated.includes('npm audit --json >'),
  'development audit must not bypass the bounded three-state gate'
);
const qualificationDocsCheck = automated.indexOf('npm run docs:check');
const qualificationPackage = automated.indexOf('npm run package:release');
assert(
  qualificationDocsCheck >= 0 && qualificationDocsCheck < qualificationPackage,
  'qualification must check generated documentation before package creation'
);
const playwrightCacheBinding = automated.indexOf('PLAYWRIGHT_BROWSERS_PATH=%s');
const playwrightInstall = automated.indexOf('bash ci/install-browser.sh');
const browserInstaller = fs.readFileSync(path.join(__dirname, '..', 'ci', 'install-browser.sh'), 'utf8');
assert(browserInstaller.includes('npx playwright install "${browsers[@]}"') && browserInstaller.includes('browsers=(chromium)'),
  'browser provisioning must install the pinned browser and its system dependencies');
/*
 * The system packages are Playwright's own list, installed under bounds of the
 * script's: apt gives up on a silent connection, every step that only reads
 * the network has a wall clock and is retried, dpkg is never the step a retry
 * cuts short, and Playwright's dry run must then report nothing missing.
 */
assert(browserInstaller.includes('Acquire::http::Timeout') && browserInstaller.includes('Acquire::https::Timeout'), 'apt must give up on a silent mirror');
assert(/bounded \d+ \d+ sudo apt-get update/.test(browserInstaller), "the index refresh must be bounded and retried");
assert(/bounded \d+ \d+ sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --download-only "\$\{packages\[@\]\}"/.test(browserInstaller),
  'the packages must be fetched, bounded and retried, before dpkg installs them');
/* A package the cache put back is held to the signed index before apt, which asks only its name and size, may install it. */
const [refreshed, heldToIndex, fetched] = ['sudo apt-get update\n', '|| sudo rm -f -- "${kept}"\n', '--download-only "${packages[@]}"'].map(text => browserInstaller.indexOf(text));
assert(refreshed >= 0 && refreshed < heldToIndex && heldToIndex < fetched, 'kept packages must be held to the index between its refresh and the install');
assert(/npx playwright install-deps --dry-run "\$\{browsers\[@\]\}"\n$/.test(browserInstaller), "the install must end with Playwright's dry run reporting nothing missing");
assert(!browserInstaller.includes('install --with-deps "'), "apt must not run under Playwright's installer, which bounds nothing");
/*
 * The runner's unused third-party repositories are excluded by name before the
 * index refresh, Microsoft's with Google's: on 13 December Microsoft refused two
 * runners its signed index and the refresh failed every attempt. Exclusion is
 * all it is: no verification option is relaxed in either provisioning script.
 */
const exclusion = /^sudo rm -f ((?:[^\n]*\\\n)*[^\n]*)$/m.exec(browserInstaller.split('bounded 3')[0]);
for (const listed of ['google-chrome.list', 'google-chrome.sources', 'microsoft-prod.list', 'microsoft-prod.sources']) {
  assert(exclusion && exclusion[1].split(/\s+/).includes(`/etc/apt/sources.list.d/${listed}`),
    `the unused ${listed} must be excluded before the index refresh, in its one-line and its deb822 form`);
}
const postgresInstaller = fs.readFileSync(path.join(__dirname, '..', 'ci', 'install-postgres-client.sh'), 'utf8');
/*
 * Compared with case, punctuation and spacing folded away, so a command-line
 * flag (--allow-unauthenticated), its configuration key
 * (APT::Get::AllowUnauthenticated) and an apt.conf line all read the same.
 */
const folded = text => text.toLowerCase().replace(/[^a-z0-9=]/g, '');
for (const weakening of ['trusted=yes', 'allowinsecure', 'allowdowngradetoinsecure', 'allowunauthenticated', 'allowweak',
  'checkvaliduntil', 'forceyes', 'verifypeer', 'verifyhost', 'nocheckcertificate']) {
  assert(!folded(browserInstaller).includes(weakening) && !folded(postgresInstaller).includes(weakening),
    `provisioning must not relax apt verification (${weakening})`);
}
assert(/\n\s+pgdg_only="\$\(mktemp -d\)"\n\s+sudo apt-get update -qq --error-on=any \\\n\s+-o Dir::Etc::SourceList=\/etc\/apt\/sources\.list\.d\/nebulavisory-pgdg\.list \\\n\s+-o Dir::Etc::SourceParts="\$\{pgdg_only\}" -o APT::Get::List-Cleanup=0\n/.test(postgresInstaller),
  "the PostgreSQL client's refresh must read its own repository only (an empty parts directory), keep the other indexes, and fail on any error of its own");
assert(postgresInstaller.includes('B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8') && postgresInstaller.includes('signed-by=/etc/apt/keyrings/nebulavisory-pgdg.gpg'),
  "the PostgreSQL repository must stay pinned to its signing key's fingerprint");
assert(automated.includes('bash ci/install-browser.sh chromium webkit'),
  'the extracted candidate must have both browsers for the real integration gate');
assert(!browserInstaller.includes('PLAYWRIGHT_BROWSERS_PATH='),
  'browser provisioning must inherit the cache shared with extracted-candidate qualification');
/*
 * One cache, one matrix, in this job. The binding still has to precede the
 * install and the install still has to precede the qualifier, because the
 * qualifier runs the browser suite inside the extracted candidate and needs
 * the browser the install put in that cache.
 *
 * What is gone is the clause about *both* matrices sharing it. The checkout
 * matrix runs on a different runner now and installs its own browser -- 21
 * seconds, measured, per shard -- which is what a sibling job costs and what
 * buys the fourteen minutes.
 */
const extractedCandidateQualifier = automated.indexOf('node scripts/qualify-candidate-archive.js');
assert(
  playwrightCacheBinding >= 0 &&
    playwrightCacheBinding < playwrightInstall &&
    playwrightInstall < extractedCandidateQualifier,
  'the candidate qualifier needs a Playwright cache bound before the browser is installed'
);

/*
 * The checkout browser matrix, as its own sharded job. Asserted here so that
 * deleting it, unsharding it, or letting the shard count drift from the matrix
 * fails a test rather than quietly halving what a green tick covers.
 */
const browserMatrix = job('browser-matrix');
const shardCommand = /npx playwright test --shard=\$\{\{\s*matrix\.shard\s*\}\}\/(\d+)/.exec(browserMatrix);
assert(shardCommand, 'the browser-matrix job must run the suite with an explicit shard');
const declaredShards = /shard:\s*\[([^\]]+)\]/.exec(browserMatrix);
assert(declaredShards, 'the browser-matrix job declares no shard matrix');
assert.strictEqual(
  declaredShards[1].split(',').length,
  Number(shardCommand[1]),
  `the matrix declares ${declaredShards[1].split(',').length} shards but the command splits into ${shardCommand[1]}`
);
assert(Number(shardCommand[1]) >= 2, 'the browser suite must be split across more than one runner');
assert(/fail-fast:\s*false/.test(browserMatrix),
  'one failing shard must not cancel the others, which is how you tell a local break from a general one');
assert(browserMatrix.includes('bash ci/install-browser.sh'),
  'the browser-matrix job provisions its own browser, having no cache to share');
/*
 * Every browser install sits inside the package cache (ci/browser-packages.sh):
 * restored into apt's archive before it, collected and saved after it whether
 * or not it finished, under a key for its own set of browsers. A slow mirror
 * then costs only what changed since the last run.
 */
const browserPackages = fs.readFileSync(path.join(__dirname, '..', 'ci', 'browser-packages.sh'), 'utf8');
assert(browserPackages.includes('APT::Keep-Downloaded-Packages "true";'), 'apt must keep what it downloads for the browsers');
assert(browserPackages.includes('apt-get autoclean'), 'versions the index no longer offers must not be kept');
for (const [label, source] of [['standard CI', ciWorkflow], ['the qualification workflow', workflow]]) {
  const jobs = source.slice(source.indexOf('\njobs:\n')).split(/^  (?=[a-zA-Z0-9_-]+:\n)/m).slice(1);
  const installing = jobs.filter(text => text.includes('bash ci/install-browser.sh'));
  assert(installing.length >= 2, `${label} installs browsers in at least two jobs`);
  for (const text of installing) {
    const name = text.slice(0, text.indexOf(':'));
    const set = /bash ci\/install-browser\.sh chromium webkit\n/.test(text) ? 'chromium-webkit' : 'chromium';
    const order = [
      'uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9',
      `key: browser-packages-ubuntu-24.04-${set}.\n`,
      'bash ci/browser-packages.sh restore "${RUNNER_TEMP}/browser-packages"',
      'bash ci/install-browser.sh',
      `bash ci/browser-packages.sh collect "\${RUNNER_TEMP}/browser-packages" browser-packages-ubuntu-24.04-${set}.\n`,
      'uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9'
    ].map(marker => text.indexOf(marker));
    assert(order.every((at, i) => at >= 0 && (i === 0 || at > order[i - 1])),
      `${label} ${name}: the browser install must sit between the package cache's restore and its keeping`);
    const collect = text.slice(text.lastIndexOf('- name:', order[4]), order[4]);
    assert(/if: always\(\)/.test(collect), `${label} ${name}: packages must be collected even when the install fails`);
  }
}
assert(
  automated.includes('playwright_browsers="${RUNNER_TEMP}/ms-playwright"') &&
    automated.includes('>> "${GITHUB_ENV}"'),
  'the automated job must persist an absolute runner-temp Playwright cache for subsequent isolated steps'
);
assert((automated.match(/npm run package:release/g) || []).length >= 2, 'candidate must be built twice');
assert(automated.includes('cmp '), 'double package bytes must be compared');
assert(
  automated.includes('node scripts/qualify-candidate-archive.js'),
  'the extracted candidate must own the qualification matrix execution'
);
for (const argument of [
  '--browser-report', '--evidence', '--source-commit', '--origin-id'
]) assert(automated.includes(argument), `candidate qualifier must bind ${argument}`);
assert(automated.includes('automated.json'), 'the exact candidate must emit an automated evidence envelope');
assert(
  !/NV_STAGING_SUBJECT_SHA256="\$\{subject_sha256\}" npm run test:public-alpha:matrix/.test(automated),
  'the checkout must not run the packaged-candidate matrix'
);

/*
 * A program that needs a service must have that service wherever it is run.
 *
 * The migration test applies the migrations to a real PostgreSQL. It was wired
 * into ci.yml, which provides one, and taught to the package contract as an
 * externally gated program -- and then the runtime matrix, which is a third
 * and independent discovery of every test program, ran it here without a
 * database and reported it as a failure. The qualification could not start,
 * and neither of the first two mechanisms had anything to say about it.
 *
 * So the rule is stated where it broke: a job that runs the matrix owes it the
 * database the matrix will look for.
 */
/*
 * Bound to the job, not to a step.
 *
 * Binding it to the matrix step alone was the first attempt, and it moved the
 * failure rather than fixing it: the matrix passed, and the packaging step --
 * which runs the same program again inside the extracted candidate, through a
 * qualifier that builds the candidate environment from its own -- failed with
 * exactly the same message one step later. Two steps need it, so the job owns
 * it.
 */
assert(
  /^  automated:\n(?:.*\n)*?    env:\n      NV_TEST_DATABASE_URL:/m.test(workflow),
  'the job running the runtime matrix must bind a database for every step that needs one'
);
assert(
  /services:\n\s+postgres:/.test(automated),
  'the job running the runtime matrix must provide the PostgreSQL service it binds'
);

// Retain evidence from failures at every browser execution boundary. The
// extracted candidate writes beneath its own root, not the checkout root.
for (const [name, source, artifactName, evidencePath] of [
  ['CI', ciWorkflow, 'ci-browser-failure-${{ github.event_name }}-${{ matrix.shard }}-${{ github.run_attempt }}', 'test-results/'],
  ['checkout shard', browserMatrix, 'alpha17-browser-failure-${{ matrix.shard }}-${{ github.run_attempt }}', 'test-results/'],
  ['extracted candidate', automated, 'alpha17-candidate-browser-failure-${{ github.run_attempt }}', '${{ runner.temp }}/candidate-extracted/*/test-results/']
]) {
  const failureUpload = source.match(/- name: Retain browser failure evidence\n([\s\S]*?)(?=\n      - |$)/);
  assert(failureUpload, `${name} must retain browser failure evidence`);
  assert(/if: failure\(\)/.test(failureUpload[1]), `${name} diagnostics must survive a failed test step`);
  assert(failureUpload[1].includes(`name: ${artifactName}`), `${name} artifact must have a run/shard-specific name`);
  assert(failureUpload[1].includes(evidencePath), `${name} must upload the directory where that browser ran`);
  assert(/retention-days: 3/.test(failureUpload[1]), `${name} diagnostics must expire after three days`);
  assert(/if-no-files-found: ignore/.test(failureUpload[1]), `${name} must tolerate failures before the browser starts`);
  assert(!failureUpload[1].includes('always()'), `${name} diagnostics must not become success evidence`);
}

/*
 * A dispatch's candidate is run beside live credentials, and a cache is unpacked wherever its paths say: what an
 * earlier run of the same branch left could be another candidate than the commit that was approved. So no job of a
 * dispatch takes anything out of one. The one exception is the ledger of spent approvals, which authorize-live unpacks
 * before it checks out the source it runs, so that this at least is not written over.
 */
for (const [name, source] of [['automated', automated], ['browser-matrix', browserMatrix]]) {
  assert(source.includes("          cache: ${{ github.event_name == 'pull_request' && 'npm' || '' }}\n"), `${name}: a dispatch installs its packages from the registry alone`);
  const restores = source.split(/\n(?= {6}- )/).filter(text => /uses: actions\/cache\/restore@/.test(text));
  assert(restores.length > 0, `${name} restores the browsers' packages for a pull request`);
  for (const step of restores) {
    assert(/^ {8}if: github\.event_name == 'pull_request'$/m.test(step), `${name}: a dispatch takes something out of a cache: ${step.trim().split('\n')[0]}`);
  }
}
for (const name of ['github-live', 'hosted-live', 'hosted-drills']) assert(!/actions\/cache|\bcache:/.test(job(name)), `${name} takes nothing out of a cache`);

const authorization = job('authorize-live');
assert.strictEqual((authorization.match(/uses: actions\/cache\/restore@|^ +cache:/gm) || []).length, 1, 'authorize-live takes the ledger of spent approvals out of a cache, and nothing else');
const ledgerAt = authorization.indexOf('- name: Restore spent-approval ledger');
assert(ledgerAt >= 0 && ledgerAt < authorization.indexOf('- uses: actions/checkout@'), 'the ledger is unpacked before the source is checked out');
/* The job that ran the candidate says which commit that was. Before anything is authorized the run's own commit, and its parent, are held against it. */
const mintAt = authorization.indexOf('node scripts/alpha17-authorize.js sign');
for (const [revision, said] of [['HEAD', 'NV_ALPHA17_EXPECTED_SOURCE_COMMIT'], ['HEAD^', 'NV_ALPHA17_EXPECTED_SOURCE_PARENT']]) {
  const comparedAt = authorization.indexOf(`test "$(git rev-parse ${revision})" = "\${${said}}"\n`);
  assert(comparedAt >= 0 && comparedAt < mintAt, `${said} is compared with the run's own before the envelope is made`);
}
assert(authorization.includes("github.event_name == 'workflow_dispatch'"));
assert(authorization.includes('ci/verify-alpha17-authorization.js'));
assert(!authorization.includes('${{ secrets.'), 'authorization job must verify before secrets are read');

/*
 * The envelope is minted by the run and verified by the same verifier that
 * always checked it. Two properties matter and neither is visible from the
 * mint alone.
 *
 * The mint must be fed the run's own facts, not a dispatch input: an operator
 * who could hand in the candidate digest or the source commit could authorize
 * a run against bytes the automated job never built.
 *
 * And the verification must still happen. A mint whose output was trusted
 * without being run back through the verifier would skip every binding --
 * workflow, repository, ref, event, parents, digest, jobs and target hashes --
 * and the gate would authorize whatever it was handed.
 */
assert(
  /scripts\/alpha17-authorize\.js sign[\s\S]{0,200}--ephemeral-key/.test(authorization),
  'the run must mint its own activation envelope with a key it generates'
);
/*
 * Named by where it comes from, not by the word. The minted file carries an
 * `authorization_token` key that the step reads back, so matching the bare
 * word would fail on correct code; what must not appear is the envelope
 * arriving from outside the run.
 */
assert(
  !/inputs\.authorization_token|AUTHORIZATION_ENVELOPE/.test(authorization),
  'the activation envelope must not arrive as a dispatch input'
);
for (const binding of [
  'NV_ALPHA17_EXPECTED_SUBJECT_SHA256: ${{ needs.automated.outputs.subject_sha256 }}',
  'NV_ALPHA17_EXPECTED_SOURCE_COMMIT: ${{ needs.automated.outputs.source_commit }}',
  'NV_ALPHA17_EXPECTED_SOURCE_PARENT: ${{ needs.automated.outputs.source_parent }}'
]) {
  assert(
    authorization.includes(binding),
    `the minted envelope must bind the qualified candidate through ${binding.split(':')[0]}`
  );
}
assert(
  !/NV_ALPHA17_EXPECTED_(?:SUBJECT_SHA256|SOURCE_COMMIT|SOURCE_PARENT): \$\{\{ inputs\./.test(authorization),
  'the minted envelope must never bind a candidate the dispatcher supplied'
);
const mintIndex = authorization.indexOf('--ephemeral-key');
const verifyIndex = authorization.indexOf('ci/verify-alpha17-authorization.js');
assert(
  mintIndex >= 0 && mintIndex < verifyIndex,
  'a minted envelope must still be put through the verifier'
);
for (const variable of [
  'ALPHA17_GITHUB_REPOSITORY',
  'ALPHA17_HOSTED_BASE_URL', 'ALPHA17_RENDER_SERVICE_ID',
  'ALPHA17_NEON_PROJECT_ID', 'ALPHA17_COHORT_NEON_BRANCH_ID',
  'ALPHA17_RESTORE_NEON_PROJECT_ID', 'ALPHA17_RESTORE_NEON_BRANCH_ID',
  'ALPHA17_RESTORE_TARGET_FINGERPRINT', 'ALPHA17_RESTORE_APP_BASE_URL',
  'ALPHA17_RESTORE_APP_DEPLOY_ID'
]) assert(authorization.includes(variable), `authorization job must bind ${variable}`);


/*
 * The spend ledger must be restored before the envelope is verified and saved
 * after, and the verifier must be told where it lives. Order is the property
 * that matters: a save that preceded the verification would persist nothing,
 * and a verification that preceded the restore would read an empty ledger and
 * accept every replay.
 */
const claimRestore = authorization.indexOf('uses: actions/cache/restore@');
const claimVerify = authorization.indexOf('ci/verify-alpha17-authorization.js');
const claimSave = authorization.indexOf('uses: actions/cache/save@');
assert(
  claimRestore >= 0 && claimRestore < claimVerify && claimVerify < claimSave,
  'the spent-approval ledger must be restored before verification and saved after it'
);
/*
 * Checked by value, not by presence.
 *
 * A presence check passes on the shell reference inside the run block, so it
 * stays green with the binding deleted -- the verifier would then refuse every
 * dispatch, but the contract would have reported a pass it never made. What
 * actually has to hold is that one directory is bound to the verifier and that
 * the same directory is the one cached. If those diverge the cache preserves
 * an empty ledger and every replay is admitted, which no presence check sees.
 */
const claimDirectoryBindings = [...authorization.matchAll(/NV_ALPHA17_AUTHORIZATION_CLAIM_DIR: ([^\n]+)/g)]
  .map(match => match[1].trim());
assert.strictEqual(
  claimDirectoryBindings.length, 1,
  'the spent-approval ledger directory must be bound to the verifier exactly once'
);
const cachedLedgerPaths = [...authorization.matchAll(/^[ \t]+path: ([^\n]*authorization-claims[^\n]*)$/gm)]
  .map(match => match[1].trim());
assert.strictEqual(cachedLedgerPaths.length, 2, 'restore and save must both carry the ledger');
for (const cached of cachedLedgerPaths) {
  assert.strictEqual(
    cached, claimDirectoryBindings[0],
    'the cached ledger must be the exact directory the verifier records spends in'
  );
}
assert(
  authorization.includes('NV_ALPHA17_EXPECTED_REF: ${{ github.ref }}'),
  'the authorization job must bind the exact dispatch ref the envelope names'
);
/*
 * A run-unique save key with a shared restore prefix is what makes the ledger
 * roll forward. A key that did not vary per run could never be written twice,
 * so the ledger would freeze at its first entry and stop detecting replays.
 */
const claimKeys = [...authorization.matchAll(/key: (alpha17-authorization-claims[^\n]*)/g)]
  .map(match => match[1].trim());
assert.strictEqual(claimKeys.length, 2, 'restore and save must both name the ledger cache');
for (const key of claimKeys) {
  assert(key.includes('github.run_id'), `ledger cache key ${key} must be unique per run`);
}
assert(
  /restore-keys: \|\n\s+alpha17-authorization-claims-\n/.test(authorization),
  'the ledger must restore the most recent prior run through a shared key prefix'
);
/*
 * The spend is recorded before the verification step finishes -- the step goes
 * on to extract the envelope and target hashes -- so a failure in that tail
 * would discard a spend that had already happened, and the approval would be
 * replayable for the rest of its lifetime. The save therefore runs on failure
 * as well.
 */
const ledgerSaveStep = authorization.slice(authorization.indexOf('- name: Persist spent-approval ledger'));
assert(
  /^\s+if: always\(\)$/m.test(ledgerSaveStep.slice(0, ledgerSaveStep.indexOf('uses:'))),
  'the spent-approval ledger must be saved even when verification fails after recording a spend'
);

for (const name of ['github-live', 'hosted-live', 'hosted-drills']) {
  const block = job(name);
  assert(block.includes("github.event_name == 'workflow_dispatch'"), `${name} must be dispatch-only`);
  assert(block.includes('needs: [automated, authorize-live]'), `${name} must depend on automated and authorization gates`);
  assert(block.includes('needs.automated.outputs.subject_sha256'), `${name} must bind the qualified subject hash`);
  assert(block.includes('needs.automated.outputs.source_commit'), `${name} must bind the qualified source commit`);
  assert(!block.includes('${{ inputs.subject_sha256 }}'), `${name} must not interpolate an untrusted subject input`);
  assert(!block.includes('${{ inputs.source_commit }}'), `${name} must not interpolate an untrusted source input`);
  assert(block.includes(`actions/setup-node@${actionPins['actions/setup-node']}`), `${name} must pin Node before candidate execution`);
  assert(/node-version:\s*['"]?26\.15\.1['"]?/.test(block), `${name} must execute with Node 26.15.1`);
  const preflightIndex = block.indexOf('Verify signed live target');
  const firstSecretIndex = block.indexOf('${{ secrets.');
  assert(preflightIndex >= 0, `${name} must run a signed-target preflight`);
  assert(firstSecretIndex > preflightIndex, `${name} must not reference credentials before target preflight`);
  const hashIndex = block.indexOf('sha256sum -c');
  const extractIndex = block.indexOf('unzip ');
  assert(hashIndex >= 0 && extractIndex > hashIndex, `${name} must verify the archive before extraction`);
}

const hosted = job('hosted-live');
const hostedPreflightIndex = hosted.indexOf('Verify signed live target');
const hostedInstallIndex = hosted.indexOf('Install hosted runner dependencies without lifecycle scripts');
const hostedValidationIndex = hosted.indexOf('Run authenticated restore and hosted gate from trusted runner');
const hostedFirstSecretIndex = hosted.indexOf('${{ secrets.');
assert(
  hostedPreflightIndex >= 0 && hostedInstallIndex > hostedPreflightIndex && hostedInstallIndex < hostedFirstSecretIndex,
  'hosted dependencies must be installed without credentials after signed-target preflight'
);
assert(hosted.includes('path: trusted-runner'), 'hosted validation must execute from an exact trusted checkout');
/*
 * The automated job ran the candidate and its packages' install scripts, so what it says of the commit is compared with the
 * run's own and never chooses it. github-live has no checkout: it runs the archive that job froze, by the digest it gave.
 */
for (const name of ['authorize-live', 'hosted-live', 'hosted-drills']) {
  assert(/^ {10}ref: \$\{\{ github\.sha \}\}$/m.test(job(name)), `${name} checks out the commit the run is of, as GitHub names it`);
}
assert(
  hosted.includes('NV_ALPHA17_EXPECTED_SOURCE_COMMIT: ${{ needs.automated.outputs.source_commit }}'),
  'the trusted-checkout source identity must enter the shell through the step environment'
);
assert(
  hosted.includes("printf '%s\\n' \"${NV_ALPHA17_EXPECTED_SOURCE_COMMIT}\" | grep -qxE '[0-9a-f]{40}'"),
  'the trusted-checkout source identity must be validated before comparison'
);
assert(hosted.includes('restore_attestation="${RUNNER_TEMP}/alpha17-restore-attestation.json"'),
  'the restore attestation must be written under RUNNER_TEMP');
assert(hosted.includes('NV_ALPHA17_RESTORE_ATTESTATION_PATH="${restore_attestation}"'),
  'the restore runner must write the attestation to the bound path');
assert(hosted.includes('NV_ALPHA17_RESTORE_ATTESTATION="${restore_attestation}"'),
  'the hosted gate must read the attestation from the bound path');
assert(hosted.includes('NV_ALPHA17_RESTORE_ATTESTATION_KEY_BASE64="$(openssl rand -base64 32)"'),
  'the attestation key must be generated per run');
/*
 * The restore runner clears its own backup directory on success and failure,
 * but a cancelled job never reaches that code, and every alpha-db command
 * blocks the event loop so no in-process handler could. This trap is the layer
 * that survives cancellation, so it must cover the decryptable backup material.
 */
assert(/trap '[^']*rm -rf -- "\$\{RUNNER_TEMP\}"\/nvx-alpha17-restore-\*[^']*' EXIT/.test(hosted),
  'the hosted step must clear restore backup material on cancellation');

assert(hosted.includes('unset NV_ALPHA17_RESTORE_ATTESTATION_KEY_BASE64'),
  'the attestation key must be unset before the candidate secret scan');
assert(
  hosted.includes('npm ci --ignore-scripts --no-audit --no-fund'),
  'hosted dependency installation must suppress lifecycle scripts and unrelated network checks'
);
assert(
  hostedValidationIndex > hostedInstallIndex,
  'the trusted workflow runner must execute restore before the hosted gate consumes the proof'
);
/*
 * The hosted gate holds the deployment to the candidate whole -- its source,
 * its page's bytes and, compiled, its server (deployment-identity.ts) -- so the
 * trusted checkout builds both before the gate runs, after its dependencies are
 * installed and while no credential is in scope.
 */
const hostedBuildIndex = hosted.indexOf("Build the candidate's page and server in the trusted checkout");
assert(
  hostedBuildIndex > hostedInstallIndex && hostedBuildIndex < hostedFirstSecretIndex && hostedBuildIndex < hostedValidationIndex,
  'the candidate is built in the trusted checkout before the hosted gate, with no credential in scope'
);
assert(hosted.includes('(cd "${trusted_root}" && npm run build:web && npm run build:server)'),
  'the hosted gate compares the page and server built from the exact trusted checkout');
for (const binding of [
  'ALPHA17_DATABASE_URL',
  'ALPHA17_RESTORE_DATABASE_URL',
  'ALPHA17_NEON_API_KEY',
  'ALPHA17_COHORT_NEON_BRANCH_ID',
  'ALPHA17_RESTORE_NEON_PROJECT_ID',
  'ALPHA17_RESTORE_NEON_BRANCH_ID',
  'ALPHA17_RESTORE_TARGET_FINGERPRINT',
  'ALPHA17_RESTORE_APP_BASE_URL',
  'ALPHA17_RESTORE_APP_DEPLOY_ID',
  'ALPHA17_OPERATOR_KEY_ID'
]) assert(hosted.includes(binding), `hosted restore execution must bind ${binding}`);
assert(hosted.includes('ci/run-alpha17-restore-validation.js'));
/*
 * The backup is written and restored inside one step, so its key is drawn
 * there and never stored: no environment secret holds it, it is masked, and it
 * is gone before the testers and the gate run.
 */
assert(!/ALPHA17_BACKUP_KEY_BASE64/.test(workflow), 'the backup key must not be a stored secret');
assert(
  hosted.includes('NV_BACKUP_KEY_BASE64="$(openssl rand -base64 32)"') &&
    hosted.includes('echo "::add-mask::${NV_BACKUP_KEY_BASE64}"'),
  'the hosted job must draw and mask its own backup key'
);
assert(
  hosted.indexOf('NV_BACKUP_KEY_BASE64="$(openssl rand') < hosted.indexOf('node ci/run-alpha17-restore-validation.js') &&
    hosted.indexOf('unset NV_BACKUP_KEY_BASE64', hosted.indexOf('node ci/run-alpha17-restore-validation.js')) >
      hosted.indexOf('node ci/run-alpha17-restore-validation.js') &&
    hosted.indexOf('unset NV_BACKUP_KEY_BASE64', hosted.indexOf('node ci/run-alpha17-restore-validation.js')) <
      hosted.indexOf('node ci/run-alpha17-hosted-testers.js provision'),
  'the backup key must exist only for the restore, and be gone before the testers and the gate run'
);
assert(/trap '[^']*unset [^']*NV_BACKUP_KEY_BASE64/.test(hosted), 'a cancelled job must drop the backup key too');
assert(hosted.includes('NV_ALPHA17_RESTORE_ATTESTATION_PATH'));
assert(hosted.includes('NV_ALPHA17_RESTORE_ATTESTATION'));
assert(hosted.includes('PGSSLROOTCERT: /etc/ssl/certs/ca-certificates.crt'),
  'hosted restore must pin an explicit trusted CA for Node pg and libpq children');
assert(
  !/path:[^\n]*restore-attestation/.test(hosted),
  'the standalone runner restore attestation must not be uploaded outside the sanitized hosted envelope'
);

/*
 * The drills act on the hosted target, so they are authorized as it and bound
 * to its signed hash; they run from the trusted checkout with nothing
 * installed by a lifecycle script; and they sign nothing and upload nothing.
 */
const drills = job('hosted-drills');
assert(drills.includes('inputs.run_drills'), 'the drills run only when asked for by name');
assert(drills.includes('NV_ALPHA17_TARGET_JOB: hosted') && drills.includes('needs.authorize-live.outputs.hosted_target_sha256'),
  'the drills are bound to the signed hosted target');
assert(authorization.includes('{ [ "${RUN_HOSTED}" = "true" ] || [ "${RUN_DRILLS}" = "true" ]; } && requested_jobs="${requested_jobs},hosted"')
    && ['github', 'hosted', 'drills'].every(name => authorization.includes(`RUN_${name.toUpperCase()}: \${{ inputs.run_${name} }}\n`)),
  'a drills dispatch authorizes the hosted target');
/*
 * What GitHub fills in reaches a shell as a variable, never as text of the script: a value is then only ever a value. The
 * one exception is the number of a browser slice, which the workflow's own list gives. Every script of every workflow is
 * read, whether it is a block or stands on the line of its key.
 */
const SLICE_SCRIPT = `npx playwright test --shard=\${{ matrix.shard }}/${shardCommand[1]}`;
for (const file of fs.readdirSync(path.dirname(workflowPath))) {
  const source = fs.readFileSync(path.join(path.dirname(workflowPath), file), 'utf8');
  const scripts = [...source.matchAll(/^( +)(?:- )?run: (?:[|>][+-]?\n((?:(?:\1 +.*)?\n)+)|(.*)$)/gm)].map(([, , block, line]) => block ?? line);
  assert(scripts.length > 0, `${file} has a script`);
  /* However a script may be written down, the word stands before it: as many are read as there are words outside of comments. */
  assert.strictEqual(scripts.length, (source.replace(/^\s*#.*$/gm, '').match(/\brun:(?=\s)/g) || []).length, `every script of ${file} is read`);
  for (const script of scripts.filter(text => text !== SLICE_SCRIPT)) {
    assert(!/\$\{\{/.test(script), `${file} writes an expression into a script: ${(/.*\$\{\{.*/.exec(script) || [])[0]}`);
  }
}
assert(/\(inputs\.run_github \|\| inputs\.run_hosted \|\| inputs\.run_drills\)/.test(authorization), 'the authorization job runs for a drills dispatch');
assert(drills.includes('path: trusted-runner') && drills.includes('ci/run-alpha17-hosted-drills.js'), 'the drills run from the trusted checkout');
assert(drills.includes('npm ci --ignore-scripts --no-audit --no-fund'), 'drill dependencies are installed without lifecycle scripts');
assert(drills.indexOf('Install drill dependencies') < drills.indexOf('${{ secrets.'), 'no credential is in scope while dependencies install');
const drillsBuildIndex = drills.indexOf("Build the candidate's page and server in the trusted checkout");
assert(drillsBuildIndex > drills.indexOf('Install drill dependencies') && drillsBuildIndex < drills.indexOf('${{ secrets.'),
  'the drills build the candidate after its dependencies and before any credential is in scope');
assert(drills.includes('(cd "${trusted_root}" && npm run build:web && npm run build:server)'),
  'the drills hold the target to the page and server built from the exact trusted checkout');
for (const binding of ['ALPHA17_RENDER_API_KEY', 'ALPHA17_NEON_API_KEY', 'ALPHA17_GITHUB_MUTATION_CREDENTIAL', 'ALPHA17_GITHUB_READ_ONLY_CREDENTIAL',
  'needs.automated.outputs.source_parent']) {
  assert(drills.includes(binding), `the drills must bind ${binding}`);
}
assert(!/upload-artifact|OPERATOR_PRIVATE|alpha17-operator-record/.test(drills), 'the drills sign nothing and upload nothing; the operator signs the report');
for (const name of ['authorize-live', 'github-live', 'hosted-live', 'hosted-drills']) {
  assert(/^    timeout-minutes: \d+$/m.test(job(name)), `${name} is bounded: a hung run would hold its credentials for six hours`);
}

/*
 * The load's testers are made by the job that uses them, after the restore,
 * and released on every exit; no session cookie or CSRF-bearing request is a
 * standing secret any more.
 */
assert(!/ALPHA17_SESSION_COOKIES|ALPHA17_MUTATION_REQUEST|ALPHA17_CLEANUP_REQUEST/.test(hosted),
  'hosted session cookies and requests are made in the job, not stored as secrets');
const provisionAt = hosted.indexOf('ci/run-alpha17-hosted-testers.js provision');
assert(provisionAt > hosted.indexOf('ci/run-alpha17-restore-validation.js') && provisionAt < hosted.indexOf('ci/run-hosted-alpha17-validation.js'),
  'testers are made after the restore and before the gate that uses them');
assert(/trap 'release_testers;/.test(hosted) && hosted.includes('ci/run-alpha17-hosted-testers.js release'),
  'the testers are released on every exit');

for (const artifact of [
  'alpha17-automated-evidence',
  'alpha17-github-evidence',
  'alpha17-hosted-evidence'
]) assert(workflow.includes(`name: ${artifact}`), `missing sanitized artifact ${artifact}`);
assert(workflow.includes('scripts/check-secrets.js'));

const ciDocsCheck = ciWorkflow.indexOf('npm run docs:check');
const ciPackage = ciWorkflow.indexOf('npm run package:release');
assert(
  ciDocsCheck >= 0 && ciDocsCheck < ciPackage,
  'standard CI must check generated documentation before package creation'
);

/*
 * Both workflows type-check, and both do it before anything expensive. The
 * qualification workflow matters as much as standard CI here: it is the one
 * whose browser matrix takes the longest, so it is the one where finding a
 * type error late costs the most.
 */
/* Named `source`, not `workflow`: a loop variable of that name would shadow
   the file read above and leave it in the temporal dead zone while this very
   array is being evaluated. */
for (const [label, source, expensive] of [
  ['standard CI', ciWorkflow, ['npm run test:e2e', 'ci/install-browser.sh']],
  ['the qualification workflow', workflow, ['npx playwright test']]
]) {
  const typecheckAt = source.indexOf('npm run typecheck');
  assert(typecheckAt >= 0, `${label} must type-check`);
  for (const gate of expensive) {
    const gateAt = source.indexOf(gate);
    assert(
      gateAt === -1 || typecheckAt < gateAt,
      `${label} must type-check before ${gate}`
    );
  }
}

console.log('public alpha workflow contract tests passed');
