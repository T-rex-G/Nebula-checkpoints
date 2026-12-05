'use strict';

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const {
  runHostedValidation,
  validateOperationalRecord,
  validateRunnerRestoreAttestation
} = require('../ci/run-hosted-alpha17-validation');
const { signRunnerRestoreAttestation } = require('../ci/alpha17-restore-attestation');
const { candidateIdentity } = require('../apps/api/src/platform/release/deployment-identity.ts');
const { loadMigrations } = require('../apps/api/src/platform/persistence/migrations.ts');
const LATEST_MIGRATION = loadMigrations(path.join(__dirname, '..', 'db', 'migrations')).at(-1).id;

const SUBJECT = 'a'.repeat(64);
const SOURCE = 'b'.repeat(40);
const NOW = '2026-07-29T20:00:00.000Z';
const RESTORE_ATTESTATION_KEY_BASE64 = Buffer.alloc(32, 7).toString('base64');
const WORKFLOW_REPOSITORY = 'fixture-owner/fixture-repository';
const WORKFLOW_PATH = '.github/workflows/public-alpha-alpha17.yml';
const RESTORE_APP_BASE_URL = 'https://restore-alpha17.example.test';
const RESTORE_APP_DEPLOY_ID = 'deploy-restore-2048';

function stableJson(value) {
  if (Array.isArray(value)) return `[${value.map(stableJson).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${stableJson(value[key])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

function hostedTargetHash(target) {
  return crypto.createHash('sha256').update(JSON.stringify({
    baseUrl: target.baseUrl,
    cohortNeonBranchId: target.cohortNeonBranchId,
    jobName: 'hosted',
    neonProjectId: target.neonProjectId,
    renderServiceId: target.renderServiceId,
    restoreAppBaseUrl: target.restoreAppBaseUrl,
    restoreAppDeployId: target.restoreAppDeployId,
    restoreNeonBranchId: target.restoreNeonBranchId,
    restoreNeonProjectId: target.restoreNeonProjectId,
    restoreTargetFingerprint: target.restoreTargetFingerprint,
    restoreTargetKind: target.restoreTargetKind
  })).digest('hex');
}

function signedOperationalRecord(privateKey) {
  const record = {
    schemaVersion: '1.0.0',
    subjectSha256: SUBJECT,
    sourceCommit: SOURCE,
    completedAt: NOW,
    cleanupVerified: true,
    checks: {
      'neon-scale-to-zero-wake': { status: 'pass', wakeRetries: 1 },
      'memory-restart-observation': { status: 'pass', restartObserved: true },
      'active-session-revocation': { status: 'pass', deniedAfterRevocation: true },
      'provider-disconnect': { status: 'pass', browserStatePurged: true },
      'ephemeral-filesystem-restart': { status: 'pass', stateRecoveredFromDatabase: true },
      'database-interruption-recovery': { status: 'pass', failClosedDuringInterruption: true },
      'provider-429-outage': { status: 'pass', retryBounded: true },
      'application-rollback': { status: 'pass', candidateRestored: true },
      'disposable-tester-purge': { status: 'pass', tokenBearingStateRemoved: true },
      'live-events-delivery': { status: 'pass', webhookRegistered: true, signedDeliveryVerified: true, eventStreamed: true, webhookRemovedAtProvider: true }
    }
  };
  const signature = crypto.sign(null, Buffer.from(stableJson(record), 'utf8'), privateKey).toString('base64');
  return { ...record, signature: { algorithm: 'ed25519', keyId: 'fixture-operator', value: signature } };
}

function runnerRestoreAttestation() {
  return signRunnerRestoreAttestation({
    schemaVersion: '1.0.0',
    artifactType: 'hosted-restore-runner',
    subjectSha256: SUBJECT,
    sourceCommit: SOURCE,
    originId: 'workflow-run-2048-restore',
    completedAt: NOW,
    cleanupVerified: true,
    check: {
      status: 'pass',
      latestMigration: LATEST_MIGRATION,
      backupManifestSha256: '1'.repeat(64),
      backupCiphertextSha256: '2'.repeat(64),
      restoreTargetFingerprint: '3'.repeat(64),
      restoreAppDeployIdSha256: crypto.createHash('sha256')
        .update(RESTORE_APP_DEPLOY_ID, 'utf8')
        .digest('hex'),
      restoreEvidenceSha256: '4'.repeat(64),
      sourceIdentitySha256: '5'.repeat(64),
      targetIdentitySha256: '6'.repeat(64),
      sourceTargetDistinct: true,
      controlPlaneVerified: true,
      liveTargetVerified: true,
      smokePassed: true,
      backupRemoved: true
    }
  }, {
    workflowRepository: WORKFLOW_REPOSITORY,
    workflowPath: WORKFLOW_PATH,
    workflowRunId: 'run-2048',
    attestationKeyBase64: RESTORE_ATTESTATION_KEY_BASE64
  });
}

/* The deployment answers with the candidate's identity until a case says otherwise; natively, at first. */
function startFixtureServer(candidate) {
  let mutationPresent = false;
  let requestCount = 0;
  let releaseTreeSha256 = candidate.releaseTreeSha256;
  let servedAssetsSha256 = candidate.servedAssetsSha256;
  let runtime = { serverRuntime: 'native-ts' };
  const server = http.createServer((request, response) => {
    requestCount += 1;
    const url = new URL(request.url, 'http://127.0.0.1');
    response.setHeader('Content-Type', 'application/json');
    response.setHeader('X-Correlation-Id', 'fixture-correlation');
    if (request.method === 'POST' && url.pathname === '/api/qualification-mutation') {
      mutationPresent = true;
      response.statusCode = 201;
      response.end('{"ok":true}');
      return;
    }
    if (request.method === 'DELETE' && url.pathname === '/api/qualification-mutation') {
      mutationPresent = false;
      response.statusCode = 204;
      response.end();
      return;
    }
    const supported = new Set([
      '/healthz',
      '/readyz',
      '/api/version',
      '/api/config',
      '/api/capabilities',
      '/api/alpha/status'
    ]);
    if (supported.has(url.pathname)) {
      response.statusCode = 200;
      const body = JSON.stringify(url.pathname === '/api/version'
        ? { product: 'Nebulaverse-X', releaseTreeSha256, servedAssetsSha256, ...runtime }
        : { ok: true, memoryMb: 128, mutationPresent });
      response.setHeader('Content-Length', String(Buffer.byteLength(body)));
      response.end(body);
      return;
    }
    response.statusCode = 404;
    response.end('{"ok":false}');
  });
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve({
      server,
      baseUrl: `http://127.0.0.1:${server.address().port}`,
      mutationPresent: () => mutationPresent,
      requestCount: () => requestCount,
      setReleaseTreeSha256: value => { releaseTreeSha256 = value; },
      setServedAssetsSha256: value => { servedAssetsSha256 = value; },
      setRuntime: value => { runtime = value; }
    }));
  });
}

/*
 * A clean tree to validate against: no scratch files, because the runner
 * refuses to fingerprint a working tree that has any.
 *
 * In a checkout, `git archive` produces one -- which is what the runner's own
 * error message tells an operator to do. Inside an extracted candidate archive
 * there is no git at all, and none is needed: that tree is already the
 * packaged release, so it has no ignored files to find. The runner agrees, by
 * construction rather than by luck -- where git cannot answer,
 * ignoredPathsWithinRelease returns null and the cleanliness check claims
 * nothing either way.
 *
 * So git is preferred and its absence is not an error. Treating it as one is
 * what broke the candidate qualification: the test passed in the workspace and
 * failed inside the archive it was qualifying.
 */
/*
 * The gate also holds the deployment to the page the candidate builds, so the
 * checkout must have one. Inside an extracted candidate the qualification has
 * built it before any unit program runs. The clean checkout extracted here has
 * none, and a page's bytes are all the gate reads of it, so a small one is
 * written in its place.
 */
function cleanCheckout() {
  const root = path.resolve(__dirname, '..');
  const archive = spawnSync('git', ['-C', root, 'archive', 'HEAD'], {
    encoding: 'buffer',
    maxBuffer: 256 * 1024 * 1024
  });
  if (archive.error || archive.status !== 0) {
    assert.ok(fs.existsSync(path.join(root, 'dist', 'web', 'index.html')), 'the candidate qualification builds the page first');
    return { root, temporary: false };
  }
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-release-tree-'));
  const extract = spawnSync('tar', ['-x', '-C', directory], { input: archive.stdout });
  assert.strictEqual(extract.status, 0, 'the clean checkout did not extract');
  const page = path.join(directory, 'dist', 'web');
  fs.mkdirSync(path.join(page, 'build'), { recursive: true });
  fs.writeFileSync(path.join(page, 'index.html'), '<!doctype html><title>candidate</title>\n');
  fs.writeFileSync(path.join(page, 'sw.js'), 'self.addEventListener("fetch", () => {});\n');
  fs.writeFileSync(path.join(page, 'build', 'app-0a1b2c3d.js'), 'console.log("candidate");\n');
  return { root: directory, temporary: true };
}

(async () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicKeyBase64 = publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
  const operationalRecord = signedOperationalRecord(privateKey);
  const restoreAttestation = runnerRestoreAttestation();
  /*
   * Validated against a clean checkout, as a release is. The runner refuses a
   * working tree carrying git-ignored files, because their digest matches no
   * deployment and reads as a candidate mismatch -- and a developer's tree
   * carries exactly those, so pointing this at the repository would fail here
   * for a reason that has nothing to do with the harness.
   */
  const checkout = cleanCheckout();
  const releaseRoot = checkout.root;
  const candidate = candidateIdentity(releaseRoot);
  const expectedDeploymentSha256 = candidate.releaseTreeSha256;
  const fixture = await startFixtureServer(candidate);
  try {
    const env = {
      NV_PUBLIC_ALPHA_SUBJECT_SHA256: SUBJECT,
      NV_PUBLIC_ALPHA_SOURCE_COMMIT: SOURCE,
      NV_ALPHA17_WORKFLOW_RUN_ID: 'run-2048',
      NV_ALPHA17_WORKFLOW_REPOSITORY: WORKFLOW_REPOSITORY,
      NV_ALPHA17_WORKFLOW_PATH: WORKFLOW_PATH,
      NV_ALPHA17_RESTORE_ATTESTATION_KEY_BASE64: RESTORE_ATTESTATION_KEY_BASE64,
      NV_ALPHA17_RESTORE_APP_BASE_URL: RESTORE_APP_BASE_URL,
      NV_ALPHA17_RESTORE_APP_DEPLOY_ID: RESTORE_APP_DEPLOY_ID,
      NV_ALPHA17_OPERATOR_PUBLIC_KEY_BASE64: publicKeyBase64,
      NV_ALPHA17_OPERATOR_KEY_ID: 'fixture-operator',
      NV_RESTORE_TARGET_FINGERPRINT: restoreAttestation.check.restoreTargetFingerprint,
      NV_ALPHA_BASE_URL: fixture.baseUrl,
      NV_ALPHA17_RENDER_SERVICE_ID: 'fixture-owner/nvx-alpha17-render',
      NV_ALPHA17_NEON_PROJECT_ID: 'fixture-owner/nvx-alpha17-neon',
      NV_ALPHA17_COHORT_NEON_BRANCH_ID: 'br-cohort-111111',
      NV_ALPHA17_RESTORE_NEON_PROJECT_ID: 'fixture-owner/nvx-alpha17-neon',
      NV_ALPHA17_RESTORE_NEON_BRANCH_ID: 'br-restore-222222',
      NV_ALPHA17_RESTORE_TARGET_KIND: 'isolated-neon-branch',
      NV_ALPHA_SESSION_COOKIES: JSON.stringify([
        'session=fixture-1',
        'session=fixture-2',
        'session=fixture-3',
        'session=fixture-4',
        'session=fixture-5'
      ]),
      NV_ALPHA_TESTERS: '5',
      NV_ALPHA_READS_PER_TESTER: '10',
      NV_ALPHA_MUTATIONS: '1',
      NV_ALPHA_MUTATION_REQUEST: JSON.stringify({
        method: 'POST',
        path: '/api/qualification-mutation',
        expectedStatus: 201,
        body: { expectedHeadSha: '1'.repeat(40) }
      }),
      NV_ALPHA_CLEANUP_REQUEST: JSON.stringify({
        method: 'DELETE',
        path: '/api/qualification-mutation',
        expectedStatus: 204,
        body: { expectedHeadSha: '2'.repeat(40) }
      })
    };
    env.NV_ALPHA17_SIGNED_TARGET_SHA256 = hostedTargetHash({
      baseUrl: env.NV_ALPHA_BASE_URL,
      renderServiceId: env.NV_ALPHA17_RENDER_SERVICE_ID,
      neonProjectId: env.NV_ALPHA17_NEON_PROJECT_ID,
      cohortNeonBranchId: env.NV_ALPHA17_COHORT_NEON_BRANCH_ID,
      restoreNeonProjectId: env.NV_ALPHA17_RESTORE_NEON_PROJECT_ID,
      restoreNeonBranchId: env.NV_ALPHA17_RESTORE_NEON_BRANCH_ID,
      restoreTargetKind: env.NV_ALPHA17_RESTORE_TARGET_KIND,
      restoreTargetFingerprint: env.NV_RESTORE_TARGET_FINGERPRINT,
      restoreAppBaseUrl: env.NV_ALPHA17_RESTORE_APP_BASE_URL,
      restoreAppDeployId: env.NV_ALPHA17_RESTORE_APP_DEPLOY_ID
    });
    const result = await runHostedValidation({
      env,
      releaseRoot,
      operationalRecord,
      restoreAttestation,
      now: () => new Date(NOW)
    });
    assert.strictEqual(result.schemaVersion, '1.1.0');
    assert.strictEqual(result.artifactType, 'hosted-live');
    assert.strictEqual(result.originId, 'workflow-run-2048-hosted');
    assert.strictEqual(result.status, 'pass');
    assert.strictEqual(result.cleanupVerified, true);
    assert.strictEqual(result.checks['five-concurrent-read-testers'].workers, 5);
    assert.strictEqual(result.checks['single-bounded-mutation'].mutations, 1);
    assert.strictEqual(result.checks['ephemeral-filesystem-restart'].stateRecoveredFromDatabase, true);
    assert.strictEqual(result.checks['isolated-database-restore'].latestMigration, LATEST_MIGRATION);
    assert.strictEqual(result.checks['disposable-tester-purge'].tokenBearingStateRemoved, true);
    assert.strictEqual(result.authorizedTargetSha256, env.NV_ALPHA17_SIGNED_TARGET_SHA256);
    assert.strictEqual(result.deploymentSha256, expectedDeploymentSha256);
    assert.strictEqual(result.operatorAttestation.schemaVersion, '1.0.0');
    assert.strictEqual(result.operatorAttestation.keyId, 'fixture-operator');
    assert.strictEqual(result.operatorAttestation.completedAt, NOW);
    assert.strictEqual(
      result.operatorAttestation.recordSha256,
      crypto.createHash('sha256').update(stableJson(operationalRecord), 'utf8').digest('hex')
    );
    assert.deepStrictEqual(result.operatorAttestation.record, operationalRecord);
    assert.deepStrictEqual(result.restoreRunnerAttestation.record, restoreAttestation);
    assert.strictEqual(
      Object.hasOwn(result.operatorAttestation.record.checks, 'isolated-database-restore'),
      false,
      'operator-authored evidence must not claim workflow-executed restore proof'
    );
    const { artifactSha256, ...artifactCore } = result;
    assert.strictEqual(
      artifactSha256,
      crypto.createHash('sha256').update(stableJson(artifactCore), 'utf8').digest('hex'),
      'the hosted artifact hash must cover the exact sanitized core'
    );
    assert.deepStrictEqual(
      Object.keys(result.claims).sort(),
      Object.keys(result.checks).map(key => `hosted.${key}`).sort()
    );
    for (const claim of Object.values(result.claims)) {
      assert.deepStrictEqual(claim, {
        status: 'pass',
        cleanupVerified: true,
        completedAt: NOW
      });
    }
    assert.strictEqual(fixture.mutationPresent(), false);
    assert(!JSON.stringify(result).includes('DATABASE_URL'));
    assert(!JSON.stringify(result).includes('session=fixture'));

    const requestCountBeforeMissingRestore = fixture.requestCount();
    await assert.rejects(
      () => runHostedValidation({ env, releaseRoot, operationalRecord, now: () => new Date(NOW) }),
      error => error && error.code === 'ALPHA17_RESTORE_ATTESTATION_MISSING'
    );
    assert.strictEqual(
      fixture.requestCount(),
      requestCountBeforeMissingRestore,
      'missing runner restore proof must fail before hosted traffic'
    );

    const wrongOperatorKeyId = { ...env, NV_ALPHA17_OPERATOR_KEY_ID: 'different-operator' };
    const requestCountBeforeWrongOperator = fixture.requestCount();
    await assert.rejects(
      () => runHostedValidation({
        env: wrongOperatorKeyId,
        releaseRoot,
        operationalRecord,
        restoreAttestation,
        now: () => new Date(NOW)
      }),
      error => error && error.code === 'ALPHA17_OPERATIONAL_SIGNATURE_INVALID'
    );
    assert.strictEqual(
      fixture.requestCount(),
      requestCountBeforeWrongOperator,
      'an untrusted operator key ID must fail before hosted traffic'
    );

    const wrongTarget = { ...env, NV_ALPHA17_SIGNED_TARGET_SHA256: 'f'.repeat(64) };
    const requestCountBeforeMismatch = fixture.requestCount();
    await assert.rejects(
      () => runHostedValidation({
        env: wrongTarget, releaseRoot, operationalRecord, restoreAttestation, now: () => new Date(NOW)
      }),
      error => error && error.code === 'ALPHA17_AUTHORIZATION_TARGET_MISMATCH'
    );
    assert.strictEqual(fixture.requestCount(), requestCountBeforeMismatch, 'hosted target mismatch must fail before network access');

    fixture.setReleaseTreeSha256('e'.repeat(64));
    const requestCountBeforeDeploymentMismatch = fixture.requestCount();
    await assert.rejects(
      () => runHostedValidation({
        env, releaseRoot, operationalRecord, restoreAttestation, now: () => new Date(NOW)
      }),
      error => error && error.code === 'ALPHA17_HOSTED_DEPLOYMENT_MISMATCH'
    );
    assert.strictEqual(
      fixture.requestCount(),
      requestCountBeforeDeploymentMismatch + 1,
      'deployment mismatch must stop after the single identity request'
    );
    assert.strictEqual(fixture.mutationPresent(), false, 'deployment mismatch must not execute a mutation');
    fixture.setReleaseTreeSha256(candidate.releaseTreeSha256);

    /*
     * The candidate's source, serving a page its build does not make -- a build
     * step that ran otherwise, or not at all. The fingerprint alone passed it.
     */
    fixture.setServedAssetsSha256('e'.repeat(64));
    const requestCountBeforeAssetsMismatch = fixture.requestCount();
    await assert.rejects(
      () => runHostedValidation({ env, releaseRoot, operationalRecord, restoreAttestation, now: () => new Date(NOW) }),
      error => error && error.code === 'ALPHA17_HOSTED_DEPLOYMENT_MISMATCH' && /servedAssetsSha256/.test(error.message)
    );
    assert.strictEqual(fixture.requestCount(), requestCountBeforeAssetsMismatch + 1, 'a page mismatch stops after the identity request');
    assert.strictEqual(fixture.mutationPresent(), false, 'a page mismatch must not execute a mutation');
    fixture.setServedAssetsSha256(candidate.servedAssetsSha256);

    /* A compiled deployment is the candidate only with the server compiled in the candidate's checkout. */
    fixture.setRuntime({ serverRuntime: 'compiled', serverBuildSha256: 'd'.repeat(64) });
    await assert.rejects(
      () => runHostedValidation({ env, releaseRoot, operationalRecord, restoreAttestation, now: () => new Date(NOW) }),
      error => error && error.code === 'ALPHA17_HOSTED_DEPLOYMENT_MISMATCH' && /serverBuildSha256/.test(error.message)
    );
    fixture.setRuntime({ serverRuntime: 'native-ts' });

    /*
     * A checkout whose page was never built is no candidate to hold anything
     * to: refused before any hosted request. Shown on the extracted checkout
     * alone, whose page this test wrote; a candidate's own build is never moved.
     */
    if (checkout.temporary) {
      const page = path.join(releaseRoot, 'dist', 'web');
      const aside = path.join(releaseRoot, 'dist', 'web-aside');
      fs.renameSync(page, aside);
      const requestCountBeforeUnbuilt = fixture.requestCount();
      try {
        await assert.rejects(
          () => runHostedValidation({ env, releaseRoot, operationalRecord, restoreAttestation, now: () => new Date(NOW) }),
          error => error && error.code === 'ALPHA17_HOSTED_CANDIDATE_UNREADABLE' && /page is not built/.test(error.message)
        );
      } finally {
        fs.renameSync(aside, page);
      }
      assert.strictEqual(fixture.requestCount(), requestCountBeforeUnbuilt, 'an unbuilt candidate must fail before hosted traffic');
    }

    const wrongSubject = structuredClone(operationalRecord);
    wrongSubject.subjectSha256 = 'd'.repeat(64);
    assert.throws(
      () => validateOperationalRecord(wrongSubject, {
        expectedSubjectHash: SUBJECT,
        expectedSourceCommit: SOURCE,
        publicKeyBase64,
        now: new Date(NOW)
      }),
      error => error && error.code === 'ALPHA17_OPERATIONAL_SUBJECT_MISMATCH'
    );

    const secretField = structuredClone(operationalRecord);
    secretField.operatorToken = 'opaque-credential-material';
    assert.throws(
      () => validateOperationalRecord(secretField, {
        expectedSubjectHash: SUBJECT,
        expectedSourceCommit: SOURCE,
        publicKeyBase64,
        now: new Date(NOW)
      }),
      error => error && error.code === 'ALPHA17_OPERATIONAL_SECRET_MATERIAL'
    );

    const unboundRestore = structuredClone(restoreAttestation);
    unboundRestore.check.liveTargetVerified = false;
    assert.throws(
      () => validateRunnerRestoreAttestation(unboundRestore, {
        expectedSubjectHash: SUBJECT,
        expectedSourceCommit: SOURCE,
        expectedOriginId: restoreAttestation.originId,
        expectedRestoreTargetFingerprint: restoreAttestation.check.restoreTargetFingerprint,
        expectedRestoreAppDeployIdSha256: restoreAttestation.check.restoreAppDeployIdSha256,
        workflowRepository: WORKFLOW_REPOSITORY,
        workflowPath: WORKFLOW_PATH,
        workflowRunId: 'run-2048',
        attestationKeyBase64: RESTORE_ATTESTATION_KEY_BASE64,
        now: new Date(NOW)
      }),
      error => error && error.code === 'ALPHA17_RESTORE_ATTESTATION_INVALID'
    );

    const extendedCheck = structuredClone(operationalRecord);
    extendedCheck.checks['memory-restart-observation'].observedAt = NOW;
    assert.throws(
      () => validateOperationalRecord(extendedCheck, {
        expectedSubjectHash: SUBJECT,
        expectedSourceCommit: SOURCE,
        publicKeyBase64,
        now: new Date(NOW)
      }),
      error => error && error.code === 'ALPHA17_OPERATIONAL_CHECK_FAILED'
    );

    const ambiguousRestore = structuredClone(restoreAttestation);
    ambiguousRestore.check.targetIdentitySha256 = ambiguousRestore.check.sourceIdentitySha256;
    assert.throws(
      () => validateRunnerRestoreAttestation(ambiguousRestore, {
        expectedSubjectHash: SUBJECT,
        expectedSourceCommit: SOURCE,
        expectedOriginId: restoreAttestation.originId,
        expectedRestoreTargetFingerprint: restoreAttestation.check.restoreTargetFingerprint,
        expectedRestoreAppDeployIdSha256: restoreAttestation.check.restoreAppDeployIdSha256,
        workflowRepository: WORKFLOW_REPOSITORY,
        workflowPath: WORKFLOW_PATH,
        workflowRunId: 'run-2048',
        attestationKeyBase64: RESTORE_ATTESTATION_KEY_BASE64,
        now: new Date(NOW)
      }),
      error => error && error.code === 'ALPHA17_RESTORE_ATTESTATION_INVALID'
    );

    const tamperedProvenance = structuredClone(restoreAttestation);
    tamperedProvenance.provenance.workflowOwnerProjectSha256 = '8'.repeat(64);
    assert.throws(
      () => validateRunnerRestoreAttestation(tamperedProvenance, {
        expectedSubjectHash: SUBJECT,
        expectedSourceCommit: SOURCE,
        expectedOriginId: restoreAttestation.originId,
        expectedRestoreTargetFingerprint: restoreAttestation.check.restoreTargetFingerprint,
        expectedRestoreAppDeployIdSha256: restoreAttestation.check.restoreAppDeployIdSha256,
        workflowRepository: WORKFLOW_REPOSITORY,
        workflowPath: WORKFLOW_PATH,
        workflowRunId: 'run-2048',
        attestationKeyBase64: RESTORE_ATTESTATION_KEY_BASE64,
        now: new Date(NOW)
      }),
      error => error && error.code === 'ALPHA17_RESTORE_ATTESTATION_INVALID'
    );

    const tamperedSignature = structuredClone(restoreAttestation);
    tamperedSignature.check.backupManifestSha256 = '9'.repeat(64);
    assert.throws(
      () => validateRunnerRestoreAttestation(tamperedSignature, {
        expectedSubjectHash: SUBJECT,
        expectedSourceCommit: SOURCE,
        expectedOriginId: restoreAttestation.originId,
        expectedRestoreTargetFingerprint: restoreAttestation.check.restoreTargetFingerprint,
        expectedRestoreAppDeployIdSha256: restoreAttestation.check.restoreAppDeployIdSha256,
        workflowRepository: WORKFLOW_REPOSITORY,
        workflowPath: WORKFLOW_PATH,
        workflowRunId: 'run-2048',
        attestationKeyBase64: RESTORE_ATTESTATION_KEY_BASE64,
        now: new Date(NOW)
      }),
      error => error && error.code === 'ALPHA17_RESTORE_ATTESTATION_INVALID'
    );
  } finally {
    await new Promise(resolve => fixture.server.close(resolve));
    if (checkout.temporary) fs.rmSync(checkout.root, { recursive: true, force: true });
  }
  console.log('alpha17 hosted harness tests passed');
})().catch(error => {
  console.error(error.stack || error);
  process.exitCode = 1;
});
