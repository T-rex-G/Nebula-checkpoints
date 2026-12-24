'use strict';

const assert = require('assert');
const { spawn } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { encryptBackupFile } = require('../apps/api/src/platform/persistence/backup-format.ts');
const { loadMigrations } = require('../apps/api/src/platform/persistence/migrations.ts');
const {
  DATABASE_VERIFICATION_OPTIONS,
  parseArgs,
  assertSafeOutputDirectory,
  assertRestoreTargetDifferent,
  assertIsolatedRestoreTarget,
  databaseEnvironment,
  databaseConnectionString,
  redactErrorMessage,
  restoreTargetFingerprint,
  withBackupSchema,
  backupSourceSha256,
  directDatabaseUrl,
  migrateCommand,
  restoreCommand
} = require('../scripts/alpha-db');

assert(DATABASE_VERIFICATION_OPTIONS.connectionTimeoutMillis > 0,
  'migration and restore database connections must have a finite connection timeout');
assert(DATABASE_VERIFICATION_OPTIONS.statement_timeout > 0,
  'migration and restore verification statements must have a finite server-side timeout');
assert(
  DATABASE_VERIFICATION_OPTIONS.query_timeout
    > DATABASE_VERIFICATION_OPTIONS.statement_timeout,
  'the client query timeout must leave time for the server statement timeout to cancel first'
);
assert.deepStrictEqual(parseArgs(['backup', '--output-dir', '/tmp/nvx-backups']), {
  command: 'backup',
  outputDir: '/tmp/nvx-backups'
});
assert.deepStrictEqual(parseArgs([
  'migrate', '--backup-manifest', '/tmp/nvx-backups/backup.nvxbackup.json'
]), {
  command: 'migrate',
  backupManifest: '/tmp/nvx-backups/backup.nvxbackup.json'
});
assert.deepStrictEqual(parseArgs([
  'restore',
  '--backup', '/tmp/nvx-backups/backup.nvxenc',
  '--manifest', '/tmp/nvx-backups/backup.nvxbackup.json'
]), {
  command: 'restore',
  backup: '/tmp/nvx-backups/backup.nvxenc',
  manifest: '/tmp/nvx-backups/backup.nvxbackup.json'
});
assert.deepStrictEqual(parseArgs(['restore-target']), { command: 'restore-target' });
assert.throws(() => parseArgs(['backup']), /--output-dir/);
assert.throws(() => parseArgs(['backup', '--database-url', 'postgresql:\/\/a\/db']), /unknown option/i);
assert.throws(() => parseArgs(['verify', '--backup', 'relative', '--manifest', '/tmp/m.json']), /absolute/i);
assert.throws(() => assertSafeOutputDirectory('/'), /broad|unsafe/i);
assert.throws(() => assertSafeOutputDirectory('/tmp'), /broad|unsafe/i);
assert.doesNotThrow(() => assertSafeOutputDirectory('/tmp/nvx-backups'));
assert.throws(
  () => assertRestoreTargetDifferent('postgresql://a/db', 'postgresql://a/db'),
  /must differ/
);

const sourceDatabaseUrl = 'postgresql://source:one@ep-source-pooler.us-east-2.aws.neon.tech/cohort?sslmode=verify-full';
const restoreDatabaseUrl = 'postgresql://restore:two@ep-restore.us-east-2.aws.neon.tech/cohort_restore?sslmode=verify-full';
const restoreContext = {
  cohortNeonProjectId: 'quiet-rain-12345678',
  cohortNeonBranchId: 'br-main-111111',
  restoreNeonProjectId: 'quiet-rain-12345678',
  restoreNeonBranchId: 'br-restore-222222',
  restoreTargetKind: 'isolated-neon-branch'
};
const restoreFingerprint = restoreTargetFingerprint(
  sourceDatabaseUrl,
  restoreDatabaseUrl,
  restoreContext
);
assert.match(restoreFingerprint, /^[0-9a-f]{64}$/);
assert.throws(
  () => restoreTargetFingerprint(sourceDatabaseUrl, restoreDatabaseUrl, {
    ...restoreContext,
    restoreNeonBranchId: restoreContext.cohortNeonBranchId
  }),
  /isolated Neon branch must differ/i,
  'the preview fingerprint must reject the cohort branch'
);
assert.throws(
  () => restoreTargetFingerprint(sourceDatabaseUrl, restoreDatabaseUrl, {
    ...restoreContext,
    cohortNeonBranchId: restoreContext.restoreNeonBranchId
  }),
  /isolated Neon branch must differ/i,
  'the preview fingerprint must reject a cohort declaration that aliases the restore branch'
);
assert.notStrictEqual(
  restoreTargetFingerprint(
    sourceDatabaseUrl.replace('source:one@', 'source-reviewer:one@'),
    restoreDatabaseUrl,
    restoreContext
  ),
  restoreFingerprint,
  'the reviewed fingerprint must bind the source database role'
);
assert.notStrictEqual(
  restoreTargetFingerprint(
    sourceDatabaseUrl,
    restoreDatabaseUrl.replace('restore:two@', 'restore-reviewer:two@'),
    restoreContext
  ),
  restoreFingerprint,
  'the reviewed fingerprint must bind the restore database role'
);
assert.throws(
  () => assertRestoreTargetDifferent(
    'postgresql://source:one@db.example/db?sslmode=verify-full',
    'postgresql://restore:two@db.example/db?sslmode=verify-full'
  ),
  /must differ/
);

const childEnv = databaseEnvironment(
  'postgresql://operator:secret@db.example:5433/cohort?sslmode=verify-full',
  {
    PATH: '/usr/bin',
    PGSSLROOTCERT: '/etc/ssl/certs/ca-certificates.crt',
    DATABASE_URL: 'must-disappear',
    NV_BACKUP_KEY_BASE64: 'must-disappear',
    NEON_API_KEY: 'must-disappear'
  }
);
assert.deepStrictEqual(childEnv, {
  PATH: '/usr/bin',
  PGSSLROOTCERT: '/etc/ssl/certs/ca-certificates.crt',
  PGHOST: 'db.example',
  PGPORT: '5433',
  PGUSER: 'operator',
  PGPASSWORD: 'secret',
  PGDATABASE: 'cohort',
  PGSSLMODE: 'verify-full'
});
assert.strictEqual(
  new URL(databaseConnectionString(
    'postgresql://operator:secret@db.example/cohort?sslmode=verify-full',
    { PGSSLROOTCERT: '/etc/ssl/certs/ca-certificates.crt' }
  )).searchParams.get('sslrootcert'),
  '/etc/ssl/certs/ca-certificates.crt',
  'Node pg must use the same explicit trusted CA as libpq children'
);
assert.strictEqual(
  databaseEnvironment(
    'postgresql://operator:secret@db.example/cohort?sslmode=verify-full&sslrootcert=%2Ftmp%2Fprivate-ca.pem',
    { PGSSLROOTCERT: '/etc/ssl/certs/ca-certificates.crt' }
  ).PGSSLROOTCERT,
  '/tmp/private-ca.pem',
  'an explicit connection-string CA must be preserved for libpq children'
);
assert.throws(
  () => databaseEnvironment(
    'postgresql://operator:secret@db.example/cohort?sslmode=verify-full&sslrootcert=system'
  ),
  /absolute trusted CA file/i
);
assert.throws(
  () => databaseEnvironment('postgresql://operator:secret@db.example/cohort?sslmode=disable'),
  /certificate|sslmode/i
);
for (const insecureUrl of [
  'postgresql://operator:secret@db.example/cohort',
  'postgresql://operator:secret@db.example/cohort?sslmode=require',
  'postgresql://operator:secret@db.example/cohort?sslmode=verify-ca'
]) {
  assert.throws(() => databaseEnvironment(insecureUrl), /sslmode=verify-full/i);
}
const redacted = redactErrorMessage(
  'failed for postgresql://operator:secret@db.example/cohort with must-disappear',
  ['must-disappear']
);
assert(!redacted.includes('secret'));
assert(!redacted.includes('must-disappear'));
/* What a refusal tells the operator to run is said whole: six statements, each naming a role as long as a name may be. */
const remedies = Array.from({ length: 6 }, (_, at) => `ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM ${String(at).repeat(63)}`).join('; ');
assert(redactErrorMessage(`As that role, run: ${remedies}. Then run this again`).endsWith('Then run this again'));
assert.strictEqual(redactErrorMessage('x'.repeat(5000)).length, 2000, 'and bounded all the same');

const neonApiKey = ['neon', 'operator', 'fixture', '0123456789abcdef'].join('-');
const controlPlaneUris = new Map([
  [restoreContext.cohortNeonBranchId, sourceDatabaseUrl],
  [restoreContext.restoreNeonBranchId, restoreDatabaseUrl]
]);

function ownershipDependencies(overrides = {}) {
  const requests = [];
  let sessionQueries = 0;
  return {
    requests,
    get sessionQueries() { return sessionQueries; },
    neonApiKey,
    fetchImpl: async (url, init) => {
      requests.push({ url: String(url), init });
      assert.strictEqual(url.origin, 'https://console.neon.tech');
      assert.strictEqual(init.redirect, 'error');
      assert.strictEqual(init.headers.authorization, `Bearer ${neonApiKey}`);
      const branchId = url.searchParams.get('branch_id');
      const expectedProject = branchId === restoreContext.cohortNeonBranchId
        ? restoreContext.cohortNeonProjectId
        : restoreContext.restoreNeonProjectId;
      assert.strictEqual(url.pathname, `/api/v2/projects/${expectedProject}/connection_uri`);
      assert.strictEqual(
        url.searchParams.get('database_name'),
        branchId === restoreContext.cohortNeonBranchId ? 'cohort' : 'cohort_restore'
      );
      assert.strictEqual(
        url.searchParams.get('role_name'),
        branchId === restoreContext.cohortNeonBranchId ? 'source' : 'restore'
      );
      assert.strictEqual(
        url.searchParams.get('pooled'),
        branchId === restoreContext.cohortNeonBranchId ? 'true' : 'false'
      );
      return new Response(JSON.stringify({ uri: controlPlaneUris.get(branchId) }), {
        status: 200,
        headers: { 'content-type': 'application/json' }
      });
    },
    connectDatabaseImpl: async (databaseUrl, options) => {
      assert.strictEqual(databaseUrl, restoreDatabaseUrl);
      assert.deepStrictEqual(options, DATABASE_VERIFICATION_OPTIONS);
      return {
        async query(statement) {
          sessionQueries += 1;
          assert.match(statement, /current_database\(\).*current_user/is);
          return { rows: [{ database: 'cohort_restore', role: 'restore' }] };
        },
        async end() {}
      };
    },
    ...overrides
  };
}

(async () => {
  for (const migration of ['015_alpha_privacy', '016_personal_workspaces']) {
    const calls = [];
    const dependencies = { connectDatabaseImpl: async () => ({
      async query(sql) { calls.push(sql); return { rows: [{ migration_id: migration }] }; },
      async end() { calls.push('end'); }
    }) };
    const observed = await withBackupSchema(sourceDatabaseUrl, {}, async version => {
      calls.push('dump'); return version;
    }, dependencies);
    assert.strictEqual(observed, migration, 'backup metadata must describe the database being dumped, not the code version');
    assert.strictEqual(calls[0], 'SELECT pg_advisory_lock_shared($1)', 'held shared: no migration runs under a backup, and the native plane goes on writing');
    assert(calls[1].includes('nv_schema_migrations'));
    assert.deepStrictEqual(calls.slice(-4), ['dump', 'SELECT 1', 'SELECT pg_advisory_unlock_shared($1)', 'end']);
    calls.length = 0;
    await assert.rejects(() => withBackupSchema(sourceDatabaseUrl, {}, async () => 'dumped', { connectDatabaseImpl: async () => ({
      async query(sql) { if (sql === 'SELECT 1') throw new Error('Client has encountered a connection error and is not queryable'); return { rows: [{ migration_id: migration }] }; },
      async end() {}
    }) }), /lost during the backup: take it again/, 'a dump the lock did not cover to its end is no backup');
    await assert.rejects(() => withBackupSchema(sourceDatabaseUrl, {}, async () => { throw new Error('dump interrupted'); }, dependencies), /dump interrupted/);
    assert.deepStrictEqual(calls.slice(-2), ['SELECT pg_advisory_unlock_shared($1)', 'end']);
  }
  /* A first install's database is empty, or holds the record of migrations with nothing in it; relations nobody recorded are refused. */
  const observing = (state, rows = []) => withBackupSchema(sourceDatabaseUrl, {}, async version => version, { connectDatabaseImpl: async () => ({
    async query(sql) {
      if (/AS versioned/.test(sql)) return { rows: [state] };
      if (/^SELECT migration_id/.test(sql)) { assert.notStrictEqual(state.versioned, false, 'a record that is not there is not read'); return { rows }; }
      if (/^SELECT held\.kind/.test(sql)) return { rows: state.held.map(name => ({ kind: 'relation', name })) };
      return { rows: [] };
    },
    async end() {}
  }) });
  assert.strictEqual(await observing({ versioned: false, held: [] }), '000_empty');
  assert.strictEqual(await observing({ versioned: true, held: [] }), '000_empty', 'a first migration that failed left the record alone');
  assert.strictEqual(await observing({ versioned: true, held: ['nv_sessions'] }, [{ migration_id: '055_site_schedule' }]), '055_site_schedule');
  for (const versioned of [false, true]) await assert.rejects(observing({ versioned, held: ['accounts', 'orders'] }), /versioned database, or an empty one: this one holds relation accounts, relation orders$/);
  const observedVerificationOptions = [];
  const fakeClient = {
    async query() {
      return { rows: [{ testers: '0', invites: '0', feedback: '0', cleanup_tasks: '0', deletion_requests: '0' }] };
    },
    async end() {}
  };
  const asked = [];
  const connectDatabaseImpl = async (databaseUrl, options) => {
    asked.push(databaseUrl);
    observedVerificationOptions.push(options);
    return fakeClient;
  };
  /* Migrate refuses an active plane unless the operator says otherwise, and then its result says so. */
  const overrides = [];
  for (const override of [{}, { NV_DATABASE_MIGRATION_ALLOW_ACTIVE_WRITERS: '1' }]) await migrateCommand({ backupManifest: '/tmp/nvx-backups/backup.nvxbackup.json' }, {
    DATABASE_URL: sourceDatabaseUrl,
    NV_BACKUP_KEY_BASE64: 'fixture-key',
    ...override
  }, {
    decodeBackupKeyImpl: () => Buffer.alloc(32),
    readBackupRecordImpl: async () => ({
      record: { backupFile: 'backup.nvxenc', sourceSha256: backupSourceSha256(sourceDatabaseUrl) },
      manifest: { metadata: { createdAt: new Date().toISOString() } }
    }),
    withVerifiedPlaintextImpl: async (_input, operation) => operation('/tmp/verified.dump'),
    connectDatabaseImpl,
    runMigrationsImpl: async (_client, options) => {
      overrides.push(options.allowActiveWriters);
      return { applied: [] };
    },
    verifyMigrationsImpl: async () => ({ ok: true, expectedLatest: '015_alpha_privacy' }),
    printResultImpl(result) { overrides.push(result); }
  });
  assert.deepStrictEqual(overrides, [
    false, { command: 'migrate', applied: [], migration: '015_alpha_privacy' },
    true, { command: 'migrate', applied: [], migration: '015_alpha_privacy', activeWriterCheck: 'overridden' }
  ]);
  /*
   * The backup opens the migration of the database it is of, and of no other: with a restored copy beside the source, a
   * fresh backup of the copy is at hand too, and says nothing of what the source holds. One that names no database opens none.
   */
  for (const [what, sourceSha256] of [['another database', backupSourceSha256(restoreDatabaseUrl)], ['none', undefined]]) {
    await assert.rejects(migrateCommand({ backupManifest: '/tmp/nvx-backups/backup.nvxbackup.json' }, { DATABASE_URL: sourceDatabaseUrl, NV_BACKUP_KEY_BASE64: 'fixture-key' }, {
      decodeBackupKeyImpl: () => Buffer.alloc(32),
      readBackupRecordImpl: async () => ({ record: { backupFile: 'backup.nvxenc', sourceSha256 }, manifest: { metadata: { createdAt: new Date().toISOString() } } }),
      withVerifiedPlaintextImpl: async () => assert.fail('a backup that opens nothing is not read'),
      connectDatabaseImpl: async () => assert.fail('no database is asked')
    }), /was not taken through the address/, `a backup of ${what}`);
  }
  /* The migration lock is a session's, and Neon's pooler keeps none: the same endpoint is asked by its own name, with everything else as it was given. */
  const direct = sourceDatabaseUrl.replace('ep-source-pooler.', 'ep-source.');
  assert.deepStrictEqual(asked, [direct, direct]);
  assert.strictEqual(directDatabaseUrl('postgresql://a%40b:p%2Fw@ep-x-pooler.eu-1.aws.neon.tech:5432/db?sslmode=verify-full&options=x'), 'postgresql://a%40b:p%2Fw@ep-x.eu-1.aws.neon.tech:5432/db?sslmode=verify-full&options=x');
  for (const own of [direct, 'postgresql://u@localhost/db', 'postgresql://u@db-pooler/db']) assert.strictEqual(directDatabaseUrl(own), own, own);
  /*
   * A restored database is held to its backup's version, not to this
   * release's: one taken before an upgrade comes back as it was. A record
   * short of that version, past it, changed or unknown is refused.
   */
  const ids = loadMigrations(path.join(__dirname, '..', 'db', 'migrations')).map(migration => migration.id);
  const from = id => ids.slice(ids.indexOf(id));
  const restoredAt = '042_finding_decisions';
  const restored = [];
  /* What the target is at before the restore: nothing recorded, unless a case says so. */
  let targetAt = null;
  let backupOf = restoredAt;
  /* Which database the backup says it is of. */
  let backupFrom = backupSourceSha256(sourceDatabaseUrl);
  let replaced = 0;
  const restoring = verification => restoreCommand({
    backup: '/tmp/nvx-backups/backup.nvxenc',
    manifest: '/tmp/nvx-backups/backup.nvxbackup.json'
  }, {
    DATABASE_URL: sourceDatabaseUrl,
    NV_RESTORE_DATABASE_URL: restoreDatabaseUrl,
    NV_BACKUP_KEY_BASE64: 'fixture-key',
    NEON_API_KEY: 'fixture-neon-key',
    NV_COHORT_NEON_PROJECT_ID: restoreContext.cohortNeonProjectId,
    NV_COHORT_NEON_BRANCH_ID: restoreContext.cohortNeonBranchId,
    NV_RESTORE_NEON_PROJECT_ID: restoreContext.restoreNeonProjectId,
    NV_RESTORE_NEON_BRANCH_ID: restoreContext.restoreNeonBranchId,
    NV_RESTORE_TARGET_KIND: restoreContext.restoreTargetKind,
    NV_RESTORE_TARGET_FINGERPRINT: restoreFingerprint
  }, {
    assertIsolatedRestoreTargetImpl: async () => true,
    decodeBackupKeyImpl: () => Buffer.alloc(32),
    readBackupRecordImpl: async () => ({ record: { sourceSha256: backupFrom }, manifest: { metadata: { schemaVersion: backupOf } } }),
    withVerifiedPlaintextImpl: async (_input, operation) => operation('/tmp/verified.dump'),
    spawnCheckedImpl: async (command, options) => {
      replaced += 1;
      assert.deepStrictEqual([command, options.includes('--single-transaction')], ['pg_restore', true], 'a restore that fails leaves the target as it was');
      return true;
    },
    connectDatabaseImpl: async (...given) => {
      const client = await connectDatabaseImpl(...given);
      return { ...client, async query(sql) {
        if (/AS versioned/.test(sql)) return { rows: [{ versioned: targetAt !== null }] };
        if (/^SELECT migration_id/.test(sql)) return { rows: [{ migration_id: targetAt }] };
        return client.query(sql);
      } };
    },
    verifyMigrationsImpl: async () => ({ ok: false, expectedLatest: ids.at(-1), missing: [], changed: [], unknown: [], ...verification }),
    printResultImpl(result) { restored.push(result); }
  });
  const behind = from('043_scan_progress');
  await restoring({ missing: behind });
  assert.deepStrictEqual(restored.map(({ command, migration }) => [command, migration]), [['restore', restoredAt]], 'it says the version restored');
  assert.strictEqual(observedVerificationOptions.length, 4, 'two migrations, then a restore that reads its target before and after');
  /* A target that has gone further than the backup is refused before anything is replaced; one behind it, or at it, is not. */
  targetAt = '055_site_schedule';
  await assert.rejects(restoring({ missing: behind }), /the target is at 055_site_schedule and the backup is of 042_finding_decisions\. Restore into an empty database/);
  assert.strictEqual(replaced, 1, 'nothing was replaced');
  for (targetAt of ['041_asset_connections', restoredAt]) await restoring({ missing: behind });
  targetAt = null;
  /* So is a backup of a version this release does not have, which it could only have judged once the target was gone; an empty database's among them. */
  replaced = 0;
  for (backupOf of ['999_of_a_later_release', '000_empty']) await assert.rejects(restoring({ missing: behind }), new RegExp(`this release has no migration ${backupOf}`));
  assert.strictEqual(replaced, 0, 'nothing was replaced');
  /* One of a new database that its first run had only begun: the release has that version in the other lineage (ADR-126). */
  backupOf = '055_baseline';
  await restoring({ missing: from('056_repository_watch') });
  assert.deepStrictEqual([replaced, restored.at(-1).migration], [1, backupOf]);
  await assert.rejects(restoring({ missing: from('057_advisory_feed') }), /its record is not the backup's \(055_baseline\)/);
  backupOf = restoredAt;
  restored.length = 1;
  for (const record of [{ missing: from(restoredAt) }, { missing: behind.slice(1) }, { missing: [] }, { missing: ['041_asset_connections', ...behind] },
    { missing: behind, changed: ['003_intelligence'] }, { missing: behind, unknown: ['043_other'] }]) {
    await assert.rejects(restoring(record), /its record is not the backup's \(042_finding_decisions\)/);
  }
  assert.strictEqual(restored.length, 1);
  /*
   * With the two addresses and their branches exchanged, everything Neon confirms is still true, and the target is the
   * database the backup was taken from: refused before anything is replaced, by its pooled name as by its own.
   */
  replaced = 0;
  for (const own of [restoreDatabaseUrl, restoreDatabaseUrl.replace('ep-restore.', 'ep-restore-pooler.')]) {
    backupFrom = backupSourceSha256(own);
    await assert.rejects(restoring({ missing: behind }), /the target is the database this backup was taken from/);
  }
  assert.strictEqual(replaced, 0, 'nothing was replaced');
  backupFrom = backupSourceSha256(sourceDatabaseUrl);
  await restoring({ missing: behind });
  assert.strictEqual(replaced, 1, 'another database is restored into');
  /* One made before backups said so names none, so a target that holds anything may be the one it is of. */
  for (backupFrom of [undefined, 'not a digest']) {
    targetAt = restoredAt;
    await assert.rejects(restoring({ missing: behind }), /does not say which database it is of, so the target may be that one\. Restore into an empty database/);
    targetAt = null;
    await restoring({ missing: behind });
  }
  assert.strictEqual(replaced, 3, 'and an empty one is not');
  assert(!backupSourceSha256(sourceDatabaseUrl).includes('ep-source'), 'the manifest names no address');
  for (const options of observedVerificationOptions) {
    assert.deepStrictEqual(options, DATABASE_VERIFICATION_OPTIONS,
      'migrate and restore must inject the finite database verification timeouts');
  }

  const dependencies = ownershipDependencies();
  const verified = await assertIsolatedRestoreTarget(
    sourceDatabaseUrl,
    restoreDatabaseUrl,
    { ...restoreContext, restoreTargetFingerprint: restoreFingerprint },
    dependencies
  );
  assert.strictEqual(verified.fingerprint, restoreFingerprint);
  assert.strictEqual(dependencies.requests.length, 2, 'both declared Neon branches must be control-plane bound');
  assert.strictEqual(dependencies.sessionQueries, 1, 'the destructive target must be verified through a live session');

  const missingApiKey = ownershipDependencies({ neonApiKey: '' });
  await assert.rejects(
    () => assertIsolatedRestoreTarget(
      sourceDatabaseUrl,
      restoreDatabaseUrl,
      { ...restoreContext, restoreTargetFingerprint: restoreFingerprint },
      missingApiKey
    ),
    /NEON_API_KEY is required/i
  );
  assert.strictEqual(missingApiKey.requests.length, 0, 'a missing Neon API key must fail before control-plane access');
  assert.strictEqual(missingApiKey.sessionQueries, 0, 'a missing Neon API key must fail before target-session access');

  for (const [label, fetchImpl, expected] of [
    [
      'non-200 status',
      async () => new Response(JSON.stringify({ error: 'synthetic outage' }), { status: 503 }),
      /control-plane ownership verification failed/i
    ],
    [
      'oversized response',
      async () => new Response('{}', {
        status: 200,
        headers: { 'content-type': 'application/json', 'content-length': String(64 * 1024 + 1) }
      }),
      /response exceeds the safe limit/i
    ],
    [
      'missing connection URI',
      async () => new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } }),
      /control-plane response is invalid/i
    ]
  ]) {
    const rejected = ownershipDependencies({ fetchImpl });
    await assert.rejects(
      () => assertIsolatedRestoreTarget(
        sourceDatabaseUrl,
        restoreDatabaseUrl,
        { ...restoreContext, restoreTargetFingerprint: restoreFingerprint },
        rejected
      ),
      expected,
      `${label} must reject restore ownership verification`
    );
    assert.strictEqual(rejected.sessionQueries, 0, `${label} must fail before target-session access`);
  }

  await assert.rejects(
    () => assertIsolatedRestoreTarget(sourceDatabaseUrl, restoreDatabaseUrl, {
      ...restoreContext,
      restoreNeonBranchId: restoreContext.cohortNeonBranchId,
      restoreTargetFingerprint: restoreFingerprint
    }, ownershipDependencies()),
    /isolated Neon branch must differ/i
  );
  for (const malformed of ['f'.repeat(64), 'abc', 'z'.repeat(64)]) {
    await assert.rejects(
      () => assertIsolatedRestoreTarget(sourceDatabaseUrl, restoreDatabaseUrl, {
        ...restoreContext,
        restoreTargetFingerprint: malformed
      }, ownershipDependencies()),
      /fingerprint does not match/i
    );
  }

  const insecureTarget = restoreDatabaseUrl.replace('sslmode=verify-full', 'sslmode=disable');
  const insecureDependencies = ownershipDependencies();
  assert.throws(
    () => restoreTargetFingerprint(sourceDatabaseUrl, insecureTarget, restoreContext),
    /sslmode=verify-full/i
  );
  await assert.rejects(
    () => assertIsolatedRestoreTarget(
      sourceDatabaseUrl,
      insecureTarget,
      { ...restoreContext, restoreTargetFingerprint: 'a'.repeat(64) },
      insecureDependencies
    ),
    /sslmode=verify-full/i
  );
  assert.strictEqual(insecureDependencies.requests.length, 0, 'invalid TLS must fail before control-plane access');

  const mismatchedControlPlane = ownershipDependencies({
    fetchImpl: async (url, init) => {
      const expected = controlPlaneUris.get(url.searchParams.get('branch_id'));
      const mismatched = expected.replace('ep-restore.us-east-2.aws.neon.tech', 'ep-wrong.us-east-2.aws.neon.tech');
      return new Response(JSON.stringify({ uri: mismatched }), {
        status: 200,
        headers: { 'content-type': 'application/json' }
      });
    }
  });
  await assert.rejects(
    () => assertIsolatedRestoreTarget(
      sourceDatabaseUrl,
      restoreDatabaseUrl,
      { ...restoreContext, restoreTargetFingerprint: restoreFingerprint },
      mismatchedControlPlane
    ),
    /control-plane connection identity/i
  );

  const mismatchedSession = ownershipDependencies({
    connectDatabaseImpl: async () => ({
      async query() { return { rows: [{ database: 'cohort_restore', role: 'wrong-role' }] }; },
      async end() {}
    })
  });
  await assert.rejects(
    () => assertIsolatedRestoreTarget(
      sourceDatabaseUrl,
      restoreDatabaseUrl,
      { ...restoreContext, restoreTargetFingerprint: restoreFingerprint },
      mismatchedSession
    ),
    /live restore session identity/i
  );

  /* Interrupted while the dump lies in the open, by the keyboard, a closed terminal or a supervisor, it takes the dump with it. */
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-alpha-db-interrupted-'));
  try {
    const [dump, backup, manifestPath, bin, temporary] = ['a.dump', 'a.dump.nvxenc', 'a.nvxbackup.json', 'bin', 'tmp'].map(name => path.join(scratch, name));
    const key = crypto.randomBytes(32);
    fs.writeFileSync(dump, 'every row of the database');
    fs.writeFileSync(manifestPath, JSON.stringify({
      ...(await encryptBackupFile({ inputPath: dump, outputPath: backup, key, metadata: { format: 'postgres-custom', schemaVersion: restoredAt, createdAt: new Date().toISOString() } })), backupFile: path.basename(backup)
    }));
    for (const directory of [bin, temporary]) fs.mkdirSync(directory);
    fs.writeFileSync(path.join(bin, 'pg_restore'), '#!/bin/sh\nexec sleep 5\n', { mode: 0o755 });
    const left = () => fs.readdirSync(temporary).flatMap(name => fs.readdirSync(path.join(temporary, name)));
    for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP', 'SIGQUIT']) {
      const running = spawn(process.execPath, [path.join(__dirname, '..', 'scripts', 'alpha-db.js'), 'verify', '--backup', backup, '--manifest', manifestPath],
        { stdio: 'ignore', env: { PATH: `${bin}:/usr/bin:/bin`, TMPDIR: temporary, NV_BACKUP_KEY_BASE64: key.toString('base64') } });
      const ended = new Promise(resolve => running.once('exit', (code, by) => resolve(by ?? code)));
      for (let turn = 0; turn < 200 && !left().includes('verified.dump'); turn += 1) await new Promise(resolve => setTimeout(resolve, 25));
      assert.deepStrictEqual(left(), ['verified.dump'], 'the dump is decrypted, and being read');
      running.kill(signal);
      assert.strictEqual(await ended, 1, signal);
      assert.deepStrictEqual(fs.readdirSync(temporary), [], `${signal} leaves nothing of it behind`);
    }
  } finally {
    fs.rmSync(scratch, { recursive: true, force: true });
  }

  console.log('alpha database CLI tests passed');
})().catch(error => {
  console.error(error.stack || error);
  process.exitCode = 1;
});
