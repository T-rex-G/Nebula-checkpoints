'use strict';

const assert = require('assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFile } = require('child_process');
const { promisify } = require('util');
const { Client } = require('pg');
const { runMigrations, loadMigrations } = require('../../apps/api/src/platform/persistence/migrations.ts');
const { restoreCommand } = require('../../scripts/alpha-db');
const { tlsBridge } = require('../helpers/pg-tls-bridge');

const execute = promisify(execFile);
const root = path.resolve(__dirname, '../..');

/* What the operator's tool says of a backup: these fields and no other, of the migration given, and the file is the one it digested. */
function saidOfBackup(value, directory, migration) {
  assert.deepEqual(Object.keys(value).sort(), ['backupPath', 'ciphertextSha256', 'command', 'manifestPath', 'plaintextSha256', 'schemaVersion', 'sizeBytes']);
  assert.deepEqual([value.command, value.schemaVersion], ['backup', migration]);
  assert(Number.isSafeInteger(value.sizeBytes) && value.sizeBytes > 0);
  for (const digest of [value.plaintextSha256, value.ciphertextSha256]) assert.match(digest, /^[0-9a-f]{64}$/);
  for (const file of [value.backupPath, value.manifestPath]) assert.equal(path.dirname(file), directory);
  assert.equal(crypto.createHash('sha256').update(fs.readFileSync(value.backupPath)).digest('hex'), value.ciphertextSha256);
  return value;
}

async function main() {
  if (!process.env.NV_TEST_DATABASE_URL) throw new Error('NV_TEST_DATABASE_URL is required for restore integration');
  const adminUrl = new URL(process.env.NV_TEST_DATABASE_URL);
  if (!['localhost', '127.0.0.1'].includes(adminUrl.hostname)) throw new Error('Restore integration requires a disposable loopback PostgreSQL server');
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-restore-integration-'));
  const sourceName = `nv_backup_${crypto.randomBytes(8).toString('hex')}`;
  const targetName = `nv_restore_${crypto.randomBytes(8).toString('hex')}`;
  const created = [];
  const admin = new Client({ connectionString: adminUrl.toString(), connectionTimeoutMillis: 5000, query_timeout: 10000 });
  let bridge;
  try {
    await admin.connect();
    for (const name of [sourceName, targetName]) { await admin.query(`CREATE DATABASE ${name}`); created.push(name); }
    const urlFor = name => { const url = new URL(adminUrl); url.pathname = `/${name}`; url.searchParams.set('sslmode', 'disable'); return url.toString(); };
    const source = new Client({ connectionString: urlFor(sourceName) });
    await source.connect();
    try {
      await runMigrations(source, { directory: path.join(root, 'db/migrations'), logger: { info() {} } });
      await source.query('CREATE TABLE restore_probe(id integer PRIMARY KEY, value text NOT NULL)');
      await source.query('INSERT INTO restore_probe VALUES ($1, $2)', [7, 'Restored through encryption Ω']);
    } finally { await source.end(); }
    bridge = await tlsBridge(adminUrl, directory);
    const secured = name => {
      const url = new URL(adminUrl);
      url.hostname = '127.0.0.1'; url.port = String(bridge.port); url.pathname = `/${name}`;
      url.search = '?sslmode=verify-full';
      return url.toString();
    };
    const env = { PATH: process.env.PATH, PGSSLROOTCERT: bridge.cert,
      DATABASE_URL: secured(sourceName), NV_RESTORE_DATABASE_URL: secured(targetName),
      NV_BACKUP_KEY_BASE64: crypto.randomBytes(32).toString('base64'), NEON_API_KEY: 'local-adapter-only',
      NV_COHORT_NEON_PROJECT_ID: 'local-project', NV_COHORT_NEON_BRANCH_ID: 'br-local-source',
      NV_RESTORE_NEON_PROJECT_ID: 'local-project', NV_RESTORE_NEON_BRANCH_ID: 'br-local-restore',
      NV_RESTORE_TARGET_KIND: 'isolated-neon-branch', NV_RESTORE_TARGET_FINGERPRINT: '0'.repeat(64) };
    const outputDir = path.join(directory, 'backup');
    const command = async args => {
      const result = await execute(process.execPath, [path.join(root, 'scripts/alpha-db.js'), ...args],
        { cwd: root, env, timeout: 30000, maxBuffer: 1024 * 1024 });
      return JSON.parse(result.stdout);
    };
    const latest = loadMigrations(path.join(root, 'db/migrations')).at(-1).id;
    const backup = saidOfBackup(await command(['backup', '--output-dir', outputDir]), outputDir, latest);
    const verified = await command(['verify', '--backup', backup.backupPath, '--manifest', backup.manifestPath]);
    assert.equal(verified.plaintextSha256, backup.plaintextSha256);
    let restored;
    const restore = () => restoreCommand({ backup: backup.backupPath, manifest: backup.manifestPath }, env, {
      // Only the Neon control-plane check is replaced. This adapter authorizes
      // precisely the two scratch databases this test just created.
      async assertIsolatedRestoreTargetImpl(sourceUrl, targetUrl) {
        assert.equal(sourceUrl, secured(sourceName)); assert.equal(targetUrl, secured(targetName));
        assert.notEqual(sourceName, targetName);
      },
      printResultImpl(result) { restored = result; }
    });
    const key = env.NV_BACKUP_KEY_BASE64;
    env.NV_BACKUP_KEY_BASE64 = crypto.randomBytes(32).toString('base64');
    await assert.rejects(restore(), /authentic|decrypt|Unsupported state/i);
    env.NV_BACKUP_KEY_BASE64 = key;
    await restore();
    assert.deepEqual(Object.keys(restored).sort(), ['command', 'counts', 'migration']);
    assert.deepEqual([restored.command, restored.migration], ['restore', latest]);
    assert(Object.keys(restored.counts).length > 0 && Object.values(restored.counts).every(count => /^\d+$/.test(String(count))), JSON.stringify(restored.counts));
    const target = new Client({ connectionString: urlFor(targetName) });
    await target.connect();
    try { assert.deepEqual((await target.query('SELECT * FROM restore_probe')).rows, [{ id: 7, value: 'Restored through encryption Ω' }]); }
    finally { await target.end(); }

    /*
     * A backup taken before an upgrade is of the release before it. Restored, it is that release's store, which is what
     * abandoning an upgrade needs: its record says so, whatever this release would add, and this release's runner takes
     * it forward from there with its rows kept.
     */
    const earlier = '042_finding_decisions';
    const migrations = loadMigrations(path.join(root, 'db/migrations'));
    const earlierDirectory = path.join(directory, 'earlier-migrations');
    fs.mkdirSync(earlierDirectory);
    for (const migration of migrations.filter(({ id }) => id <= earlier)) fs.writeFileSync(path.join(earlierDirectory, migration.file), migration.sql);
    const [earlierSource, earlierTarget] = [`nv_backup_${crypto.randomBytes(8).toString('hex')}`, `nv_restore_${crypto.randomBytes(8).toString('hex')}`];
    for (const name of [earlierSource, earlierTarget]) { await admin.query(`CREATE DATABASE ${name}`); created.push(name); }
    const onDatabase = async (name, work) => {
      const client = new Client({ connectionString: urlFor(name) });
      await client.connect();
      try { return await work(client); } finally { await client.end(); }
    };
    await onDatabase(earlierSource, async client => {
      await runMigrations(client, { directory: earlierDirectory, logger: { info() {} } });
      await client.query(`INSERT INTO nv_identity_principals(principal_id, status) VALUES ('00000000-0000-4000-8000-000000000042', 'active')`);
    });
    env.DATABASE_URL = secured(earlierSource);
    const earlierBackup = saidOfBackup(await command(['backup', '--output-dir', outputDir]), outputDir, earlier);
    let earlierRestored;
    const restoreEarlier = onto => restoreCommand({ backup: earlierBackup.backupPath, manifest: earlierBackup.manifestPath },
      { ...env, NV_RESTORE_DATABASE_URL: secured(onto) }, {
        async assertIsolatedRestoreTargetImpl(sourceUrl, targetUrl) { assert.deepEqual([sourceUrl, targetUrl], [secured(earlierSource), secured(onto)]); },
        printResultImpl(result) { earlierRestored = result; }
      });
    /* Over a database that has gone further it is refused, and that database is as it was: its record, and its row. */
    await assert.rejects(restoreEarlier(targetName), new RegExp(`the target is at ${latest} and the backup is of ${earlier}`));
    assert.deepEqual(await onDatabase(targetName, async client => [
      (await client.query('SELECT max(migration_id) AS at FROM nv_schema_migrations')).rows[0].at, (await client.query('SELECT id FROM restore_probe')).rows]), [latest, [{ id: 7 }]]);
    await restoreEarlier(earlierTarget);
    assert.equal(earlierRestored.migration, earlier, 'the version restored is the backup\'s, not this release\'s');
    const forward = await onDatabase(earlierTarget, async client => {
      const { applied } = await runMigrations(client, { directory: path.join(root, 'db/migrations'), logger: { info() {} } });
      const kept = await client.query('SELECT principal_id, status FROM nv_identity_principals');
      assert.deepEqual(kept.rows, [{ principal_id: '00000000-0000-4000-8000-000000000042', status: 'active' }]);
      return applied;
    });
    assert.deepEqual(forward, migrations.map(({ id }) => id).filter(id => id > earlier));

    console.log(JSON.stringify({ ok: true, migration: latest, backupCli: true, verifyCli: true,
      encryptedRoundTrip: true, realPgRestore: true, restoredRowVerified: true, earlierReleaseRestored: earlier, liveNeonQualification: false }));
  } finally {
    if (bridge) await bridge.close();
    for (const name of created.reverse()) await admin.query(`DROP DATABASE ${name} WITH (FORCE)`);
    await admin.end();
    fs.rmSync(directory, { recursive: true, force: true });
  }
}
main().catch(error => { console.error(error.message); process.exitCode = 1; });
