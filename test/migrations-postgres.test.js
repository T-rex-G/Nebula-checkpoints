'use strict';

/*
 * Every other gate reads the migrations as text. None of them ever hands the
 * SQL to a server, so PostgreSQL never gets a say in whether the schema this
 * release depends on can exist.
 *
 * 015_alpha_privacy shipped in a candidate marked green while being impossible
 * to apply: three of its trigger functions aliased a table as "authorization",
 * a reserved word. Lint passed, the release tests passed, the unit suite
 * passed, and the deployment stopped at 014 and reported migration-mismatch.
 *
 * This runs the migrations against a real server. It needs one -- there is no
 * mock, because a mock is precisely what failed to catch the defect.
 */

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const { Client } = require('pg');
const { freePort } = require('./helpers/free-port');
const { serverEntry } = require('./helpers/server-entry');
const { loadBaseline, loadMigrations, runMigrations, verifyMigrations } = require('../apps/api/src/platform/persistence/migrations.ts');
const { runtimeGrantStatements, readRuntimeStanding, runtimeDifferences } = require('../apps/api/src/platform/persistence/role-grants.ts');
const { verifyAlphaPrivacyPurge } = require('./alpha-privacy-purge-postgres');

const DIRECTORY = path.join(__dirname, '..', 'db', 'migrations');
const ADMIN_URL = String(process.env.NV_TEST_DATABASE_URL || '').trim();

/*
 * Refuse rather than skip. A gate that quietly passes when its server is
 * missing is the same as not having the gate, and this one exists because a
 * silent pass is what let the defect through.
 */
if (!ADMIN_URL) {
  throw new Error(
    'NV_TEST_DATABASE_URL is required: this gate applies the migrations to a real PostgreSQL server'
  );
}

function scratchName() {
  return `nvx_migration_gate_${crypto.randomBytes(6).toString('hex')}`;
}

function urlForDatabase(base, databaseName) {
  const url = new URL(base);
  url.pathname = `/${databaseName}`;
  return url.toString();
}

async function withClient(connectionString, run) {
  const client = new Client({ connectionString });
  await client.connect();
  try {
    return await run(client);
  } finally {
    await client.end();
  }
}

/*
 * An invitation may carry no repository scope at all.
 *
 * The restriction was never in the application: the column's own CHECK
 * required between one and twenty scopes, so no amount of JavaScript could
 * issue an unbound invitation. 019 relaxes that floor, and this is the only
 * place that can prove it -- a migration that reports success while leaving
 * the original constraint in place looks identical from Node.
 *
 * The ceiling is asserted in the same breath, because relaxing a bound by
 * dropping the whole constraint would pass a test that only checked the floor.
 */
async function verifyUnboundInvites(scratchUrl) {
  await withClient(scratchUrl, async client => {
    const insert = `INSERT INTO nv_alpha_invites(
        invite_id, secret_digest, tester_label, repository_scopes,
        terms_version, expires_at)
      VALUES ($1, repeat('a', 64), 'unbound tester', $2::text[],
        '2026-07-30', now() + interval '7 days')`;

    await client.query(insert, ['a'.repeat(20), []]);
    const stored = await client.query(
      'SELECT cardinality(repository_scopes) AS n FROM nv_alpha_invites WHERE invite_id = $1',
      ['a'.repeat(20)]
    );
    assert.strictEqual(
      Number(stored.rows[0].n), 0,
      'an invitation with no repository scope must be storable'
    );

    const tooMany = Array.from({ length: 21 }, (unused, index) => `github:github.com/acme/r${index}`);
    await assert.rejects(
      () => client.query(insert, ['b'.repeat(20), tooMany]),
      /repository_scopes/,
      'the ceiling of twenty repository scopes must still be enforced'
    );
  });
}

/*
 * What a hosted deployment does when its migrations and the database's
 * differ, on a real server.
 *
 * The Blueprint runs the server in verify mode: it compares the database's
 * migrations with its own and never applies one. Applying them is the
 * operator's act (scripts/alpha-db.js migrate, after a backup). So:
 *
 *  - a release one migration ahead of its database stays up, answers
 *    /healthz, reports the mismatch on /readyz and changes nothing;
 *  - it looks again: once the operator has migrated, the same process is
 *    ready after its backoff, with no restart;
 *  - it needs no right to define anything: run as a role that owns nothing
 *    and may only read and change rows, it is ready, because verifying is
 *    reading;
 *  - a release one migration behind its database is refused the same way,
 *    so an application cannot be rolled back across a migration. The way
 *    back is the backup taken before it, or a repair forward.
 */
async function verifyHostedReleaseContract(expected) {
  const root = path.join(__dirname, '..');
  const last = expected.at(-1);
  const previous = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-previous-release-migrations-'));
  for (const migration of expected.slice(0, -1)) fs.copyFileSync(path.join(DIRECTORY, migration.file), path.join(previous, migration.file));
  const scratch = scratchName();
  await withClient(ADMIN_URL, client => client.query(`CREATE DATABASE ${scratch}`));
  const url = new URL(urlForDatabase(ADMIN_URL, scratch));
  url.searchParams.set('sslmode', 'disable');
  const applied = () => withClient(url.toString(), async client =>
    (await client.query('SELECT migration_id FROM nv_schema_migrations ORDER BY migration_id')).rows.map(row => row.migration_id));
  const secret = label => crypto.createHash('sha256').update(`migration-contract-${label}`).digest('hex');
  let child = null;
  let logs = '';
  /* The role the server is run as for the last part: it may read and change rows, and define nothing. */
  const runtimeRole = `nvx_runtime_${crypto.randomBytes(6).toString('hex')}`;
  const runtimePassword = crypto.randomBytes(18).toString('hex');
  const runtimeUrl = new URL(url.toString());
  runtimeUrl.username = runtimeRole;
  runtimeUrl.password = runtimePassword;
  async function start(databaseUrl = url.toString()) {
    const port = freePort();
    logs = '';
    child = spawn(process.execPath, [serverEntry(root)], {
      cwd: root,
      env: {
        PATH: process.env.PATH, HOME: process.env.HOME, PORT: String(port),
        NODE_ENV: 'production', NV_DEPLOYMENT_PROFILE: 'hosted-alpha', NV_DATABASE_MIGRATION_MODE: 'verify',
        DATABASE_URL: databaseUrl, NV_DB_INSECURE: '1', SESSION_SECRET: secret('session'),
        NV_SNAPSHOT_SIGNING_KEY_ID: 'migration-contract', NV_SNAPSHOT_SIGNING_SECRET: secret('snapshot'),
        NV_ALPHA_ACCESS_MODE: 'invite', NV_ALPHA_INVITE_PEPPER: secret('pepper'), NV_ALPHA_TERMS_VERSION: '2026-07-29',
        NV_GOVERNANCE_AUDIT_SECRET: secret('governance'), PUBLIC_BASE_URL: 'https://migration-contract.example.test'
      },
      stdio: ['ignore', 'pipe', 'pipe']
    });
    child.stdout.on('data', chunk => { logs += chunk; });
    child.stderr.on('data', chunk => { logs += chunk; });
    const probe = async route => {
      const response = await fetch(`http://127.0.0.1:${port}${route}`, { signal: AbortSignal.timeout(15000) });
      return { status: response.status, body: await response.json() };
    };
    const deadline = Date.now() + 25000;
    for (;;) {
      if (child.exitCode !== null) throw new Error(`the hosted server exited ${child.exitCode}: ${logs.slice(-800)}`);
      const health = await probe('/healthz').catch(() => null);
      if (health && health.status === 200) return probe;
      if (Date.now() > deadline) throw new Error(`the hosted server did not start: ${logs.slice(-800)}`);
      await new Promise(resolve => setTimeout(resolve, 100));
    }
  }
  async function stop() {
    if (!child || child.exitCode !== null) return;
    const exited = new Promise(resolve => child.once('exit', resolve));
    child.kill('SIGTERM');
    await exited;
  }
  try {
    /* Verifying a database nothing was applied to reads it, says so, and leaves it as it was: no migration record appears. */
    const untouched = await withClient(url.toString(), client => verifyMigrations(client, { directory: DIRECTORY }));
    assert.deepStrictEqual(untouched, { ok: false, expectedLatest: last.id, missing: loadBaseline(DIRECTORY).map(item => item.id), changed: [], unknown: [] });
    await withClient(url.toString(), async client => {
      assert.strictEqual((await client.query(`SELECT to_regclass('nv_schema_migrations') AS record`)).rows[0].record, null, 'the verifier created the migration record');
      assert.strictEqual((await client.query(`SELECT count(*)::int AS n FROM pg_tables WHERE schemaname='public'`)).rows[0].n, 0, 'the verifier created a table');
    });

    /* The database as the previous release left it: every migration but the last. */
    await withClient(url.toString(), client => runMigrations(client, { directory: previous, logger: { info() {} } }));
    const before = await applied();
    assert.strictEqual(before.length, expected.length - 1);

    /*
     * The operator gives the runtime role what it holds (scripts/db-role-grants.js),
     * and the release runs as that role, as a hosted deployment runs it: in
     * production a role that may do more than the runtime role is not ready.
     */
    const owner = await withClient(url.toString(), async client => (await client.query('SELECT current_user AS role')).rows[0].role);
    const grant = () => withClient(url.toString(), async client => {
      for (const statement of runtimeGrantStatements({ runtime: runtimeRole, owner, database: scratch })) await client.query(statement);
    });
    await withClient(url.toString(), async client => {
      await client.query(`CREATE ROLE ${runtimeRole} LOGIN PASSWORD '${runtimePassword}' NOSUPERUSER NOCREATEDB NOCREATEROLE`);
      await client.query('REVOKE CREATE ON SCHEMA public FROM PUBLIC');
    });
    await grant();

    /* This release, started as the Blueprint starts it, against that database. */
    let probe = await start(runtimeUrl.toString());
    const mismatch = { ok: false, database: 'migration-mismatch', migration: last.id };
    const ahead = await probe('/readyz');
    assert.strictEqual(ahead.status, 503, 'a release ahead of its database is not ready');
    assert.deepStrictEqual(ahead.body, mismatch);
    assert.strictEqual((await probe('/healthz')).status, 200, 'and stays up: the host must not recycle it under the operator');
    assert.strictEqual(child.exitCode, null);
    assert.deepStrictEqual(await applied(), before, 'a verify-mode server applies nothing');
    assert.match(logs, /"db":"Nebulavisory migration verification complete","migration":"[^"]+","missingCount":1,"changedCount":0,"unknownCount":0/);
    assert(!/Applied database migration/.test(logs), 'a verify-mode server never runs the migrator');

    /*
     * The operator migrates. The running server looks again: the mismatch
     * stands for the rest of its backoff, and then the same process is ready.
     * Between the two it says mismatch or connected and nothing else -- a
     * store that has answered is never reported as waking.
     */
    /*
     * While a session of the native plane is open, the runner refuses the
     * pending migration and applies nothing: a plane built before the schema
     * would write rows the new schema refuses. The plane stopped, it runs.
     */
    const plane = new Client({ connectionString: url.toString(), application_name: 'nv-native-authority' });
    await plane.connect();
    try {
      await assert.rejects(withClient(url.toString(), client => runMigrations(client, { directory: DIRECTORY, logger: { info() {} } })),
        /Native writers are active \(0 leased scans, 1 plane sessions\)/);
      assert.deepStrictEqual(await applied(), before, 'a refused migration applies nothing');
    } finally {
      await plane.end();
    }
    const migrated = await withClient(url.toString(), client => runMigrations(client, { directory: DIRECTORY, logger: { info() {} } }));
    assert.deepStrictEqual(migrated.applied, [last.id]);
    assert.deepStrictEqual((await probe('/readyz')).body, mismatch, 'the mismatch stands inside the backoff');
    const process = child.pid;
    const connected = { ok: true, database: 'connected', migration: last.id };
    const seen = new Set();
    let ready = null;
    for (const until = Date.now() + 40000; Date.now() < until;) {
      ready = await probe('/readyz');
      seen.add(ready.body.database);
      if (ready.status === 200) break;
      await new Promise(resolve => setTimeout(resolve, 500));
    }
    assert.strictEqual(ready.status, 200, `the running release did not look again: ${JSON.stringify(ready.body)}`);
    assert.deepStrictEqual(ready.body, connected);
    assert.deepStrictEqual([...seen].sort(), ['connected', 'migration-mismatch'], 'between the two answers the probe said something else');
    assert.strictEqual(child.exitCode, null);
    assert.strictEqual(child.pid, process, 'ready without a restart');
    assert(!/Applied database migration/.test(logs), 'looking again never runs the migrator');
    await stop();

    /*
     * The same release as a role that owns nothing. The owner migrated; this
     * role may read and change rows and may not define, alter or drop
     * anything. The server is ready as that role, which is what lets a
     * deployment give it a credential that cannot drop a table.
     */
    /* After the migration the operator runs the grant statements again, as the runbook says; the role then holds exactly the list. */
    await grant();
    await withClient(runtimeUrl.toString(), async client => {
      assert.strictEqual((await client.query('SELECT current_user AS role')).rows[0].role, runtimeRole);
      await assert.rejects(() => client.query('CREATE TABLE nv_runtime_role_probe (id int)'), error => error.code === '42501',
        'the runtime role can define a table, so this proves nothing');
      await assert.rejects(() => client.query('DROP TABLE nv_sessions'), error => error.code === '42501');
      await assert.rejects(() => client.query('ALTER TABLE nv_sessions DISABLE TRIGGER ALL'), error => error.code === '42501');
      const verified = await verifyMigrations(client, { directory: DIRECTORY });
      assert.deepStrictEqual(verified, { ok: true, expectedLatest: last.id, missing: [], changed: [], unknown: [] });
      assert.deepStrictEqual(runtimeDifferences(await readRuntimeStanding(client)), { excess: [], missing: [] }, 'the grant statements give the runtime role exactly its list');
    });
    probe = await start(runtimeUrl.toString());
    const owned = await probe('/readyz');
    assert.strictEqual(owned.status, 200, `the release is not ready as a role that owns nothing: ${JSON.stringify(owned.body)} ${logs.slice(-400)}`);
    assert.deepStrictEqual(owned.body, connected);
    await stop();

    /* The previous release against the database as it now is: refused, for a migration it does not know. */
    const behind = await withClient(url.toString(), client => verifyMigrations(client, { directory: previous }));
    assert.deepStrictEqual(behind, { ok: false, expectedLatest: expected.at(-2).id, missing: [], changed: [], unknown: [last.id] },
      'a release behind its database is refused: no application rollback across a migration');
  } finally {
    await stop().catch(() => {});
    await withClient(ADMIN_URL, client => client.query(`DROP DATABASE IF EXISTS ${scratch} WITH (FORCE)`)).catch(() => {});
    await withClient(ADMIN_URL, client => client.query(`DROP ROLE IF EXISTS ${runtimeRole}`)).catch(() => {});
    fs.rmSync(previous, { recursive: true, force: true });
  }
}

async function main() {
  const expected = loadMigrations(DIRECTORY);
  assert(expected.length > 0, 'no migrations were discovered');

  /* The numbered files alone, as a release without the baseline has them: a database they began goes on with every one (ADR-126). */
  const fromTheFirst = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-numbered-migrations-'));
  for (const { file } of expected) fs.copyFileSync(path.join(DIRECTORY, file), path.join(fromTheFirst, file));

  const scratch = scratchName();
  await withClient(ADMIN_URL, client => client.query(`CREATE DATABASE ${scratch}`));

  try {
    const scratchUrl = urlForDatabase(ADMIN_URL, scratch);

    /* Applying them is the whole point: this is where invalid SQL surfaces. */
    const first = await withClient(scratchUrl, client => runMigrations(client, { directory: fromTheFirst }));
    assert.strictEqual(
      first.applied.length,
      expected.length,
      `applied ${first.applied.length} of ${expected.length} migrations`
    );
    assert.deepStrictEqual(
      first.applied,
      expected.map(item => item.id),
      'migrations were applied out of order, or one was skipped'
    );

    /* The server runs verify mode in production, so the state left behind has
     * to satisfy the same check the deployment will make. */
    const verified = await withClient(scratchUrl, client => verifyMigrations(client, { directory: DIRECTORY }));
    assert.deepStrictEqual(verified.missing, [], 'verification reports missing migrations');
    assert.deepStrictEqual(verified.changed, [], 'verification reports changed checksums');
    assert.deepStrictEqual(verified.unknown, [], 'verification reports unknown migrations');
    assert.strictEqual(verified.ok, true, 'a freshly migrated database does not verify');
    assert.strictEqual(verified.expectedLatest, expected.at(-1).id);

    /* A second run must be a no-op. A migration that only works on an empty
     * database breaks the next deploy rather than this one. */
    const second = await withClient(scratchUrl, client => runMigrations(client, { directory: DIRECTORY }));
    assert.deepStrictEqual(second.applied, [], 'migrations are not idempotent: a second run applied work');

    const reverified = await withClient(scratchUrl, client => verifyMigrations(client, { directory: DIRECTORY }));
    assert.strictEqual(reverified.ok, true, 'the database stops verifying after a second migration run');
    await withClient(scratchUrl, async client => {
      const retired = await client.query(`SELECT tablename FROM pg_tables
        WHERE schemaname='public' AND tablename IN (
          'nv_principals', 'nv_login_identities', 'nv_workspaces',
          'nv_workspace_bootstrap', 'nv_workspace_connections',
          'nv_workspace_sessions', 'nv_workspace_credentials')`);
      assert.deepStrictEqual(retired.rows, [], 'retired tables must be absent after migration');

      /* Reconstruct the historical schema only inside a rolled-back test
       * transaction. An upgrade must refuse unreviewed data, then succeed
       * after that data is explicitly cleared, preserving ordinary sessions. */
      await client.query('BEGIN');
      try {
        for (const id of ['016_personal_workspaces', '017_workspace_credentials']) {
          await client.query(expected.find(migration => migration.id === id).sql);
        }
        const principalId = crypto.randomUUID();
        await client.query('INSERT INTO nv_principals(principal_id) VALUES($1)', [principalId]);
        const ordinaryBefore = (await client.query('SELECT count(*)::int AS n FROM nv_sessions')).rows[0].n;
        const retirement = expected.find(migration => migration.id === '018_remove_retired_identity_tables');
        await client.query('SAVEPOINT reject_populated');
        await assert.rejects(() => client.query(retirement.sql), /contain data; complete the scoped data cleanup/);
        await client.query('ROLLBACK TO SAVEPOINT reject_populated');
        assert.strictEqual((await client.query('SELECT count(*)::int AS n FROM nv_principals')).rows[0].n, 1);
        await client.query('DELETE FROM nv_principals WHERE principal_id=$1', [principalId]);
        await client.query(retirement.sql);
        assert.strictEqual((await client.query('SELECT count(*)::int AS n FROM nv_sessions')).rows[0].n, ordinaryBefore);
      } finally {
        await client.query('ROLLBACK');
      }
    });
    await verifyUnboundInvites(scratchUrl);
    await verifyAlphaPrivacyPurge(scratchUrl);
  } finally {
    fs.rmSync(fromTheFirst, { recursive: true, force: true });
    await withClient(ADMIN_URL, client => client.query(`DROP DATABASE IF EXISTS ${scratch} WITH (FORCE)`));
  }
  await verifyHostedReleaseContract(expected);

  console.log(`postgres migration tests passed (${expected.length} migrations applied, verified, and re-applied clean; a hosted release ahead of or behind its database is refused and applies nothing, looks again once migrated, and is ready as a role that owns nothing)`);
}

main().catch(error => {
  console.error(error && error.message ? error.message : error);
  process.exit(1);
});
