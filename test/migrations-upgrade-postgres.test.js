'use strict';

/*
 * An upgrade from 042 on a real server, with the rows a deployment keeps.
 *
 * test/migrations-postgres.test.js applies every migration to an empty
 * database. A deployment's database is not empty: it stands at the schema its
 * last release left, holds connected assets, scans in every state and an
 * owner's decisions, and the native plane may be at work on it. This upgrades
 * such a database from 042, as the release before 043 left it:
 *
 *  - with real roles, the runner refuses the pending migrations and applies
 *    nothing while a default privilege would give another role the tables
 *    they make, while a writer's role is not fenced from a plane built
 *    before the schema gate, while a plane is connected, and while a scan
 *    holds a live lease;
 *  - once none of that stands it applies them. Cut off half way, it goes on
 *    from there when it is run again, and no role holds anything on what it
 *    made. Every row the database held is still there and still says what it
 *    said; 043 gives each scan the stage its state implies;
 *  - a scan end written as a plane built before 043 writes it, with no stage,
 *    is refused by the check that ties the stage to the state: the reason the
 *    plane is stopped before the upgrade;
 *  - a release that knows only 042 is told the database is ahead of it;
 *  - a migration that fails part way leaves nothing: no table it made, no
 *    record that it ran, no lock held. Started again it fails the same way,
 *    and the release's own migrations then apply nothing.
 *
 * The rows are written as the server's superuser, which row security does not
 * bind; no table of the asset store forces it. Every account, repository and
 * finding here is synthetic.
 */

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { Client } = require('pg');
const { MigrationMismatchError, loadMigrations, runMigrations, verifyMigrations } = require('../apps/api/src/platform/persistence/migrations.ts');

const DIRECTORY = path.join(__dirname, '..', 'db', 'migrations');
const BASELINE = '042_finding_decisions';
const CUT_OFF_IN = '047_finding_advisory_binding';
const ADMIN_URL = String(process.env.NV_TEST_DATABASE_URL || '').trim();
const quiet = { info() {} };

/* Refuse rather than skip, as test/migrations-postgres.test.js does: a gate that passes without its server is no gate. */
if (!ADMIN_URL) {
  throw new Error('NV_TEST_DATABASE_URL is required: this gate upgrades a database on a real PostgreSQL server');
}

function urlForDatabase(base, databaseName) {
  const url = new URL(base);
  url.pathname = `/${databaseName}`;
  return url.toString();
}

async function withClient(connectionString, run) {
  const client = new Client({ connectionString });
  /* A connection the test cuts off says so to whoever asked something of it. */
  client.on('error', () => {});
  await client.connect();
  try {
    return await run(client);
  } finally {
    await client.end();
  }
}

/* The tables the fixture writes, each with the order its rows are compared in. */
const KEPT = Object.freeze({
  nv_identity_principals: 'principal_id',
  nv_account_workspaces: 'workspace_id',
  nv_account_workspace_members: 'workspace_id, principal_id',
  nv_asset_issuers: 'issuer_id',
  nv_asset_connections: 'connection_id',
  nv_asset_proofs: 'proof_id',
  nv_asset_repositories: 'asset_id',
  nv_asset_grants: 'authority_id',
  nv_asset_audit: 'audit_id',
  nv_code_scans: 'scan_id',
  nv_code_scan_files: 'scan_id, path',
  nv_code_scan_findings: 'scan_id, finding_id',
  nv_code_finding_decisions: 'decision_id'
});

async function snapshot(client) {
  const rows = {};
  for (const [table, order] of Object.entries(KEPT)) {
    rows[table] = (await client.query(`SELECT to_jsonb(t) AS row FROM ${table} t ORDER BY ${order}`)).rows.map(item => item.row);
  }
  return rows;
}

/*
 * A deployment as 042 left it: one owner's workspace, an installation it
 * connected and the proof of it, two repositories each under a live
 * authority, and a working day's scans. One was published with the files it
 * read, two findings and the owner's decision on one of them; one spent its
 * attempts; one waits for a worker; and a worker holds one under a lease that
 * is still live, with a blob reserved and not yet delivered.
 */
async function seed(client, f) {
  await client.query('INSERT INTO nv_identity_principals(principal_id) VALUES ($1)', [f.owner]);
  await client.query(`INSERT INTO nv_account_workspaces(workspace_id, kind, owner_principal_id) VALUES ($1, 'personal', $2)`, [f.workspace, f.owner]);
  await client.query(`INSERT INTO nv_account_workspace_members(workspace_id, principal_id, role) VALUES ($1, $2, 'owner')`, [f.workspace, f.owner]);
  await client.query(`INSERT INTO nv_asset_issuers(issuer_id, provider, method, app_id, app_slug, state)
    VALUES ('github-app:4242', 'github', 'provider-installation', 4242, 'nebulavisory-fixture', 'trusted')`);
  await client.query(`INSERT INTO nv_asset_connections(connection_id, workspace_id, issuer_id, installation_id, account_id, account_login,
      account_kind, repository_selection, permissions, state, reason, epoch, revision, proof_version, verified_at, verified_provider_user, connected_by)
    VALUES ($1, $2, 'github-app:4242', 7001, 7002, 'fixture-org', 'organization', 'selected', '{"contents": "read", "metadata": "read"}',
      'verified', 'installation_verified', 1, 2, 1, now() - interval '3 days', 7003, $3)`, [f.connection, f.workspace, f.owner]);
  await client.query(`INSERT INTO nv_asset_proofs(proof_id, connection_id, workspace_id, version, method, issuer_id, source, installation_id,
      account_id, repository_selection, permissions, outcome, verified_at)
    VALUES ($1, $2, $3, 1, 'provider-installation', 'github-app:4242', 'connect', 7001, 7002, 'selected',
      '{"contents": "read", "metadata": "read"}', 'verified', now() - interval '3 days')`, [f.proof, f.connection, f.workspace]);
  for (const [asset, authority, repository, name] of [[f.service, f.serviceAuthority, 9001, 'fixture-org/service'], [f.worker, f.workerAuthority, 9002, 'fixture-org/worker']]) {
    await client.query(`INSERT INTO nv_asset_repositories(asset_id, workspace_id, connection_id, provider_repository_id, full_name, default_branch, private, presence)
      VALUES ($1, $2, $3, $4, $5, 'main', true, 'listed')`, [asset, f.workspace, f.connection, repository, name]);
    await client.query(`INSERT INTO nv_asset_grants(authority_id, workspace_id, asset_id, version, canonical_target, basis, proof_method, proof_issuer,
        proof_verified_at, grantee_principal_id, grantee_role, purposes, actions, issued_at, expires_at, epoch, state)
      VALUES ($1, $2, $3, 2, $4, 'provider-access', 'provider-installation', 'github-app:4242', now() - interval '3 days', $5, 'owner',
        ARRAY['inventory', 'static-analysis'], ARRAY['read-metadata', 'read-content', 'run-analysis', 'publish'],
        now() - interval '3 days', now() + interval '27 days', 1, 'verified')`, [authority, f.workspace, asset, `github:repository:${repository}`, f.owner]);
  }
  await client.query(`INSERT INTO nv_code_scans(scan_id, workspace_id, asset_id, authority_id, authority_epoch, requested_by, idempotency_key,
      commit_sha, engine, engine_version, ruleset, ruleset_digest, state, reason, attempts, max_attempts, lease_owner, lease_digest,
      lease_expires_at, budget_files, budget_bytes, budget_seconds, files_served, bytes_served, files_released, bytes_released,
      listed_at, tree_truncated, requested_at, started_at, finished_at, coverage, finding_count)
    VALUES
      ($7, $1, $3, $4, 1, $2, 'scan-published-0001', repeat('a', 40), 'uranus', '1.4.0', 'uranus:default', repeat('d', 64),
       'succeeded', 'published', 1, 3, NULL, NULL, NULL, 500, 10485760, 600, 2, 2048, 2, 2048, now() - interval '2 days', false,
       now() - interval '2 days', now() - interval '2 days', now() - interval '2 days' + interval '40 seconds',
       '{"files_listed": 3, "files_read": 2}', 2),
      ($8, $1, $3, $4, 1, $2, 'scan-exhausted-0002', repeat('b', 40), 'uranus', '1.4.0', 'uranus:default', repeat('d', 64),
       'failed', 'attempts_spent', 3, 3, NULL, NULL, NULL, 500, 10485760, 600, 0, 0, 0, 0, NULL, NULL,
       now() - interval '1 day', now() - interval '1 day', now() - interval '23 hours', NULL, NULL),
      ($9, $1, $5, $6, 1, $2, 'scan-waiting-0003', repeat('c', 40), 'uranus', '1.4.0', 'uranus:default', NULL,
       'queued', 'admitted', 0, 3, NULL, NULL, NULL, 500, 10485760, 600, 0, 0, 0, 0, NULL, NULL,
       now() - interval '1 minute', NULL, NULL, NULL, NULL),
      ($10, $1, $3, $4, 1, $2, 'scan-leased-0004', repeat('e', 40), 'uranus', '1.4.0', 'uranus:default', repeat('d', 64),
       'running', 'claimed', 1, 3, 'worker-1', repeat('f', 64), now() + interval '10 minutes', 500, 10485760, 600, 1, 1024, 0, 0,
       now() - interval '2 minutes', false, now() - interval '3 minutes', now() - interval '3 minutes', NULL, NULL, NULL)`,
  [f.workspace, f.owner, f.service, f.serviceAuthority, f.worker, f.workerAuthority, f.published, f.exhausted, f.waiting, f.leased]);
  await client.query(`INSERT INTO nv_code_scan_files(scan_id, workspace_id, path, kind, blob_sha, size, served, withheld, delivery, released_attempt, lines)
    VALUES ($1, $2, 'src/server.js', 'blob', repeat('1', 40), 1024, true, false, 'released', 1, 42),
           ($1, $2, 'src/config.js', 'blob', repeat('2', 40), 1024, true, false, 'released', 1, 17),
           ($1, $2, 'vendor/shared', 'symlink', NULL, NULL, false, false, NULL, NULL, NULL),
           ($3, $2, 'src/server.js', 'blob', repeat('1', 40), 1024, true, false, NULL, NULL, NULL)`, [f.published, f.workspace, f.leased]);
  await client.query(`INSERT INTO nv_code_scan_findings(scan_id, workspace_id, finding_id, asset_id, commit_sha, engine_version, ruleset, rule_id,
      category, severity, verdict, title, why, fix, path, line, evidence)
    VALUES ($1, $2, 'fp-query-from-request', $3, repeat('a', 40), '1.4.0', 'uranus:default', 'js/sql-injection', 'injection', 'critical',
            'confirmed', 'A query is built from request input', 'A request parameter reaches the text of a query.',
            'Pass the value as a query parameter.', 'src/server.js', 12,
            '{"v": "1", "kind": "flow", "steps": [{"path": "src/server.js", "line": 4}, {"path": "src/server.js", "line": 12}]}'),
           ($1, $2, 'fp-credential-in-source', $3, repeat('a', 40), '1.4.0', 'uranus:default', 'js/hardcoded-credential', 'secrets', 'serious',
            'likely', 'A credential is written in the source', 'A string shaped like an access key is assigned in configuration.',
            'Read it from the environment.', 'src/config.js', 3, NULL)`, [f.published, f.workspace, f.service]);
  await client.query(`INSERT INTO nv_code_finding_decisions(decision_id, workspace_id, asset_id, finding_id, disposition, reason, expires_at,
      decided_by, decided_at, idempotency_key)
    VALUES ($1, $2, $3, 'fp-credential-in-source', 'accepted_risk', 'The key is a revoked fixture the parser tests keep.',
            now() + interval '30 days', $4, now() - interval '1 day', 'decision-0001')`, [f.decision, f.workspace, f.service, f.owner]);
  await client.query(`INSERT INTO nv_asset_audit(audit_id, workspace_id, at, stage, decision, reason, correlation_id, actor_principal_id, asset_id)
    VALUES ($1, $2, now() - interval '1 day', 'triage', 'record', 'accepted_risk', 'decision-0001', $3, $4)`, [f.audit, f.workspace, f.owner, f.service]);
}

async function main() {
  const expected = loadMigrations(DIRECTORY);
  const cut = expected.findIndex(migration => migration.id === BASELINE);
  assert(cut >= 0, `${BASELINE} is not among the migrations`);
  const baseline = expected.slice(0, cut + 1);
  const later = expected.slice(cut + 1).map(migration => migration.id);
  assert.strictEqual(later[0], '043_scan_progress');

  /* The previous release's migrations, and this release's with one more that fails part way. */
  const previous = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-042-release-migrations-'));
  for (const migration of baseline) fs.copyFileSync(path.join(DIRECTORY, migration.file), path.join(previous, migration.file));
  const interrupted = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-interrupted-migrations-'));
  for (const migration of expected) fs.copyFileSync(path.join(DIRECTORY, migration.file), path.join(interrupted, migration.file));
  fs.writeFileSync(path.join(interrupted, '999_interrupted.sql'), [
    '-- Defines a table, writes to it, then fails: none of it may outlast the failure.',
    'CREATE TABLE nv_interrupted_probe (id int PRIMARY KEY);',
    'INSERT INTO nv_interrupted_probe VALUES (1);',
    'SELECT 1 / 0;',
    ''
  ].join('\n'));
  /* This release's, with one in the middle that waits long enough to be cut off in. */
  const cutOff = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-cut-off-migrations-'));
  for (const migration of expected) {
    fs.writeFileSync(path.join(cutOff, migration.file), migration.id === CUT_OFF_IN ? `${migration.sql}\nSELECT pg_sleep(120);\n` : migration.sql);
  }
  const suffix = crypto.randomBytes(6).toString('hex');
  const roles = { writer: `nvx_writer_${suffix}`, reader: `nvx_reader_${suffix}`, runtime: `nvx_runtime_${suffix}` };
  const password = crypto.randomBytes(16).toString('hex');

  const scratch = `nvx_migration_upgrade_${crypto.randomBytes(6).toString('hex')}`;
  await withClient(ADMIN_URL, client => client.query(`CREATE DATABASE ${scratch}`));
  const url = urlForDatabase(ADMIN_URL, scratch);
  const applied = () => withClient(url, async client =>
    (await client.query('SELECT migration_id FROM nv_schema_migrations ORDER BY migration_id')).rows.map(row => row.migration_id));
  const migrate = directory => withClient(url, client => runMigrations(client, { directory, logger: quiet }));
  const verify = directory => withClient(url, client => verifyMigrations(client, { directory }));
  const f = Object.fromEntries(['owner', 'workspace', 'connection', 'proof', 'service', 'worker', 'serviceAuthority', 'workerAuthority',
    'published', 'exhausted', 'waiting', 'leased', 'decision', 'audit'].map(name => [name, crypto.randomUUID()]));
  try {
    /* The database as the release before 043 left it, holding a working day's rows. */
    assert.deepStrictEqual((await migrate(previous)).applied, baseline.map(migration => migration.id));
    await withClient(url, client => seed(client, f));
    const tablesAt042 = await withClient(url, async client => (await client.query(`SELECT relname FROM pg_class WHERE relnamespace = 'public'::regnamespace`)).rows.map(row => row.relname));
    const at042 = await applied();
    const seeded = await withClient(url, snapshot);
    assert.deepStrictEqual(Object.fromEntries(Object.entries(seeded).map(([table, rows]) => [table, rows.length])), {
      nv_identity_principals: 1, nv_account_workspaces: 1, nv_account_workspace_members: 1, nv_asset_issuers: 1, nv_asset_connections: 1,
      nv_asset_proofs: 1, nv_asset_repositories: 2, nv_asset_grants: 2, nv_asset_audit: 1, nv_code_scans: 4, nv_code_scan_files: 4,
      nv_code_scan_findings: 2, nv_code_finding_decisions: 1
    });

    /*
     * 1. Everything that would let another role write while the schema changes, or write what the upgrade is about to make,
     * refuses the upgrade before it applies anything, each in its turn: the default privileges an earlier release gave the
     * runtime role; a writer's role that a plane built before the schema gate could still connect as; a plane that is
     * connected; and a worker's live lease. The first two name the statement that ends them, which is what is run here.
     */
    await withClient(url, async client => {
      for (const name of Object.values(roles)) await client.query(`CREATE ROLE ${name} LOGIN PASSWORD '${password}'`);
      await client.query(`GRANT SELECT, INSERT, UPDATE ON nv_code_scans TO ${roles.writer}`);
      await client.query(`GRANT SELECT ON nv_account_sessions TO ${roles.reader}`);
      await client.query(`GRANT SELECT ON nv_schema_migrations TO ${roles.runtime}`);
      await client.query(`ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO ${roles.runtime}`);
      await client.query(`ALTER DEFAULT PRIVILEGES GRANT USAGE ON SEQUENCES TO ${roles.reader}`);
    });
    const refused = async (pattern, options = {}) => {
      let said;
      await assert.rejects(withClient(url, client => runMigrations(client, { directory: DIRECTORY, logger: quiet, ...options })), error => {
        said = error.message;
        assert.match(said, pattern);
        return true;
      });
      assert.deepStrictEqual(await applied(), at042, 'a refused upgrade applies nothing');
      return said;
    };
    const defaults = await refused(/default privileges let another role write every table/, { allowActiveWriters: true });
    const revokes = defaults.match(/ALTER DEFAULT PRIVILEGES[^;.]*/g);
    assert.deepStrictEqual(revokes, [`ALTER DEFAULT PRIVILEGES REVOKE ALL ON SEQUENCES FROM ${roles.reader}`,
      `ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM ${roles.runtime}`]);
    await withClient(url, async client => { for (const statement of revokes) await client.query(statement); });
    const unfenced = await refused(/may write scans and may not read the migration record/, { allowActiveWriters: true });
    const [fence] = unfenced.match(/GRANT SELECT ON nv_schema_migrations TO [^,]*/);
    assert.strictEqual(fence, `GRANT SELECT ON nv_schema_migrations TO ${roles.writer}`);
    await withClient(url, client => client.query(fence));
    const asWriter = new URL(url);
    asWriter.username = roles.writer;
    asWriter.password = password;
    const plane = new Client({ connectionString: asWriter.toString(), application_name: 'nv-native-authority' });
    await plane.connect();
    try { await refused(/Native writers are active \(1 leased scans, 1 plane sessions\): stop the native plane/); } finally { await plane.end(); }
    for (let turn = 0; turn < 100 && await withClient(url, async client =>
      (await client.query(`SELECT count(*)::int AS n FROM pg_stat_activity WHERE datname = current_database() AND application_name = 'nv-native-authority'`)).rows[0].n) > 0; turn += 1) {
      await new Promise(resolve => setTimeout(resolve, 50));
    }
    await refused(/Native writers are active \(1 leased scans, 0 plane sessions\): no plane is connected/);
    assert.deepStrictEqual(await withClient(url, snapshot), seeded, 'a refused upgrade changes no row');

    /*
     * 2. The plane is stopped and the lease lapses. The run is cut off half way, as by a server that restarts: what it had
     * applied is recorded, the migration it was in left nothing, and no lock is held. Neither release serves the store
     * then: the one before finds migrations it does not know, and this one finds some missing. Run again, it goes on from
     * there, and every row is as it was.
     */
    await withClient(url, client => client.query(`UPDATE nv_code_scans SET lease_expires_at = now() - interval '1 minute' WHERE scan_id = $1`, [f.leased]));
    const lapsed = await withClient(url, snapshot);
    const running = migrate(cutOff).then(() => assert.fail('the run was cut off'), error => error);
    await withClient(ADMIN_URL, async client => {
      const sleeping = async () => (await client.query(`SELECT pid FROM pg_stat_activity WHERE datname = $1 AND wait_event = 'PgSleep'`, [scratch])).rows[0]?.pid;
      let pid = await sleeping();
      for (let turn = 0; turn < 200 && !pid; turn += 1) { await new Promise(resolve => setTimeout(resolve, 50)); pid = await sleeping(); }
      assert(pid, 'the run reached the migration it is cut off in');
      await client.query('SELECT pg_terminate_backend($1)', [pid]);
    });
    assert.match((await running).message, /terminat/);
    const half = later.slice(0, later.indexOf(CUT_OFF_IN));
    const rest = later.slice(later.indexOf(CUT_OFF_IN));
    assert.deepStrictEqual(await applied(), [...at042, ...half], 'what was applied before the cut is kept, and nothing of the migration it was in');
    assert.deepStrictEqual((await verify(previous)).unknown, half);
    assert.deepStrictEqual((await verify(DIRECTORY)).missing, rest);
    await assert.rejects(migrate(previous), error => error instanceof MigrationMismatchError, 'the release before may not go on with it');
    assert.deepStrictEqual((await migrate(DIRECTORY)).applied, rest);

    /* What the upgrade made is nobody's yet but its owner's: no role, and not PUBLIC, holds anything on a table 042 did not have. */
    await withClient(url, async client => {
      const made = (await client.query(`SELECT c.relname AS name, coalesce(c.relacl::text, '') AS given FROM pg_class c
        WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p', 'v') AND c.relname <> ALL ($1) ORDER BY 1`, [tablesAt042])).rows;
      assert(made.some(({ name }) => name === 'nv_code_scan_manifests') && made.some(({ name }) => name === 'nv_asset_sites'), made.map(({ name }) => name).join());
      for (const { name, given } of made) {
        assert.strictEqual(given, '', `${name} is given to others: ${given}`);
        for (const role of Object.values(roles)) {
          assert.strictEqual((await client.query(`SELECT has_table_privilege($1, $2, 'SELECT, INSERT, UPDATE, DELETE') AS held`, [role, name])).rows[0].held, false, `${role} holds something on ${name}`);
        }
      }
    });
    const upgraded = await withClient(url, snapshot);
    for (const [table, rows] of Object.entries(lapsed)) {
      assert.strictEqual(upgraded[table].length, rows.length, `the upgrade keeps every row of ${table}`);
      rows.forEach((row, index) => assert.deepStrictEqual(
        Object.fromEntries(Object.keys(row).map(column => [column, upgraded[table][index][column]])), row,
        `the upgrade keeps what each row of ${table} says`));
    }
    /* 043's account of the scans it found: the stage each state implies, entered when the scan last moved, and no stopping point guessed. */
    const stages = await withClient(url, async client => (await client.query(`SELECT scan_id, state, stage, failed_stage,
        stage_at = COALESCE(finished_at, started_at, requested_at) AS dated FROM nv_code_scans`)).rows);
    assert.deepStrictEqual(Object.fromEntries(stages.map(row => [row.scan_id, [row.state, row.stage, row.failed_stage, row.dated]])), {
      [f.published]: ['succeeded', 'finished', null, true],
      [f.exhausted]: ['failed', 'finished', null, true],
      [f.waiting]: ['queued', 'queued', null, true],
      [f.leased]: ['running', 'claimed', null, true]
    });

    /*
     * 3. The plane built before 043 ends a scan as it always did, saying nothing of its stage. The check that ties the stage to
     * the state refuses it, which is why the plane is stopped before the upgrade. The same end with its stage is accepted.
     */
    await withClient(url, async client => {
      const end = stage => client.query(`UPDATE nv_code_scans
          SET state = 'succeeded', reason = 'published', lease_owner = NULL, lease_digest = NULL, lease_expires_at = NULL,
              finished_at = now(), coverage = '{"files_listed": 1, "files_read": 1}', finding_count = 0${stage}
        WHERE scan_id = $1`, [f.leased]);
      await assert.rejects(end(''), error => {
        assert.strictEqual(error.code, '23514', error.message);
        assert.strictEqual(error.constraint, 'nv_code_scans_finished_stage');
        return true;
      }, 'a scan ended without its stage is refused');
      await client.query('BEGIN');
      try {
        assert.strictEqual((await end(`, stage = 'finished'`)).rowCount, 1, 'a scan ended with its stage is accepted');
      } finally {
        await client.query('ROLLBACK');
      }
      assert.deepStrictEqual((await client.query('SELECT state, stage FROM nv_code_scans WHERE scan_id = $1', [f.leased])).rows,
        [{ state: 'running', stage: 'claimed' }]);
    });

    /* 4. The release before 043 against this database is told it is behind, and by what; this release finds it as it expects. */
    assert.deepStrictEqual(await verify(previous), { ok: false, expectedLatest: BASELINE, missing: [], changed: [], unknown: later },
      'a release that knows only 042 is told the database is ahead of it');
    assert.deepStrictEqual(await verify(DIRECTORY), { ok: true, expectedLatest: expected.at(-1).id, missing: [], changed: [], unknown: [] });

    /*
     * 5. A migration that fails part way. Each migration runs in its own transaction with its record, so the failure takes back
     * the table it defined and the row it wrote, and records nothing. The connection it failed on is left holding no lock.
     */
    const upgradedIds = await applied();
    const leftNothing = async () => {
      assert.deepStrictEqual(await applied(), upgradedIds, 'a migration that failed is not recorded');
      assert.strictEqual(await withClient(url, async client => (await client.query(`SELECT to_regclass('nv_interrupted_probe') AS probe`)).rows[0].probe),
        null, 'a migration that failed leaves no table it defined');
    };
    await withClient(url, async client => {
      await assert.rejects(runMigrations(client, { directory: interrupted, logger: quiet }), /division by zero/);
      assert.strictEqual((await client.query(`SELECT count(*)::int AS n FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid()`)).rows[0].n,
        0, 'the run that failed releases the migration lock');
    });
    await leftNothing();
    /* Started again, the run fails the same way and leaves nothing again. */
    await assert.rejects(migrate(interrupted), /division by zero/);
    await leftNothing();
    /* The release's own migrations, after it, apply nothing: nothing of the failed one stands in their way. */
    assert.deepStrictEqual((await migrate(DIRECTORY)).applied, []);
    assert.strictEqual((await verify(DIRECTORY)).ok, true);
  } finally {
    await withClient(ADMIN_URL, async client => {
      await client.query(`DROP DATABASE IF EXISTS ${scratch} WITH (FORCE)`);
      await client.query(`DROP ROLE IF EXISTS ${Object.values(roles).join(', ')}`);
    }).catch(() => {});
    fs.rmSync(cutOff, { recursive: true, force: true });
    fs.rmSync(previous, { recursive: true, force: true });
    fs.rmSync(interrupted, { recursive: true, force: true });
  }

  console.log(`postgres upgrade tests passed (a 042 database with its scans and a decision is refused the upgrade while a lease is live, then upgraded through ${later.length} migrations with every row kept; a pre-043 scan end is refused; an interrupted migration leaves nothing)`);
}

main().catch(error => {
  console.error(error && error.stack ? error.stack : error);
  process.exit(1);
});
