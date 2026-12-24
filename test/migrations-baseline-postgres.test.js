'use strict';

/*
 * The baseline a new database is made by (ADR-126), held on a real server to
 * the 55 migrations it stands for.
 *
 *  1. One schema. A database made by 001 to 055 and one made by the baseline
 *     have the same catalog, row for row: tables, columns, keys and checks,
 *     indexes, sequences, functions with their pinned search path, triggers,
 *     row security, views, owners and rights. So have the two once 056 and
 *     what follows are on both. Each kind of row is shown to be looked at: a
 *     change of its kind is seen.
 *  2. One behaviour. The served roles, given what the release gives them,
 *     stand the same in both; the same statements are refused in the same
 *     words; a workspace sees itself alone; and a working day's scans and
 *     findings, upgraded from 042, are taken by the other as they are.
 *  3. One lineage for good. The runner makes only an empty database by the
 *     baseline, goes on with each as it began, and refuses a record that is
 *     half of each, changed, or with a gap. A run cut off leaves nothing half
 *     made, and the next one finishes.
 *
 * It needs a server and refuses to be skipped, as the other migration gates do.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { MigrationMismatchError, loadBaseline, loadMigrations, runMigrations, verifyMigrations } = require('../apps/api/src/platform/persistence/migrations.ts');
const { withBackupSchema } = require('../scripts/alpha-db.js');
const { nativeGrantStatements, readRuntimeStanding, runtimeDifferences, runtimeGrantStatements } = require('../apps/api/src/platform/persistence/role-grants.ts');
const { disposableDatabase } = require('./helpers/disposable-database');
const { BASELINE: AT_042, identities, seed, snapshot } = require('./helpers/populated-042');
const { SECTIONS, catalogDifferences, catalogOf } = require('./helpers/schema-catalog');

const DIRECTORY = path.join(__dirname, '..', 'db', 'migrations');
const STANDS_FOR = '055_site_schedule';
const quiet = { info() {} };

/* Directories of migrations made for the test, as another release might have them. */
const made = [];
function directoryOf(files, baseline = null) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-lineage-'));
  made.push(directory);
  for (const { id, sql } of files) fs.writeFileSync(path.join(directory, `${id}.sql`), sql);
  if (baseline) {
    fs.mkdirSync(path.join(directory, 'baseline'));
    fs.writeFileSync(path.join(directory, 'baseline', `${baseline.id}.sql`), baseline.sql);
  }
  return directory;
}

const numbered = loadMigrations(DIRECTORY);
const [baseline, ...after] = loadBaseline(DIRECTORY);
const upTo = id => numbered.slice(0, numbered.findIndex(one => one.id === id) + 1);
const ids = list => list.map(one => one.id);
const FROM_001 = directoryOf(numbered);
const FROM_001_TO_055 = directoryOf(upTo(STANDS_FOR));
const BASELINE_ALONE = directoryOf(upTo(STANDS_FOR), baseline);

const databases = [];
async function database(purpose) {
  const one = await disposableDatabase(purpose);
  databases.push(one);
  const on = async work => {
    const client = await one.client();
    client.on('error', () => {});
    try { return await work(client); } finally { await client.end(); }
  };
  return {
    name: one.name,
    url: one.url,
    on,
    run: (directory, options = {}) => on(client => runMigrations(client, { directory, logger: quiet, ...options })),
    verify: directory => on(client => verifyMigrations(client, { directory })),
    record: () => on(async client => (await client.query('SELECT migration_id FROM nv_schema_migrations ORDER BY migration_id')).rows.map(row => row.migration_id))
  };
}

/* What a statement comes to: its rows, or how it is refused. Nothing it did is kept. */
async function outcome(client, setUp, sql, values = []) {
  await client.query('BEGIN');
  try {
    for (const line of setUp) await client.query(line);
    return (await client.query(sql, values)).rows;
  } catch (error) {
    return `${error.code}: ${error.message}`;
  } finally {
    await client.query('ROLLBACK');
  }
}

const refusedWith = pattern => error => {
  assert(error instanceof MigrationMismatchError, String(error));
  assert.match(error.message, pattern);
  return true;
};

/* A change of each kind of row, which the comparison must see and no more than undo. */
const CHANGES = Object.freeze({
  relations: 'ALTER TABLE nv_code_scans FORCE ROW LEVEL SECURITY',
  columns: 'ALTER TABLE nv_code_scans ALTER COLUMN attempts SET DEFAULT 1',
  constraints: 'ALTER TABLE nv_code_scans DROP CONSTRAINT nv_code_scans_claimed',
  indexes: 'DROP INDEX nv_code_scans_running_idx',
  key_order: `ALTER TABLE nv_governance_policy_versions DROP CONSTRAINT nv_governance_policy_versions_policy_id_version_number_key;
    ALTER TABLE nv_governance_policy_versions ADD UNIQUE (policy_id, version_number)`,
  sequences: 'ALTER SEQUENCE nv_governance_audit_seq_seq CACHE 5',
  functions: 'ALTER FUNCTION nv_asset_scope(uuid) RESET search_path',
  triggers: 'ALTER TABLE nv_evidence_chain DISABLE TRIGGER nv_evidence_chain_owner_only',
  policies: 'ALTER POLICY nv_code_scans_scope ON nv_code_scans USING (true)',
  views: 'CREATE OR REPLACE VIEW nv_identity_actor_keys AS SELECT principal_id, scope_key FROM nv_identity_scopes',
  types: 'CREATE DOMAIN nv_extra AS text',
  rules: 'CREATE RULE nv_extra AS ON DELETE TO nv_security_state DO INSTEAD NOTHING',
  database: 'ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO PUBLIC'
});

async function oneSchema() {
  const [history, fresh] = [await database('from_001'), await database('from_baseline')];
  assert.equal(baseline.id, '055_baseline');
  assert.deepEqual(ids(after), ids(numbered).filter(id => id > '056'), 'what follows 055 follows the baseline');

  assert.deepEqual((await history.run(FROM_001_TO_055)).applied, ids(upTo(STANDS_FOR)));
  assert.deepEqual((await fresh.run(BASELINE_ALONE)).applied, [baseline.id]);
  const [one, other] = [await history.on(catalogOf), await fresh.on(catalogOf)];
  for (const section of Object.keys(SECTIONS)) assert(one[section].length > 0, `the catalog holds ${section}`);
  assert.deepEqual(catalogDifferences(one, other), [], 'the baseline is what 001 to 055 make');

  /* Rows: none in either, but for the note 034 makes of the sessions it ended. */
  const rows = client => client.query(`SELECT c.relname AS name, (xpath('/row/n/text()', query_to_xml('SELECT count(*) AS n FROM ' || c.oid::regclass, false, true, '')))[1]::text::int AS n
    FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'r' AND c.relname <> 'nv_schema_migrations' ORDER BY 1`);
  const held = async where => (await where.on(rows)).rows.filter(({ n }) => n > 0);
  assert.deepEqual(await held(history), [{ name: 'nv_identity_events', n: 1 }]);
  assert.deepEqual(await held(fresh), []);

  assert.deepEqual((await history.run(FROM_001)).applied, ids(after));
  assert.deepEqual((await fresh.run(DIRECTORY)).applied, ids(after));
  const [now, there] = [await history.on(catalogOf), await fresh.on(catalogOf)];
  assert.deepEqual(catalogDifferences(now, there), [], 'and what follows leaves them one');

  assert.deepEqual(Object.keys(CHANGES), Object.keys(SECTIONS));
  await fresh.on(async client => {
    for (const [section, change] of Object.entries(CHANGES)) {
      await client.query('BEGIN');
      await client.query(change);
      const seen = catalogDifferences(now, await catalogOf(client));
      await client.query('ROLLBACK');
      assert(seen.some(line => line.startsWith(`+ ${section} `) || line.startsWith(`- ${section} `)), `${change} is seen among the ${section}: ${seen.join('\n')}`);
    }
  });
  return { history, fresh, relations: now.relations.length, columns: now.columns.length, constraints: now.constraints.length };
}

async function oneBehaviour({ history, fresh }) {
  const suffix = crypto.randomBytes(6).toString('hex');
  const password = crypto.randomBytes(16).toString('hex');
  const roles = { runtime: `nvx_runtime_${suffix}`, reader: `nvx_reader_${suffix}`, writer: `nvx_writer_${suffix}` };
  const as = (where, role) => work => where.on(async client => {
    await client.query(`SET SESSION AUTHORIZATION ${role}`);
    return work(client);
  });
  try {
    const owner = await fresh.on(async client => (await client.query('SELECT current_user AS name')).rows[0].name);
    await fresh.on(async client => {
      for (const role of Object.values(roles)) await client.query(`CREATE ROLE ${role} LOGIN PASSWORD '${password}' NOSUPERUSER NOCREATEDB NOCREATEROLE`);
    });
    for (const where of [history, fresh]) {
      await where.on(async client => {
        await client.query('REVOKE CREATE ON SCHEMA public FROM PUBLIC');
        for (const statement of runtimeGrantStatements({ runtime: roles.runtime, owner, database: where.name })) await client.query(statement);
        for (const statement of nativeGrantStatements(roles)) await client.query(statement);
      });
    }
    /* What the roles hold, by the catalog and by asking as each of them. */
    assert.deepEqual(catalogDifferences(await history.on(catalogOf), await fresh.on(catalogOf)), [], 'the same grants leave the same rights');
    for (const role of Object.values(roles)) {
      assert.deepEqual(await as(fresh, role)(readRuntimeStanding), await as(history, role)(readRuntimeStanding), `${role} stands the same`);
    }
    assert.deepEqual(runtimeDifferences(await as(fresh, roles.runtime)(readRuntimeStanding)), { excess: [], missing: [] }, 'and the service has what it needs, and no more');

    /* A working day at 042, upgraded, and the same rows given to the database the baseline made. */
    const older = await database('upgraded');
    await older.run(directoryOf(upTo(AT_042)));
    const f = identities();
    await older.on(client => seed(client, f));
    await older.run(FROM_001, { allowActiveWriters: true });
    const day = await older.on(snapshot);
    for (const where of [history, fresh]) {
      await where.on(async client => {
        for (const table of Object.keys(day)) {
          const { rows } = await older.on(from => from.query(`SELECT to_jsonb(t) AS row FROM ${table} t`));
          assert(rows.length > 0, `${table} has rows`);
          for (const { row } of rows) await client.query(`INSERT INTO ${table} SELECT (jsonb_populate_record(NULL::${table}, $1)).*`, [row]);
        }
      });
      assert.deepEqual(await where.on(snapshot), day, 'the rows are what they were');
    }

    /* Another tenant beside it, and what each role may then do and see. */
    const [stranger, elsewhere] = [crypto.randomUUID(), crypto.randomUUID()];
    for (const where of [history, fresh]) {
      await where.on(async client => {
        await client.query('INSERT INTO nv_identity_principals(principal_id) VALUES ($1)', [stranger]);
        await client.query(`INSERT INTO nv_account_workspaces(workspace_id, kind, owner_principal_id) VALUES ($1, 'personal', $2)`, [elsewhere, stranger]);
        await client.query(`INSERT INTO nv_account_workspace_members(workspace_id, principal_id, role) VALUES ($1, $2, 'owner')`, [elsewhere, stranger]);
      });
    }
    const asking = principal => [`SELECT set_config('nv.request_principal', '${principal}', true)`];
    const scans = 'SELECT count(*)::int AS n FROM nv_code_scans';
    const findings = 'SELECT count(*)::int AS n FROM nv_code_scan_findings';
    const event = `INSERT INTO nv_asset_audit(audit_id, workspace_id, stage, decision, reason, correlation_id) VALUES (gen_random_uuid(), '${f.workspace}', 'triage', 'record', 'tried', 'tenant-test')`;
    const cases = [
      ['writer', asking(f.owner), scans, [{ n: 4 }]],
      ['writer', asking(f.owner), findings, [{ n: 2 }]],
      ['writer', asking(stranger), scans, [{ n: 0 }]],
      ['writer', asking(stranger), findings, [{ n: 0 }]],
      ['writer', [], scans, [{ n: 0 }]],
      ['writer', [`SELECT set_config('nv.asset_scope', 'system', true)`], scans, [{ n: 4 }]],
      ['writer', asking(stranger), 'SELECT workspace_id FROM nv_account_workspaces', [{ workspace_id: elsewhere }]],
      ['writer', asking(f.owner), event, []],
      ['writer', asking(stranger), event, /^42501: new row violates row-level security policy/],
      ['writer', asking(f.owner), 'DELETE FROM nv_code_scans', /^42501: permission denied/],
      ['reader', asking(f.owner), scans, /^42501: permission denied/],
      ['runtime', [], scans, /^42501: permission denied/],
      ['runtime', [], `UPDATE nv_identity_principals SET status = 'suspended'`, /^42501: NV_IDENTITY_OPERATOR_ONLY/],
      ['runtime', [], `INSERT INTO nv_identity_events(kind, actor) VALUES ('scope.issued', 'operator')`, /^42501: NV_IDENTITY_OPERATOR_ONLY/],
      ['runtime', [], `INSERT INTO nv_schema_migrations(migration_id, checksum) VALUES ('999_mine', 'x')`, /^42501: permission denied/],
      ['owner', [], 'TRUNCATE nv_governance_audit CASCADE', /history is append-only/],
      ['owner', [], 'DELETE FROM nv_identity_principals', /^23000: NV_IDENTITY_IMMUTABLE/],
      ['owner', [], `INSERT INTO nv_account_sessions(session_hash, principal_id, session_epoch, workspace_id, provider, authority, provider_session, verified_until, expires_at)
        VALUES (repeat('a', 64), '${stranger}', 7, '${elsewhere}', 'github', 'github.com', 'one', now(), now() + interval '1 day')`, /^23514: NV_ACCOUNT_SESSION_STANDING/],
      ['owner', [], `UPDATE nv_code_scans SET state = 'succeeded' WHERE state = 'queued'`, /^23514: .*nv_code_scans/]
    ];
    for (const [who, setUp, sql, expected] of cases) {
      const session = who === 'owner' ? owner : roles[who];
      const [there, here] = [await as(history, session)(client => outcome(client, setUp, sql)), await as(fresh, session)(client => outcome(client, setUp, sql))];
      assert.deepEqual(here, there, `${who}: ${sql}`);
      if (expected instanceof RegExp) assert.match(String(here), expected, `${who}: ${sql}`);
      else assert.deepEqual(here, expected, `${who}: ${sql}`);
    }
    return cases.length;
  } finally {
    for (const { drop } of databases.splice(0)) await drop();
    const service = await disposableDatabase('roles');
    const client = await service.client();
    for (const role of Object.values(roles)) await client.query(`DROP ROLE IF EXISTS ${role}`);
    await client.end();
    await service.drop();
  }
}

async function oneLineage() {
  /* A new database, once and again, and two first runs at one time. */
  const first = await database('lineage');
  const together = await Promise.all([first.run(DIRECTORY), first.run(DIRECTORY)]);
  assert.deepEqual(together.map(({ applied }) => applied.length).sort(), [0, 1 + after.length], 'one run makes it, and the other finds it made');
  const whole = [baseline.id, ...ids(after)];
  assert.deepEqual(await first.record(), whole);
  assert.deepEqual(await first.run(DIRECTORY), { applied: [], total: whole.length });
  const standing = { ok: true, expectedLatest: numbered.at(-1).id, missing: [], changed: [], unknown: [] };
  assert.deepEqual(await first.verify(DIRECTORY), standing);

  /* One that 001 began goes on as it began, and is never met by the baseline. */
  const old = await database('lineage');
  await old.run(directoryOf(upTo(AT_042)));
  assert.deepEqual((await old.verify(DIRECTORY)).missing, ids(numbered).filter(id => id > '043'));
  assert.deepEqual((await old.run(DIRECTORY)).applied, ids(numbered).filter(id => id > '043'));
  assert.deepEqual(await old.record(), ids(numbered));
  assert.deepEqual(await old.verify(DIRECTORY), standing);

  /* A release that has no baseline is told of one it does not know, and applies nothing. */
  await assert.rejects(first.run(FROM_001), refusedWith(/migrations this build does not have \(055_baseline\)/));
  assert.deepEqual((await first.verify(FROM_001)).unknown, [baseline.id]);

  /* A record that is not one of the two: half of each, one changed, one missing. Each is undone after it. */
  const put = "INSERT INTO nv_schema_migrations(migration_id, checksum) VALUES ($1, $2)";
  const [begun] = numbered;
  for (const [where, change, values, refusal] of [
    [first, put, [begun.id, begun.checksum], /does not have \(001_sessions\)/],
    [old, put, [baseline.id, baseline.checksum], /does not have \(001_sessions, /],
    [first, `UPDATE nv_schema_migrations SET checksum = repeat('0', 64) WHERE migration_id = $1`, [baseline.id], /checksum mismatch for 055_baseline/],
    [first, 'DELETE FROM nv_schema_migrations WHERE migration_id = $1', [after[0].id], /Migrations after 056_repository_watch are applied and it is not/],
    [first, 'DELETE FROM nv_schema_migrations WHERE $1 <> migration_id', ['none'], /no record of migrations and is not empty/]
  ]) {
    const kept = await where.on(async client => (await client.query('SELECT migration_id, checksum FROM nv_schema_migrations')).rows);
    await where.on(client => client.query(change, values));
    const before = await where.on(catalogOf);
    await assert.rejects(where.run(DIRECTORY, { allowActiveWriters: true }), refusedWith(refusal), change);
    assert.equal((await where.verify(DIRECTORY)).ok, false, change);
    assert.deepEqual(catalogDifferences(before, await where.on(catalogOf)), [], `${change}: nothing was applied`);
    await where.on(async client => {
      await client.query('DELETE FROM nv_schema_migrations');
      for (const { migration_id: id, checksum } of kept) await client.query(put, [id, checksum]);
    });
    assert.deepEqual(await where.verify(DIRECTORY), standing);
  }

  /* What holds anything is not new, whatever it is; what an extension brought is nobody's. */
  for (const [there, said] of [
    ['CREATE TABLE accounts (id int)', 'relation accounts'],
    ['CREATE TABLE nv_sessions (sid text PRIMARY KEY)', 'relation nv_sessions'],
    ['CREATE FUNCTION now_ish() RETURNS timestamptz LANGUAGE sql AS $$ SELECT now() $$', 'function now_ish'],
    [`CREATE TYPE mood AS ENUM ('sad', 'ok')`, 'type mood'],
    ['CREATE TYPE pair AS (one int, other int)', 'type pair'],
    ['CREATE EXTENSION citext', null],
    /* Views, and types that are rows. */
    ['CREATE EXTENSION pg_stat_statements', null],
    ['CREATE EXTENSION tablefunc', null],
    /* A schema no name is looked up in is another's, whatever is there. */
    ['CREATE SCHEMA theirs CREATE TABLE nv_sessions (sid text)', null]
  ]) {
    const held = await database('held');
    await held.on(client => client.query(there));
    /* The backup that has to be there before a migration calls the same databases empty, and refuses the same ones by the same names. */
    const backedUp = held.on(client => withBackupSchema(held.url, {}, async at => at, { connectDatabaseImpl: async () => ({ query: (...asked) => client.query(...asked), end: async () => {} }) }));
    if (said) await assert.rejects(backedUp, new RegExp(`versioned database, or an empty one: this one holds ${said}$`), there);
    else assert.equal(await backedUp, '000_empty', there);
    if (!said) {
      assert.deepEqual((await held.run(DIRECTORY)).applied, whole, there);
      continue;
    }
    await assert.rejects(held.run(DIRECTORY), refusedWith(new RegExp(`is not empty \\(${said}\\)`)), there);
    assert.deepEqual(await held.record(), [], there);
  }

  /* A first run that fails part way leaves its empty record alone, and one cut off between two files goes on from there. */
  const cut = await database('cut');
  await assert.rejects(cut.run(directoryOf([], { id: baseline.id, sql: `${baseline.sql}\nSELECT 1 / 0;\n` })), /division by zero/);
  assert.deepEqual(await cut.record(), []);
  assert.deepEqual((await cut.on(catalogOf)).functions, []);
  assert.deepEqual((await cut.run(BASELINE_ALONE)).applied, [baseline.id]);

  /* From the baseline on, what fences a migration off a plane at work does so as before. */
  const plane = await cut.on(async client => {
    await client.query(`SET application_name = 'nv-native-authority'`);
    await assert.rejects(cut.run(DIRECTORY), /Native writers are active \(0 leased scans, 1 plane sessions\)/);
    return cut.record();
  });
  assert.deepEqual(plane, [baseline.id]);
  assert.deepEqual((await cut.run(DIRECTORY)).applied, ids(after));

  /* In a schema of another name everything is made there, and each function looks there alone. */
  const apart = await database('apart');
  await apart.on(async client => {
    await client.query('CREATE SCHEMA tenant_one');
    await client.query('SET search_path = tenant_one');
    assert.deepEqual((await runMigrations(client, { directory: DIRECTORY, logger: quiet })).applied, whole);
    const { rows: [seen] } = await client.query(`SELECT (SELECT count(*)::int FROM pg_class WHERE relnamespace = 'public'::regnamespace) AS beside,
      (SELECT array_agg(DISTINCT p.proconfig::text) FROM pg_proc p WHERE p.pronamespace = current_schema()::regnamespace) AS pins`);
    assert.equal(seen.beside, 0);
    assert.deepEqual(seen.pins, ['{"search_path=tenant_one, pg_temp"}']);
  });

  /*
   * A database whose record another schema of the search path holds is not new because the first one is empty: a schema
   * named as the role is, made later, comes before public. Nothing is made there, not even a record, which would hide the
   * database's own; and where one was made already, what is beside it says so.
   */
  const hidden = await database('hidden');
  await hidden.run(directoryOf(upTo(AT_042)));
  await hidden.on(async client => {
    await client.query('CREATE SCHEMA "$first"');
    await client.query('SET search_path = "$first", public');
    const inFirst = async () => (await client.query(`SELECT count(*)::int AS n FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = '$first'`)).rows[0].n;
    const running = () => runMigrations(client, { directory: DIRECTORY, logger: quiet });
    await assert.rejects(running(), refusedWith(/record of migrations is in the schema public, and this session makes its tables in \$first/));
    assert.equal(await inFirst(), 0);
    assert.equal((await verifyMigrations(client, { directory: DIRECTORY })).missing[0], '043_scan_progress', 'the record is still the one that is read');
    await client.query('CREATE TABLE "$first".nv_schema_migrations (LIKE public.nv_schema_migrations INCLUDING ALL)');
    const before = await inFirst();
    await assert.rejects(running(), refusedWith(/no record of migrations and is not empty \(function public\.nv_/));
    assert.equal(await inFirst(), before);
  });
  assert.deepEqual(await hidden.record(), ids(upTo(AT_042)));
}

async function main() {
  try {
    const compared = await oneSchema();
    const statements = await oneBehaviour(compared);
    await oneLineage();
    console.log(`baseline tests passed: ${compared.relations} relations, ${compared.columns} columns and ${compared.constraints} constraints are one either way, and ${statements} statements come to the same`);
  } finally {
    for (const { drop } of databases.splice(0)) await drop();
    for (const directory of made) fs.rmSync(directory, { recursive: true, force: true });
  }
}

main().catch(error => {
  console.error(error.stack || error);
  process.exitCode = 1;
});
