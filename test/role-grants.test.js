'use strict';

/*
 * The runtime role's privileges, as written out and as read back (ADR-101):
 * the statements and the account given of a credential, without a database.
 * test/runtime-role-postgres.test.js runs both against PostgreSQL.
 */
const assert = require('node:assert/strict');
const {
  NATIVE_READER_TABLES, NATIVE_WRITER_TABLES, RUNTIME_TABLE_PRIVILEGES, RUNTIME_REFUSED_PRIVILEGES, RUNTIME_TABLES, TRIGGERS_OFF,
  nativeGrantStatements, runtimeGrantStatements, readRuntimeStanding, runtimeDifferences, runtimePrivilegesOf
} = require('../apps/api/src/platform/persistence/role-grants.ts');
const { RUNTIME_ROLE_SETTINGS, roleSettingStatements } = require('../apps/api/src/platform/persistence/role-settings.ts');
const tool = require('../scripts/db-role-grants.js');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const root = path.join(__dirname, '..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
/* The tables the native asset store writes (ADR-112): ASSET_WRITER's in assets.rs, less the ones it only reads. */
const writer = read('native/crates/nv-authority-pg/src/assets.rs').split('pub const ASSET_WRITER')[1].split('\n};')[0];
const NATIVE = [...writer.matchAll(/table: "(nv_\w+)",\s*(?:\/\/[^\n]*\s*)*writes: (READ,)?/g)].filter(([, , reads]) => !reads).map(([, table]) => table);
/* What only the tables' owner writes, by hand, and the native asset store reads (ADR-122). */
const OPERATORS = ['nv_asset_site_suspensions'];
/* Every relation the migrations leave, named nv_: each table and view created and not dropped since, and the record of migrations, which the runner makes. */
const live = new Set(['nv_schema_migrations']);
for (const file of fs.readdirSync(path.join(root, 'db', 'migrations')).filter(name => name.endsWith('.sql')).sort()) {
  const sql = read(`db/migrations/${file}`).replace(/--.*$/gm, '');
  for (const [, verb, name] of sql.matchAll(/\b(CREATE (?:TABLE|VIEW)(?: IF NOT EXISTS)?|DROP (?:TABLE|VIEW)(?: IF EXISTS)?) (nv_\w+)/gi)) {
    if (/^CREATE/i.test(verb)) live.add(name); else live.delete(name);
  }
  assert(!/\bRENAME TO\b/i.test(sql), `${file} renames a relation: follow it here`);
}
const server = [];
(function walk(directory) {
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    const file = path.join(directory, entry.name);
    if (entry.isDirectory()) walk(file);
    else if (/\.ts$/.test(entry.name) && entry.name !== 'role-grants.ts') server.push(fs.readFileSync(file, 'utf8'));
  }
})(path.join(root, 'apps', 'api', 'src'));
const serverSql = server.join('\n');
const serviceTables = Object.keys(RUNTIME_TABLES).slice(10);
/* The earlier product's tables, by their families: no code names them any more, and the role keeps them until the migration that drops them (role-grants.ts). */
const EARLIER = /^nv_(?:alpha_|code_audit|exposure_|github_app_|governance_|evidence_chain$|recovery_snapshots$|security_state$|webhooks$)/;

(async () => {
  /*
   * The list is the schema's, exactly: every relation the migrations leave
   * is the service's or the native store's and never both, the service's
   * are each read or written by apps/api/src or the earlier product's, and
   * nothing stale is named.
   */
  assert.equal(NATIVE.length, 51, 'the asset store writes 51 tables');
  for (const table of live) {
    assert.equal(Object.hasOwn(RUNTIME_TABLES, table) + NATIVE.includes(table) + OPERATORS.includes(table), 1, `${table} is the service's, the native store's or the operator's, and one's only`);
  }
  for (const table of OPERATORS) assert.match(writer, new RegExp(`table: "${table}",\\s*writes: READ,`), `the asset store reads ${table} and writes nothing of it`);
  for (const table of [...Object.keys(RUNTIME_TABLES), ...NATIVE]) assert(live.has(table), `${table} is no relation of the schema`);
  const unnamed = Object.keys(RUNTIME_TABLES).filter(table => !new RegExp(`\\b${table}\\b`).test(serverSql));
  assert.deepEqual(unnamed.filter(table => !EARLIER.test(table)), ['nv_identity_actor_keys'], 'the server names every table of its own; the view is read by the schema\'s own function');
  assert.equal(unnamed.filter(table => EARLIER.test(table)).length, 54, 'the earlier product\'s tables that wait for their migration');
  assert.match(read('db/migrations/034_identity_directory.sql'), /CREATE FUNCTION nv_identity_same_actor[^$]*\$\$\n[^$]*FROM nv_identity_actor_keys/, 'which reads it as its caller');

  /* The statements: in order, quoted, the role's privileges taken away whole before they are given, and nothing else. */
  const statements = runtimeGrantStatements({ runtime: 'nv_runtime', owner: 'nv_owner', database: 'nvdb' });
  assert.deepEqual(statements, [
    'GRANT CONNECT, TEMPORARY ON DATABASE "nvdb" TO "nv_owner"',
    'REVOKE TEMPORARY ON DATABASE "nvdb" FROM PUBLIC',
    'REVOKE ALL ON DATABASE "nvdb" FROM "nv_runtime"',
    'GRANT CONNECT ON DATABASE "nvdb" TO "nv_runtime"',
    'REVOKE ALL ON SCHEMA "public" FROM "nv_runtime"',
    'GRANT USAGE ON SCHEMA "public" TO "nv_runtime"',
    'REVOKE ALL ON ALL TABLES IN SCHEMA "public" FROM "nv_runtime"',
    'GRANT SELECT ON "public"."nv_schema_migrations" TO "nv_runtime"',
    'GRANT SELECT, INSERT ON "public"."nv_evidence_chain" TO "nv_runtime"',
    'GRANT SELECT, INSERT ON "public"."nv_identity_events" TO "nv_runtime"',
    'GRANT SELECT, INSERT, UPDATE ON "public"."nv_identity_principals" TO "nv_runtime"',
    'GRANT SELECT, INSERT, UPDATE ON "public"."nv_external_identities" TO "nv_runtime"',
    'GRANT SELECT, INSERT, UPDATE ON "public"."nv_identity_scopes" TO "nv_runtime"',
    'GRANT SELECT, INSERT, UPDATE ON "public"."nv_identity_scope_claims" TO "nv_runtime"',
    'GRANT SELECT, INSERT ON "public"."nv_account_workspaces" TO "nv_runtime"',
    'GRANT SELECT, INSERT ON "public"."nv_account_workspace_members" TO "nv_runtime"',
    'GRANT SELECT ON "public"."nv_identity_actor_keys" TO "nv_runtime"',
    ...serviceTables.map(table => `GRANT SELECT, INSERT, UPDATE, DELETE ON "public"."${table}" TO "nv_runtime"`),
    'REVOKE ALL ON FUNCTION "public".nv_identity_scope_purge(text) FROM PUBLIC, "nv_runtime"',
    'REVOKE ALL ON ALL SEQUENCES IN SCHEMA "public" FROM "nv_runtime"',
    'GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA "public" TO "nv_runtime"',
    'ALTER DEFAULT PRIVILEGES FOR ROLE "nv_owner" IN SCHEMA "public" REVOKE ALL ON TABLES FROM "nv_runtime"',
    'ALTER DEFAULT PRIVILEGES FOR ROLE "nv_owner" IN SCHEMA "public" REVOKE ALL ON SEQUENCES FROM "nv_runtime"',
    ...roleSettingStatements('nv_runtime')
  ]);
  assert(Object.isFrozen(statements));
  const text = statements.join('\n');
  assert(!/\b(TRUNCATE|REFERENCES|TRIGGER|EXECUTE|FUNCTION|CREATE|WITH GRANT OPTION|SUPERUSER|PASSWORD)\b/.test(text.replace(/^REVOKE .*$/gm, '')),
    'nothing is granted but rows, sequences, a connection and the use of the schema; no password is written');
  assert.match(text, /^REVOKE ALL ON ALL TABLES .*\nGRANT SELECT ON "public"\."nv_schema_migrations"/m, 'what the role held is taken away before anything is given');
  assert(!/ON ALL TABLES IN SCHEMA [^\n]* TO /.test(text), 'nothing is given on every table: each table is named');
  assert(!/ALTER DEFAULT PRIVILEGES [^\n]* GRANT /.test(text), 'nothing is given on a table made later');
  for (const table of NATIVE) assert(!text.includes(`"${table}"`), `no statement names ${table}, the native store's`);
  for (const bad of [{ runtime: 'a"; DROP ROLE x; --' }, { runtime: '' }, { runtime: 7 }, { owner: 'o;x' }, { database: 'db name' }, { schema: 'public"' }, { runtime: 'same', owner: 'same' }]) {
    assert.throws(() => runtimeGrantStatements({ runtime: 'nv_runtime', owner: 'nv_owner', database: 'nvdb', ...bad }), TypeError, JSON.stringify(bad));
  }
  assert.deepEqual(runtimeGrantStatements({ runtime: 'r', owner: 'o', database: 'd', schema: 'app' })[5], 'GRANT USAGE ON SCHEMA "app" TO "r"');

  /* 035 puts the owner's rule at the head of the removal of a retired scope's rows, and changes nothing else of 034's function. */
  const migration = name => fs.readFileSync(path.join(__dirname, '..', 'db', 'migrations', name), 'utf8');
  const removal = (sql, opening) => { const from = sql.indexOf(opening); assert(from >= 0, opening); return sql.slice(from + opening.length, sql.indexOf('\nEND $$;\n', from)); };
  const ownersRule = `  IF NOT nv_role_owns_directory() THEN
    RAISE EXCEPTION 'NV_OWNER_ONLY: the rows of a retired scope are removed by the role that owns the directory'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
`;
  const asWritten = removal(migration('034_identity_directory.sql'), 'CREATE FUNCTION nv_identity_scope_purge(key text)');
  const asKept = removal(migration('035_owner_only_decisions.sql'), 'CREATE OR REPLACE FUNCTION nv_identity_scope_purge(key text)');
  assert.equal(asKept.split(ownersRule).length, 2, 'the rule is there once');
  assert.equal(asKept.replace(ownersRule, ''), asWritten, 'and the rest is the function as 034 wrote it');
  assert.match(asKept, /^[^\n]*\nLANGUAGE plpgsql AS \$\$\nDECLARE [^\n]*\nBEGIN\n {2}IF NOT nv_role_owns_directory\(\) THEN\n/, 'at its head, before anything is read or removed');

  /* What a table gives: rows on the tables named, less on some, nothing on any other; never the four that reach past rows. */
  assert.deepEqual(RUNTIME_TABLE_PRIVILEGES, ['SELECT', 'INSERT', 'UPDATE', 'DELETE']);
  assert.deepEqual(RUNTIME_REFUSED_PRIVILEGES, ['TRUNCATE', 'REFERENCES', 'TRIGGER', 'MAINTAIN']);
  assert.deepEqual(runtimePrivilegesOf('nv_sessions'), RUNTIME_TABLE_PRIVILEGES);
  assert.deepEqual(runtimePrivilegesOf('nv_schema_migrations'), ['SELECT']);
  for (const table of [...NATIVE, 'nv_unknown', 'constructor', '__proto__']) assert.deepEqual(runtimePrivilegesOf(table), [], `${table} gives nothing`);
  for (const [table, held] of Object.entries(RUNTIME_TABLES)) assert(held.includes('SELECT') && held.every(privilege => RUNTIME_TABLE_PRIVILEGES.includes(privilege)), table);
  assert(serviceTables.every(table => runtimePrivilegesOf(table) === RUNTIME_TABLE_PRIVILEGES));

  /* What is read back, and the account given of it. */
  const row = {
    role: 'nv_runtime', attributes: [], member_of: [], database_create: false, database_temporary: false, schema_create: false, relations_owned: 0, functions_owned: 0,
    owns_directory: false, may_remove: false, unpinned: 0, defaults: 0, may_disable_triggers: false,
    tables: { ...Object.fromEntries(Object.entries(RUNTIME_TABLES).map(([table, held]) => [table, [...held]])), nv_code_scans: [], nv_future: [] }
  };
  const asked = [];
  const reading = answer => ({ query: async (sql, values) => { asked.push({ sql, values }); return { rows: answer ? [answer] : [] }; } });
  const standing = await readRuntimeStanding(reading(row));
  assert.equal(asked.length, 1);
  assert.match(asked[0].sql, /FROM pg_roles r WHERE r\.rolname = current_user/);
  assert(!/\b(INSERT|UPDATE|DELETE|GRANT|REVOKE|ALTER|CREATE|DROP)\s/.test(asked[0].sql.replace(/'[^']*'/g, '')), 'reading a role\'s standing changes nothing');
  for (const privilege of [...RUNTIME_TABLE_PRIVILEGES, ...RUNTIME_REFUSED_PRIVILEGES]) assert(asked[0].sql.includes(`'${privilege}'`), `${privilege} is asked about`);
  assert.deepEqual(runtimeDifferences(standing), { excess: [], missing: [] });
  assert.deepEqual(Object.keys(standing.tables), Object.keys(row.tables).sort());
  await assert.rejects(readRuntimeStanding(reading(null)), /could not be read/);
  const differing = await readRuntimeStanding(reading({
    ...row, attributes: ['CREATEROLE', 'BYPASSRLS'], member_of: ['neon_superuser'], database_create: true, database_temporary: true, schema_create: true,
    relations_owned: 60, functions_owned: 12, owns_directory: true, may_remove: true, unpinned: 2, defaults: 6, may_disable_triggers: true,
    tables: { ...row.tables, nv_sessions: ['SELECT', 'INSERT', 'DELETE', 'TRUNCATE'], nv_schema_migrations: ['SELECT', 'INSERT'], nv_evidence_chain: ['SELECT'],
      nv_code_scans: ['SELECT', 'INSERT'], nv_future: ['SELECT'] }
  }));
  assert.deepEqual(runtimeDifferences(differing), {
    excess: ['the role is CREATEROLE', 'the role is BYPASSRLS', 'the role is a member of neon_superuser', 'it may create a schema in the database', 'it may create temporary tables',
      'it may define a table or a function in the schema', 'it owns 60 relations of the schema', 'it owns 12 functions of the schema',
      'the schema takes it for the owner, so it may make an operator\'s decisions', 'it may run the removal of a retired scope\'s rows',
      '2 functions of the schema read the session\'s search path', TRIGGERS_OFF, 'the owners\' defaults give it 6 privileges on what is made later',
      'SELECT on nv_code_scans', 'INSERT on nv_code_scans', 'SELECT on nv_future', 'INSERT on nv_schema_migrations', 'TRUNCATE on nv_sessions'],
    missing: ['INSERT on nv_evidence_chain', 'UPDATE on nv_sessions']
  });
  const withoutDirectory = await readRuntimeStanding(reading({ ...row, tables: { nv_sessions: row.tables.nv_sessions } }));
  assert.deepEqual(runtimeDifferences(withoutDirectory).missing, Object.keys(RUNTIME_TABLES).filter(table => table !== 'nv_sessions').map(table => `the table ${table}`), 'a database the directory was never migrated into is not the service\'s to run on');

  /* The tool: statements with no connection; a check that reads, tries the one thing it can only try, and rolls it back. */
  const written = await tool.main(['statements', 'nv_runtime', 'nv_owner', 'nvdb'], {}, { connect: () => { throw new Error('statements connect to nothing'); } });
  assert.deepEqual([written.ok, written.statements], [true, statements]);
  /* The same statements as a file psql runs: what `sql` writes is SQL and nothing else, each statement ended, its first line a comment that says how. */
  const file = await tool.main(['sql', 'nv_runtime', 'nv_owner', 'nvdb'], {}, { connect: () => { throw new Error('sql connects to nothing'); } });
  const [how, ...lines] = file.sql.trimEnd().split('\n');
  assert.match(how, /^-- .*psql --single-transaction -v ON_ERROR_STOP=1/);
  assert.deepEqual(lines, statements.map(statement => `${statement};`));
  const printed = spawnSync(process.execPath, [path.join(root, 'scripts/db-role-grants.js'), 'sql', 'nv_runtime', 'nv_owner', 'nvdb'], { encoding: 'utf8' });
  assert.deepEqual([printed.status, printed.stdout], [0, file.sql], 'the output is the file, not an account of it');
  /*
   * The native plane's two roles: what is given is what the plane holds each of its connections to, table by table and
   * write by write, read from its own source, so a change to one side alone fails here before a plane refuses to start.
   */
  const profile = source => {
    const WRITES = { READ: [], INSERT: ['INSERT'], INSERT_UPDATE: ['INSERT', 'UPDATE'] };
    return Object.fromEntries([...source.matchAll(/table: "(nv_\w+)",\s*(?:\/\/[^\n]*\s*)*writes: (?:&\[([^\]]*)\]|(\w+))/g)].map(([, table, listed, named]) =>
      [table, ['SELECT', ...(named ? WRITES[named] : [...listed.matchAll(/Write::(\w+)/g)].map(([, verb]) => verb.toUpperCase()))]]));
  };
  const reader = read('native/crates/nv-authority-pg/src/lib.rs').split('pub const READER')[1].split('\n};')[0];
  for (const [held, source, tables] of [[NATIVE_READER_TABLES, reader, 5], [NATIVE_WRITER_TABLES, writer, 56]]) {
    assert.equal(Object.keys(profile(source)).length, tables);
    assert.deepEqual(Object.fromEntries(Object.entries(held).sort()), Object.fromEntries(Object.entries(profile(source)).sort()));
  }
  /* The runbook lists them for a reader (NX0_RECONCILIATION 12.6): the same tables with the same writes, or an operator would check a role against another release's. */
  const runbook = read('docs/architecture/mission/NX0_RECONCILIATION.md');
  for (const [held, role] of [[NATIVE_READER_TABLES, '<reader>'], [NATIVE_WRITER_TABLES, '<writer>']]) {
    const listed = [...runbook.matchAll(/`GRANT ([A-Z, ]+) ON (nv_[\w, ]+) TO (<\w+>);`/g)].filter(([, , , to]) => to === role)
      .flatMap(([, verbs, tables]) => tables.split(', ').map(table => [table, verbs.split(', ')]));
    /* The step that fences an earlier plane gives both roles one table before the rest. */
    assert.deepEqual(Object.fromEntries(listed.sort(([one], [other]) => one.localeCompare(other))),
      Object.fromEntries(Object.entries(held).sort(([one], [other]) => one.localeCompare(other))), `the runbook's grants to ${role} are this release's`);
  }
  const native = await tool.main(['native', 'nv_reader', 'nv_writer'], {}, { connect: () => { throw new Error('native connects to nothing'); } });
  assert.equal(native.statements.filter(statement => statement.startsWith('REVOKE ALL ON ALL')).length, 4, 'what they held before is taken back first');
  assert(native.statements.includes('GRANT SELECT, INSERT, DELETE ON "public"."nv_code_scan_manifests" TO "nv_writer"'));
  assert(!native.statements.some(statement => /"nv_reader"$/.test(statement) && /GRANT .*(INSERT|UPDATE|DELETE)/.test(statement)), 'the reader writes nothing');
  const nativeFile = spawnSync(process.execPath, [path.join(root, 'scripts/db-role-grants.js'), 'native', 'nv_reader', 'nv_writer'], { encoding: 'utf8' });
  assert.deepEqual([nativeFile.status, nativeFile.stdout], [0, native.sql]);
  assert.throws(() => nativeGrantStatements({ reader: 'nv_one', writer: 'nv_one' }), /not the writer/);
  assert.throws(() => nativeGrantStatements({ reader: 'nv"; DROP', writer: 'nv_one' }), /named by letters/);
  await assert.rejects(tool.main(['native', 'nv_reader']), /Usage/);
  await assert.rejects(tool.main(['statements', 'nv_runtime']), /Usage/);
  await assert.rejects(tool.main(['sql', 'nv_runtime']), /Usage/);
  await assert.rejects(tool.main(['check'], {}), /DATABASE_URL is required/);
  const given = settings => ({ rows: Object.entries(settings).map(([name, setting]) => ({ name, setting })) });
  const session = (allowTriggersOff, settings = RUNTIME_ROLE_SETTINGS) => {
    const sent = [];
    return { sent, ended: false, async query(sql) {
      sent.push(String(sql).trim().split(/\s+/).slice(0, 2).join(' '));
      if (/^SET LOCAL session_replication_role/.test(sql) && !allowTriggersOff) throw Object.assign(new Error('permission denied'), { code: '42501' });
      if (/^SELECT current_database\(\)/.test(sql)) return { rows: [{ database: 'nv_restored' }] };
      if (/FROM pg_settings/.test(sql)) return given(settings);
      return { rows: /FROM pg_roles/.test(sql) ? [row] : [] };
    }, async end() { this.ended = true; } };
  };
  const refused = session(false);
  /* It says which database it asked: after a restore the same role may stand on two. */
  const database = 'nv_restored';
  assert.deepEqual(await tool.main(['check'], { DATABASE_URL: 'postgresql://fixture' }, { connect: async () => refused }), { command: 'check', ok: true, database, role: 'nv_runtime', excess: [], missing: [], differing: [] });
  assert.deepEqual([refused.sent.slice(3), refused.ended], [['BEGIN', 'SET LOCAL', 'ROLLBACK'], true], 'the attempt is made inside a transaction that is rolled back');
  /* The grants came back with a restore and the role's own settings did not: a role made anew has none, and no backup of one database carries them. */
  const unset = await tool.main(['check'], { DATABASE_URL: 'postgresql://fixture' }, { connect: async () => session(false, { ...RUNTIME_ROLE_SETTINGS, jit: 'on', statement_timeout: '0' }) });
  assert.deepEqual([unset.ok, unset.excess, unset.missing, unset.differing],
    [false, [], [], [{ name: 'jit', expected: 'off', actual: 'on' }, { name: 'statement_timeout', expected: '10000', actual: '0' }]]);
  const allowed = session(true);
  assert.deepEqual(await tool.main(['check'], { DATABASE_URL: 'postgresql://fixture' }, { connect: async () => allowed }),
    { command: 'check', ok: false, database, role: 'nv_runtime', excess: [TRIGGERS_OFF], missing: [], differing: [] });
  assert.equal(allowed.sent.at(-1), 'ROLLBACK');
  const both = session(true);
  const plain = both.query.bind(both);
  both.query = async sql => (/FROM pg_roles/.test(sql) ? { rows: [{ ...row, may_disable_triggers: true }] } : plain(sql));
  assert.deepEqual((await tool.main(['check'], { DATABASE_URL: 'postgresql://fixture' }, { connect: async () => both })).excess, [TRIGGERS_OFF], 'read and tried, it is said once');
  const lacking = { sent: [], async query(sql) {
    if (/^SET LOCAL/.test(sql)) throw Object.assign(new Error('permission denied'), { code: '42501' });
    if (/^SELECT current_database\(\)/.test(sql)) return { rows: [{ database }] };
    if (/FROM pg_settings/.test(sql)) return given(RUNTIME_ROLE_SETTINGS);
    return { rows: /FROM pg_roles/.test(sql) ? [{ ...row, tables: { ...row.tables, nv_sessions: ['SELECT'] } }] : [] };
  }, async end() {} };
  assert.deepEqual(await tool.main(['check'], { DATABASE_URL: 'postgresql://fixture' }, { connect: async () => lacking }),
    { command: 'check', ok: false, database, role: 'nv_runtime', excess: [], missing: ['INSERT on nv_sessions', 'UPDATE on nv_sessions', 'DELETE on nv_sessions'], differing: [] },
    'a credential the service could not run on does not pass either');

  console.log('role grants tests passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
