'use strict';

/*
 * The runtime role's privileges, as written out and as read back (ADR-101):
 * the statements and the account given of a credential, without a database.
 * test/runtime-role-postgres.test.js runs both against PostgreSQL.
 */
const assert = require('node:assert/strict');
const {
  RUNTIME_TABLE_PRIVILEGES, RUNTIME_REFUSED_PRIVILEGES, RUNTIME_RESTRICTED_TABLES,
  runtimeGrantStatements, readRuntimeStanding, runtimeDifferences, runtimePrivilegesOf
} = require('../apps/api/src/platform/persistence/role-grants.ts');
const { roleSettingStatements } = require('../apps/api/src/platform/persistence/role-settings.ts');
const tool = require('../scripts/db-role-grants.js');
const fs = require('node:fs');
const path = require('node:path');

(async () => {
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
    'GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA "public" TO "nv_runtime"',
    'REVOKE INSERT, UPDATE, DELETE ON "public"."nv_schema_migrations" FROM "nv_runtime"',
    'REVOKE UPDATE, DELETE ON "public"."nv_evidence_chain" FROM "nv_runtime"',
    'REVOKE UPDATE, DELETE ON "public"."nv_identity_events" FROM "nv_runtime"',
    'REVOKE DELETE ON "public"."nv_identity_principals" FROM "nv_runtime"',
    'REVOKE DELETE ON "public"."nv_external_identities" FROM "nv_runtime"',
    'REVOKE DELETE ON "public"."nv_identity_scopes" FROM "nv_runtime"',
    'REVOKE DELETE ON "public"."nv_identity_scope_claims" FROM "nv_runtime"',
    'REVOKE UPDATE, DELETE ON "public"."nv_account_workspaces" FROM "nv_runtime"',
    'REVOKE UPDATE, DELETE ON "public"."nv_account_workspace_members" FROM "nv_runtime"',
    'REVOKE SELECT, INSERT, UPDATE, DELETE ON "public"."nv_asset_issuers" FROM "nv_runtime"',
    'REVOKE SELECT, INSERT, UPDATE, DELETE ON "public"."nv_asset_connections" FROM "nv_runtime"',
    'REVOKE SELECT, INSERT, UPDATE, DELETE ON "public"."nv_asset_proofs" FROM "nv_runtime"',
    'REVOKE SELECT, INSERT, UPDATE, DELETE ON "public"."nv_asset_repositories" FROM "nv_runtime"',
    'REVOKE SELECT, INSERT, UPDATE, DELETE ON "public"."nv_asset_grants" FROM "nv_runtime"',
    'REVOKE SELECT, INSERT, UPDATE, DELETE ON "public"."nv_asset_connect_states" FROM "nv_runtime"',
    'REVOKE SELECT, INSERT, UPDATE, DELETE ON "public"."nv_asset_webhook_deliveries" FROM "nv_runtime"',
    'REVOKE SELECT, INSERT, UPDATE, DELETE ON "public"."nv_asset_audit" FROM "nv_runtime"',
    'REVOKE SELECT, INSERT, UPDATE, DELETE ON "public"."nv_code_scans" FROM "nv_runtime"',
    'REVOKE SELECT, INSERT, UPDATE, DELETE ON "public"."nv_code_scan_findings" FROM "nv_runtime"',
    'REVOKE SELECT, INSERT, UPDATE, DELETE ON "public"."nv_code_scan_files" FROM "nv_runtime"',
    'REVOKE SELECT, INSERT, UPDATE, DELETE ON "public"."nv_code_finding_decisions" FROM "nv_runtime"',
    'REVOKE SELECT, INSERT, UPDATE, DELETE ON "public"."nv_code_scan_inventories" FROM "nv_runtime"',
    'REVOKE SELECT, INSERT, UPDATE, DELETE ON "public"."nv_code_scan_components" FROM "nv_runtime"',
    'REVOKE SELECT, INSERT, UPDATE, DELETE ON "public"."nv_asset_dependency_consents" FROM "nv_runtime"',
    'REVOKE SELECT, INSERT, UPDATE, DELETE ON "public"."nv_dependency_lookup_cache" FROM "nv_runtime"',
    'REVOKE SELECT, INSERT, UPDATE, DELETE ON "public"."nv_code_scan_lookups" FROM "nv_runtime"',
    'REVOKE SELECT, INSERT, UPDATE, DELETE ON "public"."nv_code_scan_finding_advisories" FROM "nv_runtime"',
    'REVOKE ALL ON FUNCTION "public".nv_identity_scope_purge(text) FROM PUBLIC, "nv_runtime"',
    'REVOKE ALL ON ALL SEQUENCES IN SCHEMA "public" FROM "nv_runtime"',
    'GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA "public" TO "nv_runtime"',
    'ALTER DEFAULT PRIVILEGES FOR ROLE "nv_owner" IN SCHEMA "public" GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO "nv_runtime"',
    'ALTER DEFAULT PRIVILEGES FOR ROLE "nv_owner" IN SCHEMA "public" GRANT USAGE, SELECT ON SEQUENCES TO "nv_runtime"',
    ...roleSettingStatements('nv_runtime')
  ]);
  assert(Object.isFrozen(statements));
  const text = statements.join('\n');
  assert(!/\b(TRUNCATE|REFERENCES|TRIGGER|EXECUTE|FUNCTION|CREATE|WITH GRANT OPTION|SUPERUSER|PASSWORD)\b/.test(text.replace(/^REVOKE .*$/gm, '')),
    'nothing is granted but rows, sequences, a connection and the use of the schema; no password is written');
  assert.match(text, /^REVOKE ALL ON ALL TABLES .*\nGRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES/m, 'what the role held is taken away before anything is given');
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

  /* What a table gives: rows, except the ones named; never the three that reach past rows. */
  assert.deepEqual(RUNTIME_TABLE_PRIVILEGES, ['SELECT', 'INSERT', 'UPDATE', 'DELETE']);
  assert.deepEqual(RUNTIME_REFUSED_PRIVILEGES, ['TRUNCATE', 'REFERENCES', 'TRIGGER']);
  assert.deepEqual(runtimePrivilegesOf('nv_sessions'), RUNTIME_TABLE_PRIVILEGES);
  assert.deepEqual(runtimePrivilegesOf('nv_schema_migrations'), ['SELECT']);
  /* The connected assets (038, ADR-112) are the native asset store's alone: the runtime role holds nothing on them. */
  const nativeOnly = ['nv_asset_issuers', 'nv_asset_connections', 'nv_asset_proofs', 'nv_asset_repositories', 'nv_asset_grants', 'nv_asset_connect_states', 'nv_asset_webhook_deliveries', 'nv_asset_audit', 'nv_code_scans', 'nv_code_scan_findings', 'nv_code_scan_files', 'nv_code_finding_decisions', 'nv_code_scan_inventories', 'nv_code_scan_components', 'nv_asset_dependency_consents', 'nv_dependency_lookup_cache', 'nv_code_scan_lookups', 'nv_code_scan_finding_advisories'];
  assert.deepEqual(Object.keys(RUNTIME_RESTRICTED_TABLES), ['nv_schema_migrations', 'nv_evidence_chain', 'nv_identity_events', 'nv_identity_principals', 'nv_external_identities', 'nv_identity_scopes', 'nv_identity_scope_claims', 'nv_account_workspaces', 'nv_account_workspace_members', ...nativeOnly]);
  for (const [table, kept] of Object.entries(RUNTIME_RESTRICTED_TABLES)) {
    assert(kept.every(privilege => RUNTIME_TABLE_PRIVILEGES.includes(privilege)), table);
    assert(nativeOnly.includes(table) ? kept.length === 0 : kept.includes('SELECT'), table);
  }

  /* What is read back, and the account given of it. */
  const row = {
    role: 'nv_runtime', attributes: [], member_of: [], database_create: false, database_temporary: false, schema_create: false, relations_owned: 0, functions_owned: 0,
    owns_directory: false, may_remove: false, unpinned: 0,
    tables: { nv_sessions: ['SELECT', 'INSERT', 'UPDATE', 'DELETE'], ...Object.fromEntries(Object.entries(RUNTIME_RESTRICTED_TABLES).map(([table, kept]) => [table, [...kept]])) }
  };
  const asked = [];
  const reading = answer => ({ query: async (sql, values) => { asked.push({ sql, values }); return { rows: answer ? [answer] : [] }; } });
  const standing = await readRuntimeStanding(reading(row));
  assert.equal(asked.length, 1);
  assert.match(asked[0].sql, /FROM pg_roles r WHERE r\.rolname = current_user/);
  assert(!/\b(INSERT|UPDATE|DELETE|GRANT|REVOKE|ALTER|CREATE|DROP)\s/.test(asked[0].sql.replace(/'[^']*'/g, '')), 'reading a role\'s standing changes nothing');
  assert.deepEqual(runtimeDifferences(standing), { excess: [], missing: [] });
  assert.deepEqual(Object.keys(standing.tables), Object.keys(row.tables).sort());
  await assert.rejects(readRuntimeStanding(reading(null)), /could not be read/);
  const differing = await readRuntimeStanding(reading({
    ...row, attributes: ['CREATEROLE', 'BYPASSRLS'], member_of: ['neon_superuser'], database_create: true, database_temporary: true, schema_create: true,
    relations_owned: 60, functions_owned: 12, owns_directory: true, may_remove: true, unpinned: 2,
    tables: { ...row.tables, nv_sessions: ['SELECT', 'INSERT', 'DELETE', 'TRUNCATE'], nv_schema_migrations: ['SELECT', 'INSERT'], nv_evidence_chain: ['SELECT'] }
  }));
  assert.deepEqual(runtimeDifferences(differing), {
    excess: ['the role is CREATEROLE', 'the role is BYPASSRLS', 'the role is a member of neon_superuser', 'it may create a schema in the database', 'it may create temporary tables',
      'it may define a table or a function in the schema', 'it owns 60 relations of the schema', 'it owns 12 functions of the schema',
      'the schema takes it for the owner, so it may make an operator\'s decisions', 'it may run the removal of a retired scope\'s rows',
      '2 functions of the schema read the session\'s search path', 'INSERT on nv_schema_migrations', 'TRUNCATE on nv_sessions'],
    missing: ['INSERT on nv_evidence_chain', 'UPDATE on nv_sessions']
  });
  const withoutDirectory = await readRuntimeStanding(reading({ ...row, tables: { nv_sessions: row.tables.nv_sessions } }));
  assert.deepEqual(runtimeDifferences(withoutDirectory).missing, Object.keys(RUNTIME_RESTRICTED_TABLES).map(table => `the table ${table}`), 'a database the directory was never migrated into is not the service\'s to run on');

  /* The tool: statements with no connection; a check that reads, tries the one thing it can only try, and rolls it back. */
  const written = await tool.main(['statements', 'nv_runtime', 'nv_owner', 'nvdb'], {}, { connect: () => { throw new Error('statements connect to nothing'); } });
  assert.deepEqual([written.ok, written.statements], [true, statements]);
  await assert.rejects(tool.main(['statements', 'nv_runtime']), /Usage/);
  await assert.rejects(tool.main(['check'], {}), /DATABASE_URL is required/);
  const session = allowTriggersOff => {
    const sent = [];
    return { sent, ended: false, async query(sql) {
      sent.push(String(sql).trim().split(/\s+/).slice(0, 2).join(' '));
      if (/^SET LOCAL session_replication_role/.test(sql) && !allowTriggersOff) throw Object.assign(new Error('permission denied'), { code: '42501' });
      return { rows: /FROM pg_roles/.test(sql) ? [row] : [] };
    }, async end() { this.ended = true; } };
  };
  const refused = session(false);
  assert.deepEqual(await tool.main(['check'], { DATABASE_URL: 'postgresql://fixture' }, { connect: async () => refused }), { command: 'check', ok: true, role: 'nv_runtime', excess: [], missing: [] });
  assert.deepEqual([refused.sent.slice(1), refused.ended], [['BEGIN', 'SET LOCAL', 'ROLLBACK'], true], 'the attempt is made inside a transaction that is rolled back');
  const allowed = session(true);
  assert.deepEqual(await tool.main(['check'], { DATABASE_URL: 'postgresql://fixture' }, { connect: async () => allowed }),
    { command: 'check', ok: false, role: 'nv_runtime', excess: ['it may switch triggers off for its own session'], missing: [] });
  assert.equal(allowed.sent.at(-1), 'ROLLBACK');
  const lacking = { sent: [], async query(sql) {
    if (/^SET LOCAL/.test(sql)) throw Object.assign(new Error('permission denied'), { code: '42501' });
    return { rows: /FROM pg_roles/.test(sql) ? [{ ...row, tables: { ...row.tables, nv_sessions: ['SELECT'] } }] : [] };
  }, async end() {} };
  assert.deepEqual(await tool.main(['check'], { DATABASE_URL: 'postgresql://fixture' }, { connect: async () => lacking }),
    { command: 'check', ok: false, role: 'nv_runtime', excess: [], missing: ['INSERT on nv_sessions', 'UPDATE on nv_sessions', 'DELETE on nv_sessions'] },
    'a credential the service could not run on does not pass either');

  console.log('role grants tests passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
