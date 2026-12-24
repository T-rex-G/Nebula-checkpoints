'use strict';

/*
 * The service as a role that owns nothing (ADR-101).
 *
 * Two roles on a real PostgreSQL. The owner defines the schema, migrates and
 * makes an operator's decisions. The runtime role is made by the statements
 * scripts/db-role-grants.js writes out, and is what the service connects as.
 *
 *   - The tool's own check passes for the runtime role and names what the
 *     owner's credential may do that the service's must not.
 *   - As the runtime role the directory signs people in, issues their scopes
 *     and takes a held key their own provider id derives. The database works
 *     that key out for itself, and the two derivations are held equal here.
 *   - As the runtime role nothing is decided: no release of a key a provider
 *     id does not derive, no hold, retirement, removal, suspension or
 *     sign-out, no record written as an operator, no change to the record of
 *     migrations, no rewriting of the evidence chain. Each is refused by the
 *     schema's own rule, also when the privilege is granted on purpose.
 *   - What the owner defines later gives it nothing, and a default an earlier
 *     release's statements left it is taken back when they run again. The
 *     asset store's tables give it nothing, whatever scope its session names.
 *   - It cannot take the rules away: not by disabling a trigger, replacing a
 *     function, switching triggers off for its session, or putting a
 *     temporary table in front of the one a rule reads.
 *   - The owner still decides, and the real server serves as the runtime role.
 *
 * Every account, login and credential here is synthetic.
 */

const { serverEntry } = require('./helpers/server-entry');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { Client, Pool } = require('pg');
const { freePort } = require('./helpers/free-port');
const { runMigrations } = require('../apps/api/src/platform/persistence/migrations.ts');
const { hashJson } = require('../apps/api/src/platform/values/stable-hash.ts');
const { runtimeGrantStatements, readRuntimeStanding, runtimeDifferences, RUNTIME_TABLES, TRIGGERS_OFF } = require('../apps/api/src/platform/persistence/role-grants.ts');
const { RUNTIME_ROLE_SETTINGS } = require('../apps/api/src/platform/persistence/role-settings.ts');
const { createIdentityDirectory, legacyNameKeys, providerIdentityKey, providerSubject } = require('../apps/api/src/modules/identity-access/index.ts');
const grantsTool = require('../scripts/db-role-grants.js');
const { main: operator } = require('../scripts/identity-directory.js');
const { verifyAlphaPrivacyPurge } = require('./alpha-privacy-purge-postgres');

const root = path.join(__dirname, '..');
const ADMIN = process.env.NV_TEST_DATABASE_URL;
assert(ADMIN, 'NV_TEST_DATABASE_URL must name a disposable local PostgreSQL test service');
const tag = crypto.randomBytes(5).toString('hex');
const DATABASE = `nv_runtime_role_${tag}`;
const OWNER = `nv_rr_owner_${tag}`;
const RUNTIME = `nv_rr_runtime_${tag}`;
const secretOf = () => crypto.randomBytes(18).toString('hex');
const urlAs = (role, password) => { const url = new URL(ADMIN); url.pathname = `/${DATABASE}`; url.username = role; url.password = password; url.searchParams.set('sslmode', 'disable'); return url.toString(); };
const person = (id, login) => ({ provider: 'github', providerAccountId: id, login });
const keyOf = account => providerIdentityKey(account, { perAuthorizer: true });
const loginKey = login => hashJson({ provider: 'github', baseUrl: '', login });
const request = account => ({ subject: providerSubject(account), issuedKey: keyOf(account), legacyKeys: legacyNameKeys(account) });
const decided = { actor: 'fixture-operator', reason: 'decided in the runtime role regression' };
const refusedAs = (code, pattern) => error => { assert.equal(error.code, code, error.message); if (pattern) assert.match(String(error.message), pattern); return true; };
const OPERATOR_ONLY = refusedAs('42501', /NV_IDENTITY_OPERATOR_ONLY/);
const OWNER_ONLY = refusedAs('42501', /NV_OWNER_ONLY/);
const DENIED = refusedAs('42501');
let child;
let logs = '';

async function onAdmin(work) { const admin = new Client({ connectionString: ADMIN }); await admin.connect(); try { return await work(admin); } finally { await admin.end(); } }

async function main() {
  const [ownerPassword, runtimePassword] = [secretOf(), secretOf()];
  let owner;
  let runtime;
  await onAdmin(async admin => {
    await admin.query(`CREATE ROLE ${OWNER} LOGIN PASSWORD '${ownerPassword}' NOSUPERUSER CREATEROLE`);
    await admin.query(`CREATE DATABASE ${DATABASE} OWNER ${OWNER}`);
  });
  try {
    owner = new Pool({ connectionString: urlAs(OWNER, ownerPassword), max: 3 });
    owner.on('error', () => {});
    const migrator = await owner.connect();
    await runMigrations(migrator, { directory: path.join(root, 'db/migrations'), logger: null });
    migrator.release();
    /* History an earlier release kept: under a login, under the id of an account that has not signed in yet, and a key rows are kept under that no scope names. */
    const LOGIN_KEY = loginKey('runtime-fixture');
    const first = person(8101, 'runtime-fixture');
    const earlierById = person(8202, 'runtime-earlier');
    const UNREGISTERED = 'c'.repeat(64);
    await owner.query(`INSERT INTO nv_identity_scopes(scope_key,state,origin,basis) VALUES ($1,'held','legacy','migration'),($2,'held','legacy','migration')`, [LOGIN_KEY, keyOf(earlierById)]);
    await owner.query(`INSERT INTO nv_security_state(identity_key,state) VALUES ($1,'{}'),($2,'{}')`, [LOGIN_KEY, UNREGISTERED]);
    await owner.query(`INSERT INTO nv_evidence_chain(repo_key,kind,record_id,previous_hash,record_hash,payload_hash) VALUES ('safety:' || $1,'safety-change','r1','0','h1','p1')`, [LOGIN_KEY]);

    /* 1. The runtime role, made by the statements the tool writes out and by nothing else. */
    await owner.query(`CREATE ROLE ${RUNTIME} LOGIN PASSWORD '${runtimePassword}'`);
    const statements = (await grantsTool.main(['statements', RUNTIME, OWNER, DATABASE])).statements;
    for (const statement of statements) await owner.query(statement);
    /* Again, whole and in one transaction, as psql --single-transaction runs the file the tool writes. */
    await owner.query((await grantsTool.main(['sql', RUNTIME, OWNER, DATABASE])).sql);
    runtime = new Pool({ connectionString: urlAs(RUNTIME, runtimePassword), max: 3 });
    runtime.on('error', () => {});
    assert.equal((await runtime.query('SELECT current_user AS role')).rows[0].role, RUNTIME);

    /* 2. The tool's check: nothing in excess and nothing missing for the runtime role; the owner's credential is told what it may do. */
    const checked = await grantsTool.main(['check'], { DATABASE_URL: urlAs(RUNTIME, runtimePassword) });
    assert.deepEqual({ ok: checked.ok, role: checked.role, excess: checked.excess, missing: checked.missing }, { ok: true, role: RUNTIME, excess: [], missing: [] });
    /* A role made anew, as a restore into another project needs, has every grant again and none of its settings: that does not pass, and the tool's own statements put it right. */
    await owner.query(`ALTER ROLE ${RUNTIME} RESET ALL`);
    const unset = await grantsTool.main(['check'], { DATABASE_URL: urlAs(RUNTIME, runtimePassword) });
    assert.deepEqual([unset.ok, unset.excess, unset.missing, unset.differing.map(one => one.name)], [false, [], [], Object.keys(RUNTIME_ROLE_SETTINGS)]);
    await owner.query((await grantsTool.main(['sql', RUNTIME, OWNER, DATABASE])).sql);
    assert.equal((await grantsTool.main(['check'], { DATABASE_URL: urlAs(RUNTIME, runtimePassword) })).ok, true);
    const asOwner = await grantsTool.main(['check'], { DATABASE_URL: urlAs(OWNER, ownerPassword) });
    assert.equal(asOwner.ok, false);
    for (const expected of ['the role is CREATEROLE', 'it may create temporary tables', 'it may define a table or a function in the schema',
      'the schema takes it for the owner, so it may make an operator\'s decisions', 'it may run the removal of a retired scope\'s rows',
      'TRUNCATE on nv_sessions', 'DELETE on nv_evidence_chain', 'INSERT on nv_schema_migrations']) {
      assert(asOwner.excess.includes(expected), `the owner's credential is told: ${expected}`);
    }
    assert(asOwner.excess.some(line => /^it owns \d+ relations of the schema$/.test(line)));
    const standing = await readRuntimeStanding(runtime);
    assert.deepEqual(standing.tables.nv_schema_migrations, ['SELECT']);
    assert.deepEqual(standing.tables.nv_evidence_chain, ['SELECT', 'INSERT']);
    assert.deepEqual(standing.tables.nv_sessions, ['SELECT', 'INSERT', 'UPDATE', 'DELETE']);
    assert.equal(standing.functionsReadingTheSessionPath, 0, 'every function of the schema reads the schema\'s own tables: a migration that adds one pins its search path');
    /* A privilege given back by hand is reported. */
    await owner.query(`GRANT DELETE ON nv_identity_events TO ${RUNTIME}`);
    assert.deepEqual(runtimeDifferences(await readRuntimeStanding(runtime)).excess, ['DELETE on nv_identity_events']);
    await owner.query(`REVOKE DELETE ON nv_identity_events FROM ${RUNTIME}`);
    await owner.query(`REVOKE UPDATE ON nv_sessions FROM ${RUNTIME}`);
    assert.deepEqual(runtimeDifferences(await readRuntimeStanding(runtime)).missing, ['UPDATE on nv_sessions']);
    await owner.query(`GRANT UPDATE ON nv_sessions TO ${RUNTIME}`);
    /* So is what reaches it another way: the owner's defaults to everybody, the setting that stops triggers, and PostgreSQL 17's MAINTAIN. */
    const excess = async () => runtimeDifferences(await readRuntimeStanding(runtime)).excess;
    await owner.query(`ALTER DEFAULT PRIVILEGES FOR ROLE ${OWNER} IN SCHEMA public GRANT SELECT, INSERT ON TABLES TO PUBLIC`);
    assert.deepEqual(await excess(), ['the owners\' defaults give it 2 privileges on what is made later']);
    await owner.query(`ALTER DEFAULT PRIVILEGES FOR ROLE ${OWNER} IN SCHEMA public REVOKE SELECT, INSERT ON TABLES FROM PUBLIC`);
    await onAdmin(admin => admin.query(`GRANT SET ON PARAMETER session_replication_role TO ${RUNTIME}`));
    try {
      assert.deepEqual(await excess(), [TRIGGERS_OFF]);
      assert.deepEqual((await grantsTool.main(['check'], { DATABASE_URL: urlAs(RUNTIME, runtimePassword) })).excess, [TRIGGERS_OFF]);
    } finally {
      await onAdmin(admin => admin.query(`REVOKE SET ON PARAMETER session_replication_role FROM ${RUNTIME}`));
    }
    if (Number((await owner.query('SHOW server_version_num')).rows[0].server_version_num) >= 170000) {
      await owner.query(`GRANT MAINTAIN ON nv_sessions TO ${RUNTIME}`);
      assert.deepEqual(await excess(), ['MAINTAIN on nv_sessions']);
      await owner.query(`REVOKE MAINTAIN ON nv_sessions FROM ${RUNTIME}`);
    }
    assert.deepEqual(await excess(), []);

    /* 3. The key a provider's ids derive, worked out by the database, is the one the service works out. */
    const derived = async account => {
      const subject = providerSubject(account);
      return (await runtime.query('SELECT nv_identity_derived_key($1,$2,$3) AS key', [subject.provider, subject.authority, subject.connection])).rows[0].key;
    };
    for (const account of [first, earlierById, person(1, 'one'), person(9007199254740991, 'largest'),
      { provider: 'github', authMethod: 'github-app', installationId: 61, installationAccountId: 7, authorizedById: 8101, authorizedByLogin: 'runtime-fixture' },
      { provider: 'github', authMethod: 'github-app', installationId: 990001, installationAccountId: 880002, authorizedById: 770003, authorizedByLogin: 'other' }]) {
      assert.equal(await derived(account), keyOf(account), `the database derives the key of ${JSON.stringify(account)} as the service does`);
    }
    assert.equal((await runtime.query(`SELECT nv_identity_derived_key('github','github.com','account:user_2fixture') AS key`)).rows[0].key, null, 'a connection of another shape derives no key');

    /* 4. As the runtime role the directory signs people in. */
    const asService = createIdentityDirectory({ pool: () => runtime });
    const asOperator = createIdentityDirectory({ pool: () => owner });
    const admitted = await asService.admit(request(first));
    assert.equal(admitted.scopeKey, keyOf(first));
    assert.deepEqual((await owner.query('SELECT state,basis FROM nv_identity_scopes WHERE scope_key=$1', [admitted.scopeKey])).rows, [{ state: 'owned', basis: 'provider-id' }]);
    const earlier = await asService.admit(request(earlierById));
    assert.deepEqual([(await owner.query('SELECT state,basis,origin FROM nv_identity_scopes WHERE scope_key=$1', [keyOf(earlierById)])).rows[0], earlier.scopeKey],
      [{ state: 'owned', basis: 'provider-id', origin: 'legacy' }, keyOf(earlierById)], 'a held key the account\'s own provider id derives is taken by the service, as before');
    assert.equal((await owner.query(`SELECT count(*)::int AS n FROM nv_identity_scope_claims WHERE scope_key=$1`, [LOGIN_KEY])).rows[0].n, 1, 'and signing in under the login is recorded as a claim');
    const sessionOf = (pool, sid, keys, principals) => pool.query('INSERT INTO nv_sessions(sid,data,identity_keys,principal_ids,updated) VALUES ($1,$2,$3::text[],$4::uuid[],now())', [sid, 'sealed', keys, principals]);
    await sessionOf(runtime, 'runtime-own', [admitted.scopeKey], [admitted.principalId]);
    await assert.rejects(sessionOf(runtime, 'runtime-held', [LOGIN_KEY], [admitted.principalId]), refusedAs('23514', /NV_SESSION_SCOPE_UNOWNED/));

    /* 5. As the runtime role nothing is decided: through the directory, and by its own statements. */
    await assert.rejects(asService.releaseScope({ scopeKey: LOGIN_KEY, principalId: admitted.principalId, retireCurrent: true, ...decided }), OPERATOR_ONLY);
    /* An operator's hold is not undone by the service, though the account's own provider id derives the key. */
    await asOperator.settleScope({ scopeKey: keyOf(earlierById), state: 'held', ...decided });
    await assert.rejects(runtime.query(
      `UPDATE nv_identity_scopes SET state='owned',basis='provider-id',principal_id=$2,provider='github',authority='github.com',subject='8202',connection='account:8202' WHERE scope_key=$1`,
      [keyOf(earlierById), earlier.principalId]), OPERATOR_ONLY, 'an operator\'s hold is not undone by the service');
    /* A key the migration held and the account's id derives is taken as the provider id's: not written down as an operator's release, and not the service's to change once owned. */
    const later = person(8303, 'runtime-later');
    const laterPrincipal = crypto.randomUUID();
    await owner.query(`INSERT INTO nv_identity_scopes(scope_key,state,origin,basis) VALUES ($1,'held','legacy','migration')`, [keyOf(later)]);
    await runtime.query('INSERT INTO nv_identity_principals(principal_id) VALUES ($1)', [laterPrincipal]);
    await runtime.query(`INSERT INTO nv_external_identities(provider,authority,subject,principal_id,login) VALUES ('github','github.com','8303',$1,'runtime-later')`, [laterPrincipal]);
    const takeLater = basis => runtime.query(
      `UPDATE nv_identity_scopes SET state='owned',basis=$3,principal_id=$2,provider='github',authority='github.com',subject='8303',connection='account:8303' WHERE scope_key=$1`, [keyOf(later), laterPrincipal, basis]);
    await assert.rejects(takeLater('operator'), OPERATOR_ONLY, 'the service does not record a release as an operator\'s');
    await takeLater('provider-id');
    await assert.rejects(runtime.query('UPDATE nv_identity_scopes SET state_changed_at=now() WHERE scope_key=$1', [keyOf(later)]), OPERATOR_ONLY, 'and a scope that is owned is not the service\'s to change');
    await assert.rejects(asService.settleScope({ scopeKey: admitted.scopeKey, state: 'held', ...decided }), OPERATOR_ONLY);
    await assert.rejects(asService.settleScope({ scopeKey: LOGIN_KEY, state: 'retired', ...decided }), OPERATOR_ONLY);
    await assert.rejects(asService.setPrincipalStatus({ principalId: admitted.principalId, status: 'suspended', ...decided }), OPERATOR_ONLY);
    await assert.rejects(asService.revokeSessions({ principalId: admitted.principalId, ...decided }), OPERATOR_ONLY);
    const own = [admitted.principalId, 'github', 'github.com', '8101'];
    const take = (key, connection, basis = 'provider-id') => runtime.query(
      `UPDATE nv_identity_scopes SET state='owned',basis=$6,principal_id=$2,provider=$3,authority=$4,subject=$5,connection=$7 WHERE scope_key=$1`, [key, ...own, basis, connection]);
    await assert.rejects(take(LOGIN_KEY, 'account:8101'), OPERATOR_ONLY, 'history under a login is not taken by calling it the provider id\'s');
    await assert.rejects(take(LOGIN_KEY, 'account:8101', 'operator'), OPERATOR_ONLY);
    /* Held history is the operator's to release whether or not a row is kept under it yet: an empty key is not a free one. */
    const EMPTY_HELD = 'e'.repeat(64);
    await owner.query(`INSERT INTO nv_identity_scopes(scope_key,state,origin,basis) VALUES ($1,'held','legacy','migration')`, [EMPTY_HELD]);
    await assert.rejects(take(EMPTY_HELD, 'account:8101'), refusedAs('42501', /NV_IDENTITY_OPERATOR_ONLY: held history is released by the service only where/),
      'held history nothing is kept under is not taken under a key the account\'s provider id does not derive');
    assert.deepEqual((await owner.query(`SELECT state,basis,principal_id FROM nv_identity_scopes WHERE scope_key=$1`, [EMPTY_HELD])).rows, [{ state: 'held', basis: 'migration', principal_id: null }]);
    await assert.rejects(take(LOGIN_KEY, 'account:8202'), refusedAs('23000', /NV_IDENTITY_CONNECTION/), 'nor by naming another account\'s connection');
    await assert.rejects(runtime.query(`UPDATE nv_identity_scopes SET state='held',basis='operator' WHERE scope_key=$1`, [admitted.scopeKey]), OPERATOR_ONLY);
    await assert.rejects(runtime.query(`UPDATE nv_identity_scopes SET state='retired',basis='operator' WHERE scope_key=$1`, [LOGIN_KEY]), OPERATOR_ONLY);
    const issue = key => runtime.query(
      `INSERT INTO nv_identity_scopes(scope_key,state,origin,basis,principal_id,provider,authority,subject,connection) VALUES ($1,'owned','issued','provider-id',$2,$3,$4,$5,'account:8101')`, [key, ...own]);
    await assert.rejects(issue(UNREGISTERED), OPERATOR_ONLY, 'a scope the service issues is not one rows are already kept under');
    await assert.rejects(runtime.query(`INSERT INTO nv_identity_scopes(scope_key,state,origin,basis) VALUES ($1,'held','issued','operator')`, ['d'.repeat(64)]), OPERATOR_ONLY);
    await assert.rejects(runtime.query('UPDATE nv_identity_principals SET status=$2 WHERE principal_id=$1', [admitted.principalId, 'closed']), OPERATOR_ONLY);
    await assert.rejects(runtime.query('UPDATE nv_identity_principals SET session_epoch=session_epoch+1 WHERE principal_id=$1', [admitted.principalId]), OPERATOR_ONLY);
    for (const actor of ['operator:forged', 'migration:034', 'system']) {
      await assert.rejects(runtime.query(`INSERT INTO nv_identity_events(kind,actor,scope_key,detail) VALUES ('scope.released',$1,$2,'{}')`, [actor, LOGIN_KEY]), OPERATOR_ONLY,
        `the service does not write the record as ${actor}`);
    }
    await assert.rejects(runtime.query('SELECT * FROM nv_identity_scope_purge($1)', [LOGIN_KEY]), DENIED);
    await assert.rejects(runtime.query('DELETE FROM nv_identity_events'), DENIED);
    assert.deepEqual((await owner.query(`SELECT state,basis FROM nv_identity_scopes WHERE scope_key=$1`, [LOGIN_KEY])).rows, [{ state: 'held', basis: 'migration' }], 'the history under the login is as the migration left it');

    /* 6. The record of migrations and the evidence chain: by privilege, and by the schema's rule when the privilege is given on purpose. */
    const forged = () => runtime.query(`INSERT INTO nv_schema_migrations(migration_id,checksum) VALUES ('999_forged', repeat('0',64))`);
    const rewritten = [
      () => runtime.query(`UPDATE nv_schema_migrations SET checksum=repeat('0',64)`), () => runtime.query('DELETE FROM nv_schema_migrations'),
      () => runtime.query(`UPDATE nv_evidence_chain SET record_hash='rewritten'`), () => runtime.query('DELETE FROM nv_evidence_chain')
    ];
    await assert.rejects(forged(), DENIED);
    for (const attempt of rewritten) await assert.rejects(attempt(), DENIED);
    await owner.query(`GRANT ALL ON nv_schema_migrations, nv_evidence_chain TO ${RUNTIME}`);
    /* A restore leaves every role the call of the removal, because a backup carries no privileges. The function refuses the service all the same, before it reads or removes anything. */
    await owner.query('GRANT EXECUTE ON FUNCTION nv_identity_scope_purge(text) TO PUBLIC');
    assert.deepEqual(runtimeDifferences(await readRuntimeStanding(runtime)).excess.filter(line => /removal/.test(line)), ['it may run the removal of a retired scope\'s rows']);
    for (const key of [LOGIN_KEY, UNREGISTERED, admitted.scopeKey]) {
      await assert.rejects(runtime.query('SELECT * FROM nv_identity_scope_purge($1)', [key]), refusedAs('42501', /NV_OWNER_ONLY: the rows of a retired scope/), 'the removal is the owner\'s by rule, whoever may call it');
    }
    await assert.rejects(forged(), OWNER_ONLY);
    for (const attempt of rewritten) await assert.rejects(attempt(), OWNER_ONLY);
    await assert.rejects(runtime.query('TRUNCATE nv_schema_migrations'), OWNER_ONLY);
    await assert.rejects(runtime.query('TRUNCATE nv_evidence_chain'), OWNER_ONLY);
    for (const statement of statements) await owner.query(statement);
    assert.deepEqual(runtimeDifferences(await readRuntimeStanding(runtime)), { excess: [], missing: [] }, 'the statements, run again, take back what was given by hand');
    await runtime.query(`INSERT INTO nv_evidence_chain(repo_key,kind,record_id,previous_hash,record_hash,payload_hash) VALUES ('safety:' || $1,'safety-change','r1','0','h1','p1')`, [admitted.scopeKey]);

    /*
     * What the owner defines later gives the runtime role nothing: a table defined after the statements ran, and one defined
     * after an earlier release's statements left the role a default on what is made later, once the statements have run again.
     */
    const definedLater = async () => {
      await owner.query('CREATE TABLE nv_future_probe (id int PRIMARY KEY)');
      try {
        await assert.rejects(runtime.query('SELECT id FROM nv_future_probe'), DENIED, 'a table the owner defines later gives the runtime role nothing');
      } finally {
        await owner.query('DROP TABLE nv_future_probe');
      }
    };
    const defaultsNaming = async role => (await owner.query(
      'SELECT count(*)::int AS n FROM pg_default_acl d, aclexplode(d.defaclacl) a WHERE a.grantee = $1::regrole::oid', [role])).rows[0].n;
    await definedLater();
    await owner.query(`ALTER DEFAULT PRIVILEGES FOR ROLE ${OWNER} IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO ${RUNTIME}`);
    assert.equal(await defaultsNaming(RUNTIME), 4);
    assert.deepEqual(runtimeDifferences(await readRuntimeStanding(runtime)).excess, ['the owners\' defaults give it 4 privileges on what is made later'],
      'the check names the default an earlier release left');
    for (const statement of statements) await owner.query(statement);
    assert.equal(await defaultsNaming(RUNTIME), 0, 'the statements, run again, take back the default an earlier release left');
    assert.deepEqual(runtimeDifferences(await readRuntimeStanding(runtime)), { excess: [], missing: [] });
    await definedLater();
    /* The asset store's tables give it nothing either, whatever its session says of the scope their row policies read. */
    const scoped = await runtime.connect();
    try {
      await scoped.query(`SET nv.asset_scope = 'system'`);
      await assert.rejects(scoped.query('DELETE FROM nv_dependency_lookup_cache'), DENIED, 'the runtime role removes no kept lookup answer, whatever scope it names (044)');
    } finally { scoped.release(true); }

    /* 7. The rules cannot be taken away by the role they bind. */
    for (const [what, statement] of [
      ['disabling the session rule', 'ALTER TABLE nv_sessions DISABLE TRIGGER nv_sessions_scope_guard'],
      ['dropping the decision rule', 'DROP TRIGGER nv_identity_scopes_decision ON nv_identity_scopes'],
      ['replacing the owner test', `CREATE OR REPLACE FUNCTION nv_role_owns_directory() RETURNS boolean LANGUAGE sql AS 'SELECT true'`],
      ['switching triggers off for its session', 'SET session_replication_role = replica'],
      ['defining a table', 'CREATE TABLE nv_runtime_probe (id int)'],
      ['a temporary table', 'CREATE TEMP TABLE nv_identity_scopes (scope_key text)'],
      ['emptying a table', 'TRUNCATE nv_sessions'],
      ['becoming the owner', `SET ROLE ${OWNER}`],
      ['giving itself the right to make roles', `ALTER ROLE ${RUNTIME} CREATEROLE`]
    ]) {
      await assert.rejects(runtime.query(statement), error => { assert.match(String(error.code), /^(42501|0LP01|42704)$/, `${what}: ${error.code} ${error.message}`); return true; }, what);
    }
    /* It holds its privileges without the right to pass them on: asked to, PostgreSQL grants nothing and says so in a warning. */
    await runtime.query('GRANT SELECT ON nv_sessions TO PUBLIC');
    assert.equal((await owner.query(`SELECT count(*)::int AS n FROM information_schema.role_table_grants WHERE table_name='nv_sessions' AND grantee='PUBLIC'`)).rows[0].n, 0);
    /* Were temporary tables allowed after all, one in front of the directory's own would not be read by the rule. */
    await owner.query(`GRANT TEMPORARY ON DATABASE ${DATABASE} TO ${RUNTIME}`);
    const shadowing = await runtime.connect();
    try {
      await shadowing.query(`CREATE TEMP TABLE nv_identity_scopes AS SELECT $1::text AS scope_key, 'owned'::text AS state, 'provider-id'::text AS basis, $2::uuid AS principal_id`, [LOGIN_KEY, admitted.principalId]);
      await shadowing.query(`CREATE TEMP TABLE nv_identity_principals AS SELECT $1::uuid AS principal_id, 'active'::text AS status`, [admitted.principalId]);
      await assert.rejects(shadowing.query('INSERT INTO public.nv_sessions(sid,data,identity_keys,principal_ids,updated) VALUES ($1,$2,$3::text[],$4::uuid[],now())', ['shadowed', 'sealed', [LOGIN_KEY], [admitted.principalId]]),
        refusedAs('23514', /NV_SESSION_SCOPE_UNOWNED/), 'the session rule reads the schema\'s table, not the session\'s');
    } finally { shadowing.release(true); }
    await owner.query(`REVOKE TEMPORARY ON DATABASE ${DATABASE} FROM ${RUNTIME}`);

    /*
     * What stays the service's: in invitation mode it carries out a tester's deletion itself, with the governance records
     * that deletion authorises inside its own transaction. The whole of it, its fixtures included, runs as the runtime role.
     */
    await verifyAlphaPrivacyPurge(urlAs(RUNTIME, runtimePassword));

    /* 8. The owner decides, through the same directory, and the operator's tool with the owner's credential. */
    const tool = argv => operator([...argv, '--actor', 'fixture-operator', '--reason', 'decided in the runtime role regression'], { DATABASE_URL: urlAs(OWNER, ownerPassword) });
    await assert.rejects(operator(['retire', '--key', LOGIN_KEY, '--actor', 'fixture-operator', '--reason', 'tried with the service\'s credential', '--confirm', 'RETIRE'], { DATABASE_URL: urlAs(RUNTIME, runtimePassword) }),
      error => { assert.match(String(error.message), /owner/); return true; }, 'the tool says whose credential a decision needs');
    assert.equal((await tool(['retire', '--key', LOGIN_KEY, '--confirm', 'RETIRE'])).settled.state, 'retired');
    assert.deepEqual((await tool(['purge', '--key', LOGIN_KEY, '--backup', 'fixture-backup-2026-12-07', '--confirm', 'PURGE'])).purged.removed,
      [{ table: 'nv_security_state', count: 1 }, { table: 'nv_evidence_chain', count: 1 }]);
    await asOperator.setPrincipalStatus({ principalId: admitted.principalId, status: 'suspended', ...decided });
    assert.equal((await owner.query(`SELECT count(*)::int AS n FROM nv_sessions WHERE sid='runtime-own'`)).rows[0].n, 0, 'a decision removes the session the service wrote');
    await asOperator.setPrincipalStatus({ principalId: admitted.principalId, status: 'active', ...decided });
    assert.deepEqual((await owner.query(`SELECT actor FROM nv_identity_events WHERE kind='scope.purged'`)).rows, [{ actor: 'operator:fixture-operator' }]);

    /* 9. The real server, as the runtime role, verifying and never migrating: it is ready, signs a person in and keeps their safeguards. */
    const port = await freePort();
    child = spawn(process.execPath, ['-r', './test/fixtures/identity-isolation-fetch.js', serverEntry()], {
      cwd: root,
      env: {
        ...process.env, NODE_ENV: 'test', PORT: String(port), SESSION_SECRET: crypto.randomBytes(40).toString('hex'),
        DATABASE_URL: urlAs(RUNTIME, runtimePassword), NV_DB_INSECURE: '1', NV_ALPHA_ACCESS_MODE: 'off', NV_DATABASE_MIGRATION_MODE: 'verify',
        NV_DEPLOYMENT_PROFILE: 'local', NV_GOVERNANCE_RUNTIME_FAILURE_MODE: 'warn'
      },
      stdio: ['ignore', 'pipe', 'pipe']
    });
    child.stdout.on('data', chunk => { logs += chunk; });
    child.stderr.on('data', chunk => { logs += chunk; });
    const ask = async (route, { cookie, method = 'GET', body, csrf } = {}) => {
      const headers = { 'x-nv': '1', 'content-type': 'application/json' };
      if (cookie) headers.cookie = cookie;
      if (csrf) headers['x-nv-csrf'] = csrf;
      const response = await fetch(`http://127.0.0.1:${port}${route}`, { method, headers, body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(15000) });
      const text = await response.text();
      let parsed = null;
      try { parsed = JSON.parse(text); } catch { parsed = text; }
      return { status: response.status, body: parsed, cookie: response.headers.get('set-cookie')?.split(';')[0] };
    };
    const deadline = Date.now() + 20000;
    for (;;) {
      if (child.exitCode !== null) throw new Error(`Server exited: ${logs}`);
      try { if ((await ask('/readyz')).status === 200) break; } catch { /* not listening yet */ }
      if (Date.now() >= deadline) throw new Error(`The server was not ready as the runtime role\n${logs}`);
      await new Promise(resolve => setTimeout(resolve, 50));
    }
    const signedIn = await ask('/api/login', { method: 'POST', body: { provider: 'github', token: 'fixture-third' } });
    assert.equal(signedIn.status, 200, JSON.stringify(signedIn.body));
    const cookie = signedIn.cookie;
    assert.deepEqual([(await ask('/api/me', { cookie })).status, (await ask('/api/me', { cookie })).body.login], [200, 'isolation-third']);
    const csrf = (await ask('/api/security/csrf', { cookie })).body.token;
    const kept = await ask('/api/safety', { cookie, method: 'POST', csrf, body: { protect: { repo: 'isolation-third/notes', path: 'kept-as-the-runtime-role', on: true } } });
    assert.equal(kept.status, 200, JSON.stringify(kept.body));
    const third = (await owner.query(`SELECT principal_id FROM nv_external_identities WHERE subject='4303'`)).rows[0].principal_id;
    await asOperator.revokeSessions({ principalId: third, ...decided });
    assert.equal((await ask('/api/me', { cookie })).status, 401, 'the owner\'s decision signs the person out of the service that could not have made it');
    assert.deepEqual(Object.keys(RUNTIME_TABLES).filter(table => /^nv_(asset_|code_scan|code_finding|dependency_)/.test(table)), [],
      'the list names no table of the native asset store');
    await assert.rejects(runtime.query('SELECT 1 FROM nv_asset_connections LIMIT 1'), /permission denied/, 'the runtime role reads no connected asset');
    for (const table of ['nv_asset_sites', 'nv_asset_site_challenges', 'nv_asset_site_policies', 'nv_asset_site_observations', 'nv_asset_site_suspensions']) {
      await assert.rejects(runtime.query(`SELECT 1 FROM ${table} LIMIT 1`), /permission denied/, `the runtime role reads nothing of a site (048): ${table}`);
    }
    await assert.rejects(runtime.query('SELECT 1 FROM nv_code_scan_components LIMIT 1'), /permission denied/, 'nor a scan\'s component inventory (044)');

    console.log('runtime role PostgreSQL regressions passed');
  } finally {
    if (child && child.exitCode === null) { child.kill('SIGTERM'); await new Promise(resolve => child.once('exit', resolve)); }
    if (runtime) await runtime.end().catch(() => {});
    if (owner) await owner.end().catch(() => {});
    await onAdmin(async admin => {
      await admin.query(`DROP DATABASE IF EXISTS ${DATABASE} WITH (FORCE)`).catch(() => {});
      await admin.query(`DROP ROLE IF EXISTS ${RUNTIME}`).catch(() => {});
      await admin.query(`DROP ROLE IF EXISTS ${OWNER}`).catch(() => {});
    });
  }
}

main().catch(error => { console.error(error); if (logs) console.error(logs.slice(-3000)); process.exitCode = 1; });
