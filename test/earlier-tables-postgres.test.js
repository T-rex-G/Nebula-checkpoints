'use strict';

/*
 * The earlier product's 57 tables stand, and nothing that runs may touch them
 * (migration 062, ADR-130). On a real PostgreSQL, as the roles of a deployment.
 *
 *  1. Nothing is taken away. Databases that stopped at 042, 055, 059, 060 and
 *     061 and hold rows in every one of the tables, of either lineage, are
 *     brought to the newest: the rows are what they were, and the schema is
 *     the one that a new database has. Every function's search path is pinned.
 *  2. The server's role, the plane's writer and its reader are refused each of
 *     the tables, the view and the sequences behind them. A role that still
 *     has the rights of a release before is told each one, and the statements
 *     take them away.
 *  3. Accounts live without them: a first sign-in, as the server's role; and as
 *     the owner a suspension, a hold, a release, a retirement, a closure, and
 *     the removal of what a retired scope kept in those tables.
 *  4. What the server's role may issue is said by the key: the account's own,
 *     or a new one where its own is not its to use, and no other.
 *
 * Every account, key and row here is made up.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { loadMigrations, runMigrations } = require('../apps/api/src/platform/persistence/migrations.ts');
const { readRuntimeStanding, runtimeDifferences } = require('../apps/api/src/platform/persistence/role-grants.ts');
const { SingleUseStore } = require('../apps/api/src/platform/rate-limit/single-use-store.ts');
const { createIdentityDirectory, createAccountSessions, accountScopeKey, accountSubject } = require('../apps/api/src/modules/identity-access/index.ts');
const { DIRECTORY, deployment, on, oneOf, quiet, upTo } = require('./helpers/deployment-database');
const { disposableDatabase } = require('./helpers/disposable-database');
const { NEVER_HELD, earlierContents, earlierTables, seedEarlier } = require('./helpers/earlier-rows');
const { catalogDifferences, catalogOf } = require('./helpers/schema-catalog');

const AUTHORITY = 'fixture-account.clerk.accounts.dev';
const decided = { actor: 'fixture-operator', reason: 'decided in the earlier tables regression' };
const refusedAs = (code, pattern) => error => { assert.equal(error.code, code, error.message); if (pattern) assert.match(String(error.message), pattern); return true; };

async function nothingIsTakenAway() {
  const databases = [];
  const database = async purpose => { const one = await disposableDatabase(purpose); databases.push(one); return one.url; };
  try {
    const fresh = await database('earlier_new');
    await on(fresh, client => runMigrations(client, { directory: DIRECTORY, logger: quiet }));
    const expected = await on(fresh, catalogOf);
    const kept = Object.values(await on(fresh, earlierContents));
    assert.deepEqual([kept.length, kept.filter(table => table.rows > 0).length], [57, 0], 'a new database has the 57, and nothing in them');
    for (const [number, baseline] of [['042', false], ['055', false], ['059', false], ['060', false], ['061', false], ['055', true], ['059', true], ['061', true]]) {
      const url = await database('earlier_from');
      await on(url, async client => {
        await runMigrations(client, { directory: upTo(number, { baseline }), logger: quiet });
        await seedEarlier(client);
        const before = await earlierContents(client);
        assert.deepEqual(Object.keys(before).filter(table => before[table].rows === 0), [NEVER_HELD], 'every table that can hold a row holds one');
        const { applied } = await runMigrations(client, { directory: DIRECTORY, logger: quiet });
        assert.equal(applied.at(-1), loadMigrations(DIRECTORY).at(-1).id);
        const from = `from ${number}${baseline ? ', by the baseline' : ''}`;
        assert.deepEqual(await earlierContents(client), before, `${from}: every row is what it was`);
        assert.deepEqual(catalogDifferences(expected, await catalogOf(client)), [], `${from}: the schema is a new database's`);
        assert.deepEqual((await client.query(`SELECT proname FROM pg_proc WHERE pronamespace = 'public'::regnamespace AND proname LIKE 'nv\\_%'
          AND NOT coalesce(proconfig::text, '') LIKE '%search_path=public, pg_temp%'`)).rows, [], `${from}: every function reads the schema's own tables`);
      });
    }
  } finally {
    for (const { drop } of databases) await drop();
  }
}

async function nobodyThatRunsMayTouchThem({ roles, pools, migrate, grant }) {
  const { owner, runtime, reader, writer } = pools;
  const [HISTORY, TESTER] = ['5'.repeat(64), '7'.repeat(64)];
  await oneOf(owner, client => seedEarlier(client, { key: HISTORY, testerKey: TESTER }));
  await migrate();
  const tables = await earlierTables(owner);
  assert.equal(tables.length, 57);

  /* A release before gave the server's role these. Read back, each is one too many. */
  await owner.query(`GRANT USAGE ON SCHEMA public TO ${roles.runtime}`);
  await owner.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON ${tables.join(', ')} TO ${roles.runtime}`);
  await owner.query(`GRANT SELECT ON nv_identity_actor_keys TO ${roles.runtime}`);
  await owner.query(`GRANT SELECT (sid) ON nv_sessions TO ${roles.runtime}`);
  await owner.query(`GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO ${roles.runtime}`);
  const excess = async () => runtimeDifferences(await readRuntimeStanding(runtime)).excess.filter(line => / on nv_/.test(line)).sort();
  assert.deepEqual(await excess(), [...tables.flatMap(table => ['SELECT', 'INSERT', 'UPDATE', 'DELETE'].map(right => `${right} on ${table}`)), 'SELECT on nv_identity_actor_keys'].sort());

  await grant();
  assert.deepEqual(runtimeDifferences(await readRuntimeStanding(runtime)), { excess: [], missing: [] }, 'the statements take away what was too much, and nothing it needs');

  for (const [who, pool] of Object.entries({ runtime, reader, writer })) {
    for (const table of [...tables, 'nv_identity_actor_keys']) {
      for (const statement of [`SELECT 1 FROM ${table} LIMIT 1`, `DELETE FROM ${table}`, `TRUNCATE ${table}`]) {
        if (table === 'nv_identity_actor_keys' && !statement.startsWith('SELECT')) continue;
        await assert.rejects(pool.query(statement), refusedAs('42501', /^permission denied for (?:table|view) /), `the ${who} is refused: ${statement}`);
      }
      const { rows: [{ rights }] } = await pool.query(`SELECT array_agg(one) AS rights FROM unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'REFERENCES']) one WHERE has_any_column_privilege(current_user, $1, one)`, [table]);
      assert.equal(rights, null, `the ${who} has no right on a column of ${table}`);
    }
    const { rows: sequences } = await owner.query(`SELECT relname FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind = 'S' ORDER BY 1`);
    assert.equal(sequences.length, 5);
    for (const { relname } of sequences) await assert.rejects(pool.query(`SELECT nextval('${relname}')`), refusedAs('42501'), `the ${who} moves no sequence: ${relname}`);
  }
  return HISTORY;
}

async function accountsLiveWithoutThem({ pools: { owner, runtime } }, HISTORY) {
  const service = createIdentityDirectory({ pool: () => runtime });
  const operator = createIdentityDirectory({ pool: () => owner });
  const sessions = createAccountSessions({ pool: () => runtime, directory: service, guards: new SingleUseStore({ pool: runtime }) });
  const row = async (sql, values) => (await owner.query(sql, values)).rows[0];
  const signIn = subject => sessions.signIn({
    token: `fixture.${crypto.randomBytes(24).toString('base64url')}.token`,
    signIn: { authority: AUTHORITY, subject, providerSession: `sess_${subject.slice(5)}`, issuedAt: Math.floor(Date.now() / 1000), tokenExpiresAt: Math.floor(Date.now() / 1000) + 60 }
  });
  const keyOf = subject => accountScopeKey({ authority: AUTHORITY, subject });
  const scope = key => row('SELECT state, basis, origin, principal_id FROM nv_identity_scopes WHERE scope_key = $1', [key]);

  /* The database works out the key that the server does, or the first sign-in is refused. */
  for (const [authority, subject] of [[AUTHORITY, 'user_fixtureOne'], ['clerk.example', `user_${'Z9'.repeat(32)}`], ['odd"\\host', 'user_a']]) {
    const { connection } = accountSubject({ authority, subject });
    assert.equal((await runtime.query(`SELECT nv_identity_derived_key('clerk', $1, $2) AS key`, [authority, connection])).rows[0].key, accountScopeKey({ authority, subject }));
  }
  for (const connection of ['account:user_', `account:user_${'a'.repeat(65)}`, 'account:user_a b', 'account:', 'user_a']) {
    assert.equal((await runtime.query(`SELECT nv_identity_derived_key('clerk', $1, $2) AS key`, [AUTHORITY, connection])).rows[0].key, null, `${connection} is no account`);
  }

  /* A new account signs in, is suspended and restored. */
  const one = await signIn('user_fixtureOne');
  const principal = one.account.principalId;
  assert.deepEqual(await scope(keyOf('user_fixtureOne')), { state: 'owned', basis: 'provider-id', origin: 'issued', principal_id: principal });
  assert.equal((await sessions.session(one.sessionValue)).principalId, principal);
  await operator.setPrincipalStatus({ principalId: principal, status: 'suspended', ...decided });
  assert.equal(await sessions.session(one.sessionValue), null);
  await assert.rejects(signIn('user_fixtureOne'), refusedAs('ACCOUNT_SUSPENDED'));
  await operator.setPrincipalStatus({ principalId: principal, status: 'active', ...decided });
  await signIn('user_fixtureOne');

  /* Its scope is held and given back. Meanwhile the server's role issues it no other. */
  const own = keyOf('user_fixtureOne');
  const issue = (key, connection = 'account:user_fixtureOne', subject = 'user_fixtureOne', provider = 'clerk') => runtime.query(
    `INSERT INTO nv_identity_scopes(scope_key, state, origin, basis, principal_id, provider, authority, subject, connection)
     VALUES ($1, 'owned', 'issued', 'provider-id', $2, $3, $4, $5, $6)`, [key, principal, provider, AUTHORITY, subject, connection]);
  const OTHER = refusedAs('42501', /NV_IDENTITY_OPERATOR_ONLY: a scope the service issues is under the key/);
  await assert.rejects(issue('e'.repeat(64)), OTHER, 'an account that has its own key is issued no other');
  await operator.settleScope({ scopeKey: own, state: 'held', ...decided });
  await assert.rejects(signIn('user_fixtureOne'), refusedAs('IDENTITY_SCOPE_HELD'));
  await assert.rejects(issue('e'.repeat(64)), OTHER, 'nor while an operator holds it');
  await operator.releaseScope({ scopeKey: own, principalId: principal, ...decided });
  await signIn('user_fixtureOne');

  /*
   * An old history, held as 034 held each, is given to the account by an operator, and its own scope retired for it. A
   * session of the earlier product that carries the history ends when the scope is retired: the owner decides, and the
   * owner may still write that table.
   */
  await owner.query(`INSERT INTO nv_identity_scopes(scope_key, state, origin, basis) VALUES ($1, 'held', 'legacy', 'migration')`, [HISTORY]);
  await assert.rejects(issue(HISTORY), OTHER, 'the server\'s role takes no history');
  await operator.releaseScope({ scopeKey: HISTORY, principalId: principal, retireCurrent: true, ...decided });
  assert.deepEqual([(await scope(own)).state, (await scope(HISTORY)).principal_id], ['retired', principal]);
  await signIn('user_fixtureOne');
  await owner.query(`INSERT INTO nv_sessions(sid, data, identity_keys, principal_ids) VALUES ('standard', 'sealed', ARRAY[$1], ARRAY[$2::uuid])`, [HISTORY, principal]);
  assert((await operator.describeScope(HISTORY)).rows.length >= 15, 'an operator is told what is kept under it');
  await assert.rejects(service.describeScope(HISTORY), refusedAs('42501'), 'the server\'s role is not');
  await operator.settleScope({ scopeKey: HISTORY, state: 'retired', ...decided });
  assert.deepEqual((await owner.query('SELECT sid FROM nv_sessions ORDER BY sid')).rows, [{ sid: 'invitation' }]);

  /* With both retired the account is not shut out: it is issued a new key, which is nobody's. A key that the directory knows is refused, whoever asks. */
  await assert.rejects(issue(HISTORY), refusedAs('23505'));
  await signIn('user_fixtureOne');
  const { scope_key: fresh } = await row(`SELECT scope_key FROM nv_identity_scopes WHERE principal_id = $1 AND state = 'owned'`, [principal]);
  assert(![own, HISTORY].includes(fresh));

  /* What the retired history kept is removed by the owner, from the earlier tables; what an invited tester kept is not. */
  await assert.rejects(service.purgeScope({ scopeKey: HISTORY, backup: 'fixture-backup', ...decided }), refusedAs('42501'));
  const before = await oneOf(owner, earlierContents);
  const { removed } = await operator.purgeScope({ scopeKey: HISTORY, backup: 'fixture-backup', ...decided });
  const after = await oneOf(owner, earlierContents);
  assert.deepEqual(removed.map(({ table, count }) => [table, count]).sort(), [
    ['nv_code_audit_alerts', 1], ['nv_code_audit_components', 1], ['nv_code_audit_findings', 1], ['nv_code_audit_resolutions', 1], ['nv_code_audit_triage', 1],
    ['nv_code_audit_triage_events', 1], ['nv_code_audits', 1], ['nv_evidence_chain', 2], ['nv_exposure_findings', 1], ['nv_exposure_history_sightings', 1],
    ['nv_exposure_observations', 1], ['nv_exposure_readability_probes', 1], ['nv_exposure_scans', 1], ['nv_exposure_verifications', 1], ['nv_github_app_audit', 1],
    ['nv_github_app_installations', 1], ['nv_governance_notification_preferences', 1], ['nv_intelligence_events', 3], ['nv_recovery_snapshots', 1], ['nv_security_state', 1],
    ['nv_webhooks', 1]
  ]);
  const gone = Object.fromEntries(removed.map(({ table, count }) => [table, count]));
  for (const [table, held] of Object.entries(before)) assert.equal(after[table].rows, held.rows - (gone[table] ?? 0), table);

  /* Another account comes and closes. */
  const two = await signIn('user_fixtureTwo');
  await operator.setPrincipalStatus({ principalId: two.account.principalId, status: 'closed', ...decided });
  assert.equal(await sessions.session(two.sessionValue), null);
  await assert.rejects(signIn('user_fixtureTwo'), refusedAs('ACCOUNT_CLOSED'));
  assert.equal((await scope(keyOf('user_fixtureTwo'))).state, 'retired');

  /* The earlier kinds of key: nothing in the server makes them any more, and as its role one is made for the account it is derived from and no other. */
  const github = (await owner.query(`SELECT nv_identity_derived_key('github', $1, 'account:8101') AS key`, [AUTHORITY])).rows[0].key;
  await owner.query(`INSERT INTO nv_external_identities(provider, authority, subject, principal_id, login) VALUES ('github', $1, '8101', $2, 'fixture')`, [AUTHORITY, principal]);
  await assert.rejects(issue('e'.repeat(64), 'account:8101', '8101', 'github'), OTHER);
  await assert.rejects(issue('e'.repeat(64), 'account:nobody', 'nobody', 'github'), error => { assert.match(error.code, /^(42501|23503)$/); return true; });
  await issue(github, 'account:8101', '8101', 'github');
}

async function main() {
  await nothingIsTakenAway();
  await deployment('earlier_roles', async made => accountsLiveWithoutThem(made, await nobodyThatRunsMayTouchThem(made)));
  console.log('earlier tables tests passed: 57 tables stand with their rows from eight starts, refused to three roles, and accounts live without them');
}

main().catch(error => { console.error(error); process.exitCode = 1; });
