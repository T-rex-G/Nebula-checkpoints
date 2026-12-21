'use strict';

/*
 * An account's personal workspace and session (036), on a real PostgreSQL,
 * as the runtime role the service connects as (ADR-101).
 *
 *   - A sign-in is exchanged once. The same token a second time is refused.
 *   - A provider subject is bound to one principal, which has exactly one
 *     personal workspace, however many sign-ins race to make it.
 *   - One account cannot read another's workspace: not through the store, not
 *     by a query that forgets to say whose it is, not by writing a row in the
 *     other's name. A personal workspace has no member but its owner.
 *   - A session is used only while its principal is active in the epoch it
 *     was issued in, until its end, and asks for a fresh token when the
 *     provider's session was last shown alive too long ago. Suspension and
 *     an operator's sign-out end it in the same transaction.
 *   - The service changes and ends no workspace, and keeps no session past
 *     its end.
 *   - Every session row carries its logical session's lineage (037), which
 *     no update changes; rows written before 037, and rows a release before
 *     it writes after, are given one.
 *
 * Run once against each PostgreSQL version the service supports; it names the
 * version it ran on. Every account, token and credential here is synthetic.
 */

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { Client, Pool } = require('pg');
const { runMigrations } = require('../apps/api/src/platform/persistence/migrations.ts');
const { readRuntimeStanding, runtimeDifferences } = require('../apps/api/src/platform/persistence/role-grants.ts');
const { SingleUseStore } = require('../apps/api/src/platform/rate-limit/single-use-store.ts');
const { createIdentityDirectory, createAccountSessions, accountScopeKey, accountSubject } = require('../apps/api/src/modules/identity-access/index.ts');
const grantsTool = require('../scripts/db-role-grants.js');

const root = path.join(__dirname, '..');
const ADMIN = process.env.NV_TEST_DATABASE_URL;
assert(ADMIN, 'NV_TEST_DATABASE_URL must name a disposable local PostgreSQL test service');
const tag = crypto.randomBytes(5).toString('hex');
const DATABASE = `nv_account_ws_${tag}`;
const OWNER = `nv_aw_owner_${tag}`;
const RUNTIME = `nv_aw_runtime_${tag}`;
const AUTHORITY = 'fixture-account.clerk.accounts.dev';
const secretOf = () => crypto.randomBytes(18).toString('hex');
const urlAs = (role, password) => { const url = new URL(ADMIN); url.pathname = `/${DATABASE}`; url.username = role; url.password = password; url.searchParams.set('sslmode', 'disable'); return url.toString(); };
const decided = { actor: 'fixture-operator', reason: 'decided in the account workspace regression' };
const refusedAs = (code, pattern) => error => { assert.equal(error.code, code, error.message); if (pattern) assert.match(String(error.message), pattern); return true; };
const token = () => `fixture.${crypto.randomBytes(24).toString('base64url')}.token`;
const signInOf = (subject, providerSession) => ({ authority: AUTHORITY, subject, providerSession, issuedAt: Math.floor(Date.now() / 1000), tokenExpiresAt: Math.floor(Date.now() / 1000) + 60 });
const VALUE = /^[0-9a-f]{64}\.[A-Za-z0-9_-]{43}$/;
const hashOf = value => (crypto.createHash('sha256').update(`nv-account-session/v1\u001f${value}`, 'utf8').digest('hex'));
const MIGRATIONS = path.join(__dirname, '..', 'db', 'migrations');
/* The migrations a release before 037 shipped. */
function before037() {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-before-037-'));
  for (const file of fs.readdirSync(MIGRATIONS).filter(name => name.endsWith('.sql') && name < '037')) fs.copyFileSync(path.join(MIGRATIONS, file), path.join(directory, file));
  return directory;
}

async function onAdmin(work) { const admin = new Client({ connectionString: ADMIN }); await admin.connect(); try { return await work(admin); } finally { await admin.end(); } }

async function main() {
  const [ownerPassword, runtimePassword] = [secretOf(), secretOf()];
  let owner;
  let runtime;
  const version = await onAdmin(async admin => {
    await admin.query(`CREATE ROLE ${OWNER} LOGIN PASSWORD '${ownerPassword}' NOSUPERUSER CREATEROLE`);
    await admin.query(`CREATE DATABASE ${DATABASE} OWNER ${OWNER}`);
    return (await admin.query('SHOW server_version')).rows[0].server_version;
  });
  try {
    owner = new Pool({ connectionString: urlAs(OWNER, ownerPassword), max: 3 });
    owner.on('error', () => {});
    /*
     * 0. Sessions a release before 037 wrote: a live value and one it replaced, of one provider session. 037 gives each row a
     * lineage; the live value still opens its session and the replaced one still signs it out.
     */
    const migrator = await owner.connect();
    const earlier = before037();
    await runMigrations(migrator, { directory: earlier, logger: null });
    fs.rmSync(earlier, { recursive: true, force: true });
    const seeded = await createIdentityDirectory({ pool: () => owner }).admit({
      subject: accountSubject(signInOf('user_fixtureEarlier', 'sess_earlier1')), issuedKey: accountScopeKey({ authority: AUTHORITY, subject: 'user_fixtureEarlier' }), legacyKeys: []
    });
    const earlierWorkspace = crypto.randomUUID();
    await owner.query(`INSERT INTO nv_account_workspaces(workspace_id, kind, owner_principal_id) VALUES ($1, 'personal', $2)`, [earlierWorkspace, seeded.principalId]);
    await owner.query(`INSERT INTO nv_account_workspace_members(workspace_id, principal_id, role) VALUES ($1, $2, 'owner')`, [earlierWorkspace, seeded.principalId]);
    const [earlierLive, earlierReplaced] = [crypto.randomBytes(32).toString('base64url'), crypto.randomBytes(32).toString('base64url')];
    await owner.query(`INSERT INTO nv_account_sessions(session_hash, principal_id, session_epoch, workspace_id, provider, authority, provider_session, verified_until, expires_at)
      VALUES ($1, $3, $4, $5, 'clerk', $6, 'sess_earlier1', now() + interval '10 minutes', now() + interval '1 hour'),
             ($2, $3, $4, $5, 'clerk', $6, 'sess_earlier1', '-infinity', now() + interval '1 hour')`,
    [hashOf(earlierLive), hashOf(earlierReplaced), seeded.principalId, seeded.sessionEpoch, earlierWorkspace, AUTHORITY]);
    assert.deepEqual((await runMigrations(migrator, { directory: path.join(root, 'db/migrations'), logger: null })).applied, ['037_account_session_lineage', '038_asset_connections', '039_code_scans', '040_scan_linearisation', '041_scan_evidence', '042_finding_decisions', '043_scan_progress', '044_dependency_intelligence', '045_audit_finding', '046_lookup_attempts', '047_finding_advisory_binding', '048_site_assets', '049_scan_claim_order']);
    migrator.release();
    const lineages = (await owner.query(`SELECT lineage FROM nv_account_sessions WHERE principal_id = $1`, [seeded.principalId])).rows.map(row => row.lineage);
    assert.equal(lineages.length, 2);
    for (const lineage of lineages) assert.match(lineage, /^[0-9a-f]{64}$/, 'every row written before 037 has a lineage');
    assert.deepEqual((await owner.query(`SELECT is_nullable, column_default IS NOT NULL AS defaulted FROM information_schema.columns
      WHERE table_name = 'nv_account_sessions' AND column_name = 'lineage'`)).rows, [{ is_nullable: 'NO', defaulted: true }]);
    assert.equal((await owner.query(`SELECT count(*)::int AS n FROM pg_indexes WHERE tablename = 'nv_account_sessions' AND indexdef LIKE '%(lineage)%'`)).rows[0].n, 1,
      'a lineage is found by index');
    await owner.query(`CREATE ROLE ${RUNTIME} LOGIN PASSWORD '${runtimePassword}'`);
    for (const statement of (await grantsTool.main(['statements', RUNTIME, OWNER, DATABASE])).statements) await owner.query(statement);
    runtime = new Pool({ connectionString: urlAs(RUNTIME, runtimePassword), max: 10 });
    runtime.on('error', () => {});

    /* 1. The runtime role holds what it should on the new tables and nothing more, and every function reads the schema's own tables. */
    const standing = await readRuntimeStanding(runtime);
    assert.deepEqual(runtimeDifferences(standing), { excess: [], missing: [] });
    assert.deepEqual(standing.tables.nv_account_workspaces, ['SELECT', 'INSERT']);
    assert.deepEqual(standing.tables.nv_account_workspace_members, ['SELECT', 'INSERT']);
    assert.deepEqual(standing.tables.nv_account_sessions, ['SELECT', 'INSERT', 'UPDATE', 'DELETE']);
    assert.equal(standing.functionsReadingTheSessionPath, 0);
    assert.deepEqual((await owner.query(`SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname IN ('nv_account_workspaces','nv_account_workspace_members','nv_account_sessions') ORDER BY relname`)).rows,
      [{ relname: 'nv_account_sessions', relrowsecurity: false, relforcerowsecurity: false },
        { relname: 'nv_account_workspace_members', relrowsecurity: true, relforcerowsecurity: false },
        { relname: 'nv_account_workspaces', relrowsecurity: true, relforcerowsecurity: false }]);

    const directory = createIdentityDirectory({ pool: () => runtime });
    const operator = createIdentityDirectory({ pool: () => owner });
    const guards = new SingleUseStore({ pool: runtime });
    const store = createAccountSessions({ pool: () => runtime, directory, guards });

    /* What a release before 037 wrote, read by this one: the live value opens its session; the replaced value opens nothing and signs the session out. */
    assert.equal((await store.session(earlierLive)).principalId, seeded.principalId);
    assert.equal(await store.session(earlierReplaced), null);
    assert.equal(await store.signOut(earlierReplaced), true);
    assert.equal(await store.session(earlierLive), null);
    assert.equal((await owner.query('SELECT count(*)::int AS n FROM nv_account_sessions WHERE principal_id = $1', [seeded.principalId])).rows[0].n, 0);

    /* 2. A sign-in is exchanged once, and binds the provider's subject to one principal with one personal workspace. */
    const firstToken = token();
    const alpha = await store.signIn({ signIn: signInOf('user_fixtureAlpha', 'sess_alpha1'), token: firstToken });
    assert.match(alpha.sessionValue, VALUE);
    assert.deepEqual([alpha.account.provider, alpha.account.authority, alpha.account.subject, alpha.account.workspace.kind, alpha.account.workspace.role],
      ['clerk', AUTHORITY, 'user_fixtureAlpha', 'personal', 'owner']);
    await assert.rejects(store.signIn({ signIn: signInOf('user_fixtureAlpha', 'sess_alpha1'), token: firstToken }), refusedAs('ACCOUNT_TOKEN_USED'));
    assert.deepEqual((await owner.query(`SELECT provider, authority, subject, login FROM nv_external_identities WHERE principal_id = $1`, [alpha.account.principalId])).rows,
      [{ provider: 'clerk', authority: AUTHORITY, subject: 'user_fixtureAlpha', login: 'user_fixtureAlpha' }]);
    assert.deepEqual((await owner.query(`SELECT scope_key, state, connection FROM nv_identity_scopes WHERE principal_id = $1`, [alpha.account.principalId])).rows,
      [{ scope_key: accountScopeKey({ authority: AUTHORITY, subject: 'user_fixtureAlpha' }), state: 'owned', connection: 'account:user_fixtureAlpha' }]);
    const again = await store.signIn({ signIn: signInOf('user_fixtureAlpha', 'sess_alpha2'), token: token() });
    assert.deepEqual([again.account.principalId, again.account.workspace.workspaceId], [alpha.account.principalId, alpha.account.workspace.workspaceId],
      'signing in again is the same principal in the same workspace');
    assert.notEqual(again.sessionValue, alpha.sessionValue);
    /* The same subject under another issuer is another account. */
    const elsewhere = await store.signIn({ signIn: { ...signInOf('user_fixtureAlpha', 'sess_alpha3'), authority: 'other-fixture.clerk.accounts.dev' }, token: token() });
    assert.notEqual(elsewhere.account.principalId, alpha.account.principalId);

    /* 3. Many sign-ins of a new account at once make one principal, one workspace and one membership. */
    const raced = await Promise.all(Array.from({ length: 8 }, (_, n) => store.signIn({ signIn: signInOf('user_fixtureGamma', `sess_gamma${n}`), token: token() })));
    assert.equal(new Set(raced.map(each => each.account.principalId)).size, 1);
    assert.equal(new Set(raced.map(each => each.account.workspace.workspaceId)).size, 1);
    const gamma = raced[0].account;
    assert.deepEqual((await owner.query(`SELECT (SELECT count(*) FROM nv_account_workspaces WHERE owner_principal_id = $1)::int AS workspaces,
      (SELECT count(*) FROM nv_account_workspace_members WHERE principal_id = $1)::int AS memberships,
      (SELECT count(*) FROM nv_account_sessions WHERE principal_id = $1)::int AS sessions`, [gamma.principalId])).rows[0], { workspaces: 1, memberships: 1, sessions: 8 });

    /* 4. One account does not read another's workspace. */
    const beta = await store.signIn({ signIn: signInOf('user_fixtureBeta', 'sess_beta1'), token: token() });
    const [A, B] = [alpha.account, beta.account];
    assert.deepEqual(await store.workspace(A.principalId, A.workspace.workspaceId), A.workspace);
    assert.equal(await store.workspace(A.principalId, B.workspace.workspaceId), null, 'another account\'s workspace reads as none');
    assert.equal(await store.workspace(A.principalId, crypto.randomUUID()), null, 'as does one that does not exist');
    assert.equal(await store.workspace(A.principalId, 'not-a-workspace'), null);
    const as = async (principalId, work) => {
      const client = await runtime.connect();
      try {
        await client.query('BEGIN');
        if (principalId) await client.query(`SELECT set_config('nv.request_principal', $1, true)`, [principalId]);
        return await work(client);
      } finally { await client.query('ROLLBACK').catch(() => {}); client.release(); }
    };
    assert.equal(await as(null, async client => (await client.query('SELECT count(*)::int AS n FROM nv_account_workspaces')).rows[0].n), 0, 'a query made for nobody reads no workspace');
    assert.equal(await as(null, async client => (await client.query('SELECT count(*)::int AS n FROM nv_account_workspace_members')).rows[0].n), 0);
    assert.deepEqual(await as(A.principalId, async client => (await client.query('SELECT workspace_id FROM nv_account_workspaces')).rows.map(row => row.workspace_id)),
      [A.workspace.workspaceId], 'a query that forgets whose workspace it wants reads only the request\'s own');
    assert.equal(await as(A.principalId, async client => (await client.query('SELECT count(*)::int AS n FROM nv_account_workspaces WHERE workspace_id = $1', [B.workspace.workspaceId])).rows[0].n), 0);
    assert.equal((await owner.query('SELECT count(*)::int AS n FROM nv_account_workspaces')).rows[0].n, 5, 'the owner\'s role is not subject to the rule (four here and the one written before 037)');
    await assert.rejects(as(A.principalId, client => client.query(`INSERT INTO nv_account_workspaces(workspace_id, kind, owner_principal_id) VALUES ($1, 'personal', $2)`, [crypto.randomUUID(), B.principalId])),
      refusedAs('42501', /row-level security/), 'no workspace is made in another\'s name');
    await assert.rejects(as(A.principalId, client => client.query(`INSERT INTO nv_account_workspace_members(workspace_id, principal_id, role) VALUES ($1, $2, 'owner')`, [B.workspace.workspaceId, A.principalId])),
      refusedAs('23503'), 'no account joins another\'s personal workspace');
    await assert.rejects(as(B.principalId, client => client.query(`INSERT INTO nv_account_workspace_members(workspace_id, principal_id, role) VALUES ($1, $2, 'owner')`, [A.workspace.workspaceId, A.principalId])),
      refusedAs('42501', /row-level security/));
    await assert.rejects(owner.query(`INSERT INTO nv_account_workspace_members(workspace_id, principal_id, role) VALUES ($1, $2, 'owner')`, [A.workspace.workspaceId, B.principalId]),
      refusedAs('23503'), 'a personal workspace has no member but its owner, whoever writes the row');
    await assert.rejects(as(A.principalId, client => client.query(`INSERT INTO nv_account_workspaces(workspace_id, kind, owner_principal_id) VALUES ($1, 'personal', $2)`, [crypto.randomUUID(), A.principalId])),
      refusedAs('23505'), 'and a principal has one personal workspace');
    await assert.rejects(as(A.principalId, client => client.query(`INSERT INTO nv_account_workspaces(workspace_id, kind, owner_principal_id) VALUES ($1, 'team', $2)`, [crypto.randomUUID(), A.principalId])), refusedAs('23514'));

    /* 5. The service changes and ends no workspace; the owner's role ends one by decision and changes none. */
    await assert.rejects(as(A.principalId, client => client.query('UPDATE nv_account_workspaces SET created_at = now()')), refusedAs('42501'));
    await assert.rejects(as(A.principalId, client => client.query('DELETE FROM nv_account_workspaces')), refusedAs('42501'));
    await assert.rejects(as(A.principalId, client => client.query('DELETE FROM nv_account_workspace_members')), refusedAs('42501'));
    await assert.rejects(owner.query('UPDATE nv_account_workspaces SET kind = kind WHERE workspace_id = $1', [A.workspace.workspaceId]), refusedAs('23000', /NV_WORKSPACE_IMMUTABLE/));
    await assert.rejects(owner.query(`UPDATE nv_account_workspace_members SET role = 'owner' WHERE workspace_id = $1`, [A.workspace.workspaceId]), refusedAs('23000', /NV_WORKSPACE_IMMUTABLE/));

    /* 6. A session: read, verified again in place, never lengthened, never moved to another principal or epoch. */
    const opened = await store.session(alpha.sessionValue);
    assert.deepEqual([opened.principalId, opened.workspaceId, opened.providerSession, opened.verified], [A.principalId, A.workspace.workspaceId, 'sess_alpha1', true]);
    assert.equal(await store.session('x'.repeat(43)), null);
    assert.equal(await store.session('not a session'), null);
    const alphaHash = hashOf(alpha.sessionValue);
    assert.equal((await owner.query('SELECT count(*)::int AS n FROM nv_account_sessions WHERE session_hash = $1', [alphaHash])).rows[0].n, 1, 'the row keeps the value\'s digest, under the session\'s own domain');
    await assert.rejects(runtime.query('UPDATE nv_account_sessions SET principal_id = $2 WHERE session_hash = $1', [alphaHash, B.principalId]), refusedAs('23000', /NV_ACCOUNT_SESSION_IMMUTABLE/));
    await assert.rejects(runtime.query('UPDATE nv_account_sessions SET session_epoch = session_epoch + 1 WHERE session_hash = $1', [alphaHash]), refusedAs('23000', /NV_ACCOUNT_SESSION_IMMUTABLE/));
    await assert.rejects(runtime.query(`UPDATE nv_account_sessions SET expires_at = expires_at + interval '1 day', verified_until = verified_until WHERE session_hash = $1`, [alphaHash]),
      refusedAs('23000', /NV_ACCOUNT_SESSION_LIFETIME/));
    await assert.rejects(runtime.query(
      `INSERT INTO nv_account_sessions(session_hash, principal_id, session_epoch, workspace_id, provider, authority, provider_session, verified_until, expires_at)
       VALUES (repeat('a', 64), $1, 7, $2, 'clerk', $3, 'sess_forged', now() + interval '1 minute', now() + interval '1 hour')`, [A.principalId, A.workspace.workspaceId, AUTHORITY]),
    refusedAs('23514', /NV_ACCOUNT_SESSION_STANDING/), 'no session in an epoch the principal is not in');
    await assert.rejects(runtime.query(
      `INSERT INTO nv_account_sessions(session_hash, principal_id, session_epoch, workspace_id, provider, authority, provider_session, verified_until, expires_at)
       VALUES (repeat('b', 64), $1, 0, $2, 'clerk', $3, 'sess_forged', now() + interval '1 minute', now() + interval '1 hour')`, [A.principalId, B.workspace.workspaceId, AUTHORITY]),
    refusedAs('23503'), 'no session in a workspace the principal is not a member of');
    /* A session keeps the lineage it was issued in; a row written without one (as a release before 037 writes it) is given its own; none is malformed. */
    assert.equal((await owner.query('SELECT lineage FROM nv_account_sessions WHERE session_hash = $1', [alphaHash])).rows[0].lineage, alpha.sessionValue.split('.')[0],
      'the row keeps the lineage the value carries');
    await assert.rejects(runtime.query(`UPDATE nv_account_sessions SET lineage = repeat('0', 64) WHERE session_hash = $1`, [alphaHash]), refusedAs('23000', /NV_ACCOUNT_SESSION_LINEAGE/));
    await assert.rejects(owner.query(`UPDATE nv_account_sessions SET lineage = repeat('0', 64) WHERE session_hash = $1`, [alphaHash]), refusedAs('23000', /NV_ACCOUNT_SESSION_LINEAGE/),
      'whoever writes it');
    const unnamed = crypto.randomBytes(32).toString('base64url');
    await runtime.query(`INSERT INTO nv_account_sessions(session_hash, principal_id, session_epoch, workspace_id, provider, authority, provider_session, verified_until, expires_at)
      SELECT $2, principal_id, session_epoch, workspace_id, provider, authority, 'sess_unnamed', verified_until, expires_at FROM nv_account_sessions WHERE session_hash = $1`, [alphaHash, hashOf(unnamed)]);
    const given = (await owner.query('SELECT lineage FROM nv_account_sessions WHERE session_hash = $1', [hashOf(unnamed)])).rows[0].lineage;
    assert.match(given, /^[0-9a-f]{64}$/);
    assert.notEqual(given, alpha.sessionValue.split('.')[0], 'its own, not another session\'s');
    assert.equal(await store.signOut(unnamed), true);
    for (const malformed of ['', 'A'.repeat(64), '0'.repeat(63), `${'0'.repeat(64)}0`]) {
      await assert.rejects(runtime.query(`INSERT INTO nv_account_sessions(session_hash, lineage, principal_id, session_epoch, workspace_id, provider, authority, provider_session, verified_until, expires_at)
        SELECT repeat('e', 64), $2, principal_id, session_epoch, workspace_id, provider, authority, 'sess_malformed', verified_until, expires_at FROM nv_account_sessions WHERE session_hash = $1`,
      [alphaHash, malformed]), refusedAs('23514'), `a lineage is 64 lower-case hex digits: ${malformed.length}`);
    }

    /* The provider's session not shown alive within the window: the session asks for a fresh token, and one confirms it under a new value. */
    await owner.query(`UPDATE nv_account_sessions SET verified_until = now() - interval '1 second' WHERE session_hash = $1`, [alphaHash]);
    assert.equal((await store.session(alpha.sessionValue)).verified, false);
    const before = (await owner.query('SELECT created_at, expires_at FROM nv_account_sessions WHERE session_hash = $1', [alphaHash])).rows[0];
    const renewed = await store.signIn({ signIn: signInOf('user_fixtureAlpha', 'sess_alpha1'), token: token(), presented: alpha.sessionValue });
    assert.match(renewed.sessionValue, VALUE);
    assert.notEqual(renewed.sessionValue, alpha.sessionValue, 'the confirmed session has a new value');
    assert.equal(renewed.sessionValue.split('.')[0], alpha.sessionValue.split('.')[0], 'of the same lineage');
    assert.deepEqual(await store.session(alpha.sessionValue), { superseded: true }, 'and a copy of the old value opens nothing from now on');
    assert.equal((await store.session(renewed.sessionValue)).verified, true);
    const after = (await owner.query('SELECT created_at, expires_at FROM nv_account_sessions WHERE session_hash = $1', [hashOf(renewed.sessionValue)])).rows[0];
    assert.deepEqual([after.created_at.getTime(), after.expires_at.getTime()], [before.created_at.getTime(), before.expires_at.getTime()], 'it keeps its start and its end');
    assert.equal(renewed.expiresAt, before.expires_at.toISOString());
    /*
     * Two confirmations of one value at once confirm one logical session: each gets a new value, the one taken last is the live
     * one, and both keep the session's end. (Before this, the second started a session of its own
     * with a fresh lifetime; test/account-session-lifecycle-postgres.test.js forces both orders on two instances.)
     */
    await owner.query(`UPDATE nv_account_sessions SET verified_until = now() - interval '1 second' WHERE session_hash = $1`, [hashOf(renewed.sessionValue)]);
    const confirmations = await Promise.all([1, 2].map(() => store.signIn({ signIn: signInOf('user_fixtureAlpha', 'sess_alpha1'), token: token(), presented: renewed.sessionValue })));
    assert.equal(new Set(confirmations.map(each => each.sessionValue)).size, 2);
    assert.deepEqual(await store.session(renewed.sessionValue), { superseded: true });
    assert.deepEqual((await owner.query(`SELECT count(*)::int AS kept FROM nv_account_sessions WHERE provider_session = 'sess_alpha1'`)).rows[0], { kept: 1 },
      'one of the two opens the session, and nothing else of it is kept: every value carries the lineage that signs it out');
    assert.deepEqual(confirmations.map(each => each.expiresAt), [renewed.expiresAt, renewed.expiresAt]);
    const opened2 = await Promise.all(confirmations.map(each => store.session(each.sessionValue)));
    const current = confirmations[opened2.findIndex(each => each && !each.superseded)];
    const replaced = confirmations[opened2.findIndex(each => each && each.superseded)];
    assert(current && replaced, 'one value is the live one and the other was replaced');
    /* A presented session of another provider session, or another principal, is not renewed: it ends and a new one is made. */
    const switched = await store.signIn({ signIn: signInOf('user_fixtureBeta', 'sess_beta2'), token: token(), presented: again.sessionValue });
    assert.match(switched.sessionValue, VALUE);
    assert.equal(await store.session(again.sessionValue), null, 'a sign-in as someone else ends the session the browser held');
    /* Past its end, a session opens nothing and the sweep takes it. */
    const brief = createAccountSessions({ pool: () => runtime, directory, guards, verifiedSeconds: 1, sessionSeconds: 1 });
    const ending = await brief.signIn({ signIn: signInOf('user_fixtureBeta', 'sess_beta3'), token: token() });
    assert.equal((await brief.session(ending.sessionValue)).verified, true);
    await new Promise(resolve => setTimeout(resolve, 1200));
    assert.equal(await brief.session(ending.sessionValue), null);
    assert.equal(await store.sweepEnded(), 1);
    assert(await store.session(switched.sessionValue), 'and only that one');
    /* A principal's ended sessions also go with its next sign-in. */
    await brief.signIn({ signIn: signInOf('user_fixtureBeta', 'sess_beta4'), token: token() });
    await new Promise(resolve => setTimeout(resolve, 1200));
    const endedRows = () => owner.query('SELECT count(*)::int AS n FROM nv_account_sessions WHERE principal_id = $1 AND expires_at <= now()', [B.principalId]).then(result => result.rows[0].n);
    assert.equal(await endedRows(), 1);
    await store.signIn({ signIn: signInOf('user_fixtureBeta', 'sess_beta5'), token: token() });
    assert.equal(await endedRows(), 0, 'the next sign-in took the ended session with it');
    assert.throws(() => createAccountSessions({ pool: () => runtime, directory, guards, verifiedSeconds: 3, sessionSeconds: 2 }), RangeError);

    /* 7. Suspension and an operator's sign-out end the sessions in the same transaction; restoring brings none back. */
    assert(await store.session(elsewhere.sessionValue));
    await operator.setPrincipalStatus({ principalId: A.principalId, status: 'suspended', ...decided });
    assert.equal((await owner.query('SELECT count(*)::int AS n FROM nv_account_sessions WHERE principal_id = $1', [A.principalId])).rows[0].n, 0);
    assert.equal(await store.session(current.sessionValue), null);
    assert.equal(await store.session(replaced.sessionValue), null);
    assert(await store.session(elsewhere.sessionValue), 'another principal\'s sessions are untouched');
    await assert.rejects(store.signIn({ signIn: signInOf('user_fixtureAlpha', 'sess_alpha4'), token: token() }), refusedAs('ACCOUNT_SUSPENDED'));
    await operator.setPrincipalStatus({ principalId: A.principalId, status: 'active', ...decided });
    assert.equal(await store.session(current.sessionValue), null, 'restoring the principal brings no session back');
    const restored = await store.signIn({ signIn: signInOf('user_fixtureAlpha', 'sess_alpha5'), token: token() });
    assert.equal(restored.account.workspace.workspaceId, A.workspace.workspaceId, 'and the account signs in again to its own workspace');
    assert.equal((await owner.query('SELECT count(*)::int AS n FROM nv_account_sessions WHERE principal_id = $1', [gamma.principalId])).rows[0].n, 8);
    await operator.revokeSessions({ principalId: gamma.principalId, ...decided });
    assert.equal((await owner.query('SELECT count(*)::int AS n FROM nv_account_sessions WHERE principal_id = $1', [gamma.principalId])).rows[0].n, 0, 'an operator\'s sign-out ends every session');
    /* A session issued in an epoch that has since moved on is not read, even if a row were left behind. */
    await owner.query(`ALTER TABLE nv_identity_principals DISABLE TRIGGER nv_account_sessions_end`);
    await operator.revokeSessions({ principalId: B.principalId, ...decided });
    await owner.query(`ALTER TABLE nv_identity_principals ENABLE TRIGGER nv_account_sessions_end`);
    assert.equal(await store.session(beta.sessionValue), null, 'the read names the principal\'s current epoch');

    /* 8. Signing out ends the session; ending one that is gone is not an error. */
    assert.equal(await store.signOut(restored.sessionValue), true);
    assert.equal(await store.signOut(restored.sessionValue), false);
    assert.equal(await store.session(restored.sessionValue), null);

    /* 9. The guard kind is the database's, and nothing else is: a typo is a failed insert. */
    await assert.rejects(runtime.query(`INSERT INTO nv_single_use_guards(guard_kind, guard_key, expires_at) VALUES ('account-tokens', repeat('0', 64), now())`), refusedAs('23514'));

    /*
     * 10. The request's principal does not outlive its transaction on a pooled
     * connection: after a commit, after a rollback, and when
     * the rollback itself fails -- then the connection is not given back to
     * the pool at all, since what it still holds cannot be known.
     */
    {
      const single = new Pool({ connectionString: urlAs(RUNTIME, runtimePassword), max: 1 });
      single.on('error', () => {});
      try {
        const nobody = async label => {
          const row = (await single.query(`SELECT nv_request_principal() AS principal, (SELECT count(*)::int FROM nv_account_workspaces) AS seen,
            now() = statement_timestamp() AS own, pg_backend_pid() AS pid`)).rows[0];
          assert.deepEqual([row.principal, row.seen, row.own], [null, 0, true], `${label}: the next use of the connection is nobody's, in a transaction of its own`);
          return row.pid;
        };
        /* A store whose connections fail where the test says, and are otherwise the pool's own. */
        const failingAt = (pattern, rollbackFails = false) => createAccountSessions({ directory, guards, pool: () => ({
          query: (...args) => single.query(...args),
          connect: async () => {
            const client = await single.connect();
            const [query, release] = [client.query, client.release];
            client.query = (text, ...rest) => {
              if (pattern.test(String(text))) return Promise.reject(new Error('injected failure'));
              if (rollbackFails && String(text) === 'ROLLBACK') return Promise.reject(new Error('the rollback did not reach the server'));
              return query.call(client, text, ...rest);
            };
            client.release = destroy => { client.query = query; client.release = release; return release.call(client, destroy); };
            return client;
          }
        }) });
        const sole = createAccountSessions({ pool: () => single, directory, guards });
        assert.deepEqual(await sole.workspace(A.principalId, A.workspace.workspaceId), A.workspace);
        const first = await nobody('after a commit');
        await assert.rejects(failingAt(/JOIN nv_account_workspace_members m/).workspace(A.principalId, A.workspace.workspaceId), /injected failure/);
        assert.equal(await nobody('after a rollback'), first, 'a connection rolled back is reused');
        await assert.rejects(failingAt(/JOIN nv_account_workspace_members m/, true).workspace(A.principalId, A.workspace.workspaceId), /injected failure/);
        assert.notEqual(await nobody('after a rollback that failed'), first, 'a connection whose rollback failed is closed, not reused');
      } finally { await single.end().catch(() => {}); }
    }

    console.log(`account workspace PostgreSQL regressions passed on PostgreSQL ${version}`);
  } finally {
    if (runtime) await runtime.end().catch(() => {});
    if (owner) await owner.end().catch(() => {});
    await onAdmin(async admin => {
      await admin.query(`DROP DATABASE IF EXISTS ${DATABASE} WITH (FORCE)`).catch(() => {});
      await admin.query(`DROP ROLE IF EXISTS ${RUNTIME}`).catch(() => {});
      await admin.query(`DROP ROLE IF EXISTS ${OWNER}`).catch(() => {});
    });
  }
}

main().catch(error => { console.error(error); process.exitCode = 1; });
