'use strict';

/*
 * Who a signed-in account is, against the real server and a real PostgreSQL,
 * with invitations off, starting from a database an earlier release wrote.
 *
 *   - What the earlier release kept under a login is held. Its session is
 *     ended, and one like it cannot be written again.
 *   - Two provider accounts that hold that login in turn are two identities.
 *     Neither reads the held history, neither reads the other's, and each is
 *     recorded as claiming it.
 *   - One provider account under two logins is one identity.
 *   - An operator gives the held history to the account it is established to
 *     belong to. That account's sessions end; signing in again, it reads the
 *     history. The other claimant never does.
 *   - A suspended principal is signed out and cannot sign in; restored, it can.
 *     A principal whose sessions are revoked is signed out everywhere.
 *   - A session the directory no longer answers for is refused when it is
 *     read, even where the row was left behind.
 *   - An account whose scope an operator retires is not shut out and is not
 *     given the retired records: it signs in to a scope with nothing in it.
 *   - While history under a login is held, whoever signed in under that login
 *     has changes off and cannot switch them on: the safeguards the history
 *     may hold cannot be read, so they are taken to be on. An operator's
 *     decision lifts it, and nobody else is affected.
 *   - An invitation session is nobody's with invitations off, and a session
 *     row an earlier release would write is refused in every state.
 *   - Many sign-ins of one account at once are one principal.
 *   - A provider answer without an id, and a provider that fails, sign nobody in.
 *   - While the directory cannot be read nothing is served, and nobody is
 *     signed in; when it can be read again, the same sessions are served.
 *
 * Every account, login and credential here is synthetic.
 */

const { serverEntry } = require('./helpers/server-entry');
const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const { Client } = require('pg');
const { freePort } = require('./helpers/free-port');
const { disposableDatabase } = require('./helpers/disposable-database');
const { runMigrations } = require('../apps/api/src/platform/persistence/migrations.ts');
const { hashJson } = require('../apps/api/src/platform/values/stable-hash.ts');
const { KEY_PURPOSES, deriveKey } = require('../apps/api/src/platform/crypto/key-derivation.ts');
const { createSessionSeal } = require('../apps/api/src/platform/authorization/session-cookie.ts');
const { providerIdentityKey } = require('../apps/api/src/modules/identity-access/index.ts');
const { main: operator } = require('../scripts/identity-directory.js');

const root = path.join(__dirname, '..');
const MIGRATIONS = path.join(root, 'db/migrations');
const MIGRATION = '034_identity_directory.sql';
const secret = crypto.randomBytes(40).toString('hex');
const { seal } = createSessionSeal(deriveKey(secret, KEY_PURPOSES.SESSION_CONTENT));
const keyOf = id => providerIdentityKey({ provider: 'github', providerAccountId: id }, { perAuthorizer: true });
const FIRST = keyOf(4101);
const SECOND = keyOf(4202);
const THIRD = keyOf(4303);
const LOGIN_DIGEST = hashJson({ provider: 'github', baseUrl: '', login: 'isolation-fixture' });
const EARLIER = { 'isolation-fixture/earlier-notes': ['kept-by-an-earlier-release'] };
let child;
let logs = '';

async function main() {
  const database = await disposableDatabase('identity_isolation');
  const earlier = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-earlier-'));
  let client;
  try {
    client = await database.client();
    /* The database as an earlier release left it: kept state and a session, both under the digest of a login. */
    for (const file of fs.readdirSync(MIGRATIONS).filter(name => name.endsWith('.sql') && name < MIGRATION)) fs.copyFileSync(path.join(MIGRATIONS, file), path.join(earlier, file));
    await runMigrations(client, { directory: earlier, logger: null });
    await client.query('INSERT INTO nv_security_state(identity_key,state) VALUES ($1,$2)', [LOGIN_DIGEST, { readOnly: false, freezeSync: false, protected: EARLIER }]);
    const earlierSession = { accounts: [{ provider: 'github', login: 'isolation-fixture', providerAccountId: 4101, authMethod: 'token', token: 'fixture-first-holder', identityKey: LOGIN_DIGEST }], active: 0 };
    await client.query('INSERT INTO nv_sessions(sid,data,identity_keys,updated) VALUES ($1,$2,$3::text[],now())', ['earlier-release-sid', seal(earlierSession), [LOGIN_DIGEST]]);
    await runMigrations(client, { directory: MIGRATIONS, logger: null });

    const port = await freePort();
    child = spawn(process.execPath, ['-r', './test/fixtures/identity-isolation-fetch.js', serverEntry()], {
      cwd: root,
      env: {
        ...process.env, NODE_ENV: 'test', PORT: String(port), SESSION_SECRET: secret,
        DATABASE_URL: database.url, NV_DB_INSECURE: '1', NV_ALPHA_ACCESS_MODE: 'off',
        NV_DEPLOYMENT_PROFILE: 'local', NV_GOVERNANCE_RUNTIME_FAILURE_MODE: 'warn'
      },
      stdio: ['ignore', 'pipe', 'pipe']
    });
    child.stdout.on('data', chunk => { logs += chunk; });
    child.stderr.on('data', chunk => { logs += chunk; });
    const request = async (route, { cookie, method = 'GET', body, csrf } = {}) => {
      const headers = { 'x-nv': '1', 'content-type': 'application/json' };
      if (cookie) headers.cookie = cookie;
      if (csrf) headers['x-nv-csrf'] = csrf;
      const response = await fetch(`http://127.0.0.1:${port}${route}`, { method, headers, body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(15000) });
      const text = await response.text();
      let parsed = null;
      try { parsed = JSON.parse(text); } catch { parsed = text; }
      return { status: response.status, body: parsed, code: parsed && parsed.code, cookie: response.headers.get('set-cookie')?.split(';')[0] };
    };
    const deadline = Date.now() + 15000;
    for (;;) {
      if (child.exitCode !== null) throw new Error(`Server exited: ${logs}`);
      try { if ((await request('/healthz')).status === 200) break; } catch {}
      if (Date.now() >= deadline) throw new Error(`HTTP startup timed out\n${logs}`);
      await new Promise(resolve => setTimeout(resolve, 20));
    }
    const login = (credential, cookie) => request('/api/login', { method: 'POST', cookie, body: { provider: 'github', token: credential } });
    const signIn = async (credential, cookie) => {
      const answer = await login(credential, cookie);
      assert.strictEqual(answer.status, 200, `${credential}: ${JSON.stringify(answer.body)}`);
      return answer.cookie || cookie;
    };
    const keep = async (cookie, repo, at) => {
      const csrf = (await request('/api/security/csrf', { cookie })).body.token;
      const kept = await request('/api/safety', { cookie, method: 'POST', csrf, body: { protect: { repo, path: at, on: true } } });
      assert.strictEqual(kept.status, 200, JSON.stringify(kept.body));
      return kept.body.protected;
    };
    const keptBy = async cookie => (await request('/api/safety', { cookie })).body.protected;
    /* What the controls say is enforced, and a repository write, which read-only mode refuses before anything reaches the provider. */
    const enforced = async cookie => {
      const { readOnly, freezeSync, recordsHeld, globalControls } = (await request('/api/safety', { cookie })).body;
      return { readOnly, freezeSync, recordsHeld, globalControls };
    };
    /* A write the product still has: the safeguards refuse a change, whatever it is, and the repository creation once tried here is retired (NX-2). */
    const write = async cookie => request('/api/repo/isolation-fixture/private-notes/signed-snapshot', {
      cookie, method: 'POST', csrf: (await request('/api/security/csrf', { cookie })).body.token, body: {}
    });
    const HELD = { readOnly: true, freezeSync: true, recordsHeld: true, globalControls: false };
    const FREE = { readOnly: false, freezeSync: false, recordsHeld: undefined, globalControls: true };
    const signedOut = async (cookie, why) => {
      for (const route of ['/api/safety', '/api/me', '/api/security/sessions']) {
        const answer = await request(route, { cookie });
        assert.deepStrictEqual([answer.status, answer.code], [401, 'AUTH_REQUIRED'], `${why}: ${route} ${JSON.stringify(answer.body)}`);
      }
    };
    const sessionsOf = async cookie => (await request('/api/security/sessions', { cookie })).body.sessions.length;
    const column = async (sql, values) => (await client.query(sql, values)).rows.map(row => Object.values(row)[0]);
    const sessionKeys = () => column('SELECT identity_keys FROM nv_sessions ORDER BY updated, sid');
    const stateKeys = () => column('SELECT identity_key FROM nv_security_state ORDER BY identity_key');
    const scopeState = async key => (await column('SELECT state FROM nv_identity_scopes WHERE scope_key=$1', [key]))[0];
    const principalOf = async id => (await column(`SELECT principal_id FROM nv_external_identities WHERE provider='github' AND authority='github.com' AND subject=$1`, [String(id)]))[0];
    const decide = (command, ...args) => operator([command, ...args, '--actor', 'fixture-operator', '--reason', 'decided by the isolation regression'], { DATABASE_URL: database.url });

    /* 0. What the earlier release left: its history is held, its session is ended, and no such session can be written. */
    assert.strictEqual(await scopeState(LOGIN_DIGEST), 'held');
    assert.deepStrictEqual(await sessionKeys(), [], 'the earlier release\'s session did not survive the migration');
    await signedOut(`nv_session=${seal({ sid: 'earlier-release-sid' })}`, 'the earlier release\'s cookie');
    await assert.rejects(
      client.query('INSERT INTO nv_sessions(sid,data,identity_keys,updated) VALUES ($1,$2,$3::text[],now())', ['earlier-release-again', seal(earlierSession), [LOGIN_DIGEST]]),
      /NV_SESSION_SCOPE_UNOWNED/, 'and an earlier release started against this database could not sign anybody in'
    );
    await signedOut(`nv_session=${createSessionSeal(crypto.randomBytes(32)).seal({ sid: 'earlier-release-sid' })}`, 'a cookie this server did not seal');

    /* 1. Two provider accounts that hold one login in turn are two identities, and neither is the login's history. */
    const first = await signIn('fixture-first-holder');
    assert.deepStrictEqual(await keptBy(first), {}, 'the account that holds the login now reads none of the history kept under it');
    assert.deepStrictEqual(await keep(first, 'isolation-fixture/private-notes', 'secrets'), { 'isolation-fixture/private-notes': ['secrets'] });
    const second = await signIn('fixture-second-holder');
    assert.deepStrictEqual(await sessionKeys(), [[FIRST], [SECOND]], 'each session is keyed by its account\'s own scope');
    assert(![FIRST, SECOND].includes(LOGIN_DIGEST), 'and neither by the digest of the login they share');
    assert.deepStrictEqual(await keptBy(second), {}, 'the second holder of a login reads nothing the first kept, and nothing of the history');
    assert.strictEqual(await sessionsOf(second), 1, 'and is listed its own session only');
    assert.strictEqual(await sessionsOf(first), 1, 'as the first is listed its own');
    assert.deepStrictEqual(await keep(second, 'isolation-fixture/other', 'deploy'), { 'isolation-fixture/other': ['deploy'] }, 'what the second keeps is its own');
    assert.deepStrictEqual(await keptBy(first), { 'isolation-fixture/private-notes': ['secrets'] }, 'and the first\'s is as it left it');
    assert.deepStrictEqual(await stateKeys(), [FIRST, SECOND, LOGIN_DIGEST].sort(), 'two identities and the held history: three kept states');
    const firstPrincipal = await principalOf(4101);
    const secondPrincipal = await principalOf(4202);
    assert.notStrictEqual(firstPrincipal, secondPrincipal);
    assert.deepStrictEqual(
      await column('SELECT principal_id FROM nv_identity_scope_claims WHERE scope_key=$1 ORDER BY first_seen_at', [LOGIN_DIGEST]),
      [firstPrincipal, secondPrincipal], 'both are recorded as signing in under the login the history was kept under'
    );
    assert.strictEqual(await scopeState(LOGIN_DIGEST), 'held', 'and it is given to neither');

    /*
     * 1a. The held history may hold safeguards: a read-only mode, protected paths. Nobody can read them, so for
     * whoever signed in under the login they are taken to be on, and the person cannot switch that off.
     */
    for (const [who, cookie] of [['the first holder', first], ['the second holder', second]]) {
      assert.deepStrictEqual(await enforced(cookie), HELD, who);
      const refusedWrite = await write(cookie);
      assert.deepStrictEqual([refusedWrite.status, refusedWrite.body.locked], [423, true], `${who}: ${JSON.stringify(refusedWrite.body)}`);
      assert.match(refusedWrite.body.error, /held for review, so changes are off until an operator decides/);
    }
    const csrfFirst = (await request('/api/security/csrf', { cookie: first })).body.token;
    const switchedOff = await request('/api/safety', { cookie: first, method: 'POST', csrf: csrfFirst, body: { readOnly: false, freezeSync: false } });
    assert.deepStrictEqual([switchedOff.status, switchedOff.body.readOnly, switchedOff.body.freezeSync, switchedOff.body.recordsHeld], [200, true, true, true], JSON.stringify(switchedOff.body));
    assert.strictEqual((await write(first)).status, 423, 'switching read-only off does not lift it');
    assert.deepStrictEqual((await client.query('SELECT state FROM nv_security_state WHERE identity_key=$1', [FIRST])).rows[0].state.readOnly, false, 'what the person chose is kept as chosen; what is enforced is not stored as their choice');

    /* 2. One provider account under two logins is one identity. */
    const renamed = await signIn('fixture-first-holder-renamed');
    assert.deepStrictEqual(await keptBy(renamed), { 'isolation-fixture/private-notes': ['secrets'] }, 'a renamed account reads what it kept under its earlier login');
    assert.strictEqual(await sessionsOf(renamed), 2, 'and is listed both of its sessions');
    assert.deepStrictEqual(await keptBy(second), { 'isolation-fixture/other': ['deploy'] }, 'the account that now holds the earlier login still reads only its own');
    const within = await signIn('fixture-first-holder-renamed', first);
    const accounts = (await request('/api/accounts', { cookie: within })).body.accounts;
    assert.deepStrictEqual(accounts.map(account => account.login), ['isolation-renamed'], 'renamed within a session, the account is held once, under its new login');
    assert.strictEqual(await principalOf(4101), firstPrincipal, 'the same principal');
    assert.deepStrictEqual(await stateKeys(), [FIRST, SECOND, LOGIN_DIGEST].sort(), 'no further identity came of the rename');

    /* 3. The operator gives the held history to the account it belongs to. Nothing but that decision does. */
    await assert.rejects(decide('release', '--key', LOGIN_DIGEST, '--principal', firstPrincipal, '--confirm', 'RELEASE'), error => error.code === 'PRINCIPAL_SCOPE_IN_USE');
    assert.deepStrictEqual(await keptBy(renamed), { 'isolation-fixture/private-notes': ['secrets'] }, 'a refused release changes nothing');
    const released = await decide('release', '--key', LOGIN_DIGEST, '--principal', firstPrincipal, '--retire-current', 'yes', '--confirm', 'RELEASE');
    assert.deepStrictEqual(released.released, { scopeKey: LOGIN_DIGEST, principalId: firstPrincipal, retired: FIRST });
    await signedOut(renamed, 'a session of the principal before the release');
    await signedOut(within, 'its other session');
    assert.deepStrictEqual(await sessionKeys(), [[SECOND]], 'only the other account\'s session is left');
    const again = await signIn('fixture-first-holder-renamed');
    assert.deepStrictEqual(await keptBy(again), EARLIER, 'signing in again, the account reads the history it was given back');
    assert.deepStrictEqual(await sessionKeys(), [[SECOND], [LOGIN_DIGEST]], 'through the scope it was kept under, which is its own now');
    assert.deepStrictEqual(await keptBy(second), { 'isolation-fixture/other': ['deploy'] }, 'the other claimant, who holds the login, reads none of it');
    assert.deepStrictEqual([await scopeState(FIRST), (await stateKeys()).includes(FIRST)], ['retired', true], 'what the account kept in the meantime is retired, not deleted');
    const secondAgain = await signIn('fixture-second-holder');
    assert.deepStrictEqual(await keptBy(secondAgain), { 'isolation-fixture/other': ['deploy'] }, 'and signing in again under that login still gives the second holder only its own');
    /* The decision lifts what the held history kept on, for both, without either signing in again to see it. */
    assert.deepStrictEqual(await enforced(again), FREE, 'the account the history was released to has the controls it kept, which were off');
    assert.deepStrictEqual(await enforced(second), FREE, 'and the other claimant, in the session it already had');
    assert.notStrictEqual((await write(again)).status, 423);
    assert.notStrictEqual((await write(second)).status, 423);

    /* 4. Suspended, a principal is signed out and stays out; restored, it signs in to a new session. */
    await decide('suspend', '--principal', secondPrincipal, '--confirm', 'SUSPEND');
    await signedOut(second, 'a suspended principal\'s session');
    await signedOut(secondAgain, 'and its other one');
    const refused = await login('fixture-second-holder');
    assert.deepStrictEqual([refused.status, refused.code, refused.cookie], [403, 'ACCOUNT_SUSPENDED', undefined], JSON.stringify(refused.body));
    assert.deepStrictEqual(await keptBy(again), EARLIER, 'nobody else is affected');
    await decide('restore', '--principal', secondPrincipal, '--confirm', 'RESTORE');
    await signedOut(second, 'the session it held before, after it is restored');
    const restored = await signIn('fixture-second-holder');
    assert.deepStrictEqual(await keptBy(restored), { 'isolation-fixture/other': ['deploy'] });

    /* 5. Revoking a principal's sessions signs it out everywhere, and only it. */
    const elsewhere = await signIn('fixture-first-holder-renamed');
    await decide('revoke-sessions', '--principal', firstPrincipal, '--confirm', 'REVOKE');
    await signedOut(again, 'a revoked session');
    await signedOut(elsewhere, 'and the other');
    assert.deepStrictEqual(await keptBy(restored), { 'isolation-fixture/other': ['deploy'] });
    const current = await signIn('fixture-first-holder-renamed');
    assert.deepStrictEqual(await keptBy(current), EARLIER);

    /* 6. A session the directory no longer answers for is refused where it is read, even if its row was left behind. */
    await client.query('ALTER TABLE nv_identity_principals DISABLE TRIGGER nv_identity_principals_enforce');
    await client.query('ALTER TABLE nv_identity_scopes DISABLE TRIGGER nv_identity_scopes_enforce');
    try {
      await client.query('UPDATE nv_identity_principals SET session_epoch=session_epoch+1 WHERE principal_id=$1', [firstPrincipal]);
      assert.strictEqual((await sessionKeys()).length, 2, 'the row is still there');
      await signedOut(current, 'a session of an earlier epoch whose row was left behind');
      await client.query(`UPDATE nv_identity_scopes SET state='held',basis='operator' WHERE scope_key=$1`, [SECOND]);
      await signedOut(restored, 'a session of a held scope whose row was left behind');
      const heldNow = await login('fixture-second-holder');
      assert.deepStrictEqual([heldNow.status, heldNow.code], [409, 'IDENTITY_SCOPE_HELD'], 'and its account is not signed in while its scope is held');
    } finally {
      await client.query('ALTER TABLE nv_identity_principals ENABLE TRIGGER nv_identity_principals_enforce');
      await client.query('ALTER TABLE nv_identity_scopes ENABLE TRIGGER nv_identity_scopes_enforce');
    }
    const afterEpoch = await signIn('fixture-first-holder-renamed');
    assert.deepStrictEqual(await keptBy(afterEpoch), EARLIER, 'signed in again, in the current epoch, it is served');

    /*
     * 6a. The operator retires the scope it held. That ends the scope's history; it does not shut its account out,
     * which is what suspending or closing a principal is for. The account signs in to a scope of the directory's
     * own: nothing of the retired records is read through it, and they are not deleted.
     */
    const stillHeld = await login('fixture-second-holder');
    assert.deepStrictEqual([stillHeld.status, stillHeld.code, stillHeld.cookie], [409, 'IDENTITY_SCOPE_HELD', undefined]);
    assert.deepStrictEqual(
      await column(`SELECT count(*)::int FROM nv_identity_events WHERE kind='sign-in.refused' AND principal_id=$1 AND scope_key=$2`, [secondPrincipal, SECOND]),
      [1], 'refused twice within the hour, the refusal is kept once'
    );
    await decide('retire', '--key', SECOND, '--confirm', 'RETIRE');
    const afresh = await signIn('fixture-second-holder');
    assert.strictEqual(await principalOf(4202), secondPrincipal, 'the same principal');
    const [issued] = await column(`SELECT scope_key FROM nv_identity_scopes WHERE principal_id=$1 AND state='owned'`, [secondPrincipal]);
    assert(/^[0-9a-f]{64}$/.test(issued) && ![FIRST, SECOND, THIRD, LOGIN_DIGEST].includes(issued), 'a key that is nobody\'s history');
    assert((await sessionKeys()).some(keys => keys.length === 1 && keys[0] === issued), 'its session is of that scope');
    assert.deepStrictEqual(await keptBy(afresh), {}, 'it reads nothing of what was retired');
    assert.deepStrictEqual(await keep(afresh, 'isolation-fixture/anew', 'start'), { 'isolation-fixture/anew': ['start'] }, 'and what it keeps from now on is its own');
    assert.deepStrictEqual([await scopeState(SECOND), (await stateKeys()).includes(SECOND)], ['retired', true], 'the retired records are where they were');
    assert.deepStrictEqual(await keptBy(afterEpoch), EARLIER, 'and nobody else is affected');

    /* 7. Many sign-ins of one account at once are one principal with one scope. */
    const together = await Promise.all(Array.from({ length: 10 }, () => login('fixture-third')));
    assert.deepStrictEqual(together.map(answer => answer.status), Array(10).fill(200), JSON.stringify(together.find(answer => answer.status !== 200)));
    assert.deepStrictEqual(await column(`SELECT count(*)::int FROM nv_external_identities WHERE subject='4303'`), [1]);
    assert.deepStrictEqual(await column('SELECT scope_key FROM nv_identity_scopes WHERE principal_id=$1', [await principalOf(4303)]), [THIRD]);
    assert.strictEqual((await sessionKeys()).filter(keys => keys[0] === THIRD).length, 10, 'each sign-in has its session, all of the one scope');
    assert.deepStrictEqual(await enforced(together[0].cookie), FREE, 'an account with no earlier history under its login has nothing held');

    /*
     * 7a. What was issued any other way is no session here. An invitation session carrying the same scope is
     * its tester's and is nobody's with invitations off. A row as an earlier release would write it is refused
     * though the scope is owned and its principal active, because it cannot name that principal.
     */
    const thirdPrincipal = await principalOf(4303);
    const invited = { accounts: [{ provider: 'github', login: 'isolation-third', providerAccountId: 4303, authMethod: 'token', token: 'fixture-third', identityKey: THIRD }], active: 0 };
    await client.query('INSERT INTO nv_sessions(sid,data,identity_keys,session_key_hash,updated) VALUES ($1,$2,$3::text[],$4,now())', ['invited-sid', seal(invited), [THIRD], 'e'.repeat(64)]);
    await signedOut(`nv_session=${seal({ sid: 'invited-sid' })}`, 'an invitation session with invitations off');
    await client.query(`DELETE FROM nv_sessions WHERE sid='invited-sid'`);
    const asEarlier = { accounts: [{ ...invited.accounts[0], principalId: thirdPrincipal, sessionEpoch: 0 }], active: 0 };
    await assert.rejects(
      client.query('INSERT INTO nv_sessions(sid,data,identity_keys,updated) VALUES ($1,$2,$3::text[],now())', ['earlier-release-owned', seal(asEarlier), [THIRD]]),
      /NV_SESSION_SCOPE_UNOWNED/, 'an earlier release cannot write a session even for an owned scope'
    );
    assert.deepStrictEqual(await column(`SELECT principal_ids FROM nv_sessions WHERE identity_keys=ARRAY[$1]::text[] LIMIT 1`, [THIRD]), [[thirdPrincipal]], 'a session this release writes names the principal its scope belongs to');

    /* 8. A provider answer without an id signs nobody in, and neither does a provider that fails. */
    const before = (await sessionKeys()).length;
    const principals = (await column('SELECT count(*)::int FROM nv_identity_principals'))[0];
    const nameless = await login('fixture-no-id');
    assert.deepStrictEqual([nameless.status, nameless.code, nameless.cookie], [502, 'PROVIDER_IDENTITY_INCOMPLETE', undefined], JSON.stringify(nameless.body));
    const failing = await login('fixture-provider-failing');
    assert(failing.status >= 400 && failing.cookie === undefined, `a failing provider signs nobody in: ${JSON.stringify(failing)}`);
    const unknown = await login('not-a-credential');
    assert(unknown.status >= 400 && unknown.cookie === undefined);
    assert.deepStrictEqual([(await sessionKeys()).length, (await column('SELECT count(*)::int FROM nv_identity_principals'))[0]], [before, principals], 'no session and no principal came of any of them');
    assert(!(await stateKeys()).includes(hashJson({ provider: 'github', baseUrl: '', login: 'isolation-nameless' })), 'a login is never used in an id\'s place');

    /* 9. While the directory cannot be read nothing is served and nobody is signed in; afterwards the same session is served. */
    const third = together[0].cookie;
    assert.deepStrictEqual(await keptBy(third), {});
    await client.query('ALTER TABLE nv_identity_scopes RENAME TO nv_identity_scopes_away');
    try {
      for (const route of ['/api/safety', '/api/me']) {
        const answer = await request(route, { cookie: third });
        assert.strictEqual(answer.status, 503, `${route} while the directory cannot be read: ${JSON.stringify(answer.body)}`);
      }
      const attempt = await login('fixture-third');
      assert(attempt.status >= 500 && attempt.cookie === undefined, `no sign-in while the directory cannot be read: ${JSON.stringify(attempt)}`);
    } finally {
      await client.query('ALTER TABLE nv_identity_scopes_away RENAME TO nv_identity_scopes');
    }
    assert.deepStrictEqual(await keptBy(third), {}, 'the session is served again once the directory answers');

    /* 10. Everything that was decided is on the record, in order, and none of it names a credential. */
    const record = (await client.query('SELECT kind, actor, detail FROM nv_identity_events ORDER BY seq')).rows;
    const kinds = record.map(event => event.kind);
    for (const kind of ['scope.held', 'sessions.revoked', 'principal.created', 'scope.issued', 'scope.claimed', 'identity.renamed', 'scope.retired', 'scope.released', 'principal.suspended', 'sign-in.refused', 'principal.restored']) {
      assert(kinds.includes(kind), `${kind} is recorded`);
    }
    assert(record.filter(event => /^(scope\.(released|retired)|principal\.|sessions\.revoked)/.test(event.kind) && event.actor !== 'migration:034' && event.kind !== 'principal.created' && event.detail.basis !== 'provider-id')
      .every(event => event.actor === 'operator:fixture-operator' && event.detail.reason === 'decided by the isolation regression'), 'each decision names who made it and why');
    assert(!/fixture-(first|second)-holder|fixture-third|token/.test(JSON.stringify(record)), 'and no credential is in it');

    console.log('identity isolation server regressions passed');
  } finally {
    if (child && child.exitCode === null) {
      child.kill('SIGTERM');
      await new Promise(resolve => child.once('exit', resolve));
    }
    if (client) await client.end().catch(() => {});
    await database.drop().catch(() => {});
    fs.rmSync(earlier, { recursive: true, force: true });
  }
}

main().catch(error => { console.error(error); console.error(logs.slice(-4000)); process.exit(1); });
