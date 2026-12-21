'use strict';

/*
 * The identity directory against a real PostgreSQL: the migration over a
 * database an earlier release wrote, admission, the operator's decisions, and
 * the rules the database holds whatever code is running.
 *
 *   - Every key in use before the migration is held. A key an invitation
 *     tester is bound to is left to the alpha's tables. The standard sessions
 *     are ended; an invitation session is not.
 *   - A migration that fails part-way leaves nothing behind, and applies
 *     cleanly afterwards.
 *   - A provider subject is one principal however many sign-ins race for it,
 *     and under every login it comes to hold.
 *   - A held key the account's provider id derives is released to it. History
 *     held under a login is claimed, never released: by the account that holds
 *     the login now, or by two of them in turn.
 *   - An operator releases, holds and retires scopes and suspends, restores
 *     and closes principals, each recorded, each refused where it is unsafe.
 *   - A refused sign-in keeps the principal it established and is recorded
 *     once an hour. No scope decision shuts an active account out: where its
 *     derived key is retired or another's, it is issued one with no history.
 *   - A standard session row cannot carry a scope no active principal owns,
 *     including in a race with the scope being held, and an earlier release's
 *     login-keyed session cannot be written at all.
 *
 * Every account, login and key here is synthetic.
 */

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { Pool } = require('pg');
const { disposableDatabase } = require('./helpers/disposable-database');
const { runMigrations } = require('../apps/api/src/platform/persistence/migrations.ts');
const { hashJson } = require('../apps/api/src/platform/values/stable-hash.ts');
const { createIdentityDirectory, legacyNameKeys, providerIdentityKey, providerSubject } = require('../apps/api/src/modules/identity-access/index.ts');
const { main: operator } = require('../scripts/identity-directory.js');
const { CodeAuditHistory } = require('../apps/api/src/modules/uranus/index.ts').auditHistory;
const { ExposureStore, EXPOSURE_CONFIG_VERSION } = require('../apps/api/src/modules/quasar/index.ts');
const { auditResult, exposureFinding, sha1 } = require('./data-architecture/local');

const DIRECTORY = path.join(__dirname, '..', 'db', 'migrations');
const MIGRATION = '034_identity_directory.sql';
const quiet = { logger: null };
const person = (id, login) => ({ provider: 'github', providerAccountId: id, login });
const keyOf = account => providerIdentityKey(account, { perAuthorizer: true });
const loginKey = login => hashJson({ provider: 'github', baseUrl: '', login });
const request = account => ({ subject: providerSubject(account), issuedKey: keyOf(account), legacyKeys: legacyNameKeys(account) });
const decided = { actor: 'fixture-operator', reason: 'established in the fixture that this is theirs' };
const refused = (code, status) => error => { assert.deepEqual([error.code, error.status], [code, status], error.message); return true; };
const raises = pattern => error => { assert.match(String(error.message), pattern); return true; };

/* A copy of the migrations up to, and not including, the one named: what an earlier release had applied. */
function earlierRelease(before) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-earlier-'));
  for (const file of fs.readdirSync(DIRECTORY).filter(name => name.endsWith('.sql') && name < before)) fs.copyFileSync(path.join(DIRECTORY, file), path.join(directory, file));
  return directory;
}

async function main() {
  const database = await disposableDatabase('identity_directory');
  const pool = new Pool({ connectionString: database.url, max: 12 });
  const scratch = [];
  /* The connection the migrations run on, while it is out of the pool. */
  let migrating = null;
  try {
    const one = async (sql, values) => (await pool.query(sql, values)).rows[0];
    const column = async (sql, values) => (await pool.query(sql, values)).rows.map(row => Object.values(row)[0]);
    const scopeOf = key => one('SELECT state,origin,basis,principal_id,connection FROM nv_identity_scopes WHERE scope_key=$1', [key]);
    const events = (kind, key) => column('SELECT detail FROM nv_identity_events WHERE kind=$1 AND ($2::text IS NULL OR scope_key=$2) ORDER BY seq', [kind, key || null]);
    const sessions = () => column('SELECT sid FROM nv_sessions ORDER BY sid');

    /* 1. A database as an earlier release left it: history under a login, under a provider id, and under a tester's binding. */
    const earlier = earlierRelease(MIGRATION);
    scratch.push(earlier);
    const setup = await pool.connect();
    migrating = setup;
    await runMigrations(setup, { directory: earlier, ...quiet });
    const first = person(4101, 'directory-fixture');
    const HELD_NAME = loginKey('directory-fixture');
    const HELD_ID = keyOf(person(5101, 'directory-earlier'));
    const SESSION_ONLY = hashJson({ provider: 'github', baseUrl: '', login: 'directory-session-only' });
    /* Two more accounts' history under their provider ids, and one's under its login: nobody has signed in as either yet. */
    const later = person(5201, 'directory-later');
    const reviewed = person(5301, 'directory-review');
    const [HELD_LATER, HELD_REVIEW, REVIEW_NAME] = [keyOf(later), keyOf(reviewed), loginKey('directory-review')];
    /* A key nothing is kept under: a repository's governance records name it as the one who acted. */
    const ACTED_ONLY = loginKey('directory-actor');
    /* And a key under which a decision about a finding was made, and nothing else kept. */
    const DECIDED_ONLY = loginKey('directory-decider');
    const decisionBy = async (query, key, finding) => {
      const of = [`'github','github.com','directory-fixture','notes'`, `'${finding.repeat(24)}','CA-001'`];
      await query(`INSERT INTO nv_code_audit_triage(provider,authority,owner_login,repo_name,finding_id,rule,disposition,reason,decided_by,decided_by_key,decided_at)
        VALUES (${of[0]},${of[1]},'false-positive','misread','directory-decider',$1,now())`, [key]);
      await query(`INSERT INTO nv_code_audit_triage_events(event_id,provider,authority,owner_login,repo_name,finding_id,rule,event,disposition,reason,actor,actor_key,occurred_at)
        VALUES (gen_random_uuid(),${of[0]},${of[1]},'decided','false-positive','misread','directory-decider',$1,now())`, [key]);
    };
    const TESTER_BOUND = 'b'.repeat(64);
    const TESTER = '11111111-1111-4111-8111-111111111111';
    await setup.query(`INSERT INTO nv_security_state(identity_key,state) VALUES ($1,'{"kept":"under a login"}'),($2,'{"kept":"under an id"}'),($3,'{"kept":"by a tester"}')`, [HELD_NAME, HELD_ID, TESTER_BOUND]);
    await setup.query(`INSERT INTO nv_security_state(identity_key,state) VALUES ($1,'{"kept":"under a later id"}'),($2,'{"kept":"under a reviewed id"}'),($3,'{"kept":"under a reviewed login"}')`, [HELD_LATER, HELD_REVIEW, REVIEW_NAME]);
    await setup.query(`INSERT INTO nv_recovery_snapshots(snapshot_id,provider,owner,repo,identity_key,snapshot,signature) VALUES ('snap-1','github','directory-fixture','notes',$1,'{}','sig')`, [HELD_NAME]);
    await setup.query(`INSERT INTO nv_governance_idempotency(scope_key,actor_identity_key,operation,idempotency_key_hash,request_hash) VALUES ('github:github.com:acme/demo',$1,'governance.fixture',repeat('1',64),repeat('2',64))`, [ACTED_ONLY]);
    await decisionBy((text, values) => setup.query(text, values), DECIDED_ONLY, 'a');
    /* Evidence chains kept for the history under the login, one for another key, and a repository's record that names the login's key. */
    await setup.query(`INSERT INTO nv_evidence_chain(repo_key,kind,record_id,previous_hash,record_hash,payload_hash) VALUES
      ('safety:' || $1,'safety-change','r1','0','h1','p1'), ('github:directory-fixture/notes:' || $1,'webhook','r2','0','h2','p2'),
      ('github:directory-fixture/notes:' || $1,'webhook','r3','h2','h3','p3'), ('safety:' || $2,'safety-change','r4','0','h4','p4')`, [HELD_NAME, HELD_ID]);
    await setup.query(`INSERT INTO nv_governance_idempotency(scope_key,actor_identity_key,operation,idempotency_key_hash,request_hash) VALUES ('github:github.com:directory-fixture/notes',$1,'governance.fixture',repeat('3',64),repeat('4',64))`, [HELD_NAME]);
    await setup.query(`INSERT INTO nv_github_app_audit(event_id,identity_key,event_type,details) VALUES ('22222222-2222-4222-8222-222222222222','system:github-app','authorization.refreshed','{}')`);
    await setup.query(`INSERT INTO nv_alpha_invites(invite_id,secret_digest,tester_label,repository_scopes,terms_version,expires_at) VALUES ('fixtureinvite0000000001',repeat('a',64),'fixture','{github:directory-fixture/notes}','2026-01-01',now()+interval '1 day')`);
    await setup.query(`INSERT INTO nv_alpha_testers(tester_id,invite_id,tester_label,repository_scopes,terms_version,terms_accepted_at) VALUES ($1,'fixtureinvite0000000001','fixture','{github:directory-fixture/notes}','2026-01-01',now())`, [TESTER]);
    await setup.query(`INSERT INTO nv_alpha_provider_bindings(tester_id,identity_key,provider,authority) VALUES ($1,$2,'github','github.com')`, [TESTER, TESTER_BOUND]);
    await setup.query(`INSERT INTO nv_sessions(sid,data,identity_keys) VALUES ('standard-earlier','sealed',$1::text[]),('standard-empty','sealed','{}')`, [[HELD_NAME, SESSION_ONLY]]);
    await setup.query(`INSERT INTO nv_sessions(sid,data,identity_keys,session_key_hash) VALUES ('invitation-earlier','sealed',$1::text[],repeat('c',64))`, [[TESTER_BOUND]]);

    /* 2. A migration that fails part-way leaves nothing of itself, and the sessions it would have ended are still there. */
    const broken = earlierRelease('035');
    scratch.push(broken);
    fs.appendFileSync(path.join(broken, MIGRATION), '\nSELECT 1/0;\n');
    await assert.rejects(runMigrations(setup, { directory: broken, ...quiet }), raises(/division by zero/));
    assert.equal((await one(`SELECT to_regclass('nv_identity_principals') AS made`)).made, null, 'an interrupted migration leaves no table');
    assert.deepEqual(await sessions(), ['invitation-earlier', 'standard-earlier', 'standard-empty'], 'and ends no session');
    assert.deepEqual(await column(`SELECT migration_id FROM nv_schema_migrations WHERE migration_id LIKE '034%'`), [], 'and is not recorded as applied');

    /* 3. The migration itself. */
    assert.deepEqual((await runMigrations(setup, { directory: DIRECTORY, ...quiet })).applied, ['034_identity_directory', '035_owner_only_decisions', '036_account_workspaces', '037_account_session_lineage', '038_asset_connections', '039_code_scans', '040_scan_linearisation', '041_scan_evidence', '042_finding_decisions', '043_scan_progress', '044_dependency_intelligence', '045_audit_finding', '046_lookup_attempts', '047_finding_advisory_binding', '048_site_assets', '049_scan_claim_order']);
    assert.deepEqual((await runMigrations(setup, { directory: DIRECTORY, ...quiet })).applied, [], 'applied once');
    setup.release();
    migrating = null;
    assert.deepEqual(await column('SELECT scope_key FROM nv_identity_scopes ORDER BY scope_key'), [HELD_NAME, HELD_ID, SESSION_ONLY, HELD_LATER, HELD_REVIEW, REVIEW_NAME, ACTED_ONLY, DECIDED_ONLY].sort(),
      'every key in use is registered: one that only a session carried, one that only a repository\'s records name and one a decision about a finding was made under among them; a tester\'s and a name that is no key are not');
    assert.deepEqual((await createIdentityDirectory({ pool: () => pool }).describeScope(DECIDED_ONLY)).rows, [{ table: 'nv_code_audit_triage', count: 1 }, { table: 'nv_code_audit_triage_events', count: 1 }],
      'a decision is kept under the key of whoever made it, and so is the record of it');
    assert.deepEqual(await scopeOf(HELD_NAME), { state: 'held', origin: 'legacy', basis: 'migration', principal_id: null, connection: null });
    assert.deepEqual(await sessions(), ['invitation-earlier'], 'the standard sessions are ended, the invitation session is its tester\'s');
    assert.deepEqual(await events('scope.held'), Array(8).fill({ basis: 'migration' }));
    assert.deepEqual(await events('sessions.revoked'), [{ basis: 'migration', sessions: 2 }]);
    assert.equal((await one('SELECT count(*)::int AS n FROM nv_security_state')).n, 6, 'no kept row is moved, changed or removed');

    const directory = createIdentityDirectory({ pool: () => pool });

    /* 4. A provider subject is one principal, however many sign-ins race for it. */
    const raced = await Promise.all(Array.from({ length: 12 }, () => directory.admit(request(first))));
    assert.equal(new Set(raced.map(answer => answer.principalId)).size, 1, 'twelve sign-ins at once are one principal');
    assert.deepEqual(new Set(raced.map(answer => answer.scopeKey)), new Set([keyOf(first)]));
    assert.deepEqual(await one('SELECT (SELECT count(*)::int FROM nv_identity_principals) AS principals, (SELECT count(*)::int FROM nv_external_identities) AS identities'), { principals: 1, identities: 1 });
    assert.deepEqual(await events('principal.created'), [{ provider: 'github', authority: 'github.com', subject: '4101' }]);
    const admitted = raced[0];
    assert.deepEqual(await scopeOf(keyOf(first)), { state: 'owned', origin: 'issued', basis: 'provider-id', principal_id: admitted.principalId, connection: 'account:4101' });
    assert.equal(admitted.sessionEpoch, 0);
    const others = await Promise.all([6101, 6102, 6103, 6104].map(id => directory.admit(request(person(id, `directory-other-${id}`)))));
    assert.equal(new Set(others.map(answer => answer.principalId)).size, 4, 'and different subjects are different principals');

    /* 5. The login the account holds has earlier history. It is claimed and stays held. */
    assert.notEqual(admitted.scopeKey, HELD_NAME, 'an account is never given the key of its login');
    assert.equal((await scopeOf(HELD_NAME)).state, 'held');
    assert.deepEqual(await events('scope.claimed', HELD_NAME), [{ basis: 'login' }], 'claimed once, however often it signs in');
    const described = await directory.describeScope(HELD_NAME);
    assert.deepEqual(described.rows, [{ table: 'nv_recovery_snapshots', count: 1 }, { table: 'nv_security_state', count: 1 }], 'an operator is shown how much is held, by table');
    assert.deepEqual(described.claimants.map(claim => [claim.principalId, claim.identities, claim.sightings]), [[admitted.principalId, [{ provider: 'github', authority: 'github.com', subject: '4101', login: 'directory-fixture' }], 12]]);
    assert.deepEqual([...await directory.standing([admitted.scopeKey, HELD_NAME, HELD_ID, 'not-a-key'])], [[admitted.scopeKey, { principalId: admitted.principalId, sessionEpoch: 0 }]], 'only a scope an active principal owns has standing');

    /* 6. Renamed, the account is the same principal with the same scope. Another account under its old login is another principal, and a second claimant. */
    const renamed = await directory.admit(request(person(4101, 'directory-renamed')));
    assert.deepEqual([renamed.principalId, renamed.scopeKey], [admitted.principalId, admitted.scopeKey]);
    assert.deepEqual(await events('identity.renamed'), [{ provider: 'github', subject: '4101', from: 'directory-fixture', to: 'directory-renamed' }]);
    const second = person(4202, 'directory-fixture');
    const taken = await directory.admit(request(second));
    assert.notEqual(taken.principalId, admitted.principalId);
    assert.equal(taken.scopeKey, keyOf(second), 'the account that takes a login is given its own scope');
    assert.deepEqual((await directory.describeScope(HELD_NAME)).claimants.map(claim => claim.principalId), [admitted.principalId, taken.principalId], 'two claimants of one history are both shown; neither is given it');
    assert.equal((await scopeOf(HELD_NAME)).state, 'held');

    /* 7. A held key that the account's own provider id derives is that account's by construction. */
    const earlierById = await directory.admit(request(person(5101, 'directory-earlier-renamed')));
    assert.equal(earlierById.scopeKey, HELD_ID);
    assert.deepEqual(await scopeOf(HELD_ID), { state: 'owned', origin: 'legacy', basis: 'provider-id', principal_id: earlierById.principalId, connection: 'account:5101' });
    assert.deepEqual(await events('scope.released', HELD_ID), [{ basis: 'provider-id', connection: 'account:5101' }]);

    /* 8. A provider answer without an id or a login is nobody. */
    await assert.rejects(directory.admit({ subject: { provider: 'github', authority: 'github.com', subject: '', login: 'x', connection: 'account:' }, issuedKey: 'e'.repeat(64), legacyKeys: [] }), refused('PROVIDER_IDENTITY_INCOMPLETE', 502));
    await assert.rejects(directory.admit({ ...request(person(7101, '')) }), refused('PROVIDER_IDENTITY_INCOMPLETE', 502));
    assert.equal(providerSubject({ provider: 'github', login: 'no-id' }), null);

    /* 9. The session rule, whatever writes the row. */
    /* A session as this release writes it: it names the principals that own the scopes it carries. */
    const sessionWith = (sid, keys, hash = null) => pool.query(
      `INSERT INTO nv_sessions(sid,data,identity_keys,session_key_hash,principal_ids)
       VALUES ($1,$2,$3::text[],$4,ARRAY(SELECT DISTINCT principal_id FROM nv_identity_scopes WHERE scope_key=ANY($3::text[]) AND principal_id IS NOT NULL))`,
      [sid, 'sealed', keys, hash]);
    /* A session as an earlier release writes it: it has never heard of a principal, so it names none. */
    const earlierWrites = (sid, keys) => pool.query('INSERT INTO nv_sessions(sid,data,identity_keys) VALUES ($1,$2,$3::text[])', [sid, 'sealed', keys]);
    await sessionWith('first-a', [admitted.scopeKey]);
    await sessionWith('first-b', [admitted.scopeKey, taken.scopeKey]);
    await sessionWith('second-a', [taken.scopeKey]);
    await assert.rejects(sessionWith('earlier-release', [loginKey('directory-renamed')]), raises(/NV_SESSION_SCOPE_UNOWNED/), 'an earlier release\'s login-keyed session cannot be written');
    await assert.rejects(sessionWith('held-history', [HELD_NAME]), raises(/NV_SESSION_SCOPE_UNOWNED/));
    await assert.rejects(pool.query('UPDATE nv_sessions SET identity_keys=$1::text[] WHERE sid=$2', [[admitted.scopeKey, HELD_NAME], 'first-a']), raises(/NV_SESSION_SCOPE_UNOWNED/));
    await assert.rejects(pool.query(`UPDATE nv_sessions SET session_key_hash=NULL WHERE sid='invitation-earlier'`), raises(/NV_SESSION_SCOPE_UNOWNED/), 'an invitation session cannot be made a standard one to carry a key');
    await sessionWith('invitation-new', [TESTER_BOUND], 'd'.repeat(64));
    /*
     * An earlier release is refused whatever the scope's state: even a scope an active principal owns cannot be
     * carried by a session that does not name that principal, and an earlier release has no way to name one.
     */
    await assert.rejects(earlierWrites('earlier-owned', [admitted.scopeKey]), raises(/NV_SESSION_SCOPE_UNOWNED/), 'a session that names no principal carries no scope');
    await assert.rejects(pool.query('INSERT INTO nv_sessions(sid,data,identity_keys,principal_ids) VALUES ($1,$2,$3::text[],$4::uuid[])', ['wrong-principal', 'sealed', [admitted.scopeKey], [taken.principalId]]),
      raises(/NV_SESSION_SCOPE_UNOWNED/), 'nor does one that names somebody else');
    await assert.rejects(pool.query('INSERT INTO nv_sessions(sid,data,identity_keys,principal_ids) VALUES ($1,$2,$3::text[],$4::uuid[])', ['half-named', 'sealed', [admitted.scopeKey, taken.scopeKey], [admitted.principalId]]),
      raises(/NV_SESSION_SCOPE_UNOWNED/), 'every scope it carries has its owner named');
    await assert.rejects(pool.query(`UPDATE nv_sessions SET principal_ids='{}' WHERE sid='first-a'`), raises(/NV_SESSION_SCOPE_UNOWNED/), 'and the naming cannot be taken off a session that has it');
    await assert.rejects(pool.query(`UPDATE nv_sessions SET data='resealed',identity_keys=$1::text[] WHERE sid='first-a'`, [[admitted.scopeKey]]).then(() => pool.query(`UPDATE nv_sessions SET identity_keys=$1::text[],principal_ids='{}' WHERE sid='first-a'`, [[admitted.scopeKey]])),
      raises(/NV_SESSION_SCOPE_UNOWNED/), 'a session this release wrote is kept by an earlier release\'s save, which does not touch the naming, and not by one that clears it');
    assert.deepEqual(await sessions(), ['first-a', 'first-b', 'invitation-earlier', 'invitation-new', 'second-a']);

    /* 10. Releasing held history: only to an active principal, only by a named operator with a reason, and never silently over what the principal uses. */
    const release = input => directory.releaseScope({ scopeKey: HELD_NAME, principalId: admitted.principalId, ...decided, ...input });
    await assert.rejects(release({ actor: '' }), raises(/names who made it/));
    await assert.rejects(release({ reason: 'because' }), raises(/says why/));
    await assert.rejects(release({ principalId: '99999999-9999-4999-8999-999999999999' }), refused('PRINCIPAL_UNKNOWN', 404));
    await assert.rejects(release({ scopeKey: admitted.scopeKey }), refused('IDENTITY_SCOPE_NOT_HELD', 409));
    await assert.rejects(release({ scopeKey: 'f'.repeat(64) }), refused('IDENTITY_SCOPE_UNKNOWN', 404));
    await assert.rejects(release({}), refused('PRINCIPAL_SCOPE_IN_USE', 409));
    assert.deepEqual([(await scopeOf(HELD_NAME)).state, (await scopeOf(admitted.scopeKey)).state], ['held', 'owned'], 'a refused release changes nothing');
    assert.deepEqual(await sessions(), ['first-a', 'first-b', 'invitation-earlier', 'invitation-new', 'second-a']);
    assert.deepEqual(await release({ retireCurrent: true }), { scopeKey: HELD_NAME, principalId: admitted.principalId, retired: admitted.scopeKey });
    assert.deepEqual(await scopeOf(HELD_NAME), { state: 'owned', origin: 'legacy', basis: 'operator', principal_id: admitted.principalId, connection: 'account:4101' });
    assert.deepEqual(await scopeOf(admitted.scopeKey), { state: 'retired', origin: 'issued', basis: 'operator', principal_id: null, connection: null });
    assert.deepEqual(await sessions(), ['invitation-earlier', 'invitation-new', 'second-a'], 'the principal\'s sessions end, and only its own');
    assert.deepEqual(await events('scope.released', HELD_NAME), [{ basis: 'operator', reason: decided.reason, connection: 'account:4101' }]);
    const restored = await directory.admit(request(person(4101, 'directory-renamed')));
    assert.deepEqual([restored.scopeKey, restored.sessionEpoch], [HELD_NAME, 1], 'signing in again, the principal uses the released scope, in a new epoch');
    const sightings = () => column('SELECT sightings FROM nv_identity_scope_claims WHERE scope_key=$1 ORDER BY first_seen_at', [HELD_NAME]);
    const seen = await sightings();
    assert.equal((await directory.admit(request(second))).scopeKey, keyOf(second), 'and the other claimant still has only its own');
    assert.deepEqual(await sightings(), seen, 'a scope that is no longer held is no longer claimed');
    assert.deepEqual(await column('SELECT count(*)::int FROM nv_identity_scope_claims WHERE scope_key<>$1', [HELD_NAME]), [0], 'and no scope that was never held was ever claimed');

    /* 11. A scope held by an operator is not handed back by a sign-in. The refusal is kept with the principal and the scope it was about. */
    const refusals = principalId => pool.query(`SELECT scope_key,detail FROM nv_identity_events WHERE kind='sign-in.refused' AND principal_id=$1 ORDER BY seq`, [principalId]).then(found => found.rows);
    await directory.settleScope({ scopeKey: keyOf(second), state: 'held', ...decided });
    assert.deepEqual(await sessions(), ['invitation-earlier', 'invitation-new']);
    await assert.rejects(directory.admit(request(second)), refused('IDENTITY_SCOPE_HELD', 409));
    assert.deepEqual(await refusals(taken.principalId), [{ scope_key: keyOf(second), detail: { code: 'IDENTITY_SCOPE_HELD' } }]);
    await assert.rejects(directory.settleScope({ scopeKey: keyOf(second), state: 'held', ...decided }), refused('IDENTITY_SCOPE_STATE', 409));

    /*
     * 11b. Retired, a scope is never used again, and its account is not shut out by that: whether a person may sign in
     * is their principal's status. The account is issued a scope of the directory's own, which has no history.
     */
    await directory.settleScope({ scopeKey: keyOf(second), state: 'retired', ...decided });
    const afresh = await directory.admit(request(second));
    assert.match(afresh.scopeKey, /^[0-9a-f]{64}$/);
    assert.notEqual(afresh.scopeKey, keyOf(second), 'the retired key is not issued again');
    assert.deepEqual([afresh.principalId, afresh.sessionEpoch], [taken.principalId, 0], 'the same principal; its sessions ended with the scope they carried');
    assert.deepEqual(await scopeOf(afresh.scopeKey), { state: 'owned', origin: 'issued', basis: 'provider-id', principal_id: taken.principalId, connection: 'account:4202' });
    assert.deepEqual(await events('scope.issued', afresh.scopeKey), [{ connection: 'account:4202', inPlaceOf: keyOf(second) }]);
    assert.deepEqual((await directory.describeScope(afresh.scopeKey)).rows, [], 'and nothing was ever kept under it');
    assert.equal((await directory.admit(request(second))).scopeKey, afresh.scopeKey, 'it is the scope the account uses from then on');
    assert.deepEqual(await scopeOf(keyOf(second)), { state: 'retired', origin: 'issued', basis: 'operator', principal_id: null, connection: null });
    await assert.rejects(directory.settleScope({ scopeKey: keyOf(second), state: 'held', ...decided }), refused('IDENTITY_SCOPE_STATE', 409));
    /* The key the directory issues is its own to name, and is held to the shape of a key: one that is not leaves nothing behind. */
    const named = createIdentityDirectory({ pool: () => pool, newScopeKey: () => 'not a key' });
    await directory.settleScope({ scopeKey: afresh.scopeKey, state: 'retired', ...decided });
    await assert.rejects(named.admit(request(second)), raises(/64 lower-case hexadecimal/));
    assert.deepEqual(await column(`SELECT count(*)::int FROM nv_identity_scopes WHERE principal_id=$1`, [taken.principalId]), [0]);
    const chosen = createIdentityDirectory({ pool: () => pool, newScopeKey: () => 'd'.repeat(64) });
    assert.equal((await chosen.admit(request(second))).scopeKey, 'd'.repeat(64));

    /* 11a. The same holds for a scope that was once released by its provider id: once an operator holds it, only an operator gives it back. */
    await directory.settleScope({ scopeKey: HELD_ID, state: 'held', ...decided });
    await assert.rejects(directory.admit(request(person(5101, 'directory-earlier-renamed'))), refused('IDENTITY_SCOPE_HELD', 409), 'a sign-in does not undo an operator\'s hold');
    assert.deepEqual(await scopeOf(HELD_ID), { state: 'held', origin: 'legacy', basis: 'operator', principal_id: null, connection: null });
    await directory.releaseScope({ scopeKey: HELD_ID, principalId: earlierById.principalId, ...decided });
    assert.equal((await directory.admit(request(person(5101, 'directory-earlier-renamed')))).scopeKey, HELD_ID);

    /* 12. Suspended, restored, closed. */
    const status = state => directory.setPrincipalStatus({ principalId: admitted.principalId, status: state, ...decided });
    await sessionWith('first-c', [HELD_NAME]);
    await status('suspended');
    await assert.rejects(directory.releaseScope({ scopeKey: keyOf(second), principalId: admitted.principalId, ...decided }), refused('IDENTITY_SCOPE_NOT_HELD', 409));
    const waiting = await directory.admit(request(person(7301, 'directory-waiting')));
    await directory.settleScope({ scopeKey: waiting.scopeKey, state: 'held', ...decided });
    await assert.rejects(directory.releaseScope({ scopeKey: waiting.scopeKey, principalId: admitted.principalId, retireCurrent: true, ...decided }), refused('PRINCIPAL_NOT_ACTIVE', 409), 'nothing is released to a principal that is not active');
    assert.equal((await scopeOf(waiting.scopeKey)).state, 'held');
    assert.deepEqual(await sessions(), ['invitation-earlier', 'invitation-new'], 'suspension ends the principal\'s sessions');
    /* A refusal is kept once an hour for a principal, a reason and a scope: asking again does not fill a record that is never trimmed. */
    const kept = code => column(`SELECT count(*)::int FROM nv_identity_events WHERE kind='sign-in.refused' AND principal_id=$1 AND detail->>'code'=$2`, [admitted.principalId, code]);
    await pool.query(`INSERT INTO nv_identity_events(at,kind,actor,principal_id,detail) VALUES (now()-interval '61 minutes','sign-in.refused','service',$1,'{"code":"ACCOUNT_SUSPENDED"}')`, [admitted.principalId]);
    await assert.rejects(directory.admit(request(person(4101, 'directory-renamed'))), refused('ACCOUNT_SUSPENDED', 403));
    assert.deepEqual(await kept('ACCOUNT_SUSPENDED'), [2], 'a refusal an hour old does not stand for this one');
    for (let again = 0; again < 3; again += 1) await assert.rejects(directory.admit(request(person(4101, 'directory-suspended-renamed'))), refused('ACCOUNT_SUSPENDED', 403));
    assert.deepEqual(await kept('ACCOUNT_SUSPENDED'), [2], 'and within the hour it is kept once, however often it is asked');
    assert.deepEqual((await events('identity.renamed')).at(-1), { provider: 'github', subject: '4101', from: 'directory-renamed', to: 'directory-suspended-renamed' }, 'what the refused sign-in showed of the account is kept');
    await assert.rejects(sessionWith('first-d', [HELD_NAME]), raises(/NV_SESSION_SCOPE_UNOWNED/), 'and none can be written while it lasts');
    assert.deepEqual([...await directory.standing([HELD_NAME])], []);
    await assert.rejects(status('suspended'), refused('PRINCIPAL_STATUS', 409));
    await status('active');
    assert.equal((await directory.admit(request(person(4101, 'directory-renamed')))).sessionEpoch, 2, 'restored, it signs in under a later epoch than any session it held');
    await sessionWith('first-e', [HELD_NAME]);
    assert.equal((await directory.revokeSessions({ principalId: admitted.principalId, ...decided })).sessionEpoch, 3);
    assert.deepEqual(await sessions(), ['invitation-earlier', 'invitation-new'], 'revoking a principal\'s sessions ends them');
    await status('closed');
    assert.deepEqual(await scopeOf(HELD_NAME), { state: 'retired', origin: 'legacy', basis: 'closure', principal_id: null, connection: null }, 'closing retires what the principal owned');
    await assert.rejects(directory.admit(request(person(4101, 'directory-renamed'))), refused('ACCOUNT_CLOSED', 403));
    assert.deepEqual(await kept('ACCOUNT_CLOSED'), [1], 'a refusal for another reason is kept in its own right');
    await assert.rejects(status('active'), refused('PRINCIPAL_STATUS', 409));
    await assert.rejects(pool.query(`UPDATE nv_identity_principals SET status='active' WHERE principal_id=$1`, [admitted.principalId]), raises(/NV_IDENTITY_CLOSED/), 'and the database itself keeps it closed');

    /* 13. What the database refuses of any writer. */
    const identity = `provider='github' AND authority='github.com' AND subject='5101'`;
    await assert.rejects(pool.query(`UPDATE nv_external_identities SET principal_id=$1 WHERE ${identity}`, [taken.principalId]), raises(/NV_IDENTITY_IMMUTABLE/));
    await assert.rejects(pool.query(`DELETE FROM nv_external_identities WHERE ${identity}`), raises(/NV_IDENTITY_IMMUTABLE/));
    await assert.rejects(pool.query(`UPDATE nv_identity_scopes SET principal_id=$1,subject='4202',connection='account:4202' WHERE scope_key=$2`, [taken.principalId, HELD_ID]), raises(/NV_IDENTITY_SCOPE_STATE/), 'a scope does not pass straight from one owner to another');
    await assert.rejects(pool.query(`UPDATE nv_identity_scopes SET state='held',basis='operator' WHERE scope_key=$1`, [HELD_NAME]), raises(/NV_IDENTITY_SCOPE_STATE/), 'a retired scope stays retired');
    await assert.rejects(pool.query(`INSERT INTO nv_identity_scopes(scope_key,state,origin,basis,principal_id,provider,authority,subject,connection) VALUES ($1,'owned','issued','provider-id',$2,'github','github.com','5101','account:5101')`, ['9'.repeat(64), taken.principalId]), raises(/foreign key/), 'a scope is owned only by the principal its provider subject is bound to');
    await assert.rejects(pool.query(`INSERT INTO nv_identity_scopes(scope_key,state,origin,basis,principal_id,provider,authority,subject,connection) SELECT $1,'owned','issued','provider-id',principal_id,provider,authority,subject,'account:other' FROM nv_external_identities WHERE principal_id=$2 LIMIT 1`, ['8'.repeat(64), taken.principalId]), raises(/NV_IDENTITY_CONNECTION/), 'and its connection is its own subject\'s, whoever writes the row');
    await assert.rejects(pool.query(`INSERT INTO nv_identity_scopes(scope_key,state,origin,basis,principal_id,provider,authority,subject,connection) VALUES ($1,'owned','issued','provider-id',$2,'github','github.com','5101','account:5101')`, ['8'.repeat(64), earlierById.principalId]), raises(/duplicate key/), 'a principal owns one scope for a connection');
    await assert.rejects(pool.query('DELETE FROM nv_identity_scopes'), raises(/NV_IDENTITY_IMMUTABLE/));
    await assert.rejects(pool.query('DELETE FROM nv_identity_principals'), raises(/NV_IDENTITY_IMMUTABLE/));
    await assert.rejects(pool.query(`UPDATE nv_identity_events SET actor='someone else'`), raises(/NV_IDENTITY_IMMUTABLE/));
    await assert.rejects(pool.query('DELETE FROM nv_identity_events'), raises(/NV_IDENTITY_IMMUTABLE/));
    await assert.rejects(pool.query('TRUNCATE nv_identity_events'), raises(/NV_IDENTITY_IMMUTABLE/));
    await assert.rejects(pool.query('UPDATE nv_identity_principals SET session_epoch=0 WHERE principal_id=$1', [earlierById.principalId]).then(() => pool.query('UPDATE nv_identity_principals SET session_epoch=session_epoch-1 WHERE principal_id=$1', [admitted.principalId])), raises(/NV_IDENTITY_EPOCH/));

    /*
     * 13a. The directory is no one provider's. A subject is one principal within its provider and its instance: the
     * same subject at another instance, or at another provider, is somebody else, so a development instance never
     * resolves to a production principal. A principal may hold several subjects, and a subject only ever one principal.
     */
    const [development, production, linked] = ['aaaaaaaa-0000-4000-8000-000000000001', 'aaaaaaaa-0000-4000-8000-000000000002', 'aaaaaaaa-0000-4000-8000-000000000003'];
    await pool.query('INSERT INTO nv_identity_principals(principal_id) VALUES ($1),($2),($3)', [development, production, linked]);
    const bind = (provider, authority, subject, principalId) => pool.query(
      'INSERT INTO nv_external_identities(provider,authority,subject,principal_id,login) VALUES ($1,$2,$3,$4,$5)', [provider, authority, subject, principalId, 'fixture']);
    await bind('fixture-idp', 'https://development.idp.example', 'user_2fixture', development);
    await bind('fixture-idp', 'https://production.idp.example', 'user_2fixture', production);
    await bind('fixture-idp', 'https://production.idp.example', 'user_3fixture', linked);
    await bind('github', 'github.com', '990001', linked);
    await assert.rejects(bind('fixture-idp', 'https://production.idp.example', 'user_2fixture', linked), raises(/duplicate key/), 'a subject is bound once');
    await assert.rejects(bind('github', 'github.com', 'not-a-number', linked), raises(/check constraint/), 'a GitHub subject is the account\'s numeric id, never a name');
    await assert.rejects(bind('GitHub', 'github.com', '990002', linked), raises(/check constraint/), 'a provider is named one way');
    assert.deepEqual(await column(`SELECT principal_id FROM nv_external_identities WHERE subject='user_2fixture' ORDER BY authority`), [development, production]);
    assert.deepEqual(await column('SELECT provider FROM nv_external_identities WHERE principal_id=$1 ORDER BY provider', [linked]), ['fixture-idp', 'github']);
    await assert.rejects(directory.releaseScope({ scopeKey: keyOf(person(8990, 'x')), principalId: linked, ...decided }), refused('IDENTITY_SCOPE_UNKNOWN', 404));

    /* 14. A session written while its scope is being held: one of the two sees the other, in either order. */
    for (let round = 0; round < 6; round += 1) {
      const racer = person(8000 + round, `directory-racer-${round}`);
      const bound = await directory.admit(request(racer));
      const holder = await pool.connect();
      const writer = await pool.connect();
      try {
        const holdFirst = round % 2 === 0;
        const hold = () => holder.query(`UPDATE nv_identity_scopes SET state='held',basis='operator' WHERE scope_key=$1`, [bound.scopeKey]);
        const write = () => writer.query('INSERT INTO nv_sessions(sid,data,identity_keys,principal_ids) VALUES ($1,$2,$3::text[],$4::uuid[])', [`race-${round}`, 'sealed', [bound.scopeKey], [bound.principalId]]);
        const [opened, waiting] = holdFirst ? [holder, writer] : [writer, holder];
        await opened.query('BEGIN');
        await (holdFirst ? hold() : write());
        const blocked = (holdFirst ? write() : hold()).then(() => 'done', error => String(error.message));
        await new Promise(resolve => setTimeout(resolve, 80));
        await opened.query('COMMIT');
        const outcome = await blocked;
        void waiting;
        if (holdFirst) assert.match(outcome, /NV_SESSION_SCOPE_UNOWNED/, 'held first, the session is refused once the hold is seen');
        else assert.equal(outcome, 'done');
        assert.deepEqual(await column('SELECT sid FROM nv_sessions WHERE sid=$1', [`race-${round}`]), [], `no session of a held scope is left (round ${round})`);
      } finally {
        holder.release();
        writer.release();
      }
    }

    /*
     * 14a. A release made to the wrong principal, and undone. Nobody is shut out by it, nobody is given history
     * on the way, and the account it belonged to gets it back by a decision.
     */
    const [mistaken, misled] = [others[0], others[1]];
    const wrongly = { ...decided, reason: 'released to the wrong principal in the fixture' };
    await directory.releaseScope({ scopeKey: HELD_LATER, principalId: mistaken.principalId, retireCurrent: true, ...wrongly });
    /* The account whose provider id derives that key signs in for the first time while another principal owns it. */
    const arrived = await directory.admit(request(later));
    assert.notEqual(arrived.principalId, mistaken.principalId);
    assert.ok(/^[0-9a-f]{64}$/.test(arrived.scopeKey) && arrived.scopeKey !== HELD_LATER, 'it is not given what an operator gave another, nor refused: it is issued a scope with no history');
    assert.deepEqual(await events('scope.issued', arrived.scopeKey), [{ connection: 'account:5201', inPlaceOf: HELD_LATER }]);
    assert.deepEqual((await directory.describeScope(arrived.scopeKey)).rows, []);
    assert.equal((await scopeOf(HELD_LATER)).principal_id, mistaken.principalId);
    /* Undone: the history is held again. The principal it was taken from signs in to a scope of its own, since the one it had before was retired. */
    await directory.settleScope({ scopeKey: HELD_LATER, state: 'held', ...decided });
    const returned = await directory.admit(request(person(6101, 'directory-other-6101')));
    assert.equal(returned.principalId, mistaken.principalId);
    assert.ok(![HELD_LATER, mistaken.scopeKey, arrived.scopeKey].includes(returned.scopeKey), 'not the history, not the retired scope, not another\'s');
    assert.deepEqual((await directory.describeScope(returned.scopeKey)).rows, []);
    assert.deepEqual([...await directory.standing([returned.scopeKey])].map(([key]) => key), [returned.scopeKey]);
    /* And given, by a decision, to the principal whose it is. */
    await directory.releaseScope({ scopeKey: HELD_LATER, principalId: arrived.principalId, retireCurrent: true, ...decided });
    assert.equal((await directory.admit(request(later))).scopeKey, HELD_LATER);
    assert.equal((await scopeOf(arrived.scopeKey)).state, 'retired');

    /*
     * 14b. The same mistake, undone before the account it belonged to has ever signed in. Its first sign-in is
     * refused, because its records are held for review, and it is not forgotten: the principal exists, with its
     * login and its claim, so the operator has someone to release the records to.
     */
    await directory.releaseScope({ scopeKey: HELD_REVIEW, principalId: misled.principalId, retireCurrent: true, ...wrongly });
    await directory.settleScope({ scopeKey: HELD_REVIEW, state: 'held', ...decided });
    const principalsBefore = (await one('SELECT count(*)::int AS n FROM nv_identity_principals')).n;
    await assert.rejects(directory.admit(request(reviewed)), refused('IDENTITY_SCOPE_HELD', 409));
    const waitingPrincipal = (await one(`SELECT principal_id,login FROM nv_external_identities WHERE provider='github' AND authority='github.com' AND subject='5301'`));
    assert.equal(waitingPrincipal.login, 'directory-review', 'a refused first sign-in leaves the principal it established');
    assert.equal((await one('SELECT count(*)::int AS n FROM nv_identity_principals')).n, principalsBefore + 1);
    assert.deepEqual(await refusals(waitingPrincipal.principal_id), [{ scope_key: HELD_REVIEW, detail: { code: 'IDENTITY_SCOPE_HELD' } }]);
    assert.deepEqual((await directory.describeScope(REVIEW_NAME)).claimants.map(claim => claim.principalId), [waitingPrincipal.principal_id], 'and its claim on the history under its login, which stays held');
    assert.deepEqual(await column('SELECT count(*)::int FROM nv_identity_scopes WHERE principal_id=$1', [waitingPrincipal.principal_id]), [0], 'it owns nothing yet');
    await Promise.all(Array.from({ length: 6 }, () => assert.rejects(directory.admit(request(reviewed)), refused('IDENTITY_SCOPE_HELD', 409))));
    assert.equal((await refusals(waitingPrincipal.principal_id)).length, 1, 'asked six more times at once, it is one principal and one kept refusal');
    assert.equal((await one('SELECT count(*)::int AS n FROM nv_identity_principals')).n, principalsBefore + 1);
    /* The operator is shown who is waiting, from the scope and from the account. */
    const reviewedIdentity = { provider: 'github', authority: 'github.com', subject: '5301', login: 'directory-review' };
    const shown = (await directory.describeScope(HELD_REVIEW)).refused;
    assert.deepEqual(shown.map(({ lastRefusedAt, ...rest }) => rest), [{ principalId: waitingPrincipal.principal_id, status: 'active', identities: [reviewedIdentity], kept: 1 }]);
    assert.ok(Date.now() - Date.parse(shown[0].lastRefusedAt) < 60000);
    assert.deepEqual((await directory.describeScope(REVIEW_NAME)).refused, [], 'a scope that refused nobody shows nobody');
    const [asked] = await directory.findPrincipals({ subject: '5301' });
    assert.deepEqual({ ...asked, createdAt: '', statusChangedAt: '', refusals: asked.refusals.map(({ at, ...rest }) => rest) }, {
      principalId: waitingPrincipal.principal_id, status: 'active', sessionEpoch: 0, createdAt: '', statusChangedAt: '',
      identities: [reviewedIdentity], scopes: [], sessions: 0, refusals: [{ code: 'IDENTITY_SCOPE_HELD', scopeKey: HELD_REVIEW }]
    });
    assert.deepEqual(await directory.findPrincipals({ principalId: waitingPrincipal.principal_id }), [asked], 'the same by its id');
    assert.deepEqual(await directory.findPrincipals({ login: 'Directory-Review' }), [asked], 'and by its login, however it is capitalised');
    assert.deepEqual(await directory.findPrincipals({ subject: '5301', provider: 'fixture-idp' }), [], 'a subject is one provider\'s');
    assert.deepEqual(await directory.findPrincipals({ subject: '999999999' }), []);
    for (const query of [{}, { subject: '5301', login: 'directory-review' }, { principalId: 'not-an-id' }]) {
      await assert.rejects(directory.findPrincipals(query), TypeError, JSON.stringify(query));
    }
    /* A login finds whom to look at and decides nothing: an account that took a login another was last seen under is shown beside it. */
    const taker = await directory.admit(request(person(9201, 'directory-other-6104')));
    assert.deepEqual(
      (await directory.findPrincipals({ login: 'directory-other-6104' })).map(principal => [principal.principalId, principal.identities[0].subject]),
      [[others[3].principalId, '6104'], [taker.principalId, '9201']]
    );
    /* The same principal refused for another scope is kept in its own right: a connection through an installation whose scope is also held. */
    const heldElsewhere = (await one(`SELECT scope_key FROM nv_identity_scopes WHERE state='held' AND basis='operator' AND scope_key<>$1 ORDER BY scope_key LIMIT 1`, [HELD_REVIEW])).scope_key;
    await assert.rejects(directory.admit({ subject: { ...providerSubject(reviewed), connection: 'app:77:5301:5301' }, issuedKey: heldElsewhere, legacyKeys: [] }), refused('IDENTITY_SCOPE_HELD', 409));
    assert.deepEqual((await refusals(waitingPrincipal.principal_id)).map(row => row.scope_key), [HELD_REVIEW, heldElsewhere]);
    assert.deepEqual((await directory.findPrincipals({ subject: '5301' }))[0].refusals.map(refusal => refusal.scopeKey), [heldElsewhere, HELD_REVIEW], 'its refusals are shown newest first');
    /* Released to the principal the refusal named, the account signs in to its records. */
    await directory.releaseScope({ scopeKey: HELD_REVIEW, principalId: waitingPrincipal.principal_id, ...decided });
    assert.deepEqual(await directory.admit(request(reviewed)), { principalId: waitingPrincipal.principal_id, sessionEpoch: 1, scopeKey: HELD_REVIEW });
    assert.equal((await scopeOf(REVIEW_NAME)).state, 'held', 'the history under its login is still an operator\'s to decide');

    /*
     * 14c. A release that can be undone whole. The scope the principal had is held, not retired, before the release;
     * undone, it waits for that scope and is given no other meanwhile, and is then back where it was.
     */
    const careful = others[2];
    const carefully = () => directory.admit(request(person(6103, 'directory-other-6103')));
    await directory.settleScope({ scopeKey: careful.scopeKey, state: 'held', ...decided });
    await directory.releaseScope({ scopeKey: REVIEW_NAME, principalId: careful.principalId, ...decided });
    assert.equal((await carefully()).scopeKey, REVIEW_NAME);
    await directory.settleScope({ scopeKey: REVIEW_NAME, state: 'held', ...decided });
    await assert.rejects(carefully(), refused('IDENTITY_SCOPE_HELD', 409));
    assert.deepEqual(await column('SELECT count(*)::int FROM nv_identity_scopes WHERE principal_id=$1', [careful.principalId]), [0], 'a scope held for review is waited for, not replaced');
    await directory.releaseScope({ scopeKey: careful.scopeKey, principalId: careful.principalId, ...decided });
    assert.equal((await carefully()).scopeKey, careful.scopeKey);
    await sessionWith('careful-a', [careful.scopeKey]);
    await sessionWith('careful-b', [careful.scopeKey]);
    /* An invitation session can carry the same key, which a provider id derives in the alpha too. It is its tester's, and is not counted. */
    await sessionWith('careful-invited', [careful.scopeKey], '7'.repeat(64));
    const [carefulNow] = await directory.findPrincipals({ principalId: careful.principalId });
    assert.deepEqual([carefulNow.sessions, carefulNow.sessionEpoch, carefulNow.scopes], [2, 2, [{ scopeKey: careful.scopeKey, origin: 'issued', basis: 'operator', connection: 'account:6103' }]],
      'an operator is shown what a principal owns and how many sessions it has');

    /*
     * 14d. A key a repository's records name as the one who acted is registered too, though nothing is kept under
     * it. Whoever signs in under its login is known as possibly the same person. That is enough to refuse them
     * their own request and to keep their changes off until an operator decides; it is never enough to give them
     * anything, and it outlasts the decision.
     */
    const same = async (first_, other) => (await one('SELECT nv_identity_same_actor($1,$2) AS same', [first_, other])).same;
    const recordsHeld = async key => (await one('SELECT nv_identity_records_held($1) AS held', [key])).held;
    assert.deepEqual(await scopeOf(ACTED_ONLY), { state: 'held', origin: 'legacy', basis: 'migration', principal_id: null, connection: null });
    const actedOnly = await directory.describeScope(ACTED_ONLY);
    assert.deepEqual([actedOnly.rows, actedOnly.named], [[], [{ table: 'nv_governance_idempotency', column: 'actor_identity_key', count: 1 }]], 'an operator is shown what names the key, apart from what is kept under it');
    assert.deepEqual((await directory.describeScope(HELD_ID)).named, []);
    const actorNow = await directory.admit(request(person(5401, 'directory-actor')));
    assert.notEqual(actorNow.scopeKey, ACTED_ONLY);
    assert.deepEqual([await same(actorNow.scopeKey, ACTED_ONLY), await same(ACTED_ONLY, actorNow.scopeKey)], [true, true], 'the key it acts under now and the key its login acted under may be one person\'s');
    assert.equal(await same(actorNow.scopeKey, keyOf(first)), false, 'and it is nobody else');
    assert.deepEqual([await same('f'.repeat(64), 'e'.repeat(64)), await same('f'.repeat(64), 'f'.repeat(64))], [false, true], 'keys the directory has never seen are one person only when they are one key');
    assert.equal(await same(keyOf(second), 'd'.repeat(64)), true, 'a key a principal was issued before and the one it uses now are one person\'s');
    assert.deepEqual([await recordsHeld(actorNow.scopeKey), await recordsHeld(taker.scopeKey), await recordsHeld(ACTED_ONLY)], [true, false, false],
      'records are held for the one who signed in under their login, for nobody else, and a held scope is itself nobody\'s');
    await directory.settleScope({ scopeKey: ACTED_ONLY, state: 'retired', ...decided });
    assert.deepEqual([await recordsHeld(actorNow.scopeKey), await same(actorNow.scopeKey, ACTED_ONLY)], [false, true], 'retired, nothing is held any more, and the two keys are still known as possibly one person\'s');
    /* Somebody who signs in under that login after the records were retired is recorded as claiming them all the same. */
    const laterActor = await directory.admit(request(person(5402, 'directory-actor')));
    assert.deepEqual([await same(laterActor.scopeKey, ACTED_ONLY), await recordsHeld(laterActor.scopeKey)], [true, false]);
    assert.equal(await same(laterActor.scopeKey, actorNow.scopeKey), false, 'two accounts that claim one history are not thereby each other');
    assert.deepEqual((await directory.describeScope(ACTED_ONLY)).claimants.map(claim => claim.principalId), [actorNow.principalId, laterActor.principalId]);

    /* 14e. An invitation session is its tester's, and the directory's decisions bind it all the same. */
    await sessionWith('invited-unseen', ['a'.repeat(64)], '1'.repeat(64));
    await sessionWith('invited-registered', [SESSION_ONLY], '2'.repeat(64));
    assert.equal((await scopeOf(SESSION_ONLY)).basis, 'migration', 'a key the migration only registered is still the alpha\'s own to rule on');
    await assert.rejects(sessionWith('invited-held', [heldElsewhere], '3'.repeat(64)), raises(/NV_SESSION_SCOPE_UNOWNED/), 'it may not carry a scope an operator holds');
    await assert.rejects(sessionWith('invited-retired', [keyOf(second)], '4'.repeat(64)), raises(/NV_SESSION_SCOPE_UNOWNED/), 'nor a retired one');
    await assert.rejects(pool.query(`UPDATE nv_sessions SET identity_keys=$1::text[] WHERE sid='invited-unseen'`, [[heldElsewhere]]), raises(/NV_SESSION_SCOPE_UNOWNED/), 'nor come to carry one');
    await sessionWith('invited-owned', [returned.scopeKey], '5'.repeat(64));
    await directory.setPrincipalStatus({ principalId: mistaken.principalId, status: 'suspended', ...decided });
    assert.ok(!(await sessions()).includes('invited-owned'), 'suspending a principal ends the invitation sessions that carry its scope');
    await assert.rejects(sessionWith('invited-suspended', [returned.scopeKey], '6'.repeat(64)), raises(/NV_SESSION_SCOPE_UNOWNED/), 'and none can be written while it lasts');
    await directory.setPrincipalStatus({ principalId: mistaken.principalId, status: 'active', ...decided });
    await sessionWith('invited-restored', [returned.scopeKey], '6'.repeat(64));
    await directory.settleScope({ scopeKey: returned.scopeKey, state: 'retired', ...decided });
    assert.ok(!(await sessions()).includes('invited-restored'), 'a scope that stops being owned ends them too');
    await directory.revokeSessions({ principalId: careful.principalId, ...decided });
    assert.deepEqual((await sessions()).filter(sid => sid.startsWith('careful')), [], 'and revoking a principal\'s sessions ends an invitation\'s with the rest');
    assert.deepEqual((await sessions()).filter(sid => sid.startsWith('invit')), ['invitation-earlier', 'invitation-new', 'invited-registered', 'invited-unseen'], 'the others are their testers\'');

    /*
     * 14f. The rows kept under a retired scope are removed by a decision of their own, which names the backup that
     * holds them. Nothing but a retired scope is touched, a repository's records that name the key stay, and what
     * was removed is on the record by table.
     */
    const purge = extra => directory.purgeScope({ scopeKey: HELD_NAME, backup: 'fixture-backup-2026-12-07', ...decided, ...extra });
    assert.deepEqual([(await scopeOf(HELD_NAME)).state, (await directory.describeScope(HELD_NAME)).rows], ['retired', [{ table: 'nv_recovery_snapshots', count: 1 }, { table: 'nv_security_state', count: 1 }]]);
    /*
     * What a kept row has hanging from it is kept under the same key: an audit's findings and components, a scan's
     * observations and their sightings, a finding's checks. It is shown before the decision, it goes with the row,
     * and the record counts it. The same is kept under another scope, and none of that is touched.
     */
    const keepLinked = async (identityKey, repo) => {
      const scope = { provider: 'github', authority: 'github.com', owner: 'directory-fixture', repo };
      const at = Date.now();
      await new CodeAuditHistory({ pool }).record({ scope, identityKey, now: at, result: auditResult({ seed: repo, at, findings: 3, components: 2 }) });
      const exposure = new ExposureStore({ pool });
      const requested = await exposure.requestScan({ scope, identityKey, requestedBy: 'fixture', refName: 'refs/heads/main', commitSha: sha1(repo), rulesVersion: 1, engineVersion: 1,
        fingerprintKeyVersion: 1, configVersion: EXPOSURE_CONFIG_VERSION, idempotencyKey: `idem-${sha1(repo).slice(0, 12)}`, now: at });
      const claimed = await exposure.claimScan({ now: at + 10 });
      await exposure.recordObservations({ scanId: requested.scan.scanId, claimOwner: claimed.claimOwner, now: at + 20, findings: [exposureFinding(repo, 1), exposureFinding(repo, 2)] });
      await exposure.finalizeScan({ scanId: requested.scan.scanId, claimOwner: claimed.claimOwner, state: 'complete', coverage: 'complete', now: at + 30 });
      const ofFinding = `provider,authority,owner_login,repo_name,fingerprint,identity_key`;
      await pool.query(`INSERT INTO nv_exposure_verifications(verification_id,${ofFinding},requested_by,state,reason,observed_at,freshness_deadline)
        SELECT gen_random_uuid(),${ofFinding},'fixture','unverifiable','fixture-check',now(),now() + interval '1 hour' FROM nv_exposure_findings WHERE identity_key=$1 ORDER BY fingerprint LIMIT 1`, [identityKey]);
      await pool.query(`INSERT INTO nv_exposure_readability_probes(probe_id,${ofFinding},requested_by,state,reason,row_count,observed_at,freshness_deadline)
        SELECT gen_random_uuid(),${ofFinding},'fixture','denied','fixture-check',0,now(),now() + interval '1 hour' FROM nv_exposure_findings WHERE identity_key=$1 ORDER BY fingerprint LIMIT 1`, [identityKey]);
      /* A decision about a finding, made under this key, and the record of it. */
      await decisionBy((text, values) => pool.query(text, values), identityKey, repo === 'held-name' ? 'b' : 'c');
      /* And one row two references away: a sighting hangs from an observation, which hangs from the scan. */
      await pool.query(`INSERT INTO nv_exposure_history_sightings(scan_id,fingerprint,commit_sha)
        SELECT seen.scan_id,seen.fingerprint,$2 FROM nv_exposure_observations seen JOIN nv_exposure_scans scan ON scan.scan_id=seen.scan_id
         WHERE scan.identity_key=$1 ORDER BY seen.fingerprint LIMIT 1`, [identityKey, sha1(`${repo}:sighting`)]);
    };
    await keepLinked(HELD_NAME, 'held-name');
    await keepLinked(HELD_ID, 'held-id');
    const LINKED = { nv_code_audit_components: 2, nv_code_audit_findings: 3, nv_code_audit_triage: 1, nv_code_audit_triage_events: 1, nv_code_audits: 1, nv_exposure_findings: 2, nv_exposure_history_sightings: 1, nv_exposure_observations: 2, nv_exposure_readability_probes: 1, nv_exposure_scans: 1, nv_exposure_verifications: 1 };
    const keptUnder = async key => Object.fromEntries((await directory.describeScope(key)).rows.map(row => [row.table, row.count]));
    const keptLinked = await keptUnder(HELD_NAME);
    if (!LINKED) { console.log(JSON.stringify(keptLinked)); process.exit(3); }
    assert.deepEqual(keptLinked, { ...LINKED, nv_recovery_snapshots: 1, nv_security_state: 1 }, 'what hangs from a kept row is shown with it');
    const otherBefore = await keptUnder(HELD_ID);
    assert.deepEqual(Object.fromEntries(Object.keys(LINKED).map(table => [table, otherBefore[table]])), LINKED, 'another scope keeps the same of its own');
    const everyRow = async () => Object.fromEntries(await Promise.all(Object.keys(LINKED).map(async table => [table, (await one(`SELECT count(*)::int AS n FROM ${table}`)).n])));
    const everyRowBefore = await everyRow();
    await assert.rejects(purge({ backup: '' }), raises(/names the backup/));
    await assert.rejects(purge({ backup: 'short' }), raises(/names the backup/));
    await assert.rejects(purge({ reason: 'no' }), raises(/says why/));
    await assert.rejects(purge({ scopeKey: REVIEW_NAME }), refused('IDENTITY_SCOPE_STATE', 409), 'a held scope keeps its rows');
    await assert.rejects(purge({ scopeKey: HELD_ID }), refused('IDENTITY_SCOPE_STATE', 409), 'and an owned one');
    await assert.rejects(purge({ scopeKey: 'f'.repeat(64) }), refused('IDENTITY_SCOPE_UNKNOWN', 404));
    await assert.rejects(pool.query('SELECT * FROM nv_identity_scope_purge($1)', [HELD_ID]), raises(/NV_IDENTITY_PURGE_STATE/), 'the database itself removes only a retired scope\'s rows');
    const keptBefore = await one(`SELECT (SELECT count(*)::int FROM nv_security_state) AS state, (SELECT count(*)::int FROM nv_evidence_chain) AS evidence, (SELECT count(*)::int FROM nv_governance_idempotency) AS named`);
    const purged = await purge({});
    assert.deepEqual(purged, { scopeKey: HELD_NAME, removed: [...Object.entries({ ...LINKED, nv_recovery_snapshots: 1, nv_security_state: 1 }).sort(([a], [b]) => (a < b ? -1 : 1)).map(([table, count]) => ({ table, count })), { table: 'nv_evidence_chain', count: 3 }] },
      'the record counts what went by reference as well as what was removed by its key');
    const everyRowAfter = await everyRow();
    assert.deepEqual(Object.fromEntries(Object.keys(LINKED).map(table => [table, everyRowBefore[table] - everyRowAfter[table]])), LINKED, 'each table lost what the record says and no more');
    assert.deepEqual(await keptUnder(HELD_ID), otherBefore, 'and the other scope keeps every row, with everything that hangs from it');
    const after = await directory.describeScope(HELD_NAME);
    assert.deepEqual([after.state, after.rows, after.named], ['retired', [], [{ table: 'nv_governance_idempotency', column: 'actor_identity_key', count: 1 }]], 'nothing is kept under it any more; the repository\'s record that names it is still the repository\'s');
    assert.deepEqual(await one(`SELECT (SELECT count(*)::int FROM nv_security_state) AS state, (SELECT count(*)::int FROM nv_evidence_chain) AS evidence, (SELECT count(*)::int FROM nv_governance_idempotency) AS named`),
      { state: keptBefore.state - 1, evidence: keptBefore.evidence - 3, named: keptBefore.named }, 'and nothing of any other scope was removed');
    assert.deepEqual(await column(`SELECT repo_key FROM nv_evidence_chain WHERE repo_key LIKE 'safety:%'`), [`safety:${HELD_ID}`]);
    assert.deepEqual((await events('scope.purged', HELD_NAME)), [{ reason: decided.reason, backup: 'fixture-backup-2026-12-07', removed: { ...LINKED, nv_recovery_snapshots: 1, nv_security_state: 1, nv_evidence_chain: 3 } }]);
    assert.equal((await one(`SELECT actor FROM nv_identity_events WHERE kind='scope.purged'`)).actor, 'operator:fixture-operator');
    assert.deepEqual((await purge({})).removed, [], 'asked again, there is nothing left to remove');
    assert.deepEqual((await directory.describeScope(HELD_NAME)).claimants.length > 0, true, 'who claimed it is still on the record');

    /* 15. The operator's tool reads and decides through the same rules. */
    const env = { DATABASE_URL: database.url };
    const tool = argv => operator(argv, env, { pool });
    assert.deepEqual((await tool(['scopes', '--state', 'held'])).scopes.map(scope => scope.basis).sort(), ['migration', 'migration', ...Array(8).fill('operator')],
      'the key only a session carried and the key only a decision was made under, still as the migration left them; the six raced scopes, the one left waiting and the history under a reviewed login, held by decision');
    assert.equal((await tool(['scope', '--key', HELD_ID])).scope.state, 'owned');
    assert.deepEqual((await tool(['scope', '--key', HELD_REVIEW])).scope.refused.map(entry => entry.principalId), [waitingPrincipal.principal_id]);
    assert.deepEqual((await tool(['principal', '--subject', '5301'])).principals.map(principal => [principal.principalId, principal.scopes.map(scope => scope.scopeKey)]), [[waitingPrincipal.principal_id, [HELD_REVIEW]]]);
    assert.equal((await tool(['principal', '--login', 'directory-other-6104'])).principals.length, 2);
    assert.equal((await tool(['principal', '--id', waitingPrincipal.principal_id])).principals[0].status, 'active');
    assert.deepEqual((await tool(['principal', '--subject', 'user_2fixture', '--provider', 'fixture-idp'])).principals.map(principal => principal.principalId).sort(), [development, production].sort());
    await assert.rejects(tool(['principal']), raises(/one of --id, --subject or --login/));
    const purgeBy = ['purge', '--key', keyOf(second), '--actor', 'fixture-operator', '--reason', 'the fixture removes what was retired'];
    await assert.rejects(tool([...purgeBy, '--confirm', 'PURGE']), raises(/Usage/), 'a removal is not taken without naming its backup');
    await assert.rejects(tool([...purgeBy, '--backup', 'fixture-backup-2026-12-07', '--confirm', 'RETIRE']), raises(/requires --confirm PURGE/));
    assert.deepEqual((await tool([...purgeBy, '--backup', 'fixture-backup-2026-12-07', '--confirm', 'PURGE'])).purged, { scopeKey: keyOf(second), removed: [] });
    await assert.rejects(tool(['purge', '--key', HELD_ID, '--backup', 'fixture-backup-2026-12-07', '--actor', 'fixture-operator', '--reason', 'the fixture tries an owned scope', '--confirm', 'PURGE']), error => error.code === 'IDENTITY_SCOPE_STATE');
    await assert.rejects(tool(['principal', '--subject', '5301', '--login', 'directory-review']), raises(/one of --id, --subject or --login/));
    await assert.rejects(tool(['principal', '--id', 'not-an-id']), raises(/--id is a principal id/));
    await assert.rejects(tool(['principal', '--subject', '5301', '--provider', 'Git Hub']), raises(/--provider is a provider's name/));
    await assert.rejects(tool(['principal', '--subject', '5301', '--key', HELD_ID]), raises(/Usage/));
    await assert.rejects(tool(['scope', '--key', 'f'.repeat(64)]), error => error.code === 'IDENTITY_SCOPE_UNKNOWN');
    const suspend = ['suspend', '--principal', earlierById.principalId, '--actor', 'fixture-operator', '--reason', 'the fixture suspends this principal'];
    await assert.rejects(tool(suspend), raises(/Usage/), 'a decision is not taken without its confirmation word');
    await assert.rejects(tool([...suspend, '--confirm', 'CLOSE']), raises(/requires --confirm SUSPEND/));
    await assert.rejects(tool(['release', '--key', HELD_ID, '--actor', 'x', '--reason', 'long enough reason', '--confirm', 'RELEASE']), raises(/Usage/));
    await assert.rejects(tool(['scopes', '--state', 'anything']), raises(/held, owned or retired/));
    await assert.rejects(operator(['scopes'], {}, { pool }), raises(/DATABASE_URL is required/));
    assert.deepEqual((await tool([...suspend, '--confirm', 'SUSPEND'])).principal, { principalId: earlierById.principalId, status: 'suspended' });
    assert.deepEqual((await events('principal.suspended')).at(-1), { reason: 'the fixture suspends this principal', from: 'active' });
    assert.equal((await one(`SELECT actor FROM nv_identity_events WHERE kind='principal.suspended' ORDER BY seq DESC LIMIT 1`)).actor, 'operator:fixture-operator');

    console.log('identity directory PostgreSQL regressions passed');
  } finally {
    /* A connection still out is given back first: a pool does not end while one is out, and a failure must fail, not wait. */
    if (migrating) migrating.release();
    /*
     * pool.end() resolves once its clients are handed back, not once their sockets have closed, so the forced drop
     * below can still reach one on its way out. That termination is the teardown working, not a failure.
     */
    pool.on('error', () => {});
    await pool.end().catch(() => {});
    await database.drop().catch(() => {});
    for (const directory of scratch) fs.rmSync(directory, { recursive: true, force: true });
  }
}

main().catch(error => { console.error(error); process.exit(1); });
