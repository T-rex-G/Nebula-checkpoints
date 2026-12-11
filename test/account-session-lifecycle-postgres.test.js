'use strict';

/*
 * An account session's lifecycle under contention (ADR-102), on a real
 * PostgreSQL, as the runtime role,
 * with two pools standing for two server instances.
 *
 * The logical session is one provider session's sign-in: at most one live
 * row for a principal's provider session. A confirmation gives it a new value
 * and keeps its start and its end; a second confirmation racing the first,
 * a retry presenting a value already replaced, or a second tab signing in
 * with no cookie at all joins that same logical session rather than starting
 * another with a fresh lifetime. Every value of a logical session carries its
 * lineage, and the session is one row whatever the number of confirmations: a
 * replaced value opens nothing but still signs its session out, however many
 * confirmations ago it was replaced, with nothing kept per confirmation and so
 * nothing to exhaust. Signing out ends it, and no value issued before opens
 * anything afterwards.
 *
 * The interleavings are forced, not hoped for: a third connection holds the
 * live row's lock while both confirmations are started and seen waiting in
 * the database, then lets go, in each order. Every account, token and value
 * here is synthetic.
 */

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const path = require('node:path');
const { Client, Pool } = require('pg');
const { runMigrations } = require('../apps/api/src/platform/persistence/migrations.ts');
const { SingleUseStore } = require('../apps/api/src/platform/rate-limit/single-use-store.ts');
const { createIdentityDirectory, createAccountSessions } = require('../apps/api/src/modules/identity-access/index.ts');
const grantsTool = require('../scripts/db-role-grants.js');
const { retentionRules, sweep } = require('../apps/api/src/platform/persistence/retention.ts');

const root = path.join(__dirname, '..');
const ADMIN = process.env.NV_TEST_DATABASE_URL;
assert(ADMIN, 'NV_TEST_DATABASE_URL must name a disposable local PostgreSQL test service');
const tag = crypto.randomBytes(5).toString('hex');
const DATABASE = `nv_account_lc_${tag}`;
const OWNER = `nv_al_owner_${tag}`;
const RUNTIME = `nv_al_runtime_${tag}`;
const AUTHORITY = 'fixture-account.clerk.accounts.dev';
const secretOf = () => crypto.randomBytes(18).toString('hex');
const urlAs = (role, password) => { const url = new URL(ADMIN); url.pathname = `/${DATABASE}`; url.username = role; url.password = password; url.searchParams.set('sslmode', 'disable'); return url.toString(); };
const token = () => `fixture.${crypto.randomBytes(24).toString('base64url')}.token`;
const nowSeconds = () => Math.floor(Date.now() / 1000);
const signInOf = (subject, providerSession, issuedAt = nowSeconds()) => ({ authority: AUTHORITY, subject, providerSession, issuedAt, tokenExpiresAt: issuedAt + 60 });
const hashOf = value => crypto.createHash('sha256').update(`nv-account-session/v1\u001f${value}`, 'utf8').digest('hex');
/* A session value: the logical session's lineage, then the value's own secret. */
const VALUE = /^[0-9a-f]{64}\.[A-Za-z0-9_-]{43}$/;
const lineageOf = value => value.split('.')[0];
/* Whether what the store answered for a value opens a session: a replaced value is answered as replaced, and opens nothing. */
const opens = state => Boolean(state && !state.superseded);

async function onAdmin(work) { const admin = new Client({ connectionString: ADMIN }); await admin.connect(); try { return await work(admin); } finally { await admin.end(); } }

async function main() {
  const [ownerPassword, runtimePassword] = [secretOf(), secretOf()];
  const pools = [];
  const version = await onAdmin(async admin => {
    await admin.query(`CREATE ROLE ${OWNER} LOGIN PASSWORD '${ownerPassword}' NOSUPERUSER CREATEROLE`);
    await admin.query(`CREATE DATABASE ${DATABASE} OWNER ${OWNER}`);
    return (await admin.query('SHOW server_version')).rows[0].server_version;
  });
  try {
    const owner = new Pool({ connectionString: urlAs(OWNER, ownerPassword), max: 4 });
    pools.push(owner);
    owner.on('error', () => {});
    const migrator = await owner.connect();
    await runMigrations(migrator, { directory: path.join(root, 'db/migrations'), logger: null });
    migrator.release();
    await owner.query(`CREATE ROLE ${RUNTIME} LOGIN PASSWORD '${runtimePassword}'`);
    for (const statement of (await grantsTool.main(['statements', RUNTIME, OWNER, DATABASE])).statements) await owner.query(statement);
    /* Two instances of the service: two pools, two stores, one database. */
    const instance = () => {
      const pool = new Pool({ connectionString: urlAs(RUNTIME, runtimePassword), max: 4 });
      pool.on('error', () => {});
      pools.push(pool);
      return createAccountSessions({ pool: () => pool, directory: createIdentityDirectory({ pool: () => pool }), guards: new SingleUseStore({ pool }) });
    };
    const [one, two] = [instance(), instance()];

    /* Every row of a provider session. A release before lineage kept replaced values as rows of their own, marked '-infinity'; none is written now. */
    const rowsOf = async (principalId, providerSession) => (await owner.query(
      `SELECT session_hash, lineage, created_at, expires_at, verified_until = '-infinity' AS replaced, expires_at > now() AND verified_until <> '-infinity' AS live
         FROM nv_account_sessions WHERE principal_id = $1 AND provider_session = $2 ORDER BY created_at, last_seen_at`, [principalId, providerSession])).rows;
    const liveOf = async (principalId, providerSession) => (await rowsOf(principalId, providerSession)).filter(row => row.live);
    /* Only a superuser sees another role's wait events: the test service's own connection watches. */
    const observer = new Client({ connectionString: ADMIN });
    await observer.connect();
    pools.push({ end: () => observer.end() });
    const waiting = async count => {
      for (let tries = 0; tries < 250; tries += 1) {
        const n = (await observer.query(`SELECT count(*)::int AS n FROM pg_stat_activity WHERE datname = $1 AND wait_event_type = 'Lock'`, [DATABASE])).rows[0].n;
        if (n >= count) return;
        await new Promise(resolve => setTimeout(resolve, 10));
      }
      throw new Error(`fewer than ${count} statements came to wait`);
    };
    /* Hold the live row's lock, start the confirmations in the order given, see them all wait, and let go. */
    async function race(presentedValue, order, providerSession, subject) {
      const holder = await owner.connect();
      try {
        await holder.query('BEGIN');
        await holder.query('SELECT 1 FROM nv_account_sessions WHERE session_hash = $1 FOR UPDATE', [hashOf(presentedValue)]);
        const started = [];
        for (const [n, store] of order.entries()) {
          started.push(store.signIn({ signIn: signInOf(subject, providerSession), token: token(), presented: presentedValue }));
          await waiting(n + 1);
        }
        await holder.query('COMMIT');
        return await Promise.all(started);
      } catch (error) {
        await holder.query('ROLLBACK').catch(() => {});
        throw error;
      } finally {
        holder.release();
      }
    }

    /* 1. Two confirmations of one value on two instances, in each order: one logical session, its deadline kept. */
    for (const [label, order] of [['one then two', [one, two]], ['two then one', [two, one]]]) {
      const subject = `user_fixtureRace${label.startsWith('one') ? 'A' : 'B'}`;
      const first = await one.signIn({ signIn: signInOf(subject, 'sess_race1'), token: token() });
      const [original] = await rowsOf(first.account.principalId, 'sess_race1');
      const results = await race(first.sessionValue, order, 'sess_race1', subject);
      const all = await rowsOf(first.account.principalId, 'sess_race1');
      const rows = all.filter(row => row.live);
      assert.equal(rows.length, 1, `${label}: one live row for the provider session, not one per confirmation`);
      assert.equal(all.length, 1, `${label}: and no other: nothing is kept per confirmation`);
      assert.equal(rows[0].lineage, lineageOf(first.sessionValue), `${label}: the confirmations kept the logical session's lineage`);
      for (const result of results) assert.match(result.sessionValue, VALUE);
      for (const row of all) {
        assert.deepEqual([row.created_at.getTime(), row.expires_at.getTime()], [original.created_at.getTime(), original.expires_at.getTime()],
          `${label}: the logical session keeps its start and its end; no confirmation starts a fresh lifetime`);
      }
      for (const result of results) assert.equal(result.expiresAt, original.expires_at.toISOString(), `${label}: every answer names the same end`);
      assert.equal(opens(await one.session(first.sessionValue)), false, `${label}: the value both presented opens nothing`);
      const open = (await Promise.all(results.map(result => two.session(result.sessionValue)))).filter(opens);
      assert.equal(open.length, 1, `${label}: exactly one of the two answers is the live value`);
      assert.equal(rows[0].session_hash, hashOf(results.find((_, n) => n === results.length - 1).sessionValue),
        `${label}: the confirmation that went last holds the live value`);
    }

    /* 2. A retry whose first answer was lost presents the value it had; it joins the live session and the lost value is dead. */
    {
      const first = await one.signIn({ signIn: signInOf('user_fixtureRetry', 'sess_retry1'), token: token() });
      const lost = await two.signIn({ signIn: signInOf('user_fixtureRetry', 'sess_retry1'), token: token(), presented: first.sessionValue });
      const retried = await one.signIn({ signIn: signInOf('user_fixtureRetry', 'sess_retry1'), token: token(), presented: first.sessionValue });
      const rows = await liveOf(first.account.principalId, 'sess_retry1');
      assert.equal(rows.length, 1);
      assert.equal(rows[0].session_hash, hashOf(retried.sessionValue));
      assert.equal(retried.expiresAt, first.expiresAt, 'the retry does not lengthen the session');
      assert.equal(opens(await one.session(lost.sessionValue)), false, 'the answer that never arrived opens nothing');
      assert.equal(await two.signOut(lost.sessionValue), true, 'and still names its session to a sign-out');
      assert.equal(await one.session(retried.sessionValue), null);
    }

    /* 3. Two tabs signing in at once with no cookie: one logical session, not two. */
    {
      const both = await Promise.all([one, two].map(store => store.signIn({ signIn: signInOf('user_fixtureTabs', 'sess_tabs1'), token: token() })));
      const rows = await liveOf(both[0].account.principalId, 'sess_tabs1');
      assert.equal(rows.length, 1, 'one live row for the provider session');
      assert.equal(both[0].expiresAt, both[1].expiresAt, 'the second joined the first, keeping its end');
    }

    /* 4. Signing out ends the logical session: no value issued before opens anything, and a confirmation after it starts afresh only with a new token. */
    {
      const first = await one.signIn({ signIn: signInOf('user_fixtureOut', 'sess_out1'), token: token() });
      const confirmed = await two.signIn({ signIn: signInOf('user_fixtureOut', 'sess_out1'), token: token(), presented: first.sessionValue });
      assert.equal(await one.signOut(confirmed.sessionValue), true);
      for (const value of [first.sessionValue, confirmed.sessionValue]) assert.equal(await two.session(value), null, 'no earlier value opens anything');
      assert.equal((await rowsOf(first.account.principalId, 'sess_out1')).length, 0, 'nothing of the logical session is left');
      /* An exchange already on its way when the person signed out -- its token issued before -- opens nothing, on either instance. */
      await assert.rejects(one.signIn({ signIn: signInOf('user_fixtureOut', 'sess_out1', nowSeconds() - 2), token: token() }), error => error.code === 'ACCOUNT_SIGNED_OUT');
      await assert.rejects(two.signIn({ signIn: signInOf('user_fixtureOut', 'sess_out1', nowSeconds() + 3), token: token() }), error => error.code === 'ACCOUNT_SIGNED_OUT',
        'inside the clocks\' allowance, a token is taken as issued before the sign-out');
      await assert.rejects(one.signIn({ signIn: { ...signInOf('user_fixtureOut', 'sess_out1'), issuedAt: undefined }, token: token() }), error => error.code === 'ACCOUNT_SIGNED_OUT',
        'a sign-in that does not say when its token was issued is taken as issued before');
      assert.equal((await rowsOf(first.account.principalId, 'sess_out1')).length, 0, 'and nothing was opened');
      /* A token the provider issued after the sign-out is a sign-in of its own: a new logical session, with a lifetime of its own. */
      const later = await two.signIn({ signIn: signInOf('user_fixtureOut', 'sess_out1', nowSeconds() + 6), token: token() });
      assert(await one.session(later.sessionValue));
      assert.notEqual(later.expiresAt, first.expiresAt);
      /* Another provider session of the same person is not touched by this one's sign-out. */
      const elsewhere = await one.signIn({ signIn: signInOf('user_fixtureOut', 'sess_out9'), token: token() });
      assert(await two.session(elsewhere.sessionValue));
      /*
       * Signing out with a value already replaced -- a tab's cookie sent before
       * another tab's confirmation reached the browser, or a confirmation whose
       * answer was lost -- still ends the logical session it belonged to: the
       * value that replaced it stops working too.
       */
      const second = await one.signIn({ signIn: signInOf('user_fixtureOut', 'sess_out2'), token: token() });
      const newest = await two.signIn({ signIn: signInOf('user_fixtureOut', 'sess_out2'), token: token(), presented: second.sessionValue });
      assert.deepEqual(await one.session(second.sessionValue), { superseded: true }, 'a replaced value opens nothing, and is told apart from an ended one');
      assert(await two.session(newest.sessionValue), 'the newest value opens the session until the sign-out');
      assert.equal(await one.signOut(second.sessionValue), true, 'the replaced value names its logical session');
      for (const value of [second.sessionValue, newest.sessionValue]) assert.equal(await two.session(value), null, 'no value of the logical session opens anything');
      assert.equal((await rowsOf(second.account.principalId, 'sess_out2')).length, 0, 'nothing of the logical session is left');
      await assert.rejects(two.signIn({ signIn: signInOf('user_fixtureOut', 'sess_out2', nowSeconds() - 1), token: token(), presented: newest.sessionValue }),
        error => error.code === 'ACCOUNT_SIGNED_OUT', 'and a confirmation already on its way opens nothing');
      /* A provider session left with two rows -- as a release before this one could leave it -- is ended whole by signing out with either. */
      const third = await one.signIn({ signIn: signInOf('user_fixtureOut', 'sess_out3'), token: token() });
      const leftover = crypto.randomBytes(32).toString('base64url');
      await owner.query(`INSERT INTO nv_account_sessions(session_hash, principal_id, session_epoch, workspace_id, provider, authority, provider_session, created_at, verified_until, expires_at)
        SELECT $2, principal_id, session_epoch, workspace_id, provider, authority, provider_session, created_at, verified_until, expires_at FROM nv_account_sessions WHERE session_hash = $1`,
        [hashOf(third.sessionValue), hashOf(leftover)]);
      assert(await two.session(leftover), 'the second row opens a session until the sign-out');
      assert.equal(await two.signOut(third.sessionValue), true);
      assert.equal(await one.session(leftover), null, 'no row of the provider session is left open');
      assert.equal((await rowsOf(third.account.principalId, 'sess_out3')).length, 0);
    }

    /*
     * 4b. Values a confirmation replaced. A retry whose answer was lost keeps
     * the value it presented able to sign out; a sign-out and a confirmation
     * of the same value racing on two instances, in either order, leave
     * nothing open; and any value of a logical session, however many
     * confirmations replaced it, still signs it out.
     */
    {
      /* The lost answer: the browser still holds the first value after its retry joined the session; signing out with it ends the session. */
      const first = await one.signIn({ signIn: signInOf('user_fixtureStale', 'sess_stale1'), token: token() });
      const lost = await two.signIn({ signIn: signInOf('user_fixtureStale', 'sess_stale1'), token: token(), presented: first.sessionValue });
      const retried = await one.signIn({ signIn: signInOf('user_fixtureStale', 'sess_stale1'), token: token(), presented: first.sessionValue });
      assert.deepEqual(await Promise.all([first, lost, retried].map(each => two.session(each.sessionValue).then(opens))), [false, false, true]);
      assert.equal(await two.signOut(first.sessionValue), true, 'the value the retry presented still names the session');
      assert.equal(await one.session(retried.sessionValue), null);
      assert.equal((await rowsOf(first.account.principalId, 'sess_stale1')).length, 0);

      /* A sign-out and a confirmation of one value, racing on the principal's lock on two instances, in each order. */
      const principal = first.account.principalId;
      for (const [label, signOutFirst] of [['sign-out first', true], ['confirmation first', false]]) {
        const providerSession = `sess_stale${signOutFirst ? 'A' : 'B'}`;
        const held = await one.signIn({ signIn: signInOf('user_fixtureStale', providerSession), token: token() });
        const holder = await owner.connect();
        let outcomes;
        try {
          await holder.query('BEGIN');
          await holder.query('SELECT pg_advisory_xact_lock($1, hashtext($2))', [1853252979, principal]);
          const starts = [() => one.signOut(held.sessionValue), () => two.signIn({ signIn: signInOf('user_fixtureStale', providerSession), token: token(), presented: held.sessionValue })];
          const started = [];
          for (const [n, start] of (signOutFirst ? starts : [...starts].reverse()).entries()) {
            started.push(start());
            await waiting(n + 1);
          }
          await holder.query('COMMIT');
          outcomes = await Promise.allSettled(started);
        } finally {
          holder.release();
        }
        const [signedOut, confirmed] = signOutFirst ? outcomes : [...outcomes].reverse();
        assert.deepEqual([signedOut.status, signedOut.value], ['fulfilled', true], `${label}: the sign-out ended the session`);
        if (signOutFirst) {
          assert.equal(confirmed.status === 'rejected' && confirmed.reason.code, 'ACCOUNT_SIGNED_OUT', `${label}: the confirmation that waited opens nothing`);
        } else {
          assert.equal(confirmed.status, 'fulfilled', `${label}: the confirmation went first`);
          assert.equal(await two.session(confirmed.value.sessionValue), null, `${label}: the value it set ends with the sign-out`);
        }
        assert.equal(await one.session(held.sessionValue), null);
        assert.equal((await rowsOf(principal, providerSession)).length, 0, `${label}: nothing of the logical session is left`);
      }

      /*
       * A sign-in as someone else in the same browser ends the logical session the browser held, whichever of its values it sent,
       * a replaced one included: the provider session's next sign-in is a new logical session, with a lifetime and a lineage of its own.
       */
      const own = await one.signIn({ signIn: signInOf('user_fixtureStale', 'sess_staleD'), token: token() });
      const ownNext = await two.signIn({ signIn: signInOf('user_fixtureStale', 'sess_staleD'), token: token(), presented: own.sessionValue });
      await one.signIn({ signIn: signInOf('user_fixtureStaleOther', 'sess_staleE'), token: token(), presented: own.sessionValue });
      assert.deepEqual(await rowsOf(principal, 'sess_staleD'), [], 'nothing of the session the browser held is left');
      assert.equal(await one.session(ownNext.sessionValue), null);
      await new Promise(resolve => setTimeout(resolve, 20));
      const back = await two.signIn({ signIn: signInOf('user_fixtureStale', 'sess_staleD'), token: token() });
      assert.notEqual(back.expiresAt, own.expiresAt, 'a value of the ended session is never taken for the live one');
      assert.notEqual(lineageOf(back.sessionValue), lineageOf(own.sessionValue));
      assert.equal((await rowsOf(principal, 'sess_staleD')).length, 1);

      /*
       * Forty confirmations on two instances, each presenting the value before: the logical session is one row throughout, every
       * value carries its lineage, every replaced value opens nothing, and the first value still signs the session out.
       */
      let value = (await one.signIn({ signIn: signInOf('user_fixtureStale', 'sess_staleC'), token: token() })).sessionValue;
      const values = [value];
      for (let n = 0; n < 40; n += 1) {
        value = (await (n % 2 ? one : two).signIn({ signIn: signInOf('user_fixtureStale', 'sess_staleC'), token: token(), presented: value })).sessionValue;
        values.push(value);
        if (n % 10 === 9) assert.equal((await rowsOf(principal, 'sess_staleC')).length, 1, 'one row, however many confirmations');
      }
      assert.equal(new Set(values.map(lineageOf)).size, 1, 'every value carries the logical session\'s lineage');
      assert.equal(new Set(values).size, values.length, 'and a secret of its own');
      for (const each of values.slice(0, -1)) assert.deepEqual(await one.session(each), { superseded: true }, 'no replaced value opens anything');
      assert(opens(await two.session(values.at(-1))));
      assert.equal(await two.signOut(values[0]), true, 'the first value names the session forty confirmations later');
      for (const each of values) assert.equal(await one.session(each), null, 'and every value of it ends with it');
      assert.equal((await rowsOf(principal, 'sess_staleC')).length, 0);

      /* Without a cookie, and from a cookie only shaped like a value of it, a confirmation joins the logical session and keeps its lineage. */
      const tabA = await one.signIn({ signIn: signInOf('user_fixtureStale', 'sess_staleF'), token: token() });
      const tabB = await two.signIn({ signIn: signInOf('user_fixtureStale', 'sess_staleF'), token: token() });
      assert.equal(lineageOf(tabB.sessionValue), lineageOf(tabA.sessionValue), 'a second tab with no cookie joins the session and its lineage');
      assert.equal((await rowsOf(principal, 'sess_staleF')).length, 1);
      const guessed = `${lineageOf(tabA.sessionValue)}.${crypto.randomBytes(32).toString('base64url')}`;
      assert.deepEqual(await one.session(guessed), { superseded: true }, 'a lineage with a secret it was never given opens nothing');
      assert.equal(await two.signOut(tabA.sessionValue), true, 'the first tab\'s value signs the joined session out');
      assert.equal(await one.session(tabB.sessionValue), null);
      for (const shape of [`${'0'.repeat(64)}.${'A'.repeat(43)}`, `${lineageOf(tabA.sessionValue).toUpperCase()}.${'A'.repeat(43)}`, `${lineageOf(tabB.sessionValue)}.`, 'x'.repeat(108)]) {
        assert.equal(await one.session(shape), null, `${shape.slice(0, 12)}…: opens nothing`);
        assert.equal(await one.signOut(shape), false, `${shape.slice(0, 12)}…: names nothing`);
      }

      /*
       * A value issued before lineage (a release before this one: 43 characters, no lineage) opens its session and signs it out as
       * it did. Its first confirmation gives the session a lineage, and from then on only the values that carry it name the session.
       */
      const anchor = await one.signIn({ signIn: signInOf('user_fixtureStale', 'sess_staleH'), token: token() });
      const legacyRow = async providerSession => {
        const legacy = crypto.randomBytes(32).toString('base64url');
        await owner.query(`INSERT INTO nv_account_sessions(session_hash, principal_id, session_epoch, workspace_id, provider, authority, provider_session, verified_until, expires_at)
          SELECT $2, principal_id, session_epoch, workspace_id, provider, authority, $3, now() + interval '10 minutes', now() + interval '1 hour'
            FROM nv_account_sessions WHERE session_hash = $1`, [hashOf(anchor.sessionValue), hashOf(legacy), providerSession]);
        return legacy;
      };
      const legacy = await legacyRow('sess_staleG');
      const [before] = await rowsOf(principal, 'sess_staleG');
      assert(opens(await one.session(legacy)), 'a value issued before lineage opens its session');
      const rekeyed = await two.signIn({ signIn: signInOf('user_fixtureStale', 'sess_staleG'), token: token(), presented: legacy });
      assert.match(rekeyed.sessionValue, VALUE);
      assert.equal(rekeyed.expiresAt, before.expires_at.toISOString(), 'the confirmation keeps the session\'s end');
      assert.deepEqual((await rowsOf(principal, 'sess_staleG')).map(row => row.lineage), [lineageOf(rekeyed.sessionValue)], 'and gives it the lineage of its new value');
      assert.equal(await one.session(legacy), null, 'the value issued before opens nothing from then on');
      assert.equal(await one.signOut(rekeyed.sessionValue), true);
      assert.equal((await rowsOf(principal, 'sess_staleG')).length, 0);
      const live = await legacyRow('sess_staleI');
      assert.equal(await two.signOut(live), true, 'a value issued before lineage signs its session out');
      assert.equal((await rowsOf(principal, 'sess_staleI')).length, 0);
      assert(opens(await one.session(anchor.sessionValue)), 'and only its own');
    }

    /* 5. The same token at once on both instances is exchanged once. */
    {
      const shared = token();
      const outcomes = await Promise.allSettled([one, two].map(store => store.signIn({ signIn: signInOf('user_fixtureReplay', 'sess_replay1'), token: shared })));
      assert.deepEqual(outcomes.map(each => each.status).sort(), ['fulfilled', 'rejected']);
      assert.equal(outcomes.find(each => each.status === 'rejected').reason.code, 'ACCOUNT_TOKEN_USED');
      /* A restart is a new instance with the same database: the token stays spent. */
      await assert.rejects(instance().signIn({ signIn: signInOf('user_fixtureReplay', 'sess_replay1'), token: shared }), error => error.code === 'ACCOUNT_TOKEN_USED');
      /* A guard that cannot answer refuses the sign-in; nothing falls back to memory. */
      const blind = createAccountSessions({ pool: () => pools[1], directory: createIdentityDirectory({ pool: () => pools[1] }),
        guards: { consumeOnce: async () => { throw Object.assign(new Error('database unavailable'), { code: 'ECONNREFUSED' }); } } });
      await assert.rejects(blind.signIn({ signIn: signInOf('user_fixtureReplay', 'sess_replay2'), token: token() }), /database unavailable/);
      const principal = (await owner.query(`SELECT principal_id FROM nv_external_identities WHERE subject = 'user_fixtureReplay'`)).rows[0].principal_id;
      assert.equal((await rowsOf(principal, 'sess_replay2')).length, 0, 'and no session was made');
    }

    /* 6. The server's upkeep, as the runtime role: account sessions and guards past their end go, and nothing live. */
    {
      const ended = await one.signIn({ signIn: signInOf('user_fixtureSweep', 'sess_sweep1'), token: token() });
      const kept = await two.signIn({ signIn: signInOf('user_fixtureSweep', 'sess_sweep2'), token: token() });
      await owner.query(`UPDATE nv_account_sessions SET verified_until = created_at + interval '1 millisecond', expires_at = created_at + interval '1 millisecond'
        WHERE session_hash = $1`, [hashOf(ended.sessionValue)]);
      assert.equal(await one.session(ended.sessionValue), null, 'a session past its end opens nothing, swept or not');
      const spent = (await owner.query(`SELECT guard_kind, guard_key FROM nv_single_use_guards ORDER BY guard_key LIMIT 3`)).rows;
      await owner.query(`UPDATE nv_single_use_guards SET expires_at = now() - interval '1 second' WHERE guard_key = ANY($1)`, [spent.map(row => row.guard_key)]);
      const guardsBefore = (await owner.query('SELECT count(*)::int AS n FROM nv_single_use_guards')).rows[0].n;
      const rules = retentionRules({ eventDays: 90, sessionDays: 35 });
      const ruleOf = table => rules.find(rule => rule.table === table);
      assert.deepEqual(await sweep(pools[1], ruleOf('nv_account_sessions')), { table: 'nv_account_sessions', removed: 1, statements: 1 });
      assert.deepEqual(await sweep(pools[1], ruleOf('nv_single_use_guards')), { table: 'nv_single_use_guards', removed: 3, statements: 1 });
      assert.equal((await owner.query('SELECT count(*)::int AS n FROM nv_account_sessions WHERE expires_at < now()')).rows[0].n, 0);
      assert.equal((await owner.query('SELECT count(*)::int AS n FROM nv_single_use_guards')).rows[0].n, guardsBefore - 3, 'a guard still guarding was removed');
      assert(await two.session(kept.sessionValue), 'a live session was removed');
    }

    console.log(`account session lifecycle regressions passed on PostgreSQL ${version}`);
  } finally {
    for (const pool of pools.reverse()) await pool.end().catch(() => {});
    await onAdmin(async admin => {
      await admin.query(`DROP DATABASE IF EXISTS ${DATABASE} WITH (FORCE)`);
      await admin.query(`DROP ROLE IF EXISTS ${RUNTIME}`);
      await admin.query(`DROP ROLE IF EXISTS ${OWNER}`);
    }).catch(() => {});
  }
}

process.exitCode = 1;
main().then(() => { process.exitCode = 0; }, error => { console.error(error); process.exitCode = 1; });
