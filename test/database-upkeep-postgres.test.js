'use strict';

/*
 * The database's upkeep, on a real server.
 *
 * What a fake pool cannot say: whether the statements a sweep sends remove
 * what is past its keeping and nothing else, whether a backlog larger than
 * one statement can clear is cleared, what two instances sweeping at once do
 * to each other, whether a role set as the runtime role's settings say
 * gives its sessions those settings, and whether slow background work leaves
 * requests their connections. Each part states what it holds, and builds
 * what it needs in a database of its own, dropped when it ends.
 */

const assert = require('assert');
const crypto = require('crypto');
const path = require('path');
const { Client, Pool } = require('pg');
const { runMigrations, verifyMigrations } = require('../apps/api/src/platform/persistence/migrations.ts');
const { createDatabaseLifecycle } = require('../apps/api/src/platform/persistence/database-lifecycle.ts');
const { createDatabasePool, DATABASE_BUDGETS, BACKGROUND_BUDGETS, CONNECTIONS_AN_INSTANCE } = require('../apps/api/src/platform/persistence/database-pool.ts');
const { retentionRules, sweep, RETENTION_BATCH } = require('../apps/api/src/platform/persistence/retention.ts');
const { RateLimitStore } = require('../apps/api/src/platform/rate-limit/rate-limit-store.ts');
const { RUNTIME_ROLE_SETTINGS, roleSettingStatements, readSessionSettings, settingDifferences } = require('../apps/api/src/platform/persistence/role-settings.ts');
const roleSettingsTool = require('../scripts/db-role-settings.js');

const DIRECTORY = path.join(__dirname, '..', 'db', 'migrations');
const ADMIN_URL = String(process.env.NV_TEST_DATABASE_URL || '').trim();

/* Refused, not skipped: a gate that passes without its server is no gate. */
if (!ADMIN_URL) throw new Error('NV_TEST_DATABASE_URL is required: this gate sweeps a real PostgreSQL database');

const hex = (label, n) => crypto.createHash('sha256').update(`${label}-${n}`).digest('hex');
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

async function withClient(connectionString, run) {
  const client = new Client({ connectionString });
  await client.connect();
  try { return await run(client); } finally { await client.end(); }
}

/* A migrated database of this part's own, and its address; dropped by the caller. */
async function scratchDatabase() {
  const name = `nvx_upkeep_${crypto.randomBytes(6).toString('hex')}`;
  await withClient(ADMIN_URL, client => client.query(`CREATE DATABASE ${name}`));
  const url = new URL(ADMIN_URL);
  url.pathname = `/${name}`;
  url.searchParams.set('sslmode', 'disable');
  await withClient(url.toString(), client => runMigrations(client, { directory: DIRECTORY, logger: { info() {} } }));
  return { name, url: url.toString(), drop: () => withClient(ADMIN_URL, client => client.query(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`)) };
}

const count = async (db, table, where = 'true') => (await db.query(`SELECT count(*)::int AS n FROM ${table} WHERE ${where}`)).rows[0].n;

/* Events, sessions and idempotency keys of the ages given, and single-use guards ending at the offsets given, written in one statement each. */
async function seed(db, { events = [], sessions = [], keys = [], guards = [] }) {
  for (const [label, rows, end] of guards) {
    await db.query(`INSERT INTO nv_single_use_guards (guard_kind, guard_key, expires_at, consumed_at)
      SELECT 'account-token', encode(sha256(($1 || '-' || n)::bytea), 'hex'), now() + $2::interval, now() - interval '10 minutes' FROM generate_series(1, $3::int) AS n`, [label, end, rows]);
  }
  for (const [label, rows, age] of events) {
    await db.query(`INSERT INTO nv_intelligence_events (event_id, provider, owner, repo, identity_key, event_type, created_at)
      SELECT $1 || '-' || n, 'github', 'acme', 'api', $2, 'push', now() - $3::interval FROM generate_series(1, $4::int) AS n`, [label, hex('identity', 1), age, rows]);
  }
  for (const [label, rows, age] of sessions) {
    await db.query(`INSERT INTO nv_sessions (sid, data, updated)
      SELECT $1 || '-' || n, 'sealed', CASE WHEN $2::text IS NULL THEN NULL ELSE now() - $2::interval END FROM generate_series(1, $3::int) AS n`, [label, age, rows]);
  }
  for (const [label, rows, age] of keys) {
    await db.query(`INSERT INTO nv_governance_idempotency (scope_key, actor_identity_key, operation, idempotency_key_hash, request_hash, created_at)
      SELECT 'scope', $1, 'policy.save', encode(sha256(($2 || '-' || n)::bytea), 'hex'), $1, now() - $3::interval FROM generate_series(1, $4::int) AS n`, [hex('actor', 1), label, age, rows]);
  }
}

/*
 * What a sweep removes, and what it leaves.
 *
 * Every row past its keeping goes; every row inside it stays, to the hour.
 * A session with no time of its own is not past anything and stays, as it
 * always has. A row another transaction holds is passed over without a wait
 * and goes on the next sweep.
 */
async function removesWhatIsPastItsKeepingAndNothingElse() {
  const scratch = await scratchDatabase();
  const pool = new Pool({ connectionString: scratch.url, max: 2, lock_timeout: 3000 });
  try {
    await seed(pool, {
      events: [['old', 2500, '120 days'], ['edge-out', 7, '90 days 1 hour'], ['edge-in', 40, '89 days 23 hours'], ['new', 10, '1 minute']],
      sessions: [['old', 300, '40 days'], ['edge-out', 3, '35 days 1 hour'], ['edge-in', 5, '34 days 23 hours'], ['undated', 2, null]],
      keys: [['old', 120, '25 hours'], ['edge-in', 3, '23 hours']],
      guards: [['ended', 40, '-1 second'], ['live', 6, '5 minutes']]
    });
    const rules = retentionRules({ eventDays: 90, sessionDays: 35 });

    /* One old session is held by a request in flight. */
    const holder = new Client({ connectionString: scratch.url });
    await holder.connect();
    await holder.query('BEGIN');
    await holder.query(`SELECT sid FROM nv_sessions WHERE sid = 'old-17' FOR UPDATE`);

    const started = Date.now();
    const outcomes = [];
    for (const rule of rules) outcomes.push(await sweep(pool, rule, 1000));
    assert(Date.now() - started < 5000, 'the sweep waited on the row a request held');
    assert.deepStrictEqual(outcomes, [
      { table: 'nv_intelligence_events', removed: 2507, statements: 3 },
      { table: 'nv_sessions', removed: 302, statements: 1 },
      { table: 'nv_governance_idempotency', removed: 120, statements: 1 },
      { table: 'nv_account_sessions', removed: 0, statements: 1 },
      { table: 'nv_single_use_guards', removed: 40, statements: 1 },
      { table: 'nv_rate_limit_buckets', removed: 0, statements: 1 }
    ]);
    assert.strictEqual(await count(pool, 'nv_single_use_guards'), 6, 'a guard still guarding was removed, or one past its end kept');

    /*
     * The limiter's counters. A webhook's sender is counted before its
     * signature is checked, by the hook number it says: whoever invents a
     * number for each delivery leaves a row for each. A window closes after a
     * minute, so one opened ten minutes ago counts nothing, and goes; one
     * that may still count stays, or its caller would start again.
     */
    const limiter = new RateLimitStore({ pool });
    const deliver = hook => limiter.countAdmission({ namespace: 'webhook', key: `198.51.100.7|${hook}`, aggregateKey: '198.51.100.7', limit: 120, aggregateLimit: 1200, windowMs: 60_000 });
    for (let hook = 1; hook <= 60; hook += 1) await deliver(hook);
    assert.strictEqual(await count(pool, 'nv_rate_limit_buckets'), 61, 'a row for each number said, and one for the network');
    await pool.query(`UPDATE nv_rate_limit_buckets SET window_started_at = now() - interval '9 minutes 50 seconds'`);
    const counters = rules.find(rule => rule.table === 'nv_rate_limit_buckets');
    assert.deepStrictEqual(await sweep(pool, counters, 25), { table: 'nv_rate_limit_buckets', removed: 0, statements: 1 }, 'nothing inside the margin goes');
    await pool.query(`UPDATE nv_rate_limit_buckets SET window_started_at = now() - interval '10 minutes 1 second'`);
    for (const hook of [901, 902]) await deliver(hook);
    assert.deepStrictEqual(await sweep(pool, counters, 25), { table: 'nv_rate_limit_buckets', removed: 60, statements: 3 }, 'every closed window goes');
    assert.strictEqual(await count(pool, 'nv_rate_limit_buckets'), 3, 'the two that count and their network stay');
    assert.strictEqual((await deliver(901)).count, 2, 'and go on counting from where they were');
    assert.strictEqual(await count(pool, 'nv_intelligence_events'), 50, 'an event inside its retention was removed, or one past it kept');
    assert.strictEqual(await count(pool, 'nv_intelligence_events', `event_id LIKE 'edge-in-%' OR event_id LIKE 'new-%'`), 50);
    assert.strictEqual(await count(pool, 'nv_sessions'), 8, 'the sessions kept are the five inside, the two undated and the one held');
    assert.strictEqual(await count(pool, 'nv_sessions', `sid LIKE 'edge-in-%' OR sid LIKE 'undated-%' OR sid = 'old-17'`), 8);
    assert.strictEqual(await count(pool, 'nv_governance_idempotency'), 3);

    /* The request ends; the next sweep takes the row it held, and a sweep with nothing to do sends one statement and removes nothing. */
    await holder.query('COMMIT');
    await holder.end();
    assert.deepStrictEqual(await sweep(pool, rules[1], 1000), { table: 'nv_sessions', removed: 1, statements: 1 });
    assert.deepStrictEqual(await sweep(pool, rules[0], 1000), { table: 'nv_intelligence_events', removed: 0, statements: 1 });
    assert.strictEqual(await count(pool, 'nv_sessions'), 7);
    assert.strictEqual(await count(pool, 'nv_intelligence_events'), 50);
  } finally {
    await pool.end();
    await scratch.drop();
  }
}

/*
 * A backlog larger than one statement can clear.
 *
 * Removing a row is made slow here, so the cliff is met with two thousand
 * rows and not two million: under the same limit, the one statement the
 * server used to send is cancelled and removes nothing -- and would meet more
 * rows the next time -- and a sweep in batches removes all of them, no
 * statement near the limit.
 */
async function clearsABacklogOneStatementCannot() {
  const scratch = await scratchDatabase();
  const LIMIT_MS = 1000;
  const pool = new Pool({ connectionString: scratch.url, max: 1, statement_timeout: LIMIT_MS });
  try {
    await seed(pool, { events: [['old', 2000, '120 days'], ['new', 25, '1 hour']] });
    await withClient(scratch.url, async client => {
      await client.query(`CREATE FUNCTION nvx_slow_removal() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(0.0015); RETURN OLD; END $$`);
      await client.query('CREATE TRIGGER nvx_slow_removal BEFORE DELETE ON nv_intelligence_events FOR EACH ROW EXECUTE FUNCTION nvx_slow_removal()');
    });

    await assert.rejects(
      () => pool.query(`DELETE FROM nv_intelligence_events WHERE created_at < now() - ($1::int * interval '1 day')`, [90]),
      error => error.code === '57014',
      'one statement cleared the backlog inside the limit, so this proves nothing'
    );
    assert.strictEqual(await count(pool, 'nv_intelligence_events'), 2025, 'the cancelled statement removed nothing');

    const [events] = retentionRules({ eventDays: 90, sessionDays: 35 });
    const slowest = { ms: 0 };
    const timed = { query: async (text, values) => { const at = Date.now(); try { return await pool.query(text, values); } finally { slowest.ms = Math.max(slowest.ms, Date.now() - at); } } };
    const outcome = await sweep(timed, events, 100);
    assert.deepStrictEqual(outcome, { table: 'nv_intelligence_events', removed: 2000, statements: 21 });
    assert(slowest.ms < LIMIT_MS, `a batch took ${slowest.ms} ms against a limit of ${LIMIT_MS}`);
    assert.strictEqual(await count(pool, 'nv_intelligence_events'), 25, 'what is inside its retention is untouched');

    /* A sweep that fails part way keeps what it had removed: each statement is its own transaction. */
    await seed(pool, { events: [['again', 450, '100 days']] });
    let sent = 0;
    const failing = { query: (text, values) => { sent += 1; return sent === 3 ? Promise.reject(new Error('connection lost')) : pool.query(text, values); } };
    await assert.rejects(() => sweep(failing, events, 100), /connection lost/);
    assert.strictEqual(await count(pool, 'nv_intelligence_events', `event_id LIKE 'again-%'`), 250, 'the two batches before the failure stay removed');
    assert.deepStrictEqual(await sweep(pool, events, 100), { table: 'nv_intelligence_events', removed: 250, statements: 3 }, 'and the next sweep continues from there');
  } finally {
    await pool.end();
    await scratch.drop();
  }
}

/*
 * Two instances sweeping the same tables at the same moment share the work:
 * every row past its keeping is removed once, neither waits for the other's
 * rows, and neither fails.
 */
async function twoInstancesSweepWithoutMeeting() {
  const scratch = await scratchDatabase();
  const first = new Pool({ connectionString: scratch.url, max: 1, lock_timeout: 2000 });
  const second = new Pool({ connectionString: scratch.url, max: 1, lock_timeout: 2000 });
  try {
    await seed(first, { sessions: [['old', 6000, '60 days'], ['kept', 11, '1 day']], events: [['old', 6000, '200 days'], ['kept', 9, '1 day']] });
    const rules = retentionRules({ eventDays: 90, sessionDays: 35 });
    const each = await Promise.all([first, second].map(async pool => {
      const outcomes = [];
      for (const rule of rules) outcomes.push(await sweep(pool, rule, 250));
      return outcomes;
    }));
    const removed = table => each.reduce((sum, outcomes) => sum + outcomes.find(outcome => outcome.table === table).removed, 0);
    assert.strictEqual(removed('nv_sessions'), 6000, 'a session was removed twice, or left');
    assert.strictEqual(removed('nv_intelligence_events'), 6000);
    assert.strictEqual(await count(first, 'nv_sessions'), 11);
    assert.strictEqual(await count(first, 'nv_intelligence_events'), 9);
  } finally {
    await first.end();
    await second.end();
    await scratch.drop();
  }
}

/*
 * The server's own upkeep, started by its own readiness, through its own
 * pool and budgets: a backlog of more than a batch is gone after one round,
 * and the log says how much went and in how many statements.
 */
async function theLifecycleSweepsItsBacklog() {
  const scratch = await scratchDatabase();
  const logs = [];
  const saved = { log: console.log, error: console.error };
  console.log = line => logs.push(['log', String(line)]);
  console.error = (...args) => logs.push(['error', args.join(' ')]);
  const lifecycle = createDatabaseLifecycle({
    databaseUrl: scratch.url, migrationMode: 'verify', migrationsDirectory: DIRECTORY, productName: 'Nebulavisory',
    eventRetentionDays: 90, sessionRetentionDays: 35, openPool: createDatabasePool,
    migrations: { load: require('../apps/api/src/platform/persistence/migrations.ts').loadMigrations, run: runMigrations, verify: verifyMigrations },
    sessionDifferences: async client => settingDifferences(await readSessionSettings(client))
  });
  try {
    await withClient(scratch.url, client => seed(client, {
      events: [['old', RETENTION_BATCH * 2 + 500, '400 days'], ['kept', 30, '2 days']], sessions: [['old', 40, '50 days'], ['kept', 4, '2 days']], keys: [['old', 12, '2 days'], ['kept', 2, '1 hour']],
      guards: [['ended', 9, '-1 minute'], ['kept', 3, '1 hour']]
    }));
    assert.strictEqual(await lifecycle.ready(), true);
    const pool = lifecycle.pool();
    for (const until = Date.now() + 30000; Date.now() < until;) {
      if (await count(pool, 'nv_governance_idempotency') === 2 && await count(pool, 'nv_single_use_guards') === 3) break;
      await sleep(100);
    }
    assert.strictEqual(await count(pool, 'nv_intelligence_events'), 30);
    assert.strictEqual(await count(pool, 'nv_sessions'), 4);
    assert.strictEqual(await count(pool, 'nv_governance_idempotency'), 2);
    assert.strictEqual(await count(pool, 'nv_single_use_guards'), 3);
    assert.deepStrictEqual(logs.filter(entry => entry[0] === 'error'), []);
    const backlog = logs.filter(entry => entry[0] === 'log').map(entry => JSON.parse(entry[1])).filter(entry => entry.event === 'database-retention-backlog');
    assert.deepStrictEqual(backlog.map(entry => [entry.table, entry.removed, entry.statements]), [['nv_intelligence_events', RETENTION_BATCH * 2 + 500, 3]]);
    assert.strictEqual(DATABASE_BUDGETS.statement_timeout, 10000);
    /*
     * What the server's own session was given, read back as it became ready:
     * the limits it asked for as it connected are there, and what is said to
     * differ is what a session of this pool does differ in -- the compiler,
     * on a server whose role nobody has set.
     */
    const said = logs.filter(entry => entry[0] === 'log').map(entry => JSON.parse(entry[1])).filter(entry => entry.event === 'database-session-settings');
    assert.strictEqual(said.length, 1);
    const now = settingDifferences(await readSessionSettings(pool));
    assert.deepStrictEqual([said[0].ok, said[0].differing], [now.length === 0, now.map(difference => ({ ...difference }))]);
    assert(!now.some(difference => /timeout/.test(difference.name)), 'a limit the pool asks for as it connects is not the session\'s');
  } finally {
    console.log = saved.log;
    console.error = saved.error;
    await lifecycle.close();
    await scratch.drop();
  }
}

/*
 * The runtime role's settings, read back.
 *
 * A role nobody has set gives a session the server's defaults: the compiler
 * on and no limit on a statement. Set by the statements the operator's tool
 * writes out, the same role gives every new session the compiler off and the
 * limits, though the session asked for nothing as it connected -- which is
 * what a pooler that drops a client's own requests leaves it with.
 */
async function aRoleSetGivesItsSessionsTheSettings() {
  const scratch = await scratchDatabase();
  const role = `nvx_settings_${crypto.randomBytes(6).toString('hex')}`;
  const password = crypto.randomBytes(18).toString('hex');
  const roleUrl = new URL(scratch.url);
  roleUrl.username = role;
  roleUrl.password = password;
  try {
    await withClient(ADMIN_URL, client => client.query(`CREATE ROLE ${role} LOGIN PASSWORD '${password}' NOSUPERUSER NOCREATEDB NOCREATEROLE`));
    /* The settings as this server gives them to a role nobody has set: whatever they are, they are not the runtime role's. */
    const unset = await withClient(roleUrl.toString(), client => readSessionSettings(client));
    assert.deepStrictEqual(Object.keys(unset).sort(), Object.keys(RUNTIME_ROLE_SETTINGS).sort());
    assert(settingDifferences(unset).some(difference => /timeout/.test(difference.name)), 'this server already limits every role, so setting one proves nothing');
    assert.deepStrictEqual(await roleSettingsTool.main(['check'], { DATABASE_URL: roleUrl.toString() }),
      { command: 'check', ok: false, role, expected: RUNTIME_ROLE_SETTINGS, differing: settingDifferences(unset) });

    /* The operator runs what the tool wrote out. */
    const written = await roleSettingsTool.main(['statements', role], {});
    assert.deepStrictEqual(written, { command: 'statements', ok: true, role, statements: roleSettingStatements(role) });
    await withClient(ADMIN_URL, async client => { for (const statement of written.statements) await client.query(statement); });

    /* A session opened before keeps what it was given; every session opened after has the settings, asking for nothing. */
    const set = await withClient(roleUrl.toString(), client => readSessionSettings(client));
    assert.deepStrictEqual(set, RUNTIME_ROLE_SETTINGS);
    assert.deepStrictEqual(await roleSettingsTool.main(['check'], { DATABASE_URL: roleUrl.toString() }),
      { command: 'check', ok: true, role, expected: RUNTIME_ROLE_SETTINGS, differing: [] });
    /* And they are the role's alone: another role's sessions are as they were. */
    assert.notDeepStrictEqual(await withClient(scratch.url, client => readSessionSettings(client)), RUNTIME_ROLE_SETTINGS);
    /* The limit is real: a statement of the role's that outlasts it is cancelled by the server. */
    await withClient(ADMIN_URL, client => client.query(`ALTER ROLE ${role} SET statement_timeout = 200`));
    await withClient(roleUrl.toString(), client => assert.rejects(() => client.query('SELECT pg_sleep(2)'), error => error.code === '57014'));
    await assert.rejects(() => roleSettingsTool.main(['check'], {}), /DATABASE_URL is required/);
    for (const argv of [[], ['statements'], ['statements', 'a', 'b'], ['check', 'x'], ['apply', role]]) await assert.rejects(() => roleSettingsTool.main(argv, {}), TypeError);
  } finally {
    await scratch.drop();
    await withClient(ADMIN_URL, client => client.query(`DROP ROLE IF EXISTS ${role}`)).catch(() => {});
  }
}

/*
 * Two pools, and what each keeps from the other.
 *
 * One pool of three connections served everything: with each of them held by
 * a slow read across a workspace, an ordinary request waited for one to come
 * back. Here the server's own lifecycle opens its pools on a real database.
 * Slow reads -- more of them than the background pool has connections -- are
 * given to the background pool, and ordinary requests through the request
 * pool are answered meanwhile without a wait. The same slow reads given to
 * the request pool make the same request wait as long as a read takes, which
 * is what the first measure is a measure of. And with both pools as busy as
 * they can be, the instance holds the connections its budget says, and at no
 * moment more.
 */
async function slowBackgroundWorkLeavesRequestsTheirConnections() {
  const scratch = await scratchDatabase();
  const saved = { log: console.log, error: console.error };
  const errors = [];
  console.log = () => {};
  console.error = (...args) => errors.push(args.join(' '));
  const lifecycle = createDatabaseLifecycle({
    databaseUrl: scratch.url, migrationMode: 'verify', migrationsDirectory: DIRECTORY, productName: 'Nebulavisory',
    eventRetentionDays: 90, sessionRetentionDays: 35, openPool: createDatabasePool,
    migrations: { load: require('../apps/api/src/platform/persistence/migrations.ts').loadMigrations, run: runMigrations, verify: verifyMigrations }
  });
  const admin = new Client({ connectionString: ADMIN_URL });
  await admin.connect();
  /*
   * What this instance holds on the server, and how much of it is a slow read in flight. Client backends only:
   * the server's own autovacuum workers visit the database too, and one counted here failed this test in CI
   * (6 !== 5, the sixth an autovacuum worker, reproduced with autovacuum_naptime = 1s).
   */
  const held = async () => (await admin.query(`SELECT count(*)::int AS connections, count(*) FILTER (WHERE state = 'active' AND query LIKE 'SELECT pg_sleep%')::int AS slow
    FROM pg_stat_activity WHERE datname = $1 AND backend_type = 'client backend'`, [scratch.name])).rows[0];
  const until = async (label, reached) => {
    for (const end = Date.now() + 5000; Date.now() < end;) {
      if (await reached()) return;
      await sleep(10);
    }
    assert.fail(`never reached: ${label}`);
  };
  const SLOW = 1.2;
  const slowReads = (pool, count, seconds = SLOW) => Array.from({ length: count }, () => pool.query('SELECT pg_sleep($1)', [seconds]));
  const ordinary = async pool => {
    const started = process.hrtime.bigint();
    await pool.query('SELECT count(*) FROM nv_sessions');
    return Number(process.hrtime.bigint() - started) / 1e6;
  };
  try {
    assert.strictEqual(await lifecycle.ready(), true);
    const requests = lifecycle.pool();
    const background = lifecycle.background();
    assert.notStrictEqual(requests, background);
    assert.deepStrictEqual([requests.options.max, background.options.max], [DATABASE_BUDGETS.max, BACKGROUND_BUDGETS.max]);
    /* The first sweep is over, and each of the request pool's connections has been opened. */
    await until('the first upkeep is done', async () => (await held()).slow === 0 && background.waitingCount === 0 && background.idleCount === background.totalCount);
    await Promise.all(Array.from({ length: DATABASE_BUDGETS.max }, () => ordinary(requests)));
    const unloaded = [];
    for (let round = 0; round < 20; round += 1) unloaded.push(await ordinary(requests));

    /* Three times as many slow reads as the background pool has connections: two run, four wait their turn in the pool. */
    const reads = slowReads(background, BACKGROUND_BUDGETS.max * 3);
    await until('the background pool is full of slow reads', async () => (await held()).slow === BACKGROUND_BUDGETS.max);
    const loaded = [];
    for (let round = 0; round < 20; round += 1) loaded.push(...await Promise.all(Array.from({ length: DATABASE_BUDGETS.max }, () => ordinary(requests))));
    assert.strictEqual((await held()).slow, BACKGROUND_BUDGETS.max, 'the slow reads ended before the requests were measured, so nothing was measured');
    assert(background.waitingCount >= BACKGROUND_BUDGETS.max, 'no slow read was waiting for the background pool');
    const worst = Math.max(...loaded);
    assert(worst < SLOW * 1000 / 4, `an ordinary request waited ${worst.toFixed(0)} ms while slow reads held the background pool (unloaded: ${Math.max(...unloaded).toFixed(0)} ms at worst)`);

    /* Both pools as busy as they can be: the budget's five connections, and at no sample more. */
    const busy = slowReads(requests, DATABASE_BUDGETS.max * 2, 0.4);
    const seen = [];
    await until('both pools are full', async () => {
      const now = await held();
      seen.push(now);
      return now.slow === CONNECTIONS_AN_INSTANCE;
    });
    for (let sample = 0; sample < 20; sample += 1) { seen.push(await held()); await sleep(15); }
    assert.strictEqual(Math.max(...seen.map(now => now.connections)), CONNECTIONS_AN_INSTANCE, 'the instance held other than the connections its budget says');
    assert.strictEqual(CONNECTIONS_AN_INSTANCE, DATABASE_BUDGETS.max + BACKGROUND_BUDGETS.max);
    await Promise.all([...reads, ...busy]);

    /* What the measure is of: the same slow reads through the request pool, and the same request waits for one to end. */
    const through = slowReads(requests, DATABASE_BUDGETS.max);
    await until('the request pool is full of slow reads', async () => (await held()).slow === DATABASE_BUDGETS.max);
    const waited = await ordinary(requests);
    await Promise.all(through);
    assert(waited > SLOW * 1000 / 2, `with the slow reads in the request pool a request waited only ${waited.toFixed(0)} ms, so the measure above shows nothing`);
    assert.deepStrictEqual(errors, []);
  } finally {
    console.log = saved.log;
    console.error = saved.error;
    await admin.end();
    await lifecycle.close();
    await scratch.drop();
  }
}

async function main() {
  await removesWhatIsPastItsKeepingAndNothingElse();
  await clearsABacklogOneStatementCannot();
  await twoInstancesSweepWithoutMeeting();
  await theLifecycleSweepsItsBacklog();
  await aRoleSetGivesItsSessionsTheSettings();
  await slowBackgroundWorkLeavesRequestsTheirConnections();
  console.log('database upkeep tests passed (retention removes what is past its keeping and nothing else, clears a backlog one statement cannot, and is shared by two instances; a role set gives its sessions the settings; slow background work leaves requests their connections, inside the instance\'s budget of connections)');
}

main().catch(error => {
  console.error(error && error.stack ? error.stack : error);
  process.exit(1);
});
