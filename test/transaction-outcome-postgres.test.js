'use strict';

/*
 * What a connection's custody may conclude, and what it may not, against a
 * real PostgreSQL (transactions.ts, ADR-104):
 *
 *   1. An error answering COMMIT is not proof that nothing was committed.
 *      PostgreSQL commits at the commit record; an error raised after it is
 *      "too late to abort the transaction" (xact.c), and something between
 *      the two can answer for the server. Here the server commits and the
 *      client hears 08007, 40003 or XX000 at severity ERROR: the failure is
 *      of unknown outcome, the row is there, and the connection is closed.
 *   2. What does prove a rollback is still read as one: a real serialization
 *      failure at COMMIT (40001, raised before the commit record) rolled
 *      back, is not marked unknown, and its connection is kept.
 *   3. The service's start-up connection (database-lifecycle.ts): its
 *      read of the session's settings is a diagnostic, and a read that times
 *      out on the client is let pass -- while the server may still be
 *      answering it. The store is still ready and the read is still reported
 *      unread, but that connection is never given to a request, which would
 *      wait behind the unanswered read.
 *   4. A statement a piece of work let time out: the driver's status is
 *      still the one before it, and its readyForQuery says so. Closed, not
 *      kept; a connection with nothing outstanding is kept.
 *   5. A partition (independent check of an assumption): the client gives
 *      up and closes its socket, the server never hears it. The server's
 *      session stays inside its transaction, holding its locks, until
 *      idle_in_transaction_session_timeout ends it -- and nothing of it is
 *      committed.
 *
 * Every row here is synthetic.
 */

const assert = require('node:assert/strict');
const path = require('node:path');
const { Pool } = require('pg');
const { disposableDatabase } = require('./helpers/disposable-database');
const { stallingProxy } = require('./helpers/stalling-proxy');
const { serverModule } = require('./helpers/server-module');
const { loadMigrations, runMigrations, verifyMigrations } = serverModule('apps/api/src/platform/persistence/migrations.ts');
const { createDatabaseLifecycle } = serverModule('apps/api/src/platform/persistence/database-lifecycle.ts');
const { createDatabasePool, databaseTransport, DATABASE_BUDGETS } = serverModule('apps/api/src/platform/persistence/database-pool.ts');
const { readSessionSettings, settingDifferences } = serverModule('apps/api/src/platform/persistence/role-settings.ts');
const { withTransaction, withConnection, commitOutcomeUnknown } = serverModule('apps/api/src/platform/persistence/transactions.ts');

const DIRECTORY = path.join(__dirname, '..', 'db', 'migrations');
const QUERY_TIMEOUT_MS = 400;
const IDLE_IN_TRANSACTION_MS = 3000;

/* What the pools and the start-up report, captured from their log lines. */
const discards = [];
const settingsReports = [];
const log = console.log;
console.log = (...args) => {
  try {
    const record = JSON.parse(String(args[0]));
    if (record && record.event === 'database-connection-discarded') { discards.push(record); return; }
    if (record && record.event === 'database-session-settings') { settingsReports.push(record); return; }
    if (record && (record.event === 'database-transport' || record.db)) return;
  } catch { /* not a record */ }
  log(...args);
};

/* Every scenario runs to its end and says what it saw; the run fails if any check did. */
const failures = [];
function check(passed, message, seen) {
  if (!passed) failures.push(`${message} (saw ${JSON.stringify(seen)})`);
}

const onePool = (url, extra = {}) => {
  const pool = new Pool({ connectionString: url, max: 1, query_timeout: QUERY_TIMEOUT_MS, connectionTimeoutMillis: 5000, ...extra });
  /* As database-pool.ts does: a socket lost between statements is reported, not an unhandled error. */
  pool.on('error', () => {});
  pool.on('connect', client => client.on('error', () => {}));
  return pool;
};

const pid = async client => (await client.query('SELECT pg_backend_pid() AS pid')).rows[0].pid;

async function eventually(condition, ms = 8000) {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    if (await condition()) return true;
    await new Promise(resolve => setTimeout(resolve, 25));
  }
  return false;
}

/* A request's answer within the time given, or 'still waiting'. */
function within(promise, ms) {
  let timer;
  return Promise.race([
    promise.then(value => ({ value }), error => ({ error: String(error && error.message) })),
    new Promise(resolve => { timer = setTimeout(() => resolve('still waiting'), ms); })
  ]).finally(() => clearTimeout(timer));
}

process.exitCode = 1;
async function main() {
  const database = await disposableDatabase('a4r1_outcome');
  const admin = await database.client();
  const proxy = await stallingProxy(database.url);
  const pools = [];
  const lifecycles = [];
  const count = async (tenant) => (await admin.query('SELECT count(*)::int AS n FROM r1_rows WHERE tenant=$1', [tenant])).rows[0].n;
  try {
    /* The schema first: a new one is made in an empty database alone (ADR-126). */
    await runMigrations(admin, { directory: DIRECTORY, logger: { info() {} } });
    await admin.query('CREATE TABLE r1_rows(tenant text NOT NULL)');
    await admin.query('CREATE TABLE r1_ssi(k int NOT NULL, who text NOT NULL)');
    await admin.query('CREATE TABLE r1_locks(k int PRIMARY KEY)');
    await admin.query('INSERT INTO r1_locks VALUES (1)');

    /* 1. The server commits; the client hears an error at severity ERROR. Unknown, never "rolled back". */
    for (const code of ['08007', '40003', 'XX000']) {
      const pool = onePool(proxy.url, { query_timeout: 5000 });
      pools.push(pool);
      const tenant = `committed-then-${code}`;
      let used;
      const heard = await withTransaction(pool, async client => {
        used = await pid(client);
        await client.query('INSERT INTO r1_rows VALUES ($1)', [tenant]);
        proxy.answerOn('COMMIT', { S: 'ERROR', V: 'ERROR', C: code, M: 'reported after the transaction committed' });
      }, { operation: 'r1-fixture' }).then(() => null, error => error);
      check(heard && heard.code === code, `COMMIT answered ${code}: the failure is thrown as it was`, heard && heard.code);
      check(heard && commitOutcomeUnknown(heard) === true, `COMMIT answered ${code}: of unknown outcome, never "nothing was written"`, heard && commitOutcomeUnknown(heard));
      check(await count(tenant) === 1, `COMMIT answered ${code}: the server did commit, which is why an error cannot be read as a rollback`, await count(tenant));
      const after = await withTransaction(pool, pid).catch(error => String(error && error.message));
      check(after !== used, `COMMIT answered ${code}: its connection is closed, not given to the next request`, { used, after });
      const reported = discards.filter(record => record.operation === 'r1-fixture').at(-1);
      check(reported && reported.reason === 'commit-outcome-unknown' && reported.code === code, `COMMIT answered ${code}: reported as of unknown outcome`, reported);
    }

    /* 2. A real serialization failure at COMMIT: raised before the commit record, so it rolled back -- not marked, connection kept. */
    {
      const first = onePool(database.url, { query_timeout: 5000 });
      const second = onePool(database.url, { query_timeout: 5000 });
      pools.push(first, second);
      const serializable = { begin: 'BEGIN ISOLATION LEVEL SERIALIZABLE' };
      const signal = () => { let open; const opened = new Promise(resolve => { open = resolve; }); return { open, opened }; };
      const firstRead = signal(); const secondRead = signal(); const firstWrote = signal(); const secondWrote = signal();
      const before = await withTransaction(second, pid);
      const one = withTransaction(first, async client => {
        await client.query('SELECT count(*) FROM r1_ssi WHERE k = 1');
        firstRead.open();
        await secondRead.opened;
        await client.query("INSERT INTO r1_ssi VALUES (2, 'first')");
        firstWrote.open();
        await secondWrote.opened;
      }, serializable);
      const two = withTransaction(second, async client => {
        await firstRead.opened;
        await client.query('SELECT count(*) FROM r1_ssi WHERE k = 2');
        secondRead.open();
        await firstWrote.opened;
        await client.query("INSERT INTO r1_ssi VALUES (1, 'second')");
        secondWrote.open();
        await one.catch(() => {});
      }, serializable).then(() => null, error => error);
      const oneOutcome = await one.then(() => 'committed', error => String(error && error.code));
      const refused = await two;
      check(oneOutcome === 'committed', 'serialization: the first transaction commits', oneOutcome);
      check(refused && refused.code === '40001' && /commit attempt/.test(String(refused.detail)), 'serialization: the second fails at COMMIT with 40001', refused && { code: refused.code, detail: refused.detail });
      check(refused && commitOutcomeUnknown(refused) === false, 'serialization: a 40001 at COMMIT rolled back -- a known outcome', refused && commitOutcomeUnknown(refused));
      const rows = (await admin.query('SELECT who FROM r1_ssi ORDER BY who')).rows.map(row => row.who);
      check(JSON.stringify(rows) === JSON.stringify(['first']), 'serialization: nothing of the second was committed', rows);
      const after = await withTransaction(second, pid);
      check(after === before, 'serialization: its connection is kept, not closed needlessly', { before, after });
    }

    /* 3. The start-up connection, on the service's own pool: its settings read times out and is let pass. */
    {
      const applyPool = onePool(database.url, { query_timeout: 60000 });
      pools.push(applyPool);
      const applied = createDatabaseLifecycle({
        databaseUrl: database.url, migrationMode: 'apply', migrationsDirectory: DIRECTORY, productName: 'R1 fixture',
        eventRetentionDays: 30, sessionRetentionDays: 30, openPool: () => applyPool,
        migrations: { load: loadMigrations, run: runMigrations, verify: verifyMigrations }
      });
      lifecycles.push(applied);
      check(await applied.ready() === true, 'start-up: a store that applies what is pending is ready', false);

      let servicePool = null;
      const verified = createDatabaseLifecycle({
        databaseUrl: proxy.url, migrationMode: 'verify', migrationsDirectory: DIRECTORY, productName: 'R1 fixture',
        eventRetentionDays: 30, sessionRetentionDays: 30,
        openPool: (url, onIdleError, purpose) => {
          const pool = createDatabasePool(url, () => {}, purpose);
          if (purpose === 'requests') servicePool = pool;
          pools.push(pool);
          return pool;
        },
        migrations: { load: loadMigrations, run: runMigrations, verify: verifyMigrations },
        sessionDifferences: async client => settingDifferences(await readSessionSettings(client)),
        transport: client => databaseTransport(client)
      });
      lifecycles.push(verified);
      const reportsBefore = settingsReports.length;
      proxy.stallOn('pg_settings');
      const started = Date.now();
      const ready = await verified.ready();
      const waited = Date.now() - started;
      check(ready === true, 'start-up: a store whose settings could not be read is still ready', ready);
      check(waited >= DATABASE_BUDGETS.query_timeout, 'start-up: the settings read was given its whole query_timeout', waited);
      const said = settingsReports.slice(reportsBefore).at(-1);
      check(said && said.ok === false && said.unread === 'DB_SETTINGS_UNREAD', 'start-up: that the settings were not read is still said', said);
      const reported = discards.filter(record => record.operation === 'database-initialize').at(-1);
      check(reported && reported.reason === 'status-unknown', 'start-up: the connection with the read still outstanding is closed', reported);
      check(servicePool && servicePool.idleCount === 0, 'start-up: the request pool holds no connection with a statement outstanding', servicePool && servicePool.idleCount);
      /* The next request, while the relay still holds the start-up read's answer: it must not wait behind it. */
      const next = within(withConnection(servicePool, async client => (await client.query("SELECT 'request' AS own")).rows[0].own), 2000);
      const first = await next;
      check(first && first.value === 'request', 'start-up: the next request is answered at once, not queued behind the unanswered read', first);
      proxy.heal();
      if (first === 'still waiting') {
        const late = await within(withConnection(servicePool, async client => (await client.query("SELECT 'request' AS own")).rows[0].own), 15000);
        check(late && late.value === 'request', 'start-up: once the read is answered, the request gets its own answer, not the read\'s', late);
      }
    }

    /* 4. A statement a piece of work let time out: the status before it is not the last word. */
    {
      const pool = onePool(proxy.url);
      pools.push(pool);
      const before = await withConnection(pool, pid);
      const again = await withConnection(pool, pid);
      check(again === before, 'outstanding: a checkout with nothing outstanding is kept', { before, again });
      proxy.stallOn('r1-let-pass');
      const value = await withConnection(pool, async client => {
        await client.query("SELECT 'r1-let-pass' AS read").catch(() => {});
        return 'went on';
      }, { operation: 'r1-outstanding' });
      check(value === 'went on', 'outstanding: the work\'s own value is returned', value);
      const reported = discards.filter(record => record.operation === 'r1-outstanding').at(-1);
      check(reported && reported.reason === 'status-unknown', 'outstanding: the connection is closed, as of unknown state', reported);
      const next = await within(withConnection(pool, pid), 2000);
      check(next && typeof next.value === 'number' && next.value !== before, 'outstanding: the next request gets a fresh connection at once', next);
      proxy.heal();
      if (next === 'still waiting') await within(withConnection(pool, pid), 5000);

      /* The same inside a transaction: the COMMIT waits behind the statement, is never sent, and is of unknown outcome. */
      proxy.stallOn('r1-let-pass-written');
      const written = await withTransaction(pool, async client => {
        await client.query("INSERT INTO r1_rows VALUES ('r1-let-pass-written')").catch(() => {});
        return 'looks fine';
      }, { operation: 'r1-outstanding' }).then(() => null, error => error);
      check(written && commitOutcomeUnknown(written) === true, 'outstanding: a transaction whose statement was let pass is never reported committed', written && String(written.message));
      proxy.heal();
      const settled = await eventually(async () => await count('r1-let-pass-written') === 0
        && (await admin.query("SELECT count(*)::int AS n FROM pg_stat_activity WHERE datname=current_database() AND state LIKE 'idle in transaction%'")).rows[0].n === 0);
      check(settled, 'outstanding: nothing of it was committed, and no session is left inside it', await count('r1-let-pass-written'));
    }

    /* 5. A partition: the server never hears that the client left. idle_in_transaction_session_timeout ends its session. */
    {
      const pool = onePool(proxy.url, { idle_in_transaction_session_timeout: IDLE_IN_TRANSACTION_MS });
      pools.push(pool);
      let orphan;
      const lost = await withTransaction(pool, async client => {
        orphan = await pid(client);
        await client.query('SELECT k FROM r1_locks WHERE k = 1 FOR UPDATE');
        proxy.partitionOn('r1-partitioned');
        await client.query("INSERT INTO r1_rows VALUES ('r1-partitioned')");
      }, { operation: 'r1-partition' }).then(() => null, error => error);
      check(lost !== null, 'partition: the client gives up on the statement', lost);
      check(await eventually(async () => proxy.orphaned === 1, 2000), 'partition: the client closed its connection and the server was never told', proxy.orphaned);
      const state = (await admin.query('SELECT state FROM pg_stat_activity WHERE pid=$1', [orphan])).rows[0];
      check(state && state.state === 'idle in transaction', 'partition: the server\'s session is still inside the transaction', state);
      const blocked = await admin.query('SELECT k FROM r1_locks WHERE k = 1 FOR UPDATE NOWAIT').then(() => 'free', error => error.code);
      check(blocked === '55P03', 'partition: while it lasts, its row lock is held', blocked);
      check(await count('r1-partitioned') === 0, 'partition: its write is not visible', await count('r1-partitioned'));
      const ended = await eventually(async () => (await admin.query('SELECT count(*)::int AS n FROM pg_stat_activity WHERE pid=$1', [orphan])).rows[0].n === 0, IDLE_IN_TRANSACTION_MS + 5000);
      check(ended, 'partition: idle_in_transaction_session_timeout ends the session on the server\'s side', ended);
      check(await count('r1-partitioned') === 0, 'partition: nothing of it was ever committed', await count('r1-partitioned'));
      const freed = await admin.query('SELECT k FROM r1_locks WHERE k = 1 FOR UPDATE NOWAIT').then(() => 'free', error => error.code);
      check(freed === 'free', 'partition: its lock is released with it', freed);
      check(await eventually(async () => proxy.orphaned === 0), 'partition: the server closed its side', proxy.orphaned);
    }
  } finally {
    for (const lifecycle of lifecycles) await lifecycle.close().catch(() => {});
    for (const pool of pools) await pool.end().catch(() => {});
    await proxy.close();
    await admin.end().catch(() => {});
    await database.drop();
    console.log = log;
  }
  assert.deepEqual(failures, [], `transaction outcome checks failed:\n  - ${failures.join('\n  - ')}`);
}

main().then(() => {
  process.exitCode = 0;
  console.log(`transaction outcome (postgres): an error at COMMIT is not read as a rollback, an outstanding statement is never pooled, a partition is bounded (${discards.length} connections closed)`);
}, error => {
  console.error(error && error.message ? error.message : error);
  process.exitCode = 1;
});
