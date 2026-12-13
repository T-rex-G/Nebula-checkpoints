'use strict';

/*
 * The transaction-safety contract (transactions.ts, ADR-104) against a real
 * PostgreSQL, for each way a transaction ends:
 *
 *   1. Normal and failed transactions keep their connection: a body's error
 *      and a cancelled statement end in an answered ROLLBACK, and the same
 *      session serves the next request, clean.
 *   2. A COMMIT the server refuses (a deferred constraint) rolled back:
 *      thrown, not marked unknown, the connection kept. A body that
 *      swallowed a statement's failure is reported failed, not committed.
 *   3. A COMMIT that goes unanswered may have committed: the failure is
 *      marked commitOutcomeUnknown, the connection closed -- and the row is
 *      there, which is why it is never read as "nothing was written".
 *   4. A session the server terminates mid-transaction, and a network cut
 *      mid-transaction: closed, replaced, and nothing outlives them.
 *   5. Pool exhaustion: a request waiting for the pool's only connection is
 *      given a fresh one as soon as a stranded transaction's is closed.
 *   6. Both of the service's pools (database-pool.ts, the production
 *      budgets): a ROLLBACK cut on the wire closes the connection.
 *   7. Many tenants at once over a small pool, with failures, stalls and
 *      cuts mixed in: every statement sees only its own principal, and
 *      afterwards no pooled session holds any.
 *
 * Every principal and row here is synthetic.
 */

const assert = require('node:assert/strict');
const { Pool } = require('pg');
const { disposableDatabase } = require('./helpers/disposable-database');
const { stallingProxy } = require('./helpers/stalling-proxy');
const { serverModule } = require('./helpers/server-module');
const { createDatabasePool } = serverModule('apps/api/src/platform/persistence/database-pool.ts');
const { withTransaction, commitOutcomeUnknown } = serverModule('apps/api/src/platform/persistence/transactions.ts');

const QUERY_TIMEOUT_MS = 400;
const tenant = n => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;

const discards = [];
const log = console.log;
console.log = (...args) => {
  try {
    const record = JSON.parse(String(args[0]));
    if (record && record.event === 'database-connection-discarded') { discards.push(record); return; }
  } catch { /* not a record */ }
  log(...args);
};

/* As database-pool.ts does: a socket lost between statements is reported, not an unhandled error. */
function listening(pool) {
  pool.on('error', () => {});
  pool.on('connect', client => client.on('error', () => {}));
  return pool;
}

const pid = async client => (await client.query('SELECT pg_backend_pid() AS pid')).rows[0].pid;
const principal = async client => (await client.query("SELECT current_setting('nv.request_principal', true) AS p")).rows[0].p || null;

async function eventually(condition, label) {
  const deadline = Date.now() + 5000;
  while (Date.now() < deadline) {
    if (await condition()) return;
    await new Promise(resolve => setTimeout(resolve, 25));
  }
  assert.fail(`timed out waiting for ${label}`);
}

process.exitCode = 1;
async function main() {
  const database = await disposableDatabase('a4_transactions');
  const admin = await database.client();
  const proxy = await stallingProxy(database.url);
  const pools = [];
  const onePool = (extra = {}) => {
    const pool = listening(new Pool({ connectionString: proxy.url, max: 1, query_timeout: QUERY_TIMEOUT_MS, connectionTimeoutMillis: 5000, ...extra }));
    pools.push(pool);
    return pool;
  };
  const rows = async () => (await admin.query('SELECT tenant FROM a4_rows ORDER BY tenant')).rows.map(row => row.tenant);
  const sessionGone = id => eventually(async () => (await admin.query('SELECT count(*)::int AS n FROM pg_stat_activity WHERE pid=$1', [id])).rows[0].n === 0, `session ${id} to end`);
  try {
    await admin.query('CREATE TABLE a4_rows(tenant text NOT NULL)');
    await admin.query('CREATE TABLE a4_unique(k int PRIMARY KEY DEFERRABLE INITIALLY DEFERRED)');
    await admin.query('INSERT INTO a4_unique VALUES (1)');

    /* 1. Normal, failed and cancelled transactions keep their connection, clean. */
    {
      const pool = onePool({ query_timeout: 5000 });
      let first;
      assert.equal(await withTransaction(pool, async client => {
        first = await pid(client);
        await client.query("SELECT set_config('nv.request_principal', $1, true)", [tenant(1)]);
        await client.query('INSERT INTO a4_rows VALUES ($1)', ['committed']);
        return 'done';
      }), 'done');
      const failure = new Error('the body failed');
      await assert.rejects(withTransaction(pool, async client => {
        assert.equal(await pid(client), first, 'a committed transaction\'s connection is reused');
        assert.equal(await principal(client), null, 'a committed transaction\'s principal is gone');
        await client.query("SELECT set_config('nv.request_principal', $1, true)", [tenant(2)]);
        await client.query('INSERT INTO a4_rows VALUES ($1)', ['rolled-back']);
        throw failure;
      }), error => error === failure);
      const cancel = withTransaction(pool, async client => {
        assert.equal(await pid(client), first, 'a rolled-back transaction\'s connection is reused');
        assert.equal(await principal(client), null);
        await client.query("SELECT set_config('nv.request_principal', $1, true)", [tenant(3)]);
        await client.query('INSERT INTO a4_rows VALUES ($1)', ['cancelled']);
        await client.query('SELECT pg_sleep(30)');
      });
      await eventually(async () => (await admin.query("SELECT count(*)::int AS n FROM pg_stat_activity WHERE pid=$1 AND query LIKE 'SELECT pg_sleep%'", [first])).rows[0].n === 1, 'the long statement to start');
      await admin.query('SELECT pg_cancel_backend($1)', [first]);
      await assert.rejects(cancel, error => error.code === '57014');
      await withTransaction(pool, async client => {
        assert.equal(await pid(client), first, 'a cancelled statement\'s transaction rolled back, and its connection is reused');
        assert.equal(await principal(client), null);
      });
      assert.deepEqual(await rows(), ['committed']);
    }

    /* 2. A COMMIT the server refuses rolled back; the connection is kept. */
    {
      const pool = onePool({ query_timeout: 5000 });
      const before = await withTransaction(pool, pid);
      const refused = await withTransaction(pool, async client => {
        await client.query('INSERT INTO a4_rows VALUES ($1)', ['deferred-conflict']);
        await client.query('INSERT INTO a4_unique VALUES (1)');
      }).then(() => null, error => error);
      assert.equal(refused && refused.code, '23505', 'the deferred constraint is checked at COMMIT');
      assert.equal(commitOutcomeUnknown(refused), false, 'a refused COMMIT is a known outcome: it rolled back');
      assert.equal(await withTransaction(pool, pid), before, 'its connection is kept');
      /* A body that swallows a statement's failure: PostgreSQL answers its COMMIT with ROLLBACK, and that is never reported committed. */
      const swallowed = await withTransaction(pool, async client => {
        await client.query('INSERT INTO a4_rows VALUES ($1)', ['swallowed']);
        await client.query('SELECT 1/0').catch(() => {});
        return 'looks committed';
      }).then(value => value, error => error);
      assert.equal(swallowed && swallowed.code, '25P02', 'a transaction PostgreSQL had failed is reported failed');
      assert.equal(await withTransaction(pool, pid), before, 'its connection is kept');
      assert.deepEqual(await rows(), ['committed']);
    }

    /* 3. An unanswered COMMIT may have committed: marked unknown, connection closed, and the row is there. */
    {
      const pool = onePool();
      let stranded;
      const lost = await withTransaction(pool, async client => {
        stranded = await pid(client);
        await client.query('INSERT INTO a4_rows VALUES ($1)', ['unconfirmed']);
        proxy.stallOn('COMMIT');
      }).then(() => null, error => error);
      assert.ok(lost, 'the COMMIT went unanswered');
      assert.equal(commitOutcomeUnknown(lost), true, 'its outcome is unknown, never "not written"');
      assert.equal(discards.at(-1).reason, 'commit-outcome-unknown');
      proxy.heal();
      await sessionGone(stranded);
      assert.deepEqual(await rows(), ['committed', 'unconfirmed'], 'the server committed what the client never heard confirmed');
      assert.notEqual(await withTransaction(pool, pid), stranded, 'the connection was closed, never reused');
      await admin.query("DELETE FROM a4_rows WHERE tenant='unconfirmed'");
    }

    /* 4. Terminated and cut sessions: closed, replaced, nothing outlives them. */
    {
      const pool = onePool({ query_timeout: 5000 });
      const terminated = await withTransaction(pool, async client => {
        const id = await pid(client);
        await client.query("SELECT set_config('nv.request_principal', $1, true)", [tenant(4)]);
        await client.query('INSERT INTO a4_rows VALUES ($1)', ['terminated']);
        await admin.query('SELECT pg_terminate_backend($1)', [id]);
        await client.query('SELECT 1');
      }).then(() => null, error => error);
      assert.ok(terminated, 'a terminated session fails its statement');
      const cut = await withTransaction(pool, async client => {
        await client.query("SELECT set_config('nv.request_principal', $1, true)", [tenant(5)]);
        await client.query('INSERT INTO a4_rows VALUES ($1)', ['cut']);
        proxy.severOn('a4-cut');
        await client.query("SELECT 'a4-cut'");
      }).then(() => null, error => error);
      assert.ok(cut, 'a cut connection fails its statement');
      await withTransaction(pool, async client => assert.equal(await principal(client), null, 'the replacement holds no principal'));
      await eventually(async () => (await rows()).length === 1, 'the cut transaction to be rolled back by the server');
      assert.deepEqual(await rows(), ['committed']);
    }

    /* 5. Pool exhaustion: the waiting request is given a fresh connection once the stranded one is closed. */
    {
      const pool = onePool({ connectionTimeoutMillis: 3000 });
      let stranded;
      const first = withTransaction(pool, async client => {
        stranded = await pid(client);
        await client.query("SELECT set_config('nv.request_principal', $1, true)", [tenant(6)]);
        proxy.stallOn('a4-exhaust');
        await client.query("SELECT 'a4-exhaust'");
      }).then(() => null, error => error);
      await new Promise(resolve => setTimeout(resolve, 50));
      const started = Date.now();
      const waiting = withTransaction(pool, async client => ({ id: await pid(client), seen: await principal(client) }));
      assert.ok(await first, 'the stranded transaction failed');
      const served = await waiting;
      assert.ok(Date.now() - started < 3000, 'the waiting request was served before its acquisition deadline');
      assert.notEqual(served.id, stranded);
      assert.equal(served.seen, null);
      proxy.heal();
    }

    /* 6. Both of the service's pools, with the production budgets: a ROLLBACK cut on the wire closes the connection. */
    for (const purpose of ['requests', 'background']) {
      const idle = [];
      const pool = createDatabasePool(proxy.url, error => idle.push(error), purpose);
      pools.push(pool);
      let stranded;
      const failure = new Error(`the ${purpose} body failed`);
      await assert.rejects(withTransaction(pool, async client => {
        stranded = await pid(client);
        await client.query("SELECT set_config('nv.request_principal', $1, true)", [tenant(7)]);
        proxy.severOn('ROLLBACK');
        throw failure;
      }, { operation: purpose }), error => error === failure);
      assert.equal(discards.at(-1).reason, 'rollback-failed');
      assert.equal(discards.at(-1).operation, purpose);
      await withTransaction(pool, async client => {
        assert.notEqual(await pid(client), stranded, `${purpose}: the connection whose ROLLBACK was cut is not reused`);
        assert.equal(await principal(client), null);
      });
      await sessionGone(stranded);
    }

    /* 7. Many tenants at once, with failures mixed in: each sees only its own principal. */
    {
      const pool = listening(new Pool({ connectionString: proxy.url, max: 3, query_timeout: QUERY_TIMEOUT_MS, connectionTimeoutMillis: 10000 }));
      pools.push(pool);
      const mismatches = [];
      const runs = [];
      for (let n = 0; n < 60; n++) {
        const me = tenant(100 + (n % 6));
        const mode = n % 5;
        runs.push(withTransaction(pool, async client => {
          const inherited = await principal(client);
          if (inherited !== null) mismatches.push({ n, inherited, at: 'start' });
          await client.query("SELECT set_config('nv.request_principal', $1, true)", [me]);
          await client.query('INSERT INTO a4_rows VALUES ($1)', [`load-${n}`]);
          const seen = await principal(client);
          if (seen !== me) mismatches.push({ n, seen, at: 'own' });
          if (mode === 1) throw new Error('a failing body');
          if (mode === 2 && n % 10 === 2) { proxy.stallOn(`a4-load-${n}`); await client.query(`SELECT 'a4-load-${n}'`); }
          if (mode === 3 && n % 15 === 3) { proxy.severOn(`a4-load-${n}`); await client.query(`SELECT 'a4-load-${n}'`); }
          return n;
        }).then(value => ({ n, ok: true, value }), () => ({ n, ok: false })));
        if (n % 10 === 9) proxy.heal();
      }
      const outcomes = await Promise.all(runs);
      proxy.heal();
      assert.deepEqual(mismatches, [], 'no transaction saw another tenant\'s principal');
      const committed = new Set(outcomes.filter(outcome => outcome.ok).map(outcome => `load-${outcome.n}`));
      await eventually(async () => (await rows()).filter(name => name.startsWith('load-')).length === committed.size, 'the failed transactions\' rows to be gone');
      assert.deepEqual(new Set((await rows()).filter(name => name.startsWith('load-'))), committed, 'exactly the transactions reported committed are committed');
      const held = await Promise.all([0, 1, 2].map(() => pool.connect()));
      try {
        for (const client of held) {
          assert.equal(client.getTransactionStatus(), 'I', 'every pooled session is idle');
          assert.equal(await principal(client), null, 'no pooled session holds a principal');
        }
      } finally {
        for (const client of held) client.release();
      }
      assert.ok(outcomes.some(outcome => !outcome.ok) && outcomes.some(outcome => outcome.ok), 'the load mixed failures with successes');
    }
  } finally {
    for (const pool of pools) await pool.end().catch(() => {});
    await proxy.close();
    await admin.end().catch(() => {});
    await database.drop();
    console.log = log;
  }
}

main().then(() => {
  process.exitCode = 0;
  console.log(`transaction safety (postgres): every ending of a transaction leaves the pool clean (${discards.length} connections closed, none reused)`);
}, error => {
  console.error(error);
  process.exitCode = 1;
});
