'use strict';

/*
 * The transaction-safety contract (transactions.ts, ADR-104), against a
 * client that answers as pg 8.22 does: each statement, and the session's
 * transaction status the server last reported ('I', 'T' or 'E').
 *
 * What is held, path by path:
 *   - the connection is given back or closed exactly once, and given back
 *     only when its transaction's end was answered and the session is idle;
 *   - the primary failure is thrown as it was, never a cleanup's;
 *   - a COMMIT the server refused is a failure that rolled back; one it never
 *     answered is marked as of unknown outcome, and nothing is retried;
 *   - what is reported about a closed connection names a kind and a code,
 *     never a message, a value or a statement.
 */

const assert = require('node:assert/strict');
const { serverModule } = require('./helpers/server-module');
const {
  withTransaction, withConnection, commitOutcomeUnknown, refusedByServer, failureCode
} = serverModule('apps/api/src/platform/persistence/transactions.ts');

/* An answer the server gave: a SQLSTATE at a severity. */
const serverError = (code, severity = 'ERROR', message = 'refused') => Object.assign(new Error(message), { code, severity });

/*
 * A pool of one connection that answers as the script says. Each statement
 * the script names is answered by its function: resolve, or throw. The
 * session's status follows what was answered, as the driver's does.
 */
function scriptedPool(script = {}) {
  const sent = [];
  const releases = [];
  let status = 'I';
  const client = {
    async query(text) {
      sent.push(text);
      const key = /^BEGIN/.test(text) ? 'BEGIN' : text;
      const answer = script[key];
      if (answer) {
        const outcome = await answer({ status: () => status, set: next => { status = next; } });
        return outcome || { rows: [] };
      }
      if (key === 'BEGIN') status = 'T';
      else if (key === 'COMMIT' || key === 'ROLLBACK') status = 'I';
      else if (status === 'T' && script.failInside) { status = 'E'; throw serverError('42P01'); }
      return { rows: [] };
    },
    release(destroy) { releases.push(destroy === true ? 'closed' : 'kept'); },
    getTransactionStatus() { return status; }
  };
  return {
    sent, releases,
    get status() { return status; },
    set status(next) { status = next; },
    pool: { connect: async () => { if (script.connect) await script.connect(); return client; } }
  };
}

/* What the module reports, captured from its log line. */
function captureReports() {
  const records = [];
  const original = console.log;
  console.log = (...args) => {
    try {
      const record = JSON.parse(String(args[0]));
      if (record && record.event === 'database-connection-discarded') { records.push(record); return; }
    } catch { /* not a record */ }
    original(...args);
  };
  return { records, stop: () => { console.log = original; } };
}

process.exitCode = 1;
(async () => {
  const reports = captureReports();
  try {
    /* 1. Success: BEGIN, the work, COMMIT; the connection kept once; the value returned. */
    {
      const db = scriptedPool();
      const value = await withTransaction(db.pool, async client => { await client.query('SELECT 1'); return 42; });
      assert.equal(value, 42);
      assert.deepEqual(db.sent, ['BEGIN', 'SELECT 1', 'COMMIT']);
      assert.deepEqual(db.releases, ['kept']);
    }

    /* 2. The work fails, ROLLBACK is answered, the session is idle: kept; the work's own failure thrown. */
    {
      const db = scriptedPool();
      const failure = new Error('the work failed');
      await assert.rejects(withTransaction(db.pool, async () => { throw failure; }), error => error === failure);
      assert.deepEqual(db.sent, ['BEGIN', 'ROLLBACK']);
      assert.deepEqual(db.releases, ['kept']);
    }

    /* 3. ROLLBACK goes unanswered: closed, reported by kind and code; the work's failure, not the ROLLBACK's, is thrown. */
    {
      const before = reports.records.length;
      const db = scriptedPool({ ROLLBACK: async () => { throw new Error('Query read timeout'); } });
      const failure = new Error('Query read timeout');
      await assert.rejects(withTransaction(db.pool, async () => { throw failure; }, { operation: 'fixture' }), error => error === failure);
      assert.deepEqual(db.releases, ['closed'], 'a session whose ROLLBACK was not answered may still be in its transaction');
      assert.deepEqual(reports.records.slice(before).map(({ reason, operation, code }) => ({ reason, operation, code })),
        [{ reason: 'rollback-failed', operation: 'fixture', code: 'query-timeout' }]);
    }

    /* 4. BEGIN fails: the work never runs; the session is settled the same way. */
    {
      const db = scriptedPool({ BEGIN: async () => { throw new Error('Connection terminated unexpectedly'); }, ROLLBACK: async () => { throw new Error('Client has encountered a connection error and is not queryable'); } });
      let ran = false;
      await assert.rejects(withTransaction(db.pool, async () => { ran = true; }), /Connection terminated/);
      assert.equal(ran, false);
      assert.deepEqual(db.releases, ['closed']);
    }

    /* 5. ROLLBACK answered, yet the driver says the session is still in a transaction: closed. */
    {
      const before = reports.records.length;
      const db = scriptedPool({ ROLLBACK: async ({ set }) => { set('T'); } });
      await assert.rejects(withTransaction(db.pool, async () => { throw new Error('x'); }));
      assert.deepEqual(db.releases, ['closed']);
      assert.equal(reports.records.slice(before)[0].reason, 'transaction-open');
    }

    /*
     * 6. COMMIT refused by the server (a serialization failure): it rolled
     * back, the failure is thrown as it was, nothing unknown. The driver
     * delivers the failure before the server's next status, so the session
     * is shown idle by an answered ROLLBACK before it is kept.
     */
    {
      const refused = serverError('40001');
      const db = scriptedPool({ COMMIT: async () => { throw refused; } });
      await assert.rejects(withTransaction(db.pool, async () => 'ok'), error => error === refused);
      assert.equal(commitOutcomeUnknown(refused), false);
      assert.deepEqual(db.sent, ['BEGIN', 'COMMIT', 'ROLLBACK']);
      assert.deepEqual(db.releases, ['kept']);
    }

    /* 7. COMMIT unanswered: the outcome is unknown and said so; closed; no ROLLBACK, no retry. */
    {
      const before = reports.records.length;
      const lost = new Error('Query read timeout');
      const db = scriptedPool({ COMMIT: async () => { throw lost; } });
      await assert.rejects(withTransaction(db.pool, async () => 'ok', { operation: 'fixture' }), error => error === lost);
      assert.equal(commitOutcomeUnknown(lost), true, 'an unanswered COMMIT may have committed');
      assert.deepEqual(db.sent, ['BEGIN', 'COMMIT']);
      assert.deepEqual(db.releases, ['closed']);
      assert.equal(reports.records.slice(before)[0].reason, 'commit-outcome-unknown');
    }

    /* 8. COMMIT answered FATAL (the session was terminated): the commit record may be written; unknown. */
    {
      const fatal = serverError('57P01', 'FATAL', 'terminating connection due to administrator command');
      const db = scriptedPool({ COMMIT: async () => { throw fatal; } });
      await assert.rejects(withTransaction(db.pool, async () => 'ok'), error => error === fatal);
      assert.equal(commitOutcomeUnknown(fatal), true);
      assert.deepEqual(db.releases, ['closed']);
    }

    /* 9. The work swallowed a statement's error and returned: the transaction had failed; never reported committed. */
    {
      const db = scriptedPool({ failInside: true });
      await assert.rejects(withTransaction(db.pool, async client => {
        await client.query('INSERT INTO nowhere VALUES (1)').catch(() => {});
        return 'looks fine';
      }), error => error.code === '25P02');
      assert.deepEqual(db.sent, ['BEGIN', 'INSERT INTO nowhere VALUES (1)', 'ROLLBACK'], 'COMMIT would have answered ROLLBACK, not an error');
      assert.deepEqual(db.releases, ['kept']);
    }

    /* 9b. The same, where the failure reached the work before the server's status did: COMMIT answers ROLLBACK. */
    {
      const db = scriptedPool({ COMMIT: async ({ set }) => { set('I'); return { rows: [], command: 'ROLLBACK' }; } });
      await assert.rejects(withTransaction(db.pool, async () => 'looks fine'), error => error.code === '25P02');
      assert.deepEqual(db.sent, ['BEGIN', 'COMMIT']);
      assert.deepEqual(db.releases, ['kept']);
    }

    /* 10. A read-only transaction closes with ROLLBACK; what it read stands even when that ROLLBACK fails. */
    {
      const db = scriptedPool();
      const read = await withTransaction(db.pool, async () => ['row'], { begin: 'BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY', finish: 'rollback' });
      assert.deepEqual(read, ['row']);
      assert.deepEqual(db.sent, ['BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY', 'ROLLBACK']);
      assert.deepEqual(db.releases, ['kept']);
      const failing = scriptedPool({ ROLLBACK: async () => { throw new Error('Connection terminated unexpectedly'); } });
      assert.deepEqual(await withTransaction(failing.pool, async () => ['row'], { finish: 'rollback' }), ['row']);
      assert.deepEqual(failing.releases, ['closed']);
    }

    /* 11. Connecting fails: thrown as it was; nothing to give back. */
    {
      const refusedConnection = Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' });
      const db = scriptedPool({ connect: async () => { throw refusedConnection; } });
      await assert.rejects(withTransaction(db.pool, async () => 'never'), error => error === refusedConnection);
      assert.deepEqual(db.releases, []);
      assert.deepEqual(db.sent, []);
    }

    /* 12. A client that cannot report its status (a fake): an answered ROLLBACK or COMMIT is enough. */
    {
      const releases = [];
      const blind = { connect: async () => ({ query: async () => ({ rows: [] }), release: destroy => releases.push(destroy === true) }) };
      assert.equal(await withTransaction(blind, async () => 'ok'), 'ok');
      await assert.rejects(withTransaction(blind, async () => { throw new Error('x'); }));
      assert.deepEqual(releases, [false, false]);
    }

    /* 13. A plain checkout: kept on success when idle; closed on failure; closed on purpose without a report. */
    {
      const db = scriptedPool();
      assert.equal(await withConnection(db.pool, async client => { await client.query('SELECT 1'); return 'read'; }), 'read');
      await assert.rejects(withConnection(db.pool, async () => { throw new Error('Query read timeout'); }), /Query read timeout/);
      const before = reports.records.length;
      assert.equal(await withConnection(db.pool, async () => 'migrated', { afterwards: 'close' }), 'migrated');
      assert.equal(reports.records.length, before, 'closing on purpose is not a failure to report');
      db.status = 'T';
      await withConnection(db.pool, async () => 'left open');
      assert.deepEqual(db.releases, ['kept', 'closed', 'closed', 'closed']);
      assert.equal(reports.records.slice(before)[0].reason, 'transaction-open');
    }

    /* 14. Exactly once, on every path, however the work behaves. */
    {
      for (const script of [{}, { ROLLBACK: async () => { throw new Error('x'); } }, { COMMIT: async () => { throw new Error('x'); } }, { COMMIT: async ({ set }) => { set('I'); throw serverError('23505'); } }]) {
        for (const work of [async () => 1, async () => { throw new Error('w'); }]) {
          const db = scriptedPool(script);
          await withTransaction(db.pool, work).catch(() => {});
          assert.equal(db.releases.length, 1, `released once: ${JSON.stringify(Object.keys(script))}`);
        }
      }
    }

    /* 15. Classification: the server's refusal only at severity ERROR; codes, never messages. */
    {
      assert.equal(refusedByServer(serverError('40001')), true);
      assert.equal(refusedByServer(serverError('23505')), true);
      assert.equal(refusedByServer(serverError('57P01', 'FATAL')), false);
      assert.equal(refusedByServer(serverError('XX000', 'PANIC')), false);
      assert.equal(refusedByServer(new Error('Query read timeout')), false);
      assert.equal(refusedByServer(Object.assign(new Error('x'), { code: 'GOVERNANCE_DENIED', severity: 'ERROR' })), false);
      assert.equal(refusedByServer(null), false);
      assert.equal(failureCode(serverError('40001')), '40001');
      assert.equal(failureCode(Object.assign(new Error('read ECONNRESET'), { code: 'ECONNRESET' })), 'ECONNRESET');
      assert.equal(failureCode(new Error('Query read timeout')), 'query-timeout');
      assert.equal(failureCode(new Error('Connection terminated due to connection timeout')), 'connection-terminated');
      const secret = 'duplicate key value violates unique constraint (email)=(someone@example.test)';
      assert.equal(failureCode(new Error(secret)), 'unclassified');
      assert.equal(failureCode(Object.assign(new Error(secret), { code: 'not a code; DROP TABLE x' })), 'unclassified');
      assert.equal(failureCode('a string'), 'unclassified');
    }

    /* 16. Nothing a report carries is a message, a parameter or a statement. */
    {
      const before = reports.records.length;
      const db = scriptedPool({ ROLLBACK: async () => { throw serverError('08006', 'FATAL', 'password=hunter2 for tenant 00000000-0000-4000-8000-000000000001'); } });
      await withTransaction(db.pool, async client => { await client.query('SELECT secret FROM t WHERE token=$1'); throw new Error('token=abc'); }, { operation: 'fixture' }).catch(() => {});
      const written = JSON.stringify(reports.records.slice(before));
      for (const leak of ['hunter2', 'password', 'token', 'SELECT', '00000000-0000-4000-8000-000000000001']) assert.equal(written.includes(leak), false, `the report carries no ${leak}`);
      assert.deepEqual(Object.keys(reports.records.slice(before)[0]).sort(), ['code', 'event', 'operation', 'reason', 't']);
    }
  } finally {
    reports.stop();
  }
  process.exitCode = 0;
  console.log('transaction-safety contract tests passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
