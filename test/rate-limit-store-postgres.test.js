'use strict';

/*
 * The admission statement against real PostgreSQL (ADR-105): a limit is
 * exact however many connections race at its boundary; a caller and its
 * network are counted in one statement whose two row locks are always taken
 * in the same order, so cross traffic never deadlocks; the network counts
 * only what its callers' own limits admitted; a window reopens on the
 * database's clock; and a counter that overflows or cannot get its row in
 * time refuses rather than admits.
 */
const assert = require('node:assert/strict');
const path = require('node:path');
const { Client, Pool } = require('pg');
const { disposableDatabase } = require('./helpers/disposable-database');
const { runMigrations } = require('../apps/api/src/platform/persistence/migrations.ts');
const { RateLimitStore, RateLimitStoreError, bucketKeyFor } = require('../apps/api/src/platform/rate-limit/rate-limit-store.ts');

const root = path.join(__dirname, '..');
const API = { namespace: 'api', windowMs: 60_000, inclusiveReset: false };

async function main() {
  const database = await disposableDatabase('rate_store');
  const pools = [];
  try {
    const migrator = await database.client();
    await runMigrations(migrator, { directory: path.join(root, 'db/migrations'), logger: null });
    await migrator.end();
    const poolOf = () => { const pool = new Pool({ connectionString: database.url, max: 4 }); pool.on('error', () => {}); pools.push(pool); return pool; };
    const a = new RateLimitStore({ pool: poolOf() });
    const b = new RateLimitStore({ pool: poolOf() });
    const count = async key => (await database.client().then(async reader => {
      try { return (await reader.query('SELECT request_count FROM nv_rate_limit_buckets WHERE bucket_namespace = $1 AND bucket_key = $2', ['api', bucketKeyFor('api', key)])).rows[0]?.request_count ?? 0; }
      finally { await reader.end(); }
    }));

    /* Exact at the boundary: six hundred at once from two instances' pools, one caller, three hundred admitted. */
    {
      const verdicts = await Promise.all(Array.from({ length: 600 }, (_, i) => (i % 2 ? a : b).countAdmission({ ...API, key: 'racing', aggregateKey: 'racing-net', limit: 300, aggregateLimit: 3000 })));
      assert.equal(verdicts.filter(verdict => verdict.allowed).length, 300);
      assert.equal(verdicts.filter(verdict => verdict.refusedBy === 'identity').length, 300);
      assert.equal(await count('racing'), 600, 'every request is counted as its caller');
      assert.equal(await count('racing-net'), 300, 'only the admitted ones are counted in the network');
    }

    /* The network's own limit, exact too: fifty callers of one network, twenty requests each, six hundred admitted. */
    {
      const verdicts = await Promise.all(Array.from({ length: 1000 }, (_, i) => (i % 2 ? a : b).countAdmission({ ...API, key: `member-${i % 50}`, aggregateKey: 'shared-net', limit: 300, aggregateLimit: 600 })));
      assert.equal(verdicts.filter(verdict => verdict.allowed).length, 600);
      assert(verdicts.every(verdict => verdict.allowed || verdict.refusedBy === 'aggregate'), 'no caller was over its own limit');
      assert(verdicts.filter(verdict => !verdict.allowed).every(verdict => verdict.retryAfterMs > 0 && verdict.retryAfterMs <= 60_000));
    }

    /* Cross traffic: callers spread across networks, every pairing at once, never a deadlock and never a lost count. */
    {
      const verdicts = await Promise.all(Array.from({ length: 2000 }, (_, i) => (i % 2 ? a : b).countAdmission({
        ...API, key: `cross-${i % 7}`, aggregateKey: `cross-net-${i % 5}`, limit: 250, aggregateLimit: 350
      })));
      const admittedBy = (pick, value) => verdicts.filter((verdict, i) => verdict.allowed && pick(i) === value).length;
      for (let n = 0; n < 5; n += 1) assert(admittedBy(i => i % 5, n) <= 350, `network ${n}`);
      for (let c = 0; c < 7; c += 1) assert(admittedBy(i => i % 7, c) <= 250, `caller ${c}`);
      let callers = 0;
      for (let c = 0; c < 7; c += 1) callers += await count(`cross-${c}`);
      assert.equal(callers, 2000, 'every request was counted once as its caller');
    }

    /* A window reopens on the database's clock, the API's once MORE than its length has passed. */
    {
      const short = { ...API, windowMs: 400, limit: 2, aggregateLimit: 100 };
      const first = [];
      for (let i = 0; i < 3; i += 1) first.push(await a.countAdmission({ ...short, key: 'window', aggregateKey: 'window-net' }));
      assert.deepEqual(first.map(verdict => verdict.allowed), [true, true, false]);
      assert(first[2].retryAfterMs > 0 && first[2].retryAfterMs <= 400, String(first[2].retryAfterMs));
      await new Promise(resolve => setTimeout(resolve, 450));
      assert.equal((await a.countAdmission({ ...short, key: 'window', aggregateKey: 'window-net' })).allowed, true);
    }

    /* A count at the column's ceiling cannot be incremented: the database refuses, and so does the store. */
    {
      await a.countAdmission({ ...API, key: 'overflowing', aggregateKey: 'overflow-net', limit: 300, aggregateLimit: 3000 });
      const writer = await database.client();
      try {
        await writer.query('UPDATE nv_rate_limit_buckets SET request_count = 2147483647 WHERE bucket_namespace = $1 AND bucket_key = $2', ['api', bucketKeyFor('api', 'overflowing')]);
      } finally { await writer.end(); }
      await assert.rejects(a.countAdmission({ ...API, key: 'overflowing', aggregateKey: 'overflow-net', limit: 300, aggregateLimit: 3000 }),
        error => error instanceof RateLimitStoreError && /22003/.test(error.message), 'an overflowing count refuses');
    }

    /* A row held past the lock timeout: the store cannot answer in time, and refuses. */
    {
      await a.countAdmission({ ...API, key: 'held', aggregateKey: 'held-net', limit: 300, aggregateLimit: 3000 });
      const holder = await database.client();
      const impatient = new Client({ connectionString: database.url });
      await impatient.connect();
      try {
        await holder.query('BEGIN');
        await holder.query('SELECT 1 FROM nv_rate_limit_buckets WHERE bucket_key = $1 FOR UPDATE', [bucketKeyFor('api', 'held-net')]);
        await impatient.query(`SET lock_timeout = '200ms'`);
        const store = new RateLimitStore({ pool: impatient });
        await assert.rejects(store.countAdmission({ ...API, key: 'held-caller', aggregateKey: 'held-net', limit: 300, aggregateLimit: 3000 }),
          error => error instanceof RateLimitStoreError && /55P03/.test(error.message), 'a counter that cannot get its row in time refuses');
        await holder.query('ROLLBACK');
        assert.equal((await store.countAdmission({ ...API, key: 'held-caller', aggregateKey: 'held-net', limit: 300, aggregateLimit: 3000 })).allowed, true, 'and answers once it can');
      } finally { await holder.end(); await impatient.end(); }
    }

    /* The counters hold digests only. */
    {
      const reader = await database.client();
      try {
        const keys = (await reader.query('SELECT bucket_key FROM nv_rate_limit_buckets')).rows.map(row => row.bucket_key);
        assert(keys.length > 0 && keys.every(key => /^[0-9a-f]{64}$/.test(key)));
      } finally { await reader.end(); }
    }
  } finally {
    for (const pool of pools) await pool.end().catch(() => {});
    await database.drop();
  }
  console.log('rate limit store on PostgreSQL: ok');
}

main().catch(error => { console.error(error); process.exitCode = 1; });
