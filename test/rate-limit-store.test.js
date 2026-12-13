'use strict';

/*
 * A limit of N must mean N across every process serving the application, not
 * N per process. The counters this replaces were module-scope Maps, so adding
 * an instance loosened the ceiling -- the opposite of what a limit is for.
 *
 * The fake database implements the statement's real semantics rather than
 * recording that it was sent, because a counter asserted against a recording
 * mock is a counter asserted against itself.
 */

const assert = require('assert');
const { RateLimitStore, RateLimitStoreError, bucketKeyFor, MAX_SWEEP_BATCH } = require('../apps/api/src/platform/rate-limit/rate-limit-store.ts');

class FakeDatabase {
  constructor() {
    this.rows = new Map();
    this.clock = 1_800_000_000_000;
    this.failure = null;
    this.statements = [];
  }
  async query(text, params) {
    this.statements.push({ text: String(text).replace(/\s+/g, ' ').trim(), params });
    if (this.failure) throw this.failure;

    if (/^INSERT INTO nv_rate_limit_buckets/.test(text)) {
      const [namespace, key, windowMs] = params;
      const next = this.bump(namespace, key, windowMs, />= \(\$3/.test(String(text)));
      return { rows: [{ request_count: next.count }], rowCount: 1 };
    }
    /* The admission statement: the identity's row, then -- only when it is within its limit -- the aggregate's. */
    if (/^WITH counted_identity AS/.test(text)) {
      const [namespace, identityKey, windowMs, networkKey, limit] = params;
      const inclusive = />= \(\$3/.test(String(text));
      const identity = this.bump(namespace, identityKey, windowMs, inclusive);
      const network = identity.count <= Number(limit) ? this.bump(namespace, networkKey, windowMs, inclusive) : null;
      const remaining = row => Math.max(0, row.startedAt + Number(windowMs) - this.clock);
      return {
        rows: [{
          identity_count: identity.count, identity_remaining_ms: remaining(identity),
          network_count: network ? network.count : null, network_remaining_ms: network ? remaining(network) : null
        }],
        rowCount: 1
      };
    }
    if (/^DELETE FROM nv_rate_limit_buckets/.test(text)) {
      const [windowMs, batch] = params;
      const closed = [...this.rows.entries()]
        .filter(([, row]) => this.clock - row.startedAt > Number(windowMs))
        .sort((a, b) => a[1].startedAt - b[1].startedAt)
        .slice(0, Number(batch));
      for (const [id] of closed) this.rows.delete(id);
      return { rows: [], rowCount: closed.length };
    }
    throw new Error(`unexpected statement: ${text}`);
  }

  bump(namespace, key, windowMs, inclusive) {
    const id = `${namespace}\u0000${key}`;
    const row = this.rows.get(id);
    const elapsed = row ? this.clock - row.startedAt : null;
    const reopen = !row || (inclusive ? elapsed >= Number(windowMs) : elapsed > Number(windowMs));
    const next = reopen ? { startedAt: this.clock, count: 1 } : { startedAt: row.startedAt, count: row.count + 1 };
    this.rows.set(id, next);
    return next;
  }
}

const API = { namespace: 'api', windowMs: 60_000, limit: 300, inclusiveReset: false };
const WEBHOOK = { namespace: 'webhook', windowMs: 60_000, limit: 120, inclusiveReset: true };

(async () => {
  /* N is N across two stores sharing a database, not N each. */
  {
    const db = new FakeDatabase();
    const a = new RateLimitStore({ pool: db });
    const b = new RateLimitStore({ pool: db });
    let allowed = 0;
    for (let i = 0; i < 400; i += 1) {
      const store = i % 2 === 0 ? a : b;
      const verdict = await store.count({ ...API, key: 'shared-caller' });
      if (verdict.allowed) allowed += 1;
    }
    assert.strictEqual(allowed, 300, 'two instances share one ceiling rather than getting one each');
  }

  /* One statement per request: a read and a write could be interleaved. */
  {
    const db = new FakeDatabase();
    const store = new RateLimitStore({ pool: db });
    await store.count({ ...API, key: 'counted' });
    assert.strictEqual(db.statements.length, 1, 'counting must be one statement');
    assert.match(db.statements[0].text, /^INSERT INTO nv_rate_limit_buckets .* ON CONFLICT .* DO UPDATE/);
  }

  /*
   * The two limiters disagree about the boundary by one millisecond, and each
   * keeps its own. The API window reopens once MORE than sixty seconds have
   * passed; the webhook window once sixty seconds have.
   */
  {
    const db = new FakeDatabase();
    const store = new RateLimitStore({ pool: db });
    await store.count({ ...API, key: 'boundary' });
    db.clock += 60_000;
    assert.strictEqual(
      (await store.count({ ...API, key: 'boundary' })).count, 2,
      'the API window has not reopened at exactly sixty seconds'
    );
    db.clock += 1;
    assert.strictEqual(
      (await store.count({ ...API, key: 'boundary' })).count, 1,
      'and reopens one millisecond later'
    );

    await store.count({ ...WEBHOOK, key: 'boundary' });
    db.clock += 60_000;
    assert.strictEqual(
      (await store.count({ ...WEBHOOK, key: 'boundary' })).count, 1,
      'the webhook window reopens at exactly sixty seconds, which the API window does not'
    );
  }

  /* Namespaces never share a row, so one budget cannot spend another's. */
  {
    const db = new FakeDatabase();
    const store = new RateLimitStore({ pool: db });
    await store.count({ ...API, key: 'same-value' });
    const webhook = await store.count({ ...WEBHOOK, key: 'same-value' });
    assert.strictEqual(webhook.count, 1, 'one value under two namespaces is two counters');
    assert.notStrictEqual(bucketKeyFor('api', 'x'), bucketKeyFor('webhook', 'x'));
  }

  /* The identity never reaches the table; only a digest of it does. */
  {
    const db = new FakeDatabase();
    const store = new RateLimitStore({ pool: db });
    await store.count({ ...API, key: 'session-identifier-worth-hiding' });
    assert.strictEqual(
      JSON.stringify(db.statements).includes('session-identifier-worth-hiding'), false,
      'a caller identity must not be written to the counter table'
    );
    assert.match(db.statements[0].params[1], /^[0-9a-f]{64}$/);
  }

  /* A counter that cannot answer refuses rather than permitting. */
  {
    const db = new FakeDatabase();
    const store = new RateLimitStore({ pool: db });
    db.failure = Object.assign(new Error('terminating connection'), { code: '57P01' });
    await assert.rejects(
      store.count({ ...API, key: 'unreachable' }),
      error => error instanceof RateLimitStoreError
        && error.status === 503
        && !String(error.message).includes('unreachable'),
      'an unavailable counter refuses with a typed error that does not leak the caller'
    );
  }

  /* A live window is never discarded to make room; the sweep takes closed ones. */
  {
    const db = new FakeDatabase();
    const store = new RateLimitStore({ pool: db });
    for (let i = 0; i < 40; i += 1) await store.count({ ...API, key: `old-${i}` });
    db.clock += 61_000;
    await store.count({ ...API, key: 'live' });

    assert.strictEqual(await store.sweepClosed({ windowMs: 60_000, limit: 25 }), 25, 'the sweep is bounded');
    assert.strictEqual(await store.sweepClosed({ windowMs: 60_000, limit: 25 }), 15);
    assert.strictEqual(await store.sweepClosed({ windowMs: 60_000, limit: 25 }), 0);
    assert.strictEqual(db.rows.size, 1, 'the open window survives every pass');
  }

  /* No capacity ceiling: a caller near their limit is never forgotten. */
  {
    const db = new FakeDatabase();
    const store = new RateLimitStore({ pool: db });
    for (let i = 0; i < 20_000; i += 1) await store.count({ ...API, key: `caller-${i}` });
    assert.strictEqual(db.rows.size, 20_000, 'no counter may be evicted to make room for another');
    assert.strictEqual(
      (await store.count({ ...API, key: 'caller-0' })).count, 2,
      'the first caller still has their count after four times the Map ceiling'
    );
  }

  /* Misuse is refused rather than counted. */
  {
    const db = new FakeDatabase();
    const store = new RateLimitStore({ pool: db });
    await assert.rejects(store.count({ ...API, namespace: 'other', key: 'x' }), TypeError);
    for (const bad of [0, -1, 1.5, NaN, 'soon', undefined]) {
      await assert.rejects(store.count({ ...API, key: 'x', windowMs: bad }), TypeError);
      await assert.rejects(store.count({ ...API, key: 'x', limit: bad }), TypeError);
    }
    assert.strictEqual(db.rows.size, 0, 'a refused call counts nothing');
    assert.throws(() => new RateLimitStore({}), TypeError);
  }

  /*
   * Admission (ADR-105): the caller and its network in one statement. The network counts only what the caller's own limit
   * admitted, so a caller over its limit cannot spend the allowance it shares; the network refuses once its own is spent.
   */
  {
    const db = new FakeDatabase();
    const store = new RateLimitStore({ pool: db });
    const ADMIT = { namespace: 'api', windowMs: 60_000, limit: 2, aggregateLimit: 3, inclusiveReset: false };
    const verdicts = [];
    for (const key of ['a', 'a', 'a', 'a', 'b', 'c', 'd']) verdicts.push(await store.countAdmission({ ...ADMIT, key, aggregateKey: 'network' }));
    assert.deepStrictEqual(verdicts.map(v => [v.allowed, v.refusedBy, v.count, v.aggregateCount]), [
      [true, null, 1, 1], [true, null, 2, 2], [false, 'identity', 3, null], [false, 'identity', 4, null],
      [true, null, 1, 3], [false, 'aggregate', 1, 4], [false, 'aggregate', 1, 5]
    ]);
    assert.strictEqual(db.statements.length, 7, 'one statement a request');
    assert.deepStrictEqual(verdicts.map(v => v.retryAfterMs), [0, 0, 60_000, 60_000, 0, 60_000, 60_000], 'a refusal says how long its window has left');
    db.clock += 45_000;
    const later = await store.countAdmission({ ...ADMIT, key: 'a', aggregateKey: 'network' });
    assert.deepStrictEqual([later.refusedBy, later.retryAfterMs], ['identity', 15_000], 'by the database\'s clock');
    db.clock += 15_001;
    assert.strictEqual((await store.countAdmission({ ...ADMIT, key: 'a', aggregateKey: 'network' })).allowed, true, 'and both windows reopen');
    assert(!JSON.stringify(db.statements).includes('"network"'), 'the aggregate is a digest too');
    await assert.rejects(store.countAdmission({ ...ADMIT, key: 'same', aggregateKey: 'same' }), TypeError, 'a request is not its own aggregate');
    for (const bad of [0, -1, 1.5, NaN, undefined]) await assert.rejects(store.countAdmission({ ...ADMIT, key: 'x', aggregateKey: 'n', aggregateLimit: bad }), TypeError);
  }

  /*
   * An answer is read, never assumed: whatever a counting statement cannot have returned -- through a misbehaving driver,
   * pooler or proxy -- is the store being unavailable, never a count of zero.
   */
  {
    const ADMIT = { namespace: 'api', key: 'k', aggregateKey: 'n', windowMs: 60_000, limit: 300, aggregateLimit: 3000 };
    const row = { identity_count: 1, identity_remaining_ms: 60_000, network_count: 1, network_remaining_ms: 60_000 };
    const refusedRow = { identity_count: 301, identity_remaining_ms: 1000, network_count: null, network_remaining_ms: null };
    const answers = {
      'no rows': { rows: [] }, 'two rows': { rows: [row, row] }, 'no rows field': {}, nothing: undefined, 'a row that is not one': { rows: [7] },
      'a null count': { rows: [{ ...row, identity_count: null }] }, 'a text count': { rows: [{ ...row, identity_count: '1' }] },
      'a zero count': { rows: [{ ...row, identity_count: 0 }] }, 'a fractional count': { rows: [{ ...row, identity_count: 1.5 }] },
      'an unsafe count': { rows: [{ ...row, identity_count: 2 ** 60 }] },
      'an admitted request with no aggregate': { rows: [{ ...row, network_count: null, network_remaining_ms: null }] },
      'an aggregate that is not a count': { rows: [{ ...row, network_count: 'many' }] },
      'a refused request counted in the aggregate': { rows: [{ ...refusedRow, network_count: 5, network_remaining_ms: 10 }] },
      'a window that is not a duration': { rows: [{ ...row, identity_remaining_ms: 'soon' }] },
      'a negative window': { rows: [{ ...row, identity_remaining_ms: -1 }] },
      'a window longer than the window': { rows: [{ ...row, network_remaining_ms: 10 ** 9 }] },
      'an unbounded window': { rows: [{ ...refusedRow, identity_remaining_ms: Infinity }] }
    };
    for (const [label, answer] of Object.entries(answers)) {
      const store = new RateLimitStore({ pool: { query: async () => answer } });
      await assert.rejects(store.countAdmission(ADMIT), error => error instanceof RateLimitStoreError && error.code === 'RATE_LIMIT_STORE_UNAVAILABLE', `${label} is no answer`);
    }
    const store = new RateLimitStore({ pool: { query: async () => ({ rows: [refusedRow] }) } });
    assert.deepStrictEqual((await store.countAdmission(ADMIT)).refusedBy, 'identity', 'the one refused shape is read');
    for (const [label, answer] of Object.entries({ 'no rows': { rows: [] }, 'a null count': { rows: [{ request_count: null }] }, 'a text count': { rows: [{ request_count: '3' }] } })) {
      await assert.rejects(new RateLimitStore({ pool: { query: async () => answer } }).count({ ...API, key: 'k' }), RateLimitStoreError, `count: ${label}`);
    }
  }

  /* The sweep batch cannot be talked into an unbounded delete. */
  {
    const db = new FakeDatabase();
    const store = new RateLimitStore({ pool: db });
    await store.sweepClosed({ windowMs: 60_000, limit: 10 ** 9 });
    assert.strictEqual(db.statements.at(-1).params[1], MAX_SWEEP_BATCH);
  }

  console.log('rate limit store tests passed');
})().catch(error => {
  console.error(error && error.stack || error);
  process.exitCode = 1;
});
