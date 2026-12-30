'use strict';
/*
 * The durable stores a request's admission and its single-use grants are kept
 * in (the platform's durable stores).
 */
const assert = require('assert');
const { createDurableStores } = require('../apps/api/src/platform/rate-limit/durable-stores.ts');
const { RateLimitStore } = require('../apps/api/src/platform/rate-limit/rate-limit-store.ts');
const { SingleUseStore } = require('../apps/api/src/platform/rate-limit/single-use-store.ts');

function pools() {
  const opened = [];
  return { opened, pool: () => { const pool = { id: opened.length + 1, query: async () => ({ rows: [] }) }; opened.push(pool); return pool; } };
}

{
  const { opened, pool } = pools();
  const stores = createDurableStores({ pool });
  assert.strictEqual(opened.length, 0, 'nothing is built until it is used');
  const rate = stores.apiRateLimitStore();
  assert(rate instanceof RateLimitStore, 'the rate limit is counted in the database');
  assert.strictEqual(stores.apiRateLimitStore(), rate, 'by one store');
  const single = stores.durableSingleUseStore();
  assert(single instanceof SingleUseStore);
  assert.strictEqual(stores.durableSingleUseStore(), single, 'and single-use grants by one store');
  assert.deepStrictEqual([rate.pool.id, single.pool.id, opened.length], [1, 2, 2], 'each over the pool as it was when first used');
}
{
  const failing = createDurableStores({ pool: () => { throw new Error('the pool could not be opened'); } });
  assert.throws(() => failing.apiRateLimitStore(), /could not be opened/, 'no store counts in memory instead of the database');
  assert.throws(() => failing.durableSingleUseStore(), /could not be opened/);
}

console.log('Durable stores tests passed');
