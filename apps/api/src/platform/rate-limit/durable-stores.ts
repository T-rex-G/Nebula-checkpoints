/*
 * The durable stores a request's admission and an account's sign-in are kept
 * in, built on first use over the one pool: the shared counter the API's rate
 * limit and the webhook limiter count in, and the single-use guard a sign-in
 * token is spent against.
 */
import type { Queryable } from '../persistence/queryable.ts';
import { RateLimitStore } from './rate-limit-store.ts';
import { SingleUseStore } from './single-use-store.ts';

export interface DurableStoresDeps {
  readonly pool: () => Queryable;
}

export function createDurableStores(deps: DurableStoresDeps) {
  let rateLimitStore: RateLimitStore | null = null;
  let singleUseStore: SingleUseStore | null = null;

  function apiRateLimitStore(): RateLimitStore {
    if (!rateLimitStore) rateLimitStore = new RateLimitStore({ pool: deps.pool() });
    return rateLimitStore;
  }

  function durableSingleUseStore(): SingleUseStore {
    if (!singleUseStore) singleUseStore = new SingleUseStore({ pool: deps.pool() });
    return singleUseStore;
  }

  return { apiRateLimitStore, durableSingleUseStore };
}

export type DurableStores = ReturnType<typeof createDurableStores>;
