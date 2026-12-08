import pg from 'pg';

// Server-side deadlines cancel work on PostgreSQL; the slightly longer client
// deadline also bounds a lost response. Acquisition and idle transaction limits
// prevent an unavailable connection or abandoned lock from consuming the pool.
export const DATABASE_BUDGETS = Object.freeze({
  max: 3,
  connectionTimeoutMillis: 5000,
  idleTimeoutMillis: 30000,
  statement_timeout: 10000,
  query_timeout: 12000,
  lock_timeout: 3000,
  idle_in_transaction_session_timeout: 15000
});

/*
 * A second pool, for what is not a request waiting on an answer: the sweeps,
 * a scan's worker, and the reads across a whole workspace that the Overview
 * and the inbox make. With one pool of three, a few of those reads held every
 * connection and each ordinary request -- its session, its rate limit, one
 * small read -- waited behind them. On its own pool, background work waits
 * only on other background work.
 *
 * Its limits are the request pool's: a statement here is cancelled as soon as
 * one there. It is smaller, so that what an instance holds open stays small.
 */
export const BACKGROUND_BUDGETS = Object.freeze({ ...DATABASE_BUDGETS, max: 2 });

/* The connections one instance may hold open, both pools full. Twenty instances fit inside PostgreSQL's default of a hundred. */
export const CONNECTIONS_AN_INSTANCE = DATABASE_BUDGETS.max + BACKGROUND_BUDGETS.max;

export type PoolPurpose = 'requests' | 'background';

export function createDatabasePool(connectionString: string, onIdleError: (error: Error) => void, purpose: PoolPurpose = 'requests'): pg.Pool {
  const budgets = purpose === 'background' ? BACKGROUND_BUDGETS : DATABASE_BUDGETS;
  const pool = new pg.Pool({ connectionString, ...budgets, enableChannelBinding: true });
  const reported = new WeakSet<Error>();
  function report(error: Error): void {
    if (reported.has(error)) return;
    reported.add(error);
    onIdleError(error);
  }
  // pg removes the failed idle client. A listener is still required to prevent
  // EventEmitter's unhandled error from terminating the whole HTTP service.
  pool.on('error', report);
  // An error on a checked-out connection still rejects its in-flight query.
  // Keep a listener for a socket failure between queries, when pg cannot attach
  // the failure to a query promise and otherwise emits an unhandled error.
  pool.on('connect', client => client.on('error', report));
  return pool;
}
