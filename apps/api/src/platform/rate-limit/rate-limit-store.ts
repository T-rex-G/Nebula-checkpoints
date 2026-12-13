import { createHash } from 'node:crypto';
import { errorCode, type Queryable, type QueryOutcome } from '../persistence/queryable.ts';

/*
 * The shared half of the rate limit. The counters it replaces lived in
 * module-scope Maps, so a limit of N was N per process: two instances served
 * 2N, and the ceiling loosened exactly as capacity was added.
 *
 * One statement decides, as it does for the single-use guards. An insert whose
 * conflict clause is conditional opens a window or increments inside one, and
 * PostgreSQL serialises conflicting inserts on the primary key, so two
 * simultaneous requests cannot both read a count of N and both write N+1.
 *
 * The window rule is preserved rather than improved. Each limiter this
 * replaces resets by comparing now against the moment its window opened, and
 * the two do not agree on the boundary -- the API window reopens when more
 * than sixty seconds have passed, the webhook window when sixty seconds have
 * passed. Those are different at exactly one millisecond a minute, which is
 * the kind of difference that turns into an unreproducible 429, so each keeps
 * its own comparison instead of both being quietly rounded to the same one.
 *
 * An answer is read, not assumed. The count used to be taken as
 * Number(...) || 0, so an answer with no row, a null, or text the driver,
 * a pooler or a proxy put there read as a count of zero -- and zero is always
 * within the limit. A limit that admits whatever it could not read has failed
 * open exactly when something is wrong with it. Every answer is now checked
 * for the one shape a counting statement can return, and any other is the
 * store being unavailable: the caller refuses.
 */

export const NAMESPACES: readonly string[] = Object.freeze(['api', 'webhook']);
export const DEFAULT_SWEEP_BATCH = 500;
export const MAX_SWEEP_BATCH = 5000;

/* Field order is the order the properties were always set in: name, code, status. */
export class RateLimitStoreError extends Error {
  override readonly name = 'RateLimitStoreError';
  readonly code: string;
  readonly status: number;

  constructor(message: string, code = 'RATE_LIMIT_STORE_UNAVAILABLE', status = 503) {
    super(message);
    this.code = code;
    this.status = status;
  }
}

export function bucketKeyFor(namespace: string, key: string): string {
  return createHash('sha256').update(`nv/rate-limit/${namespace}\u001f${key}`, 'utf8').digest('hex');
}

function requireNamespace(namespace: unknown): string {
  const value = String(namespace || '');
  if (!NAMESPACES.includes(value)) throw new TypeError(`Unknown rate limit namespace: ${String(namespace)}`);
  return value;
}

function requirePositiveInteger(value: unknown, label: string): number {
  const number = Number(value);
  if (!Number.isInteger(number) || number <= 0) throw new TypeError(`${label} must be a positive integer`);
  return number;
}

export interface RateLimitStoreOptions {
  readonly pool?: Queryable;
  readonly sweepBatch?: unknown;
}

/* The windows' rule, one comparison or the other; the table name is spelled out because the conflict clause's own row is `nv_rate_limit_buckets`. */
function reopens(inclusiveReset: boolean): string {
  return inclusiveReset
    ? 'now() - nv_rate_limit_buckets.window_started_at >= ($3::double precision / 1000.0) * interval \'1 second\''
    : 'now() - nv_rate_limit_buckets.window_started_at > ($3::double precision / 1000.0) * interval \'1 second\'';
}

/* The window's remaining milliseconds as the database sees them, so a refusal is remembered for as long as it holds and no longer, whatever this process's clock says. */
const REMAINING = `greatest(0, extract(epoch FROM window_started_at + ($3::double precision / 1000.0) * interval '1 second' - now()) * 1000)::float8`;

function counted(inclusiveReset: boolean, keyParameter: string): string {
  return `INSERT INTO nv_rate_limit_buckets (bucket_namespace, bucket_key, window_started_at, request_count)
         VALUES ($1, ${keyParameter}, now(), 1)
         ON CONFLICT (bucket_namespace, bucket_key) DO UPDATE
            SET window_started_at = CASE WHEN ${reopens(inclusiveReset)} THEN now() ELSE nv_rate_limit_buckets.window_started_at END,
                request_count = CASE WHEN ${reopens(inclusiveReset)} THEN 1 ELSE nv_rate_limit_buckets.request_count + 1 END`;
}

const unusable = (what: string) => new RateLimitStoreError(`Rate limit storage answered without a usable ${what}`);

/* A count the statement can have produced: a whole number, at least one, that JavaScript holds exactly. */
function countOf(value: unknown, what: string): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 1) throw unusable(what);
  return value;
}

function remainingOf(value: unknown, windowMs: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0 || value > windowMs + 1000) throw unusable('window');
  return value;
}

/* The one row a counting statement returns; anything else -- none, several, not an object -- is not an answer. */
function onlyRow(result: QueryOutcome | undefined): Readonly<Record<string, unknown>> {
  const rows: unknown = result && result.rows;
  if (!Array.isArray(rows) || rows.length !== 1) throw unusable('count');
  const row: unknown = rows[0];
  if (!row || typeof row !== 'object') throw unusable('count');
  return Object.fromEntries(Object.entries(row));
}

export interface AdmissionCountRequest {
  readonly namespace?: string;
  /* Who the request is counted as. */
  readonly key?: unknown;
  /* What it is counted in as well, once it is within its own limit: its network's aggregate. */
  readonly aggregateKey?: unknown;
  readonly windowMs?: number;
  readonly limit?: number;
  readonly aggregateLimit?: number;
  readonly inclusiveReset?: boolean;
}

export interface AdmissionVerdict {
  readonly allowed: boolean;
  /* Which limit refused it, when one did. */
  readonly refusedBy: 'identity' | 'aggregate' | null;
  readonly count: number;
  readonly limit: number;
  /* The aggregate's count, or null when the request was refused before it was counted there. */
  readonly aggregateCount: number | null;
  readonly aggregateLimit: number;
  /* How long the refusing window has left, in milliseconds, by the database's clock; 0 when admitted. */
  readonly retryAfterMs: number;
}

export interface RateLimitCountRequest {
  readonly namespace?: string;
  readonly key?: unknown;
  readonly windowMs?: number;
  readonly limit?: number;
  readonly inclusiveReset?: boolean;
}

export class RateLimitStore {
  readonly pool: Queryable;
  readonly sweepBatch: number;

  constructor(options: RateLimitStoreOptions = {}) {
    const pool = options && options.pool;
    if (!pool || typeof pool.query !== 'function') throw new TypeError('RateLimitStore requires a pg-compatible pool');
    this.pool = pool;
    this.sweepBatch = Math.min(MAX_SWEEP_BATCH, Math.max(1, Number(options.sweepBatch) || DEFAULT_SWEEP_BATCH));
  }

  /*
   * Counts one request and says whether it is within the ceiling.
   *
   * `inclusiveReset` picks which comparison opens a new window, so each
   * limiter keeps the boundary it already had: false means a window reopens
   * only once more than windowMs has elapsed, true means once windowMs has.
   *
   * The count is returned as well as the verdict, because a limiter that can
   * only say yes or no cannot tell an operator how close a caller was.
   */
  /*
   * Every field is optional to the checker and required at run time: the
   * validators below reject a missing one with a message, which is a better
   * answer than a destructuring crash.
   */
  async count({ namespace, key, windowMs, limit, inclusiveReset = false }: RateLimitCountRequest = {}): Promise<{ allowed: boolean; count: number; limit: number }> {
    const bucketNamespace = requireNamespace(namespace);
    const bucketKey = bucketKeyFor(bucketNamespace, String(key == null ? '' : key));
    const window = requirePositiveInteger(windowMs, 'Rate limit window');
    const ceiling = requirePositiveInteger(limit, 'Rate limit ceiling');

    let result: QueryOutcome;
    try {
      result = await this.pool.query(`${counted(inclusiveReset, '$2')}
         RETURNING request_count`, [bucketNamespace, bucketKey, window]);
    } catch (error) {
      /*
       * A counter that cannot answer has not said the caller is within their
       * limit. The caller turns this into a refusal; it must never be read as
       * permission, and it must never fall back to a local count, because a
       * local count answers "well within" on every instance that has not seen
       * this caller before.
       */
      throw new RateLimitStoreError(
        `Rate limit storage is unavailable: ${errorCode(error) || 'query failed'}`
      );
    }

    const count = countOf(onlyRow(result).request_count, 'count');
    return { allowed: count <= ceiling, count, limit: ceiling };
  }

  /*
   * Counts one request as its identity and, when that is within its limit,
   * in its network's aggregate too, in one statement: one round trip, and the
   * two rows locked in the same order -- identity, then aggregate -- by every
   * statement, so two of them never wait on each other in a circle. A request
   * its identity refuses is not counted in the aggregate, so a caller over its
   * own limit cannot spend the allowance of the network it shares.
   */
  async countAdmission({
    namespace, key, aggregateKey, windowMs, limit, aggregateLimit, inclusiveReset = false
  }: AdmissionCountRequest = {}): Promise<AdmissionVerdict> {
    const bucketNamespace = requireNamespace(namespace);
    const identityKey = bucketKeyFor(bucketNamespace, String(key == null ? '' : key));
    const networkKey = bucketKeyFor(bucketNamespace, String(aggregateKey == null ? '' : aggregateKey));
    if (identityKey === networkKey) throw new TypeError('A request is not its own aggregate');
    const window = requirePositiveInteger(windowMs, 'Rate limit window');
    const ceiling = requirePositiveInteger(limit, 'Rate limit ceiling');
    const aggregateCeiling = requirePositiveInteger(aggregateLimit, 'Rate limit aggregate ceiling');

    let result: QueryOutcome;
    try {
      result = await this.pool.query(
        `WITH counted_identity AS (
           ${counted(inclusiveReset, '$2')}
           RETURNING request_count, ${REMAINING} AS remaining_ms
         ), counted_network AS (
           INSERT INTO nv_rate_limit_buckets (bucket_namespace, bucket_key, window_started_at, request_count)
           SELECT $1, $4, now(), 1 FROM counted_identity WHERE counted_identity.request_count <= $5
           ON CONFLICT (bucket_namespace, bucket_key) DO UPDATE
              SET window_started_at = CASE WHEN ${reopens(inclusiveReset)} THEN now() ELSE nv_rate_limit_buckets.window_started_at END,
                  request_count = CASE WHEN ${reopens(inclusiveReset)} THEN 1 ELSE nv_rate_limit_buckets.request_count + 1 END
           RETURNING request_count, ${REMAINING} AS remaining_ms
         )
         SELECT i.request_count AS identity_count, i.remaining_ms AS identity_remaining_ms,
                n.request_count AS network_count, n.remaining_ms AS network_remaining_ms
           FROM counted_identity i LEFT JOIN counted_network n ON true`,
        [bucketNamespace, identityKey, window, networkKey, ceiling]
      );
    } catch (error) {
      throw new RateLimitStoreError(
        `Rate limit storage is unavailable: ${errorCode(error) || 'query failed'}`
      );
    }

    const row = onlyRow(result);
    const count = countOf(row.identity_count, 'count');
    const identityRemaining = remainingOf(row.identity_remaining_ms, window);
    if (count > ceiling) {
      /* Refused as itself, and so never counted in the aggregate: an aggregate answer here is not one this statement gives. */
      if (row.network_count !== null || row.network_remaining_ms !== null) throw unusable('aggregate');
      return { allowed: false, refusedBy: 'identity', count, limit: ceiling, aggregateCount: null, aggregateLimit: aggregateCeiling, retryAfterMs: identityRemaining };
    }
    const aggregateCount = countOf(row.network_count, 'aggregate');
    const networkRemaining = remainingOf(row.network_remaining_ms, window);
    const allowed = aggregateCount <= aggregateCeiling;
    return {
      allowed, refusedBy: allowed ? null : 'aggregate', count, limit: ceiling, aggregateCount, aggregateLimit: aggregateCeiling,
      retryAfterMs: allowed ? 0 : networkRemaining
    };
  }

  /* Closed windows only, a bounded slice at a time. A live window is never
     discarded to make room: that is a limit failing open under load. */
  async sweepClosed({ windowMs, limit }: { readonly windowMs?: number; readonly limit?: number } = {}): Promise<number> {
    const window = requirePositiveInteger(windowMs, 'Rate limit window');
    const batch = Math.min(MAX_SWEEP_BATCH, Math.max(1, Number(limit) || this.sweepBatch));
    let result: QueryOutcome;
    try {
      result = await this.pool.query(
        `DELETE FROM nv_rate_limit_buckets
           WHERE ctid IN (
             SELECT ctid FROM nv_rate_limit_buckets
              WHERE now() - window_started_at > ($1::double precision / 1000.0) * interval '1 second'
              ORDER BY window_started_at
              LIMIT $2
           )`,
        [window, batch]
      );
    } catch (error) {
      throw new RateLimitStoreError(`Rate limit sweep failed: ${errorCode(error) || 'query failed'}`);
    }
    return Number(result && result.rowCount) || 0;
  }
}

