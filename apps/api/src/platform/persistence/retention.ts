/*
 * Retention: what is past its keeping is removed, a batch at a time.
 *
 * It was one DELETE for each table, under the pool's limit on a statement.
 * That holds while every sweep finds half a day of rows. After any stretch in
 * which sweeps failed, or once the retention is shortened, the statement
 * meets more rows than it can remove inside the limit: it is cancelled,
 * removes nothing, and the next sweep meets more. The store never recovers
 * by itself.
 *
 * So a sweep removes at most a batch in a statement, and goes on until a
 * statement finds less than a batch. Each statement is its own transaction:
 * what a sweep has removed stays removed if a later statement fails, and the
 * next sweep continues from there. The rows a statement will remove are
 * locked as they are chosen, and a row another transaction holds is passed
 * over, so a sweep neither waits on a request nor makes one wait, and two
 * instances sweeping at once share the work without meeting.
 *
 * The age a row is measured by is read by the database's clock in each
 * statement, so no row inside its keeping is ever chosen, however long a
 * sweep runs.
 */
import type { Queryable } from './queryable.ts';

/* Rows a statement removes at most. Ten thousand events were removed in under three seconds at their slowest when 3.6 million waited. */
export const RETENTION_BATCH = 10000;

export interface RetentionRule {
  /* The table, as the log names it. */
  readonly table: string;
  /* Removes one batch: $1 is the batch's size, and the values after it are the rule's own. Answers what it found and what it removed. */
  readonly statement: string;
  readonly values: readonly unknown[];
}

export interface SweepOutcome {
  readonly table: string;
  readonly removed: number;
  readonly statements: number;
}

const EVENTS = `WITH doomed AS (
    SELECT ctid FROM nv_intelligence_events WHERE created_at < now() - ($2::int * interval '1 day') LIMIT $1 FOR UPDATE SKIP LOCKED
  ), gone AS (
    DELETE FROM nv_intelligence_events AS kept USING doomed WHERE kept.ctid = doomed.ctid RETURNING 1
  )
  SELECT (SELECT count(*) FROM doomed)::int AS found, (SELECT count(*) FROM gone)::int AS removed`;

const SESSIONS = `WITH doomed AS (
    SELECT ctid FROM nv_sessions WHERE updated < now() - ($2::int * interval '1 day') LIMIT $1 FOR UPDATE SKIP LOCKED
  ), gone AS (
    DELETE FROM nv_sessions AS kept USING doomed WHERE kept.ctid = doomed.ctid RETURNING 1
  )
  SELECT (SELECT count(*) FROM doomed)::int AS found, (SELECT count(*) FROM gone)::int AS removed`;

const IDEMPOTENCY = `WITH doomed AS (
    SELECT ctid FROM nv_governance_idempotency WHERE created_at < now() - interval '24 hours' LIMIT $1 FOR UPDATE SKIP LOCKED
  ), gone AS (
    DELETE FROM nv_governance_idempotency AS kept USING doomed WHERE kept.ctid = doomed.ctid RETURNING 1
  )
  SELECT (SELECT count(*) FROM doomed)::int AS found, (SELECT count(*) FROM gone)::int AS removed`;

/* An account session past its end opens nothing (account-sessions.ts), so it is kept no longer. */
const ACCOUNT_SESSIONS = `WITH doomed AS (
    SELECT ctid FROM nv_account_sessions WHERE expires_at < now() LIMIT $1 FOR UPDATE SKIP LOCKED
  ), gone AS (
    DELETE FROM nv_account_sessions AS kept USING doomed WHERE kept.ctid = doomed.ctid RETURNING 1
  )
  SELECT (SELECT count(*) FROM doomed)::int AS found, (SELECT count(*) FROM gone)::int AS removed`;

/* A single-use guard past its end guards nothing: what it was spent for has ended with it. */
const SINGLE_USE_GUARDS = `WITH doomed AS (
    SELECT ctid FROM nv_single_use_guards WHERE expires_at < now() LIMIT $1 FOR UPDATE SKIP LOCKED
  ), gone AS (
    DELETE FROM nv_single_use_guards AS kept USING doomed WHERE kept.ctid = doomed.ctid RETURNING 1
  )
  SELECT (SELECT count(*) FROM doomed)::int AS found, (SELECT count(*) FROM gone)::int AS removed`;

/*
 * The rate limiter's counters. A caller is counted before it is known, and a
 * webhook's sender by the hook number it says, so a stranger can leave a row
 * for each number they invent. Every window is a minute (API_RATE_WINDOW_MS,
 * and the webhook limiter's): one opened ten minutes ago is closed, by a
 * margin no clock or slow request spans, and its caller's next request opens
 * another as it would have. That request may wait for the batch its old row
 * is in: a fraction of a second, for ten thousand.
 */
const RATE_COUNTERS = `WITH doomed AS (
    SELECT ctid FROM nv_rate_limit_buckets WHERE window_started_at < now() - interval '10 minutes' LIMIT $1 FOR UPDATE SKIP LOCKED
  ), gone AS (
    DELETE FROM nv_rate_limit_buckets AS kept USING doomed WHERE kept.ctid = doomed.ctid RETURNING 1
  )
  SELECT (SELECT count(*) FROM doomed)::int AS found, (SELECT count(*) FROM gone)::int AS removed`;
/* Swept with the rest, and on a shorter round of its own (database-lifecycle.ts). */
export const RATE_COUNTER_TABLE = 'nv_rate_limit_buckets';

/* Events and sessions past their retention, idempotency keys past their day, account sessions and single-use guards past their end, and closed counters. */
export function retentionRules(keep: { readonly eventDays: number; readonly sessionDays: number }): readonly RetentionRule[] {
  return Object.freeze([
    Object.freeze({ table: 'nv_intelligence_events', statement: EVENTS, values: Object.freeze([keep.eventDays]) }),
    Object.freeze({ table: 'nv_sessions', statement: SESSIONS, values: Object.freeze([keep.sessionDays]) }),
    Object.freeze({ table: 'nv_governance_idempotency', statement: IDEMPOTENCY, values: Object.freeze([]) }),
    Object.freeze({ table: 'nv_account_sessions', statement: ACCOUNT_SESSIONS, values: Object.freeze([]) }),
    Object.freeze({ table: 'nv_single_use_guards', statement: SINGLE_USE_GUARDS, values: Object.freeze([]) }),
    Object.freeze({ table: RATE_COUNTER_TABLE, statement: RATE_COUNTERS, values: Object.freeze([]) })
  ]);
}

function count(value: unknown): number {
  const number = Number(value);
  return Number.isSafeInteger(number) && number > 0 ? number : 0;
}

/*
 * One table, swept until a statement finds less than a batch. A statement
 * that finds a full batch and removes none of it has met rows it may not
 * remove, and asking again would find the same ones: the sweep stops there.
 */
export async function sweep(db: Queryable, rule: RetentionRule, batch: number = RETENTION_BATCH): Promise<SweepOutcome> {
  if (!Number.isSafeInteger(batch) || batch < 1) throw new RangeError('A retention batch is a whole number of rows, at least one');
  let removed = 0;
  let statements = 0;
  for (;;) {
    const answer = await db.query(rule.statement, [batch, ...rule.values]);
    statements += 1;
    const row = answer.rows?.[0];
    const found = count(row?.found);
    const gone = count(row?.removed);
    removed += gone;
    if (found < batch || gone === 0) return Object.freeze({ table: rule.table, removed, statements });
  }
}
