/*
 * A page of a repository's stored events: the statement that reads it.
 *
 * Without a cursor it is the newest events, newest first, for the route to
 * turn round. With one it is the events after the cursor's, oldest first.
 *
 * Events are ordered by the time they were stored and then their id, and a
 * page continues from exactly there. The order used to be the time cut to
 * the millisecond -- what a cursor could then name -- and no index can hold
 * an order by an expression it does not store, so every page sorted every
 * event of the repository to return two hundred. Ordered by the stored
 * column, a page is a walk along an index from one row, and reads only what
 * it returns once that index exists.
 *
 * A cursor issued before this, which names its event to the millisecond, is
 * still honoured for what it meant: everything from that millisecond on,
 * less the events of that millisecond up to the cursor's id.
 */
import type { EventCursor } from '../domain/event-cursor.ts';

export interface EventPageRequest {
  readonly provider: string;
  readonly owner: string;
  readonly repo: string;
  readonly identityKey: string;
  /* How many events the page may hold; one more is asked for, to learn whether there are more. */
  readonly limit: number;
  readonly after: EventCursor | null;
}

export interface EventPageStatement {
  readonly text: string;
  readonly values: readonly unknown[];
}

/* The stored time to the microsecond, as a cursor carries it. */
const STORED_AT = `to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')`;
const COLUMNS = 'event_id,event_type,action,actor,target_type,target_id,ref,before_sha,after_sha,severity,risk_score,reasons,summary,paths,metadata,delivery_id,created_at';
const SCOPE = 'provider=$1 AND lower(owner)=lower($2) AND lower(repo)=lower($3) AND identity_key=$4';

export function eventPageStatement(request: EventPageRequest): EventPageStatement {
  const values: unknown[] = [request.provider, request.owner, request.repo, request.identityKey, request.limit + 1];
  const { after } = request;
  let where = SCOPE;
  if (after) {
    values.push(after.createdAt, after.eventId);
    where += after.exact
      ? ' AND (created_at, event_id) > ($6::timestamptz, $7)'
      : ` AND created_at >= $6::timestamptz AND NOT (created_at < $6::timestamptz + interval '1 millisecond' AND event_id <= $7)`;
  }
  const order = after ? 'ASC' : 'DESC';
  return {
    text: `SELECT ${COLUMNS}, ${STORED_AT} AS stored_at FROM nv_intelligence_events WHERE ${where} ORDER BY created_at ${order}, event_id ${order} LIMIT $5`,
    values
  };
}
