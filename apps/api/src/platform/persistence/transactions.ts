import { errorCode, type QueryOutcome, type Queryable } from './queryable.ts';

/*
 * One transaction on one pooled connection, and the one rule for what becomes
 * of the connection afterwards (ADR-104).
 *
 * PostgreSQL keeps a transaction on the connection, not on the request: its
 * uncommitted writes, its locks and its transaction-local settings -- the
 * principal row-level security reads among them. A connection given back to
 * the pool while still inside a transaction hands all of that to whichever
 * request is given the connection next, and that request's COMMIT commits
 * work whose owner was told it had failed.
 *
 * The driver does not settle this by itself (pg 8.22, pg-pool 3.14). A query
 * that outlives query_timeout is rejected on the client while the server is
 * still running it, and the connection still counts as usable; a ROLLBACK
 * queued behind it is rejected the same way and is never sent. The pool keeps
 * whatever it is given back unless release(true) tells it to close it.
 *
 * So a connection goes back to the pool only when its state is known: its
 * transaction ended by an answered COMMIT or ROLLBACK, nothing it was sent is
 * still unanswered, and the server's last word says the session is idle.
 * Anything else closes it, and the pool opens a fresh one. Closing loses
 * nothing a caller can use and costs one new connection; keeping a doubtful
 * one can cost another tenant's data. Nothing here retries: a COMMIT whose
 * answer does not prove it rolled back may have committed, and only the
 * caller knows whether doing the work again is safe.
 */

/*
 * A client as it is checked out of the pool: pg-pool's release(destroy)
 * closes it instead of giving it back, and getTransactionStatus() is the
 * session's transaction status by the server's last answer -- idle ('I'), in
 * a transaction ('T'), in a failed one ('E') -- or null where the client
 * cannot say. Every client of the service's pools has it (pg 8.22). It is
 * optional here only because a store's own narrower type (queryable.ts) is
 * one of these: a client without it cannot show its session idle, so it is
 * closed, never given back.
 */
export interface CheckedOutClient extends Queryable {
  release(destroy?: boolean): void;
  getTransactionStatus?(): string | null;
}

/* What a transaction is run on: a pool, or anything that checks a client out of one. The client keeps its own type. */
export interface Checkouts<C extends CheckedOutClient> {
  connect(): Promise<C>;
}

/* How a transaction that ran to its end is closed: COMMIT, or ROLLBACK for one that only read. */
export type TransactionFinish = 'commit' | 'rollback';

export interface TransactionOptions {
  /* The statement that opens it, for an isolation level or READ ONLY: BEGIN by default. */
  readonly begin?: string;
  /*
   * 'rollback' for a transaction that only reads: what it read stands whatever
   * its ROLLBACK does, and a ROLLBACK that fails closes the connection.
   */
  readonly finish?: TransactionFinish;
  /* Names the work in what is reported: never its data. */
  readonly operation?: string;
}

export interface CheckoutOptions {
  readonly operation?: string;
  /*
   * 'close' for work that leaves state on the session itself, such as a
   * session-level advisory lock: the connection is closed however it went,
   * which releases everything the session held.
   */
  readonly afterwards?: 'keep' | 'close';
}

/* Why a connection was closed instead of given back. */
export type DiscardReason =
  /* The transaction's ROLLBACK got no answer: the session may still be inside it. */
  | 'rollback-failed'
  /* The driver's last word from the server is that the session is in a transaction. */
  | 'transaction-open'
  /* COMMIT's answer does not prove it rolled back: the transaction may or may not have committed. */
  | 'commit-outcome-unknown'
  /* Work on a plain checkout failed: whether a query of it is still running is unknown. */
  | 'checkout-failed'
  /* The session's state cannot be read: a statement is still unanswered, or the client gives no status. */
  | 'status-unknown';

/* What is reported when a connection is closed for one of those reasons: a kind and a code, never a message, a value or a statement. */
export interface ConnectionDiscard {
  readonly event: 'database-connection-discarded';
  readonly reason: DiscardReason;
  readonly operation: string;
  readonly code: string;
}

const SQLSTATE = /^[0-9A-Z]{5}$/;
const SYSTEM_CODE = /^E[A-Z0-9_]{2,30}$/;

/* The COMMIT failures that do not prove the transaction rolled back: the write may have happened. */
const unknownCommits = new WeakSet<object>();

/*
 * Whether this failure is a COMMIT whose outcome is unknown: the work may
 * have committed. A caller must not treat it as proof that nothing was
 * written, and must not repeat non-idempotent work because of it.
 */
export function commitOutcomeUnknown(error: unknown): boolean {
  return typeof error === 'object' && error !== null && unknownCommits.has(error);
}

/*
 * The failures of COMMIT that prove it rolled back. PostgreSQL commits at the
 * commit record (xact.c, CommitTransaction). What runs before it can fail the
 * COMMIT, and then nothing was committed: deferred constraints and constraint
 * triggers (class 23, and a trigger's own RAISE, P0001), the statements those
 * triggers run (a deadlock, 40P01; a lock_timeout, 55P03) and the
 * serializable check (40001). An error raised after the commit record is,
 * in PostgreSQL's words, "too late to abort the transaction": the client is
 * told ERROR about a transaction that committed. So an error answering
 * COMMIT is read as a rollback only for these codes, which nothing after the
 * commit record raises -- never for a code that says the outcome is unknown
 * (08007, 40003), a connection or protocol failure (class 08), a session
 * ended or cancelled (class 57), an internal or system error (XX, 58), a
 * failure with no SQLSTATE (a client-side timeout, a lost connection), or a
 * severity other than ERROR.
 */
const ROLLED_BACK = /^(?:23[0-9A-Z]{3}|40001|40P01|55P03|P0001)$/;

/* Whether this failure of COMMIT proves the transaction rolled back (above). */
export function commitRolledBack(error: unknown): boolean {
  const code = errorCode(error);
  return typeof code === 'string' && ROLLED_BACK.test(code)
    && typeof error === 'object' && error !== null && Reflect.get(error, 'severity') === 'ERROR';
}

/* A code for a failure that says what kind it was and nothing it carried. */
export function failureCode(error: unknown): string {
  const code = errorCode(error);
  if (typeof code === 'string' && (SQLSTATE.test(code) || SYSTEM_CODE.test(code))) return code;
  const message = error instanceof Error ? error.message : '';
  if (message === 'Query read timeout') return 'query-timeout';
  if (message.startsWith('Connection terminated')) return 'connection-terminated';
  if (message.includes('not queryable')) return 'connection-unusable';
  return 'unclassified';
}

function report(reason: DiscardReason, operation: string, error: unknown): void {
  const discard: ConnectionDiscard = { event: 'database-connection-discarded', reason, operation, code: error === undefined ? 'none' : failureCode(error) };
  console.log(JSON.stringify({ t: new Date().toISOString(), ...discard }));
}

/*
 * The session's transaction status by the server's last answer -- 'I' idle,
 * 'T' in a transaction, 'E' in a failed one -- or null where that answer is
 * not the last word. pg (8.22) records the status at each ReadyForQuery and
 * keeps it while a statement is outstanding: one whose query_timeout fired is
 * still running on the server, a query queued behind it was never sent, and a
 * statement's failure is delivered before the server's next word. pg's
 * readyForQuery is false all that time, so a status read then is not
 * trusted. A client that gives no status (a fake, a JavaScript caller) gives
 * null.
 */
function transactionStatus(client: CheckedOutClient): string | null {
  if (Reflect.get(client, 'readyForQuery') === false) return null;
  return typeof client.getTransactionStatus === 'function' ? client.getTransactionStatus() : null;
}

/* A connection out of the pool, given back or closed exactly once. */
interface Custody {
  /* Gives it back if the session is shown idle with nothing outstanding; closes it otherwise. */
  keep(): void;
  /* Closes it, and says why. */
  discard(reason: DiscardReason, error?: unknown): void;
  /* Closes it on purpose: nothing went wrong, and nothing is reported. */
  close(): void;
}

function custody(client: CheckedOutClient, operation: string): Custody {
  let settled = false;
  const settle = (): boolean => {
    if (settled) return false;
    settled = true;
    return true;
  };
  return {
    keep() {
      if (!settle()) return;
      const status = transactionStatus(client);
      if (status === 'I') {
        client.release();
        return;
      }
      report(status === null ? 'status-unknown' : 'transaction-open', operation, undefined);
      client.release(true);
    },
    discard(reason, error) {
      if (!settle()) return;
      report(reason, operation, error);
      client.release(true);
    },
    close() {
      if (!settle()) return;
      client.release(true);
    }
  };
}

/*
 * Ends a transaction that is not to commit: an answered ROLLBACK proves the
 * session left it -- the ROLLBACK is sent only after every statement before
 * it was answered -- and the connection is kept if the driver agrees.
 */
async function abandon(client: CheckedOutClient, held: Custody): Promise<void> {
  try {
    await client.query('ROLLBACK');
  } catch (error) {
    held.discard('rollback-failed', error);
    return;
  }
  held.keep();
}

/* The transaction PostgreSQL had already failed: COMMIT would have answered ROLLBACK, not an error. */
function abortedTransaction(operation: string): Error {
  return Object.assign(new Error(`The ${operation} transaction had already failed; nothing was committed`), { code: '25P02' });
}

/*
 * Runs work in one transaction on one connection of the pool. Its value is
 * returned once COMMIT is answered; its failure, or the failure of BEGIN or
 * COMMIT, is thrown as it was -- the primary error, never a cleanup's.
 *
 *   - connecting fails: thrown; there is no connection to give back.
 *   - BEGIN or the work fails: ROLLBACK, then the connection is kept only if
 *     the ROLLBACK was answered and the session is idle.
 *   - the transaction had already failed when the work returned (the work
 *     swallowed a statement's error): PostgreSQL answers its COMMIT with
 *     ROLLBACK, not an error, so a 25P02 failure is thrown, never the work's
 *     value as if it had committed.
 *   - COMMIT fails in a way that proves it rolled back (commitRolledBack: a
 *     deferred constraint, a serialization failure): the failure is thrown,
 *     and the connection is kept once a ROLLBACK is answered.
 *   - COMMIT fails any other way -- unanswered, or answered by an error that
 *     does not prove a rollback: the outcome is unknown, the failure is
 *     marked so (commitOutcomeUnknown) and thrown, and the connection is
 *     closed.
 */
export async function withTransaction<T, C extends CheckedOutClient = CheckedOutClient>(pool: Checkouts<C>, work: (client: C) => Promise<T>, options: TransactionOptions = {}): Promise<T> {
  const operation = options.operation ?? 'transaction';
  const client = await pool.connect();
  const held = custody(client, operation);
  let value: T;
  try {
    await client.query(options.begin ?? 'BEGIN');
    value = await work(client);
  } catch (error) {
    await abandon(client, held);
    throw error;
  }
  if (options.finish === 'rollback') {
    await abandon(client, held);
    return value;
  }
  if (transactionStatus(client) === 'E') {
    await abandon(client, held);
    throw abortedTransaction(operation);
  }
  let committed: QueryOutcome;
  try {
    committed = await client.query('COMMIT');
  } catch (error) {
    if (commitRolledBack(error)) {
      await abandon(client, held);
      throw error;
    }
    if (typeof error === 'object' && error !== null) unknownCommits.add(error);
    held.discard('commit-outcome-unknown', error);
    throw error;
  }
  held.keep();
  /* The command the server says it ran: COMMIT in a failed transaction answers ROLLBACK. */
  if (Reflect.get(committed, 'command') === 'ROLLBACK') throw abortedTransaction(operation);
  return value;
}

/*
 * Runs work that needs one connection for several statements but no
 * transaction of its own. The connection is given back only if the work
 * succeeded and the session is idle with nothing outstanding: a failure, or
 * a failure the work caught and let pass (a statement whose client-side
 * timeout fired is still running on the server), closes it.
 */
export async function withConnection<T, C extends CheckedOutClient = CheckedOutClient>(pool: Checkouts<C>, work: (client: C) => Promise<T>, options: CheckoutOptions = {}): Promise<T> {
  const operation = options.operation ?? 'checkout';
  const client = await pool.connect();
  const held = custody(client, operation);
  let value: T;
  try {
    value = await work(client);
  } catch (error) {
    held.discard('checkout-failed', error);
    throw error;
  }
  if (options.afterwards === 'close') held.close();
  else held.keep();
  return value;
}
