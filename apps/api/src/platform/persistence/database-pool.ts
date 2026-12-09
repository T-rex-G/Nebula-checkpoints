import { TLSSocket } from 'node:tls';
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

/*
 * How a connection reached the database: whether TLS carried it and with
 * what, whether the server's certificate chain was verified, whether it was
 * checked against the host name the connection was made to, and how the
 * password was proven. SCRAM-SHA-256-PLUS binds that proof to this TLS
 * channel (the server's certificate), so a party that terminated TLS between
 * the two could not have completed it. It names no host, user, database or
 * secret.
 *
 * The driver names the host to TLS only when it is a name: to an address it
 * sends none, and the certificate is then checked against "localhost", not
 * the address. hostnameChecked says which it was.
 */
export interface DatabaseTransport {
  readonly tls: boolean;
  readonly protocol: string | null;
  readonly cipher: string | null;
  readonly verified: boolean;
  readonly hostnameChecked: boolean;
  readonly authentication: string;
}

/* The password exchange each client of the pools used, as the server asked for it. */
const authentication = new WeakMap<object, string>();
type Listening = { on(event: string, listener: () => void): unknown };
const listening = (value: unknown): value is Listening => typeof value === 'object' && value !== null && typeof Reflect.get(value, 'on') === 'function';

/*
 * A client of the pools, which notes how its password was proven. Its own
 * listener runs before the client's, so a SCRAM exchange's mechanism is read
 * once the client has chosen it.
 */
class ObservedClient extends pg.Client {
  constructor(config?: string | pg.ClientConfig) {
    super(config);
    const said: unknown = Reflect.get(this, 'connection');
    if (!listening(said)) return;
    said.on('authenticationSASLContinue', () => {
      const mechanism: unknown = Reflect.get(Reflect.get(this, 'saslSession') ?? {}, 'mechanism');
      if (typeof mechanism === 'string') authentication.set(this, mechanism);
    });
    said.on('authenticationMD5Password', () => authentication.set(this, 'md5'));
    said.on('authenticationCleartextPassword', () => authentication.set(this, 'cleartext'));
  }
}

/* The transport of a connection the pools made, or null for anything else. */
export function databaseTransport(client: unknown): DatabaseTransport | null {
  if (!(client instanceof ObservedClient)) return null;
  const stream: unknown = Reflect.get(Reflect.get(client, 'connection') ?? {}, 'stream');
  const tls = stream instanceof TLSSocket;
  return {
    tls,
    protocol: tls ? stream.getProtocol() : null,
    cipher: tls ? (stream.getCipher()?.name ?? null) : null,
    verified: tls && stream.authorized === true,
    hostnameChecked: tls && typeof Reflect.get(stream, 'servername') === 'string' && String(Reflect.get(stream, 'servername')).length > 0,
    authentication: authentication.get(client) ?? 'none'
  };
}

export function createDatabasePool(connectionString: string, onIdleError: (error: Error) => void, purpose: PoolPurpose = 'requests'): pg.Pool {
  const budgets = purpose === 'background' ? BACKGROUND_BUDGETS : DATABASE_BUDGETS;
  const pool = new pg.Pool({ connectionString, ...budgets, enableChannelBinding: true, Client: ObservedClient });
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
