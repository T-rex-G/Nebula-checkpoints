/*
 * The database's lifecycle: the server's two pools, whether the store behind
 * them is ready, and the upkeep a ready store is given.
 *
 * Requests have one pool. Background work -- the upkeep here, and the look at
 * a ready store -- has another, opened when it is first used, so neither waits
 * on the other (database-pool.ts).
 *
 * A server readies its store when it starts (readyAtStart), whether or not
 * anybody asks it anything: until then nothing is migrated, verified or swept.
 *
 * Readiness is one promise, shared by every caller while it is pending, so a
 * burst of requests on a cold start migrates the store once. A failure clears
 * it and holds off for fifteen seconds, so a database that is down is not
 * dialled again by every request. Each invalidation advances a generation, and
 * an initialization that finishes after one is not believed: the store may have
 * gone away while it ran, and a late success must not undo the invalidation.
 *
 * What the readiness probe publishes is kept here beside it: waking while an
 * initialization runs, connected once one succeeds, unavailable after a
 * failure, and a mismatch when the store's migrations are not this release's.
 * In verify mode, the hosted alpha's, the store is checked and never migrated;
 * migrating is the release's job, not the web process's.
 *
 * A mismatch is not for good. A release deployed ahead of its migration
 * matches once the operator applies it, so the answer stands for the same
 * fifteen seconds a failure does and the next caller after that looks again.
 * The probe goes on saying mismatch while it looks: it never says waking for
 * a store that has already answered.
 *
 * In verify mode the server runs as the runtime role (role-grants.ts), and
 * once the migrations match, what its session's role holds is read back. A
 * role that may do more than the runtime role is not ready either: a
 * role-excess, said and looked at again on the mismatch's cadence, so the
 * owner running the grant statements again recovers it without a restart.
 * That holds in production; a development or test server, which may run as
 * the owner, says the excess and is ready.
 * What the role lacks is said and nothing more: a use of it fails by itself.
 *
 * A match is not for good either. Another release may migrate the store, or
 * its owner may widen the role, while this one serves. So a ready store is
 * looked at again every minute, on a connection of the background pool, and
 * one that no longer matches is the mismatch or the role-excess it would be
 * at a start: the server answers unready within a minute of the change and
 * recovers as above. A look that fails decides nothing: whether the store
 * is there is for the requests that use it to find.
 */
import type { DatabaseTransport } from './database-pool.ts';
import { databaseReadiness } from './hosted-readiness.ts';
import { MigrationMismatchError } from './migrations.ts';
import type { Migration, MigrationOptions, MigrationVerification } from './migrations.ts';
import { RATE_COUNTER_TABLE, retentionRules, sweep } from './retention.ts';
import type { SettingDifference } from './role-settings.ts';
import type { PoolClient, TransactionalPool } from './queryable.ts';
import { withConnection } from './transactions.ts';

export interface LifecyclePool extends TransactionalPool {
  end(): Promise<void>;
}

export interface DatabaseLifecycleDeps<P extends LifecyclePool> {
  readonly databaseUrl: string;
  readonly migrationMode: 'apply' | 'verify';
  readonly migrationsDirectory: string;
  /* Apply even while the native plane is at work (migrations.ts refuses it otherwise). */
  readonly allowActiveWriters?: boolean;
  readonly productName: string;
  readonly eventRetentionDays: number;
  readonly sessionRetentionDays: number;
  /* Opens a pool for its purpose (database-pool.ts); its callback reports a connection lost while idle. */
  readonly openPool: (connectionString: string, onIdleError: (error: unknown) => void, purpose: 'requests' | 'background') => P;
  readonly migrations: {
    readonly load: (directory: string) => readonly Migration[];
    readonly run: (client: PoolClient, options: MigrationOptions) => Promise<{ readonly applied: readonly string[]; readonly total: number }>;
    readonly verify: (client: PoolClient, options: MigrationOptions) => Promise<MigrationVerification>;
  };
  /* Where the session's settings are not the runtime role's (role-settings.ts): read back once the store is ready, and logged. */
  readonly sessionDifferences?: (client: PoolClient) => Promise<readonly SettingDifference[]>;
  /* What the session's role holds beyond the runtime role's, and lacks of it (role-grants.ts): read in verify mode once the migrations match. */
  readonly privilegeDifferences?: (client: PoolClient) => Promise<{ readonly excess: readonly string[]; readonly missing: readonly string[] }>;
  /* Whether an excess keeps the store from being ready (production), or is only said (a development or test server run as the owner). Unset, it does. */
  readonly enforceRoleStanding?: boolean;
  /* How the connection that made the store ready reached it (database-pool.ts): TLS, its verification and the password exchange, logged. */
  readonly transport?: (client: PoolClient) => DatabaseTransport | null;
}

export type DatabaseReadiness = ReturnType<typeof databaseReadiness>;
export type ReadinessLoss = 'unavailable' | 'waking' | 'migration-mismatch' | 'role-excess';

export interface DatabaseLifecycle<P extends LifecyclePool> {
  /* The pool requests use, opened on first use. */
  pool(): P;
  /* The pool background work uses, opened on first use. */
  background(): P;
  /* Whether the store is ready, initializing it when it is not and the backoff has passed. */
  ready(): Promise<boolean>;
  /* The store has been lost: forget that it was ready, and say why. */
  invalidate(state?: ReadinessLoss): void;
  /* What the readiness probe publishes. */
  readiness(): DatabaseReadiness;
  /* The latest migration this release carries, or, once verified, the one it expects. */
  migration(): string;
  /* Closes each pool that was ever opened. */
  close(): Promise<void>;
}

const RETRY_AFTER_MS = 15000;
/* How long a server that started without its store waits before it asks for it again. */
const START_RETRY_MS = 30_000;
const RETENTION_INTERVAL_MS = 12 * 60 * 60 * 1000;
/* The limiter's counters grow with what strangers send, not with what is kept: half a day of a flood is too many. */
const COUNTER_INTERVAL_MS = 10 * 60 * 1000;
const RECHECK_INTERVAL_MS = 60 * 1000;
const SQLSTATE = /^[A-Z0-9]{5}$/;

export function createDatabaseLifecycle<P extends LifecyclePool>(deps: DatabaseLifecycleDeps<P>): DatabaseLifecycle<P> {
  const { databaseUrl, migrationMode, migrationsDirectory, productName } = deps;
  let opened: P | null = null;
  let openedBackground: P | null = null;
  let pending: Promise<boolean> | null = null;
  let retryAfter = 0;
  let generation = 0;
  let maintenanceStarted = false;
  let sweeping = false;
  let looking = false;
  const rules = retentionRules({ eventDays: deps.eventRetentionDays, sessionDays: deps.sessionRetentionDays });
  /* The store's last answer was a mismatch, and it has not been lost since: an invalidation is what clears it. */
  let mismatched = false;
  let readiness = databaseReadiness({ connected: false, waking: true, migrationMatch: true, quotaWarning: false });
  let migration = deps.migrations.load(migrationsDirectory).at(-1)?.id || '';

  /* A connection of either pool lost while idle: the store is behind both, so it is forgotten for both. */
  function idleLoss(error: unknown): void {
    invalidate('unavailable');
    const code = error && (error as { readonly code?: unknown }).code;
    console.error(JSON.stringify({ t: new Date().toISOString(), event: 'database-idle-disconnect',
      code: SQLSTATE.test(String(code || '')) ? code : 'DB_CONNECTION_FAILED' }));
  }

  function pool(): P {
    if (!opened) opened = deps.openPool(databaseUrl, idleLoss, 'requests');
    return opened;
  }

  function background(): P {
    if (!openedBackground) openedBackground = deps.openPool(databaseUrl, idleLoss, 'background');
    return openedBackground;
  }

  /*
   * What the session was given, read back and said: by name, never by value
   * beyond the setting's own. A store whose settings cannot be read is still
   * a ready store; that they could not be read is said instead.
   */
  async function reportSettings(client: PoolClient): Promise<void> {
    if (!deps.sessionDifferences) return;
    try {
      const differing = await deps.sessionDifferences(client);
      console.log(JSON.stringify({ t: new Date().toISOString(), event: 'database-session-settings', ok: differing.length === 0, differing }));
    } catch (error) {
      const code = typeof error === 'object' && error !== null && 'code' in error ? error.code : undefined;
      console.log(JSON.stringify({ t: new Date().toISOString(), event: 'database-session-settings', ok: false,
        unread: SQLSTATE.test(String(code || '')) ? code : 'DB_SETTINGS_UNREAD' }));
    }
  }

  /* Whether the session's role may do more than the runtime role, said with what it lacks. A role that cannot be read is no ready store: the error is the caller's. */
  async function roleExcess(client: PoolClient): Promise<boolean> {
    if (!deps.privilegeDifferences) return false;
    const { excess, missing } = await deps.privilegeDifferences(client);
    const enforced = deps.enforceRoleStanding !== false;
    console.log(JSON.stringify({ t: new Date().toISOString(), event: 'database-role-privileges', ok: excess.length === 0 && missing.length === 0, enforced, excess, missing }));
    return enforced && excess.length > 0;
  }

  /*
   * In apply mode the server runs as the owner, so its role does more than
   * the runtime role and is refused nothing for it. In production it is
   * counted and said all the same: the log shows whose credential the
   * deployment runs on. A role that cannot be read is said to be unread.
   */
  async function reportOwnerStanding(client: PoolClient): Promise<void> {
    if (!deps.privilegeDifferences || deps.enforceRoleStanding === false) return;
    const said = { t: new Date().toISOString(), event: 'database-role-privileges', mode: 'apply', enforced: false };
    try {
      const { excess, missing } = await deps.privilegeDifferences(client);
      console.log(JSON.stringify({ ...said, ok: excess.length === 0 && missing.length === 0, excessCount: excess.length, missingCount: missing.length }));
    } catch (error) {
      const code = typeof error === 'object' && error !== null && 'code' in error ? error.code : undefined;
      console.log(JSON.stringify({ ...said, ok: false, unread: SQLSTATE.test(String(code || '')) ? code : 'DB_ROLE_UNREAD' }));
    }
  }

  /* How the connection reached the store, said once it is ready: never a host, a user or a secret, which the transport does not hold. */
  function reportTransport(client: PoolClient): void {
    if (!deps.transport) return;
    const transport = deps.transport(client);
    console.log(JSON.stringify({ t: new Date().toISOString(), event: 'database-transport', ...(transport ?? { known: false }) }));
  }

  /*
   * Migrations run on a connection of the request pool before any request
   * does, holding a session-level advisory lock while they run: that
   * connection is closed afterwards, never given back, so nothing the
   * session held -- the lock, a failed migration's transaction -- outlives
   * it. A verification only reads, and its connection is kept if it is
   * idle (transactions.ts).
   */
  async function initialize(): Promise<boolean> {
    return withConnection(pool(), async client => {
      if (migrationMode === 'verify') {
        const verification = await deps.migrations.verify(client, { directory: migrationsDirectory });
        migration = verification.expectedLatest;
        console.log(JSON.stringify({
          t: new Date().toISOString(),
          db: `${productName} migration verification complete`,
          migration: verification.expectedLatest,
          missingCount: verification.missing.length,
          changedCount: verification.changed.length,
          unknownCount: verification.unknown.length
        }));
        if (verification.ok) { reportTransport(client); await reportSettings(client); }
        const excess = verification.ok && await roleExcess(client);
        readiness = there(verification.ok, excess);
        return verification.ok && !excess;
      }
      const result = await deps.migrations.run(client, {
        directory: migrationsDirectory,
        allowActiveWriters: deps.allowActiveWriters === true,
        logger: { info(message) { console.log(JSON.stringify({ t: new Date().toISOString(), db: message })); } }
      });
      console.log(JSON.stringify({
        t: new Date().toISOString(),
        db: `${productName} intelligence store ready`,
        migrationsApplied: result.applied.length,
        migrationsTotal: result.total
      }));
      readiness = there(true);
      reportTransport(client);
      await reportSettings(client);
      await reportOwnerStanding(client);
      return true;
    }, { operation: 'database-initialize', afterwards: migrationMode === 'apply' ? 'close' : 'keep' });
  }

  /*
   * Events and sessions past their retention, and idempotency keys past their
   * day (retention.ts): one table after another, each in batches, on one
   * connection of the background pool at a time, so a sweep never takes a
   * connection a request is waiting for. A table that fails is reported and the next is
   * still swept. A round that finds the last one still running leaves it to
   * finish. A table that took more than one statement had a backlog, and the
   * log says how much of it went.
   */
  async function cleanup(chosen = rules): Promise<void> {
    if (!opened || sweeping) return;
    sweeping = true;
    try {
      for (const rule of chosen) {
        try {
          const outcome = await sweep(background(), rule);
          if (outcome.statements > 1) {
            console.log(JSON.stringify({ t: new Date().toISOString(), event: 'database-retention-backlog',
              table: outcome.table, removed: outcome.removed, statements: outcome.statements }));
          }
        } catch (error) {
          console.error('Database retention cleanup failed:', rule.table, error instanceof Error ? error.message : String(error));
        }
      }
    } finally { sweeping = false; }
  }

  /*
   * A ready store, looked at again. It says something only when the answer
   * has changed, and a store lost or initialized anew meanwhile is not
   * judged by what was read of the last one.
   */
  async function recheck(): Promise<void> {
    if (looking || !pending || readiness.state !== 'connected') return;
    looking = true;
    const started = generation;
    try {
      const found = await withConnection(background(), async client => {
        const verification = await deps.migrations.verify(client, { directory: migrationsDirectory });
        const role = verification.ok && migrationMode === 'verify' && deps.enforceRoleStanding !== false && deps.privilegeDifferences
          ? await deps.privilegeDifferences(client)
          : null;
        return { matches: verification.ok, excess: role?.excess ?? [] };
      }, { operation: 'database-recheck', afterwards: 'keep' });
      if (started !== generation || (found.matches && found.excess.length === 0)) return;
      console.error(JSON.stringify({ t: new Date().toISOString(), event: 'database-moved', migrationMatch: found.matches, excess: found.excess }));
      answered(there(found.matches, found.excess.length > 0));
    } catch (error) {
      console.error('Database recheck failed; the last answer stands:', error instanceof Error ? error.message : String(error));
    } finally { looking = false; }
  }

  /* The store answered, and its migrations are not this release's or its role may do too much: asked again once the backoff has passed. */
  function answered(found: DatabaseReadiness): void {
    readiness = found;
    mismatched = true;
    pending = null;
    retryAfter = Date.now() + RETRY_AFTER_MS;
  }

  /* What the probe says of a store that answered. */
  function there(migrationMatch: boolean, excess = false): DatabaseReadiness {
    return databaseReadiness({ connected: true, waking: false, migrationMatch, roleExcess: excess, quotaWarning: false });
  }

  function every(ms: number, work: () => Promise<void>): void {
    const timer = setInterval(() => { void work(); }, ms);
    if (typeof timer.unref === 'function') timer.unref();
  }

  function startMaintenance(): void {
    if (maintenanceStarted) return;
    maintenanceStarted = true;
    cleanup().catch(() => {});
    every(RETENTION_INTERVAL_MS, () => cleanup().catch(() => {}));
    /* Only while the store is ready: with nobody asking, a database that sleeps is left to. */
    every(COUNTER_INTERVAL_MS, () => (readiness.state === 'connected' ? cleanup(rules.filter(rule => rule.table === RATE_COUNTER_TABLE)).catch(() => {}) : Promise.resolve()));
    every(RECHECK_INTERVAL_MS, recheck);
  }

  function invalidate(state: ReadinessLoss = 'unavailable'): void {
    generation += 1;
    pending = null;
    mismatched = false;
    retryAfter = Date.now() + RETRY_AFTER_MS;
    readiness = databaseReadiness({
      connected: false,
      waking: state === 'waking',
      migrationMatch: state !== 'migration-mismatch',
      quotaWarning: false
    });
  }

  function ready(): Promise<boolean> {
    if (pending) return pending;
    if (Date.now() < retryAfter) return Promise.resolve(false);
    if (!mismatched) readiness = databaseReadiness({ connected: false, waking: true, migrationMatch: true, quotaWarning: false });
    const started = generation;
    pending = initialize()
      .then(ok => {
        if (started !== generation) {
          invalidate('unavailable');
          return false;
        }
        if (ok) {
          startMaintenance();
          return true;
        }
        answered(readiness);
        return false;
      })
      .catch((error: Error) => {
        /* In apply mode the runner refused the store's record before it applied anything: the store is there, and it is another build's. */
        if (error instanceof MigrationMismatchError && started === generation) {
          console.error('DB migrations refused; looking again after a short backoff:', error.message);
          answered(there(false));
          return false;
        }
        console.error('DB unavailable; retrying after a short backoff:', error.message);
        invalidate('unavailable');
        return false;
      });
    return pending;
  }

  return {
    pool,
    background,
    ready,
    invalidate,
    readiness: () => readiness,
    migration: () => migration,
    async close() { await Promise.all([opened, openedBackground].flatMap(each => (each ? [each.end()] : []))); }
  };
}

/*
 * Readies the store when the server starts. Nobody may ask it anything for hours, and the probe a host asks (/healthz) never
 * reaches the database, so without this nothing is migrated, verified or swept, and the log does not say which store the
 * release met. Asked again every thirty seconds until it is ready, on a timer that keeps no process alive, and not once the
 * server is stopping.
 */
export async function readyAtStart(ready: () => Promise<boolean>, stopping: () => boolean): Promise<void> {
  if (stopping() || await ready()) return;
  setTimeout(() => { void readyAtStart(ready, stopping); }, START_RETRY_MS).unref();
}
