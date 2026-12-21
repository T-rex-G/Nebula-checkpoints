/*
 * The API answers only while its database is ready (ADR-103).
 *
 * Readiness used to be something the health endpoint reported and nothing
 * acted on: a release whose schema did not match its database answered 503
 * on /readyz and went on serving every API route against that database. A
 * release older than the schema kept signing accounts in; a release newer
 * than it failed part-way through a write. The host's health check is not a
 * boundary either: it is a probe the platform may or may not consult, and it
 * sees one instance at one moment.
 *
 * So the boundary is here. Where a database is configured, every /api
 * request waits for the database lifecycle's readiness -- a connection made,
 * and the migration state verified equal to this release's -- for at most
 * eight seconds, and is refused with 503 if it is not ready:
 *   - DATABASE_SCHEMA_MISMATCH when the verification found the database's
 *     migrations differ from this release's. Not retryable by the caller;
 *     the lifecycle checks again every fifteen seconds, so applying the
 *     right migration, or deploying the release that matches, recovers
 *     without a restart.
 *   - DATABASE_ROLE_EXCESS when the role the server connects as holds more
 *     than the runtime role, as role-grants.ts reads it: its attributes,
 *     memberships and ownership, the owners' defaults, and table or column
 *     privileges on the schema's nv_ relations. Not retryable by the caller
 *     either; running the grant statements again recovers it the same way.
 *   - DATABASE_NOT_READY when it is waking, unreachable or still being
 *     checked. Retryable.
 * Nothing behind the refusal runs, so nothing is read or written against a
 * database this release has not verified.
 *
 * Liveness (/healthz) and readiness (/readyz) stand before this step and keep
 * answering, so the operator can see the state and the host does not restart
 * an instance for a schema it cannot fix by restarting. Two reads that touch
 * no database stay open: which build is answering (GET /api/version), and
 * the trust set the signing-key monitor compares (GET /api/account/keys).
 */
import type { NextFunction, Request, RequestHandler, Response } from 'express';

export const DATABASE_READY_WAIT_MS = 8000;

export interface DatabaseReadinessOptions {
  readonly configured: boolean;
  readonly ready: () => Promise<boolean>;
  readonly state: () => string;
  readonly waitMs?: number;
}

const OPEN_READS: ReadonlySet<string> = new Set(['/version', '/account/keys']);

function within(ready: Promise<boolean>, ms: number): Promise<boolean> {
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<boolean>(resolve => { timer = setTimeout(() => resolve(false), ms); });
  return Promise.race([ready.catch(() => false), timeout]).finally(() => { if (timer) clearTimeout(timer); });
}

export function apiDatabaseReadiness(options: DatabaseReadinessOptions): RequestHandler {
  const waitMs = options.waitMs ?? DATABASE_READY_WAIT_MS;
  return function apiDatabaseReadinessStep(req: Request, res: Response, next: NextFunction): void {
    if (!options.configured) return next();
    if ((req.method === 'GET' || req.method === 'HEAD') && OPEN_READS.has(req.path)) return next();
    within(options.ready(), waitMs).then(ok => {
      if (ok) { next(); return; }
      const state = options.state();
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Retry-After', state === 'migration-mismatch' || state === 'role-excess' ? '60' : '15');
      res.status(503).json(state === 'migration-mismatch'
        ? { error: 'This release does not match its database schema; nothing was read or changed.', code: 'DATABASE_SCHEMA_MISMATCH' }
        : state === 'role-excess'
          ? { error: 'The database role may do more than this release may; nothing was read or changed.', code: 'DATABASE_ROLE_EXCESS' }
          : { error: 'The database is not ready yet; nothing was read or changed. Retry shortly.', code: 'DATABASE_NOT_READY' });
    }, next);
  };
}
