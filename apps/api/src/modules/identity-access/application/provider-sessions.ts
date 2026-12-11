/*
 * The provider session: the accounts a person has signed in with, and where
 * that is kept between requests.
 *
 * Three places, by deployment. With a database, the cookie carries only a
 * session id and the session is a row in nv_sessions, sealed. In the hosted
 * alpha the row is the privacy store's, owned by the tester whose alpha
 * session made it, and written through the store so that two requests writing
 * at once merge rather than overwrite (../domain/hosted-session-merge.ts).
 * Without a database the cookie carries the session itself, bounded by the
 * local session policy.
 *
 * A store that cannot answer is unavailable, never empty: read as "no
 * session", a fault let a sign-in delete the row it could not read. A session
 * that has ended reads as none, and a write to one is refused.
 *
 * A database's own session is read with what the identity directory says of
 * the scopes its accounts carry. An account is served only while its scope is
 * owned by the principal it was issued to, in that principal's current session
 * epoch; one that is not is left out of the session as read, and if it was the
 * selected account the session reads as none, so the person signs in again.
 * The read that cannot be answered fails. The database refuses such a row that
 * carries a scope no active principal owns, and that refusal is answered as an
 * ended session. Without a database there is no directory, and an account is
 * served only if its key is the one its provider ids derive. The alpha's
 * session is its tester's, through the alpha's own tables.
 *
 * Where accounts sign in with the identity provider (G1a), there is no
 * provider session at all: none is read, whatever cookie the request
 * carries -- one a deployment with GitHub sign-in wrote on the same database
 * included -- and none is written, so no route behind these sessions opens
 * for a GitHub credential. It is the server's refusal, not the page's.
 */
import { randomBytes } from 'node:crypto';
import { read, type Fields } from '../../../platform/values/fields.ts';
import {
  carriesIdentity, currentBinding, githubSession, holdsAccounts, identityKey, isGithubAccount, persistedSession, providerIdentityKey,
  PRINCIPAL_ID, type AccountLike, type ScopeStanding, type SessionAccounts
} from '../domain/account-identity.ts';
import { recomputeHostedSessionMutation, type HostedSession } from '../domain/hosted-session-merge.ts';
import { githubSignInClosedRefusal } from '../domain/account-binding.ts';

/* The session the request read in the hosted alpha, and the store's revision of it, kept on the request for its write. */
export const HOSTED_SESSION_BASE = Symbol('hosted provider session base');
export const HOSTED_SESSION_REVISION = Symbol('hosted provider session revision');

type Session = SessionAccounts & HostedSession;
/* A provider session sessionOf answers: one it found holding a list of accounts. */
export type SignedInSession = Session & { accounts: Fields[] };
/* The response a session is written to: its cookie is set on it. */
export interface SessionResponse { setHeader(name: string, value: string): unknown }

interface SessionRequest {
  readonly headers: { readonly cookie?: string | undefined };
  alpha?: { readonly testerId?: string } | null;
  session?: unknown;
  [HOSTED_SESSION_BASE]?: unknown;
  [HOSTED_SESSION_REVISION]?: unknown;
}

interface Queryable {
  query(text: string, values?: readonly unknown[]): Promise<{ readonly rows: readonly Record<string, unknown>[]; readonly rowCount: number | null }>;
}

interface OwnedSession {
  readonly session: Session;
  readonly revision: unknown;
}

export interface ProviderSessionDeps {
  /* Whether the deployment keeps sessions in a database; fixed at startup. */
  readonly databaseConfigured: boolean;
  readonly ready: () => Promise<boolean>;
  readonly pool: () => Queryable;
  readonly config: { readonly enabled: boolean };
  /* Accounts sign in with the identity provider here, and GitHub sign-in is closed: no provider session is read or written. */
  readonly githubSignInClosed: boolean;
  readonly privacyStore: {
    readHostedProviderSession(input: { testerId: string; sessionId: string }): Promise<OwnedSession>;
    mutateHostedProviderSession(input: { testerId: string; sessionId: string; mutate(current: Session): Session }): Promise<OwnedSession>;
  } | null;
  readonly seal: (value: unknown) => string;
  readonly unseal: (text: string) => unknown;
  readonly readCookie: (req: SessionRequest, name: string) => string | null;
  readonly writeCookie: (res: SessionResponse, value: string, maxAge?: number) => void;
  readonly localSessionPolicy: {
    prepare(data: unknown): { readonly lifetime: { readonly expiresAt: number } };
    valid(session: unknown): boolean;
    revoke(session: unknown): void;
  };
  /* Ends the live streams a session holds open (Pulsar's live hub). */
  readonly closeLiveSessions: (sessionIds: string[], reason?: string) => unknown;
}

const failure = (message: string, fields: Record<string, unknown>) => Object.assign(new Error(message), fields);

/*
 * A standard session and, in the same read, what the directory says of the
 * scopes it carries: for each scope an active principal owns, the principal
 * and its session epoch. A scope that is held, retired or another state of
 * affairs is simply not answered.
 */
const SESSION_WITH_STANDING = `SELECT session.data,
    coalesce((SELECT jsonb_agg(jsonb_build_object('k', scope.scope_key, 'p', scope.principal_id, 'e', principal.session_epoch))
                FROM nv_identity_scopes scope
                JOIN nv_identity_principals principal ON principal.principal_id=scope.principal_id
               WHERE scope.scope_key=ANY(session.identity_keys) AND scope.state='owned' AND principal.status='active'), '[]'::jsonb) AS standing
  FROM nv_sessions session WHERE session.sid=$1`;

/*
 * The store's refusals of an owned provider session, as answers rather than
 * server faults. An ended session is handled by the caller (it is no session);
 * these are the rest: a session another tester holds, and a tester whose
 * access is gone or whose data is being deleted.
 */
export function ownedSessionRefusal(error: unknown): unknown {
  const code = error && (error as { readonly code?: unknown }).code;
  if (code === 'ALPHA_PROVIDER_SESSION_OWNERSHIP_CONFLICT') {
    return failure('This sign-in belongs to another alpha session', { status: 403, code });
  }
  if (code === 'ALPHA_TESTER_REVOKED' || code === 'ALPHA_TESTER_UNAVAILABLE') {
    return failure('Alpha access is required', { status: 401, code: 'ALPHA_ACCESS_REQUIRED' });
  }
  if (code === 'ALPHA_TESTER_DELETING') {
    return failure('Alpha data deletion is in progress', { status: 409, code });
  }
  /* The directory's decision about a scope or its principal stands in the alpha too: the database refused the session. */
  if (/NV_SESSION_SCOPE_UNOWNED/.test(String(read(error, 'message')))) {
    return failure('This account\'s records are held for review. Contact the operator.', { status: 409, code: 'IDENTITY_SCOPE_HELD' });
  }
  return error;
}

/*
 * An account this alpha access disconnected keeps its cleanup evidence, and is
 * not bound to the access again. That is a refusal with a way forward, made
 * before anything was connected -- not a fault to retry.
 */
export function alphaConnectionRefusal(error: unknown): unknown {
  const code = error && (error as { readonly code?: unknown }).code;
  if (code === 'ALPHA_PROVIDER_LIFECYCLE_STARTED' || code === 'ALPHA_PROVIDER_BINDING_CONFLICT') {
    return failure('This GitHub account was disconnected from this alpha access and cannot be connected to it again.', {
      status: 409,
      code: 'ALPHA_PROVIDER_IDENTITY_RETIRED',
      providerChanged: false,
      safeState: 'Nothing was connected. The disconnected account stays disconnected.',
      nextAction: 'Sign in with another GitHub account, or end the alpha session and ask the operator for a new invitation to use this one.'
    });
  }
  if (code === 'ALPHA_PROVIDER_ACCOUNT_CAPACITY') {
    return failure('This session already holds the most accounts it can. Remove one first.', {
      status: 409, code, providerChanged: false, safeState: 'Nothing was connected.'
    });
  }
  return ownedSessionRefusal(error);
}

export function createProviderSessions(deps: ProviderSessionDeps) {
  const { databaseConfigured, config, seal, unseal, readCookie, writeCookie, localSessionPolicy } = deps;
  const cookieOf = (req: SessionRequest) => unseal(readCookie(req, 'nv_session') || '') as { sid?: unknown; [field: string]: unknown } | null;

  async function setSession(req: SessionRequest, res: SessionResponse, input: unknown, { createNew = false } = {}): Promise<void> {
    if (deps.githubSignInClosed) throw githubSignInClosedRefusal();
    const data = persistedSession(input) as Session;
    if (databaseConfigured) {
      if (!(await deps.ready())) throw failure('Session database is temporarily unavailable', { status: 503 });
      let sid: string | null = null;
      const cur = cookieOf(req);
      if (!createNew && cur && cur.sid) sid = cur.sid as string;
      const existingSid = Boolean(sid);
      if (!sid) sid = randomBytes(24).toString('hex');
      if (config.enabled) {
        if (!req.alpha || !req.alpha.testerId || !cur || !cur.sid) {
          throw failure('Owned provider session is unavailable', {
            status: 401, code: 'ALPHA_PROVIDER_SESSION_UNAVAILABLE'
          });
        }
        const base = (req[HOSTED_SESSION_BASE] || structuredClone(data)) as Session;
        const result = await deps.privacyStore!.mutateHostedProviderSession({
          testerId: req.alpha.testerId,
          sessionId: sid,
          mutate(current) {
            return recomputeHostedSessionMutation(base, data, current);
          }
        }).catch((error: unknown) => {
          /* Ended between the read and this write: signed out, as on the read. */
          if (error && (error as { readonly code?: unknown }).code === 'ALPHA_PROVIDER_SESSION_UNAVAILABLE') throw Object.assign(error as object, { status: 401 });
          throw ownedSessionRefusal(error);
        });
        req.session = result.session;
        req[HOSTED_SESSION_BASE] = structuredClone(result.session);
        req[HOSTED_SESSION_REVISION] = result.revision;
        writeCookie(res, seal({ sid }));
        return;
      }
      /* The scopes the session acts through: its GitHub accounts'. A retired account acts through none. */
      const acting = (Array.isArray(data.accounts) ? data.accounts as AccountLike[] : []).filter(isGithubAccount);
      const identityKeys = [...new Set(acting.map(identityKey))];
      /* The principals those scopes were issued to. The database refuses a session that does not name the owner of each scope it carries. */
      const principalIds = [...new Set(acting.map(account => account.principalId).filter((id): id is string => typeof id === 'string' && PRINCIPAL_ID.test(id)))];
      const ended = () => failure('This session ended. Sign in again.', { status: 401, code: 'SESSION_REVOKED' });
      /* The database's refusal of a scope no active principal owns: the identity ended while the request ran. */
      const unowned = (error: unknown): never => {
        if (/NV_SESSION_SCOPE_UNOWNED/.test(String(read(error, 'message')))) throw ended();
        throw error;
      };
      if (existingSid) {
        const saved = await deps.pool().query(
          `UPDATE nv_sessions SET data=$2,identity_keys=$3::text[],principal_ids=$4::uuid[],revision=revision+1,updated=now() WHERE sid=$1`,
          [sid, seal(data), identityKeys, principalIds]
        ).catch(unowned);
        if (!saved.rowCount) throw ended();
      } else {
        await deps.pool().query('INSERT INTO nv_sessions (sid,data,identity_keys,principal_ids,updated) VALUES ($1,$2,$3::text[],$4::uuid[],now())', [sid, seal(data), identityKeys, principalIds]).catch(unowned);
      }
      /*
       * The request carries what was written, as on the other two paths: a
       * route that reads its session after writing it -- the App's setup,
       * finding the account it just added -- reads the session as stored.
       */
      req.session = data;
      writeCookie(res, seal({ sid }));
      return;
    }
    const bounded = localSessionPolicy.prepare(data);
    // Retain the original lifetime through security/account session writes.
    req.session = bounded;
    writeCookie(res, seal(bounded), Math.max(0, Math.ceil((bounded.lifetime.expiresAt - Date.now()) / 1000)));
  }

  /* The session id the request's cookie carries, or ''. */
  function sessionIdFromRequest(req: SessionRequest): string {
    const current = cookieOf(req);
    return current && typeof current.sid === 'string' ? current.sid : '';
  }

  async function destroySession(req: SessionRequest, res: SessionResponse): Promise<void> {
    const sid = sessionIdFromRequest(req);
    if (sid && databaseConfigured) {
      if (!(await deps.ready())) throw failure('Session database is temporarily unavailable; sign-out was not completed', { status: 503 });
      await deps.pool().query('DELETE FROM nv_sessions WHERE sid=$1', [sid]);
    }
    if (!databaseConfigured) localSessionPolicy.revoke(cookieOf(req));
    if (sid) deps.closeLiveSessions([sid], 'session-ended');
    writeCookie(res, '', 0);
  }

  /*
   * The session without the GitHub accounts that are no longer who the
   * directory says -- or, where there is no directory, whose key their own
   * provider ids do not derive -- or null when the selected account is one of them.
   */
  function current(session: Session | null, standing: ReadonlyMap<string, ScopeStanding> | null): Session | null {
    if (!session || !holdsAccounts(session)) return session;
    const held: AccountLike[] = session.accounts;
    const served = (account: AccountLike): boolean => {
      if (!isGithubAccount(account)) return true;
      if (!carriesIdentity(account)) return false;
      if (!standing) return identityKey(account) === providerIdentityKey(account, { perAuthorizer: true });
      return currentBinding(account, standing.get(identityKey(account)));
    };
    const accounts = held.filter(served);
    if (accounts.length === held.length) return session;
    const selected = held[Math.min(Math.max(Number(session.active) || 0, 0), held.length - 1)];
    const index = selected ? accounts.indexOf(selected) : -1;
    if (index < 0) return null;
    return { ...session, accounts, active: index };
  }
  async function sessionOf(req: SessionRequest, { retainRetiredAccounts = false } = {}): Promise<SignedInSession | null> {
    const supported = (session: Session | null) => (retainRetiredAccounts && session && holdsAccounts(session) && session.accounts.length
      ? session
      : githubSession(session));
    if (deps.githubSignInClosed) return null;
    const s = cookieOf(req);
    if (!s) return null;
    if (databaseConfigured && !s.sid) return null;
    if (s.sid) {
      if (!(await deps.ready())) throw failure('Session database is temporarily unavailable', { status: 503 });
      if (config.enabled) {
        if (!req.alpha || !req.alpha.testerId) {
          throw failure('Alpha access is required', { status: 401, code: 'ALPHA_ACCESS_REQUIRED' });
        }
        let owned: OwnedSession;
        try {
          owned = await deps.privacyStore!.readHostedProviderSession({
            testerId: req.alpha.testerId,
            sessionId: s.sid as string
          });
        } catch (error) {
          if (error && (error as { readonly code?: unknown }).code === 'ALPHA_PROVIDER_SESSION_UNAVAILABLE') return null;
          throw ownedSessionRefusal(error);
        }
        req[HOSTED_SESSION_BASE] = structuredClone(owned.session);
        req[HOSTED_SESSION_REVISION] = owned.revision;
        return supported(owned.session);
      }
      const r = await deps.pool().query(SESSION_WITH_STANDING, [s.sid]).catch(() => {
        throw failure('Session database is temporarily unavailable', { status: 503 });
      });
      const row = r.rows[0];
      if (!row) return null;
      const d = unseal(row.data as string) as Session | null;
      if (!d || !Array.isArray(d.accounts) || !d.accounts.length) return null;
      const standing = new Map<string, ScopeStanding>();
      const answered = row.standing;
      for (const entry of Array.isArray(answered) ? answered : []) {
        standing.set(String(read(entry, 'k')), { principalId: String(read(entry, 'p')), sessionEpoch: Number(read(entry, 'e')) });
      }
      return supported(current(d, standing));
    }
    if (!localSessionPolicy.valid(s)) return null;
    if (Array.isArray(s.accounts) && s.accounts.length) return supported(current(s as Session, null));
    return null;
  }

  return { setSession, sessionOf, destroySession, sessionIdFromRequest };
}

export type ProviderSessions = ReturnType<typeof createProviderSessions>;
