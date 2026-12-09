/*
 * An account's sign-in, its personal workspace and its session (036).
 *
 * A sign-in arrives as a session token the identity provider issued and the
 * verifier accepted (../domain/clerk-session-token.ts). It is exchanged once:
 * the token's digest is spent in the single-use guard before anything else
 * is done with it, so a token copied in transit opens nothing the second
 * time. The directory then binds the provider's subject to a principal and
 * refuses a principal that is suspended or closed. The principal's personal
 * workspace is made the first time and found every time after, one however
 * many sign-ins race to make it. The session is a new row with a new random
 * value. When the browser already holds a live session of the same principal
 * and provider session, that session is confirmed under a new value and
 * keeps its start and end; the old value stops working at once.
 *
 * A session is used while three things hold: its principal is active in the
 * epoch the session was issued in, it has not reached its end, and the
 * provider's session was shown alive within the verification window. When
 * only the last has lapsed the session asks for a fresh token rather than
 * ending, so a provider session revoked elsewhere stops this one within the
 * window. The database's clock decides all three, so two instances never
 * disagree.
 *
 * Every read of a workspace names the request's principal twice: in the
 * query, and to the database for its row-level rule, which reads nothing for
 * a query that forgot.
 */
import { randomUUID } from 'node:crypto';
import type { PoolClient, Row, TransactionalPool } from '../../../platform/persistence/queryable.ts';
import { read } from '../../../platform/values/fields.ts';
import { PRINCIPAL_ID } from '../domain/account-identity.ts';
import {
  ACCOUNT_PROVIDER, ACCOUNT_PROVIDER_SESSION, accountScopeKey, accountSessionHash, accountSubject, newAccountSessionValue, type AccountSignIn
} from '../domain/account-binding.ts';
import type { Admission, AdmissionRequest } from './identity-directory.ts';

/* How long a provider session is taken as alive after it was shown so, and the longest a session is ever used. */
export const ACCOUNT_VERIFIED_SECONDS = 600;
export const ACCOUNT_SESSION_SECONDS = 12 * 60 * 60;
/* A token is spent until this long after it expires, which covers the verifier's allowance for clock skew. */
const TOKEN_GUARD_GRACE_SECONDS = 120;
/* A session's last use is written at most this often. */
const SEEN_EVERY_SECONDS = 60;

export interface AccountSessionDeps {
  readonly pool: () => TransactionalPool;
  readonly directory: { admit(request: AdmissionRequest): Promise<Admission> };
  readonly guards: { consumeOnce(claim: { readonly kind: string; readonly key: string; readonly expiresAt: number }): Promise<boolean> };
  readonly verifiedSeconds?: number;
  readonly sessionSeconds?: number;
}

export interface AccountWorkspace {
  readonly workspaceId: string;
  readonly kind: string;
  readonly role: string;
  readonly createdAt: string;
}

export interface AccountView {
  readonly principalId: string;
  readonly provider: string;
  readonly authority: string;
  readonly subject: string;
  readonly workspace: AccountWorkspace;
}

export interface SignedIn {
  readonly account: AccountView;
  /* The value to set in the browser: a new one for every sign-in and every confirmation. */
  readonly sessionValue: string;
  readonly expiresAt: string;
  readonly verifiedUntil: string;
}

export interface AccountSessionState {
  readonly principalId: string;
  readonly workspaceId: string;
  readonly providerSession: string;
  /* Whether the provider's session was shown alive within the window; when not, a fresh token is asked for. */
  readonly verified: boolean;
  readonly expiresAt: string;
  readonly verifiedUntil: string;
}

/* A workspace id: a lower-case UUID, as the database writes it. */
const WORKSPACE_ID = PRINCIPAL_ID;
const refusal = (status: number, code: string, message: string) => Object.assign(new Error(message), { status, code });
const rowsOf = (outcome: { readonly rows?: readonly Row[] }): readonly Row[] => outcome.rows ?? [];
const text = (row: Row | undefined, column: string): string => String(read(row, column) ?? '');
const iso = (row: Row | undefined, column: string): string => {
  const value = read(row, column);
  return value instanceof Date ? value.toISOString() : String(value ?? '');
};

function seconds(value: unknown, fallback: number, what: string): number {
  if (value === undefined) return fallback;
  const number = Number(value);
  if (!Number.isSafeInteger(number) || number < 1) throw new RangeError(`${what} is a whole number of seconds, at least one`);
  return number;
}

function requirePrincipal(principalId: unknown): string {
  const value = String(principalId || '');
  if (!PRINCIPAL_ID.test(value)) throw new TypeError('A principal id is a lower-case UUID');
  return value;
}

export function createAccountSessions(deps: AccountSessionDeps) {
  const verifiedSeconds = seconds(deps.verifiedSeconds, ACCOUNT_VERIFIED_SECONDS, 'The verification window');
  const sessionSeconds = seconds(deps.sessionSeconds, ACCOUNT_SESSION_SECONDS, 'A session\'s lifetime');
  if (verifiedSeconds > sessionSeconds) throw new RangeError('The verification window is no longer than a session');

  /* One transaction acting for one principal: the database's row-level rule reads the same principal the queries name. */
  async function actingFor<T>(principalId: string, work: (client: PoolClient) => Promise<T>): Promise<T> {
    const client = await deps.pool().connect();
    try {
      await client.query('BEGIN');
      await client.query(`SELECT set_config('nv.request_principal', $1, true)`, [principalId]);
      const value = await work(client);
      await client.query('COMMIT');
      return value;
    } catch (error) {
      await client.query('ROLLBACK').catch(() => {});
      throw error;
    } finally {
      client.release();
    }
  }

  const WORKSPACE_OF = `SELECT w.workspace_id, w.kind, m.role, w.created_at
      FROM nv_account_workspaces w JOIN nv_account_workspace_members m ON m.workspace_id = w.workspace_id AND m.principal_id = $1
     WHERE w.workspace_id = $2`;
  const workspaceView = (row: Row): AccountWorkspace => ({
    workspaceId: text(row, 'workspace_id'), kind: text(row, 'kind'), role: text(row, 'role'), createdAt: iso(row, 'created_at')
  });

  /* The principal's personal workspace, made the first time. Two sign-ins at once make one: the second waits on the first's row and finds it. */
  async function personalWorkspace(client: PoolClient, principalId: string): Promise<AccountWorkspace> {
    await client.query(
      `INSERT INTO nv_account_workspaces(workspace_id, kind, owner_principal_id) VALUES ($1, 'personal', $2)
       ON CONFLICT (owner_principal_id) WHERE kind = 'personal' DO NOTHING`, [randomUUID(), principalId]);
    const workspaceId = text(rowsOf(await client.query(
      `SELECT workspace_id FROM nv_account_workspaces WHERE owner_principal_id = $1 AND kind = 'personal'`, [principalId]))[0], 'workspace_id');
    await client.query(
      `INSERT INTO nv_account_workspace_members(workspace_id, principal_id, role) VALUES ($1, $2, 'owner')
       ON CONFLICT (workspace_id, principal_id) DO NOTHING`, [workspaceId, principalId]);
    const row = rowsOf(await client.query(WORKSPACE_OF, [principalId, workspaceId]))[0];
    if (!row) throw new Error('The personal workspace was made and could not be read back');
    return workspaceView(row);
  }

  /*
   * Exchanges a verified sign-in for a session. The token is spent first: a
   * guard that cannot answer refuses the sign-in, and a token spent already
   * is refused whatever else is true.
   */
  async function signIn(input: { readonly signIn: AccountSignIn; readonly token: string; readonly presented?: unknown }): Promise<SignedIn> {
    const { signIn: verified, token } = input;
    if (!ACCOUNT_PROVIDER_SESSION.test(String(verified && verified.providerSession))) throw new TypeError('A sign-in names the provider\'s session');
    const subject = accountSubject(verified);
    const expiresAt = (Number(verified.tokenExpiresAt) + TOKEN_GUARD_GRACE_SECONDS) * 1000;
    if (!(await deps.guards.consumeOnce({ kind: 'account-token', key: String(token), expiresAt }))) {
      throw refusal(409, 'ACCOUNT_TOKEN_USED', 'This sign-in was already used. Sign in again.');
    }
    const admitted = await deps.directory.admit({ subject, issuedKey: accountScopeKey(verified), legacyKeys: [] });
    const presented = accountSessionHash(input.presented);
    return actingFor(admitted.principalId, async client => {
      /* The principal's sessions past their end go with its next sign-in, so what one account leaves behind stays bounded. */
      await client.query('DELETE FROM nv_account_sessions WHERE principal_id = $1 AND expires_at <= now()', [admitted.principalId]);
      const workspace = await personalWorkspace(client, admitted.principalId);
      const account: AccountView = {
        principalId: admitted.principalId, provider: subject.provider, authority: subject.authority, subject: subject.subject, workspace
      };
      if (presented) {
        /*
         * The browser's own live session of this principal and provider session is verified again under a new value,
         * keeping its start and its end: a copy of the old value stops working now, not when the session ends.
         */
        const held = rowsOf(await client.query(
          `SELECT 1 FROM nv_account_sessions
            WHERE session_hash = $1 AND principal_id = $2 AND session_epoch = $3 AND provider_session = $4 AND expires_at > now()
            FOR UPDATE`,
          [presented, admitted.principalId, admitted.sessionEpoch, verified.providerSession]))[0];
        if (held) {
          const sessionValue = newAccountSessionValue();
          const renewed = rowsOf(await client.query(
            `INSERT INTO nv_account_sessions(session_hash, principal_id, session_epoch, workspace_id, provider, authority, provider_session,
                                             created_at, verified_until, expires_at)
             SELECT $2, principal_id, session_epoch, workspace_id, provider, authority, provider_session,
                    created_at, least(now() + make_interval(secs => $3), expires_at), expires_at
               FROM nv_account_sessions WHERE session_hash = $1
             RETURNING expires_at, verified_until`,
            [presented, accountSessionHash(sessionValue), verifiedSeconds]))[0];
          await client.query('DELETE FROM nv_account_sessions WHERE session_hash = $1', [presented]);
          return { account, sessionValue, expiresAt: iso(renewed, 'expires_at'), verifiedUntil: iso(renewed, 'verified_until') };
        }
        /* Any other session the browser held ends: a sign-in as someone else does not leave the last one open behind it. */
        await client.query('DELETE FROM nv_account_sessions WHERE session_hash = $1', [presented]);
      }
      const sessionValue = newAccountSessionValue();
      const created = rowsOf(await client.query(
        `INSERT INTO nv_account_sessions(session_hash, principal_id, session_epoch, workspace_id, provider, authority, provider_session, verified_until, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, now() + make_interval(secs => $8), now() + make_interval(secs => $9))
         RETURNING expires_at, verified_until`,
        [accountSessionHash(sessionValue), admitted.principalId, admitted.sessionEpoch, workspace.workspaceId, ACCOUNT_PROVIDER, subject.authority,
          verified.providerSession, verifiedSeconds, sessionSeconds]))[0];
      return { account, sessionValue, expiresAt: iso(created, 'expires_at'), verifiedUntil: iso(created, 'verified_until') };
    }).catch((error: unknown) => {
      /* The principal was suspended or signed out between its admission and its session: the sign-in is refused, and may be tried again. */
      if (/NV_ACCOUNT_SESSION_STANDING/.test(String(read(error, 'message')))) throw refusal(401, 'ACCOUNT_SIGNED_OUT', 'Sign in again.');
      throw error;
    });
  }

  /* The session a browser's value opens, or null. The principal's standing is read in the same statement. */
  async function session(value: unknown): Promise<AccountSessionState | null> {
    const hash = accountSessionHash(value);
    if (!hash) return null;
    const row = rowsOf(await deps.pool().query(
      `SELECT s.principal_id, s.workspace_id, s.provider_session, s.expires_at, s.verified_until, s.verified_until > now() AS verified,
              s.last_seen_at < now() - make_interval(secs => $2) AS stale
         FROM nv_account_sessions s
         JOIN nv_identity_principals p ON p.principal_id = s.principal_id AND p.status = 'active' AND p.session_epoch = s.session_epoch
        WHERE s.session_hash = $1 AND s.expires_at > now()`, [hash, SEEN_EVERY_SECONDS]))[0];
    if (!row) return null;
    if (read(row, 'stale') === true) {
      try {
        await deps.pool().query('UPDATE nv_account_sessions SET last_seen_at = now() WHERE session_hash = $1', [hash]);
      } catch (error) {
        /* The principal stopped being active since the read: the session is gone with it. */
        if (/NV_ACCOUNT_SESSION_STANDING/.test(String(read(error, 'message')))) return null;
        throw error;
      }
    }
    return {
      principalId: text(row, 'principal_id'), workspaceId: text(row, 'workspace_id'), providerSession: text(row, 'provider_session'),
      verified: read(row, 'verified') === true, expiresAt: iso(row, 'expires_at'), verifiedUntil: iso(row, 'verified_until')
    };
  }

  /* Ends the session a browser's value opens. Ending one that is gone already is not an error. */
  async function signOut(value: unknown): Promise<boolean> {
    const hash = accountSessionHash(value);
    if (!hash) return false;
    const outcome = await deps.pool().query('DELETE FROM nv_account_sessions WHERE session_hash = $1', [hash]);
    return Number(outcome.rowCount) > 0;
  }

  /* What the account is, as the session's principal sees it. */
  async function account(state: Pick<AccountSessionState, 'principalId' | 'workspaceId'>): Promise<AccountView | null> {
    const principalId = requirePrincipal(state.principalId);
    return actingFor(principalId, async client => {
      const identity = rowsOf(await client.query(
        `SELECT provider, authority, subject FROM nv_external_identities WHERE principal_id = $1 AND provider = $2 ORDER BY linked_at LIMIT 1`,
        [principalId, ACCOUNT_PROVIDER]))[0];
      const workspace = rowsOf(await client.query(WORKSPACE_OF, [principalId, state.workspaceId]))[0];
      if (!identity || !workspace) return null;
      return {
        principalId, provider: text(identity, 'provider'), authority: text(identity, 'authority'), subject: text(identity, 'subject'),
        workspace: workspaceView(workspace)
      };
    });
  }

  /* A workspace the principal is a member of, or null: one it is not a member of and one that does not exist read alike. */
  async function workspace(principalId: string, workspaceId: unknown): Promise<AccountWorkspace | null> {
    const id = String(workspaceId || '');
    if (!WORKSPACE_ID.test(id)) return null;
    const row = await actingFor(requirePrincipal(principalId), async client => rowsOf(await client.query(WORKSPACE_OF, [principalId, id]))[0]);
    return row ? workspaceView(row) : null;
  }

  /* Sessions past their end, a bounded slice at a time. */
  async function sweepEnded(limit = 500): Promise<number> {
    const outcome = await deps.pool().query(
      `DELETE FROM nv_account_sessions WHERE session_hash IN (
         SELECT session_hash FROM nv_account_sessions WHERE expires_at <= now() ORDER BY expires_at LIMIT $1 FOR UPDATE SKIP LOCKED)`,
      [Math.max(1, Math.min(5000, Math.floor(Number(limit)) || 500))]);
    return Number(outcome.rowCount) || 0;
  }

  return Object.freeze({ signIn, session, signOut, account, workspace, sweepEnded, verifiedSeconds, sessionSeconds });
}

export type AccountSessions = ReturnType<typeof createAccountSessions>;
