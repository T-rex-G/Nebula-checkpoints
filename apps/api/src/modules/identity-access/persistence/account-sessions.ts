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
 * many sign-ins race to make it.
 *
 * A session is one sign-in of one provider session: a principal has at most
 * one live session for each of its provider sessions (ADR-102, the logical
 * session). A sign-in for a provider session that already has one confirms
 * it under a new value, keeping its start and its end, so no confirmation --
 * not a second one racing the first, not a retry presenting a value already
 * replaced, not a second tab with no cookie yet -- starts a fresh lifetime or
 * leaves a second session open. Only when the provider session has no live
 * session does a sign-in start one. A principal's sign-ins and sign-outs are
 * taken one at a time on every instance (a transaction-scoped advisory lock),
 * so each is decided against what the last one left.
 *
 * Every value of a logical session names its lineage (037), and the
 * session's one row carries the same lineage: a confirmation keeps the
 * lineage, writes the session under the new value and removes the row of the
 * value it replaced. A value a confirmation replaced opens nothing from then
 * on, but it still names its logical session, however many confirmations
 * ago it was replaced: the browser that held it -- a tab whose cookie was
 * sent before another tab's confirmation reached it, a confirmation whose
 * answer was lost -- can still sign that session out, and a request that
 * carried it is told to confirm rather than that it is signed out, so its
 * answer does not make the browser forget the value that replaced it.
 * Nothing is kept per confirmation, so a logical session is one row however
 * long it lives and however often it is confirmed.
 *
 * Signing out ends the logical session: every row of its provider session,
 * whichever of its values, live or replaced, the browser sent. It also marks
 * the provider session signed out here at that moment, and a token of that
 * provider session issued before the mark is refused while it could still be
 * accepted: an exchange already on its way when the person signed out cannot
 * open the session again.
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
import type { PoolClient, Queryable, Row } from '../../../platform/persistence/queryable.ts';
import { read } from '../../../platform/values/fields.ts';
import { PRINCIPAL_ID } from '../domain/account-identity.ts';
import {
  ACCOUNT_PROVIDER, ACCOUNT_PROVIDER_SESSION, accountScopeKey, accountSessionHash, accountSessionLineage, accountSubject, newAccountSessionLineage,
  newAccountSessionValue, type AccountSignIn
} from '../domain/account-binding.ts';
import { guardKeyFor } from '../../../platform/rate-limit/single-use-store.ts';
import type { Admission, AdmissionRequest } from './identity-directory.ts';

/* How long a provider session is taken as alive after it was shown so, and the longest a session is ever used. */
export const ACCOUNT_VERIFIED_SECONDS = 600;
export const ACCOUNT_SESSION_SECONDS = 12 * 60 * 60;
/* A token is spent until this long after it expires, which covers the verifier's allowance for clock skew. */
const TOKEN_GUARD_GRACE_SECONDS = 120;
/* A session's last use is written at most this often. */
const SEEN_EVERY_SECONDS = 60;
/*
 * A principal's sign-ins and sign-outs are serialized by a transaction-scoped
 * advisory lock in this space, keyed by the principal. Two principals that
 * share a key wait on each other and nothing else.
 */
const SESSION_LOCK_SPACE = 1853252979;
/*
 * How long a sign-out's mark is kept: past the longest a token of the provider
 * session issued before it could still be accepted (the verifier's lifetime
 * bound and clock allowance), with the guard's own grace on top.
 */
const SIGNED_OUT_MARK_SECONDS = 300 + 5 + TOKEN_GUARD_GRACE_SECONDS;
/* A token issued this close after a sign-out is taken as issued before it: the provider's clock and the database's may disagree. */
const SIGNED_OUT_SKEW_SECONDS = 5;
/*
 * A release before lineage kept a value a confirmation replaced as a row of
 * its own, with this verification time, which no session ever has: such a
 * row opens nothing and is never confirmed, and it names its logical session
 * to a sign-out until the session's next confirmation or its end. None is
 * written now.
 */
const REPLACED = `'-infinity'::timestamptz`;
/* The single-use guard's key for a provider session's sign-out mark. A token never holds a unit separator, so no token's key is one of these. */
const signedOutKey = (principalId: string, providerSession: string) => guardKeyFor('account-token', `signed-out\u001f${principalId}\u001f${providerSession}`);

/* A connection of the pool that can be closed instead of given back, as the driver's release(destroy) does. */
export interface AccountSessionClient extends PoolClient {
  release(destroy?: boolean): void;
}

export interface AccountSessionPool extends Queryable {
  connect(): Promise<AccountSessionClient>;
}

export interface AccountSessionDeps {
  readonly pool: () => AccountSessionPool;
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

/* What a value a confirmation replaced reads as while its logical session lives: it opens nothing, and the session is not ended. */
export interface SupersededSession {
  readonly superseded: true;
}
const SUPERSEDED: SupersededSession = Object.freeze({ superseded: true });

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
    return inTransaction(async client => {
      await client.query(`SELECT set_config('nv.request_principal', $1, true)`, [principalId]);
      return work(client);
    });
  }

  /*
   * One transaction on one connection. The principal is set for the
   * transaction alone, so a commit or a rollback clears it. A connection
   * whose rollback failed may still be inside the transaction, its principal
   * set: it is closed rather than given back to the pool.
   */
  async function inTransaction<T>(work: (client: PoolClient) => Promise<T>): Promise<T> {
    const client = await deps.pool().connect();
    let unsettled = false;
    try {
      await client.query('BEGIN');
      const value = await work(client);
      await client.query('COMMIT');
      return value;
    } catch (error) {
      try { await client.query('ROLLBACK'); } catch { unsettled = true; }
      throw error;
    } finally {
      client.release(unsettled);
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
    const presentedLineage = accountSessionLineage(input.presented);
    const principalId = admitted.principalId;
    const providerSession = verified.providerSession;
    return actingFor(principalId, async client => {
      await client.query('SELECT pg_advisory_xact_lock($1, hashtext($2))', [SESSION_LOCK_SPACE, principalId]);
      /* A token issued before its provider session was signed out here opens nothing, on any instance. */
      const mark = rowsOf(await client.query(
        `SELECT extract(epoch FROM consumed_at)::float8 AS at FROM nv_single_use_guards
          WHERE guard_kind = 'account-token' AND guard_key = $1 AND expires_at > now()`, [signedOutKey(principalId, providerSession)]))[0];
      if (mark && !(Number(verified.issuedAt) > Number(read(mark, 'at')) + SIGNED_OUT_SKEW_SECONDS)) {
        throw refusal(401, 'ACCOUNT_SIGNED_OUT', 'This sign-in ended. Sign in again.');
      }
      /* The principal's sessions past their end go with its next sign-in, so what one account leaves behind stays bounded. */
      await client.query('DELETE FROM nv_account_sessions WHERE principal_id = $1 AND expires_at <= now()', [principalId]);
      const workspace = await personalWorkspace(client, principalId);
      const account: AccountView = {
        principalId, provider: subject.provider, authority: subject.authority, subject: subject.subject, workspace
      };
      /* The provider session's live logical session, if it has one, and its lineage. */
      const liveRow = rowsOf(await client.query(
        `SELECT session_hash, lineage FROM nv_account_sessions
          WHERE principal_id = $1 AND session_epoch = $2 AND provider_session = $3 AND expires_at > now() AND verified_until <> ${REPLACED}
          ORDER BY created_at LIMIT 1 FOR UPDATE`,
        [principalId, admitted.sessionEpoch, providerSession]))[0];
      const live = text(liveRow, 'session_hash');
      /*
       * Any other session the browser held ends, whole: a sign-in as someone else, or in another provider session, leaves nothing
       * of it open behind it, whichever of its values the browser sent. A value of this provider session is this session's own.
       */
      if (presentedLineage) {
        await client.query('DELETE FROM nv_account_sessions WHERE lineage = $1 AND NOT (principal_id = $2 AND provider_session = $3)',
          [presentedLineage, principalId, providerSession]);
      } else if (presented && presented !== live) {
        await client.query(
          `DELETE FROM nv_account_sessions ended USING nv_account_sessions held
            WHERE held.session_hash = $1 AND NOT (held.principal_id = $2 AND held.provider_session = $3)
              AND ended.principal_id = held.principal_id AND ended.provider_session = held.provider_session`,
          [presented, principalId, providerSession]);
      }
      if (live) {
        /*
         * Confirmed under a new value of the same lineage, keeping its start and its end. The row of the value it replaces goes:
         * every earlier value stops opening the session now, and still names it by its lineage. The session stays one row.
         */
        const sessionValue = newAccountSessionValue(text(liveRow, 'lineage'));
        const sessionHash = accountSessionHash(sessionValue);
        const renewed = rowsOf(await client.query(
          `INSERT INTO nv_account_sessions(session_hash, lineage, principal_id, session_epoch, workspace_id, provider, authority, provider_session,
                                           created_at, verified_until, expires_at)
           SELECT $2, lineage, principal_id, session_epoch, workspace_id, provider, authority, provider_session,
                  created_at, least(now() + make_interval(secs => $3), expires_at), expires_at
             FROM nv_account_sessions WHERE session_hash = $1
           RETURNING expires_at, verified_until`,
          [live, sessionHash, verifiedSeconds]))[0];
        await client.query('DELETE FROM nv_account_sessions WHERE principal_id = $1 AND provider_session = $2 AND session_hash <> $3',
          [principalId, providerSession, sessionHash]);
        return { account, sessionValue, expiresAt: iso(renewed, 'expires_at'), verifiedUntil: iso(renewed, 'verified_until') };
      }
      /* A new logical session, of a new lineage; whatever the provider session left behind (an ended one, one of an earlier epoch) goes first. */
      await client.query('DELETE FROM nv_account_sessions WHERE principal_id = $1 AND provider_session = $2', [principalId, providerSession]);
      const lineage = newAccountSessionLineage();
      const sessionValue = newAccountSessionValue(lineage);
      const created = rowsOf(await client.query(
        `INSERT INTO nv_account_sessions(session_hash, lineage, principal_id, session_epoch, workspace_id, provider, authority, provider_session,
                                         verified_until, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now() + make_interval(secs => $9), now() + make_interval(secs => $10))
         RETURNING expires_at, verified_until`,
        [accountSessionHash(sessionValue), lineage, principalId, admitted.sessionEpoch, workspace.workspaceId, ACCOUNT_PROVIDER, subject.authority,
          providerSession, verifiedSeconds, sessionSeconds]))[0];
      return { account, sessionValue, expiresAt: iso(created, 'expires_at'), verifiedUntil: iso(created, 'verified_until') };
    }).catch((error: unknown) => {
      /* The principal was suspended or signed out between its admission and its session: the sign-in is refused, and may be tried again. */
      if (/NV_ACCOUNT_SESSION_STANDING/.test(String(read(error, 'message')))) throw refusal(401, 'ACCOUNT_SIGNED_OUT', 'Sign in again.');
      throw error;
    });
  }

  /*
   * The session a browser's value opens; SUPERSEDED for a value a confirmation replaced while its logical session lives; or null.
   * The principal's standing is read in the same statement.
   */
  async function session(value: unknown): Promise<AccountSessionState | SupersededSession | null> {
    const hash = accountSessionHash(value);
    if (!hash) return null;
    const row = rowsOf(await deps.pool().query(
      `SELECT s.principal_id, s.workspace_id, s.provider_session, s.expires_at, s.verified_until, s.verified_until > now() AS verified,
              s.last_seen_at < now() - make_interval(secs => $2) AS stale
         FROM nv_account_sessions s
         JOIN nv_identity_principals p ON p.principal_id = s.principal_id AND p.status = 'active' AND p.session_epoch = s.session_epoch
        WHERE s.session_hash = $1 AND s.expires_at > now() AND s.verified_until <> ${REPLACED}`, [hash, SEEN_EVERY_SECONDS]))[0];
    if (!row) {
      const lineage = accountSessionLineage(value);
      if (!lineage) return null;
      const lives = rowsOf(await deps.pool().query(
        `SELECT 1 FROM nv_account_sessions s
           JOIN nv_identity_principals p ON p.principal_id = s.principal_id AND p.status = 'active' AND p.session_epoch = s.session_epoch
          WHERE s.lineage = $1 AND s.expires_at > now() AND s.verified_until <> ${REPLACED} LIMIT 1`, [lineage])).length > 0;
      return lives ? SUPERSEDED : null;
    }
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

  /*
   * Ends the logical session a browser's value belongs to, the value live or
   * replaced, found by its digest or by the lineage it names: every row of its
   * provider session, under the principal's lock, so a confirmation of the
   * same session on another instance either finished before (and the value it
   * set is ended here) or waits and then meets the mark. Ending one that is
   * gone already is not an error.
   */
  async function signOut(value: unknown): Promise<boolean> {
    const hash = accountSessionHash(value);
    if (!hash) return false;
    const lineage = accountSessionLineage(value);
    return inTransaction(async client => {
      const held = rowsOf(await client.query(
        `SELECT principal_id, provider_session FROM nv_account_sessions WHERE session_hash = $1 OR lineage = $2
          ORDER BY session_hash = $1 DESC LIMIT 1`, [hash, lineage]))[0];
      if (!held) return false;
      const principalId = text(held, 'principal_id');
      const providerSession = text(held, 'provider_session');
      await client.query('SELECT pg_advisory_xact_lock($1, hashtext($2))', [SESSION_LOCK_SPACE, principalId]);
      const outcome = await client.query('DELETE FROM nv_account_sessions WHERE principal_id = $1 AND provider_session = $2', [principalId, providerSession]);
      await client.query(
        `INSERT INTO nv_single_use_guards(guard_kind, guard_key, expires_at) VALUES ('account-token', $1, now() + make_interval(secs => $2))
         ON CONFLICT (guard_kind, guard_key) DO UPDATE SET consumed_at = now(), expires_at = excluded.expires_at`,
        [signedOutKey(principalId, providerSession), SIGNED_OUT_MARK_SECONDS]);
      return Number(outcome.rowCount) > 0;
    });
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
