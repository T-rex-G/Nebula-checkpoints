/*
 * An account's sign-in, its session and its workspace, over HTTP (G1a).
 *
 * Registered only when the deployment signs accounts in with an identity
 * provider (NV_IDENTITY_PROVIDER=clerk); otherwise none of these routes
 * exists. They stand behind the API pipeline like every other: same-origin,
 * rate admission and the JSON body limit apply before any of them runs.
 *
 *   POST   /api/account/session         a provider session token for a session
 *   GET    /api/account                 who the session is, and its workspace
 *   DELETE /api/account/session         signs out
 *   GET    /api/workspaces/current      the session's workspace
 *   GET    /api/workspaces/:workspaceId a workspace the account is a member of
 *   GET    /api/account/keys            the keys the deployment trusts, by kid and thumbprint
 *
 * The session is a random value in an HTTP-only, same-site Strict cookie of
 * its own; the provider's token is never kept. A session whose provider
 * session was not shown alive within the window answers ACCOUNT_REVERIFY, and
 * the page exchanges a fresh token for the same session. So does a value a
 * confirmation replaced while its session lives -- another tab's request,
 * sent before the confirmation's answer reached the browser -- and its answer
 * leaves the cookie alone, so it never makes the browser forget the value
 * that replaced it. Only a value that opens nothing at all is cleared. A
 * workspace the account is not a member of answers exactly as one that does
 * not exist.
 */
import type { Application, NextFunction, Request, RequestHandler, Response } from 'express';
import { member } from '../../../platform/values/fields.ts';
import type { ClerkTrustedKey, VerifiedClerkToken } from '../domain/clerk-session-token.ts';
import type { AccountSessionState, AccountSessions, AccountView, AccountWorkspace } from '../persistence/account-sessions.ts';
import type { AccountSessionLookup } from '../application/account-session-lookup.ts';

/*
 * The session's cookie. In production it carries the __Host- prefix: the
 * browser then accepts it only from this host, over HTTPS, for the whole
 * site and no other domain, so a sibling subdomain cannot plant one.
 */
export const ACCOUNT_COOKIE = 'nv_account';
export const ACCOUNT_COOKIE_SECURE = '__Host-nv_account';
/* Where the guard leaves the session it admitted on the request. */
export const ACCOUNT_SESSION = Symbol('account session');
/* The session cookie's name where cookies are marked Secure, and where they are not. */
export const accountCookieName = (production: boolean): string => (production ? ACCOUNT_COOKIE_SECURE : ACCOUNT_COOKIE);

export interface AccountSessionRouteDeps {
  readonly verifier: { verify(token: unknown): VerifiedClerkToken; readonly issuer: string; readonly trustSet: readonly ClerkTrustedKey[] };
  readonly sessions: Pick<AccountSessions, 'signIn' | 'session' | 'signOut' | 'account' | 'workspace' | 'sessionSeconds'>;
  readonly fail: (res: Response, error: unknown) => unknown;
  /* The server's cookie reader: a cookie's value as the request sent it, or null. */
  readonly readCookie: (req: Request, name: string) => string | null;
  /* Whether cookies are marked Secure: asked on every write, as the environment is. */
  readonly production: () => boolean;
  /* What a refused sign-in is recorded as; the person is told only that it did not verify. */
  readonly record?: (event: string, detail: Readonly<Record<string, unknown>>) => void;
  /* The session a request's value opens, asked once per request and shared with the rate limit that asked first (A1). */
  readonly sessionFor?: AccountSessionLookup;
  /*
   * A sign-in's turn under the rate limit, once its token verified and before anything is asked of the database: counted as
   * the provider subject the token names (A1). False when refused, the refusal already answered. Required: a sign-in route
   * with no turn to take would sign in whoever asked, as often as they asked.
   */
  readonly admitSignIn: (req: Request, res: Response, verified: VerifiedClerkToken) => Promise<boolean>;
}

type AccountRequest = Request & { [ACCOUNT_SESSION]?: AccountSessionState };

const refusal = (status: number, code: string, message: string) => Object.assign(new Error(message), { status, code });
const SIGNED_OUT = () => refusal(401, 'ACCOUNT_SIGNED_OUT', 'Sign in to continue.');
const REVERIFY = () => refusal(401, 'ACCOUNT_REVERIFY', 'Confirm your sign-in to continue.');
const NOT_FOUND = () => refusal(404, 'WORKSPACE_NOT_FOUND', 'Workspace not found.');

function workspaceBody(workspace: AccountWorkspace) {
  return { id: workspace.workspaceId, kind: workspace.kind, role: workspace.role, createdAt: workspace.createdAt };
}

/*
 * The provider session the account session was verified against is named, so a page can tell that a session another tab
 * of its browser confirmed is its own Clerk session's before it relies on it rather than confirming again.
 */
function accountBody(account: AccountView, session: { readonly expiresAt: string; readonly verifiedUntil: string; readonly providerSession: string }) {
  return {
    account: { provider: account.provider, subject: account.subject },
    workspace: workspaceBody(account.workspace),
    session: { expiresAt: session.expiresAt, verifiedUntil: session.verifiedUntil, providerSession: session.providerSession }
  };
}

export function registerAccountSessionRoutes(app: Application, deps: AccountSessionRouteDeps): void {
  if (typeof deps.admitSignIn !== 'function') throw new TypeError('The account sign-in route needs its turn under the rate limit (ADR-105)');
  const cookieName = () => accountCookieName(deps.production());
  const sessionOf = (req: Request, value: string) => (deps.sessionFor ? deps.sessionFor(req, value) : deps.sessions.session(value));
  function writeCookie(res: Response, value: string, maxAge: number): void {
    const secure = deps.production() ? '; Secure' : '';
    res.append('Set-Cookie', `${cookieName()}=${value}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAge}${secure}`);
  }
  const clearCookie = (res: Response) => writeCookie(res, '', 0);

  /* The session the request's cookie opens: signed out, asked to verify again, or admitted. */
  const accountSession: RequestHandler = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const value = deps.readCookie(req, cookieName());
      const state = value ? await sessionOf(req, value) : null;
      if (!state) {
        if (value) clearCookie(res);
        deps.fail(res, SIGNED_OUT());
        return;
      }
      if ('superseded' in state || !state.verified) {
        deps.fail(res, REVERIFY());
        return;
      }
      (req as AccountRequest)[ACCOUNT_SESSION] = state;
      next();
    } catch (error) {
      deps.fail(res, error);
    }
  };
  const admitted = (req: Request): AccountSessionState => {
    const state = (req as AccountRequest)[ACCOUNT_SESSION];
    if (!state) throw SIGNED_OUT();
    return state;
  };

  app.post('/api/account/session', async (req: Request, res: Response) => {
    try {
      const supplied = req.body === null || req.body === undefined ? undefined : member(req.body, 'token');
      if (typeof supplied !== 'string' || supplied.length === 0) {
        deps.fail(res, refusal(400, 'ACCOUNT_TOKEN_REQUIRED', 'A sign-in token is required.'));
        return;
      }
      let verified: VerifiedClerkToken;
      try {
        verified = deps.verifier.verify(supplied);
      } catch (error) {
        deps.record?.('account.sign-in.refused', { reason: String(member(error, 'reason') || 'invalid') });
        deps.fail(res, error);
        return;
      }
      if (!(await deps.admitSignIn(req, res, verified))) return;
      const signedIn = await deps.sessions.signIn({ signIn: verified, token: supplied, presented: deps.readCookie(req, cookieName()) });
      writeCookie(res, signedIn.sessionValue, Math.max(1, Math.ceil((Date.parse(signedIn.expiresAt) - Date.now()) / 1000)));
      res.json(accountBody(signedIn.account, { ...signedIn, providerSession: verified.providerSession }));
    } catch (error) {
      const code = String(member(error, 'code') || '');
      if (code) deps.record?.('account.sign-in.refused', { reason: code });
      deps.fail(res, error);
    }
  });

  app.get('/api/account', accountSession, async (req: Request, res: Response) => {
    try {
      const state = admitted(req);
      const account = await deps.sessions.account(state);
      if (!account) throw SIGNED_OUT();
      res.json(accountBody(account, state));
    } catch (error) {
      deps.fail(res, error);
    }
  });

  /* Signing out needs no live session: one whose value was replaced since, or that asks to be confirmed, is ended all the same, and the cookie goes either way. */
  app.delete('/api/account/session', async (req: Request, res: Response) => {
    try {
      await deps.sessions.signOut(deps.readCookie(req, cookieName()));
      clearCookie(res);
      res.status(204).end();
    } catch (error) {
      deps.fail(res, error);
    }
  });

  /*
   * The keys this deployment accepts session tokens under, by kid and RFC 7638
   * thumbprint: public metadata of public keys the provider publishes itself,
   * no key material and no secret. The operator's daily monitor reads it to
   * compare the trust set actually deployed with what the provider serves
   * (ADR-102, key monitoring), so a rotation, a retired key still trusted or a
   * key swapped under its kid is seen before a sign-in depends on it.
   */
  /* With the issuer they are trusted for -- the instance the account page already names -- so the monitor compares like with like. */
  app.get('/api/account/keys', (req: Request, res: Response) => {
    res.json({ issuer: deps.verifier.issuer, keys: deps.verifier.trustSet.map(key => ({ kid: key.kid, thumbprint: key.thumbprint })) });
  });

  app.get('/api/workspaces/current', accountSession, async (req: Request, res: Response) => {
    try {
      const state = admitted(req);
      const workspace = await deps.sessions.workspace(state.principalId, state.workspaceId);
      if (!workspace) throw NOT_FOUND();
      res.json({ workspace: workspaceBody(workspace) });
    } catch (error) {
      deps.fail(res, error);
    }
  });

  app.get('/api/workspaces/:workspaceId', accountSession, async (req: Request, res: Response) => {
    try {
      const state = admitted(req);
      const workspace = await deps.sessions.workspace(state.principalId, req.params.workspaceId);
      if (!workspace) throw NOT_FOUND();
      res.json({ workspace: workspaceBody(workspace) });
    } catch (error) {
      deps.fail(res, error);
    }
  });
}
