/*
 * An account's sign-in, its session and its workspace, over HTTP (G1a).
 *
 * Registered only when the deployment signs accounts in with an identity
 * provider (NV_IDENTITY_PROVIDER=clerk); otherwise none of these routes
 * exists. They stand behind the API pipeline like every other: same-origin,
 * rate admission, the account route policy and the JSON body limit apply
 * before any of them runs.
 *
 *   POST   /api/account/session         a provider session token for a session
 *   GET    /api/account                 who the session is, and its workspace
 *   DELETE /api/account/session         signs out
 *   GET    /api/workspaces/current      the session's workspace
 *   GET    /api/workspaces/:workspaceId the session's workspace, by its id
 *   GET    /api/account/keys            the keys the deployment trusts, by kid and thumbprint
 *
 * The session is a random value in an HTTP-only, same-site Strict cookie of
 * its own; the provider's token is never kept. A session whose provider
 * session was not shown alive within the window answers ACCOUNT_REVERIFY, and
 * the page exchanges a fresh token for the same session. So does a value a
 * confirmation replaced while its session lives -- another tab's request,
 * sent before the confirmation's answer reached the browser -- and its answer
 * leaves the cookie alone, so it never makes the browser forget the value
 * that replaced it. Only a value that opens nothing at all is cleared.
 *
 * The workspace a request acts in is the one the session's own row names,
 * read once through the principal's membership (workspaceContext, NX-2 S1).
 * Nothing the client sends chooses it: a path may name a workspace, and only
 * the session's own is answered. Any other -- another account's, one that
 * does not exist, its own in another letter case or with padding -- answers
 * exactly alike. The path is compared as Express decodes it, so a percent-
 * encoded spelling of the session's own id is that id.
 */
import type { Application, NextFunction, Request, RequestHandler, Response } from 'express';
import { member } from '../../../platform/values/fields.ts';
import type { ClerkTrustedKey, VerifiedClerkToken } from '../domain/clerk-session-token.ts';
import type { AccountSessionState, AccountSessions, AccountView, AccountWorkspace } from '../persistence/account-sessions.ts';
import type { AccountSessionLookup } from '../application/account-session-lookup.ts';
import { workspaceContract } from '../../../../../../packages/contracts/src/workspace-contract.ts';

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
  /* The features this deployment serves in account mode, for the workspace contract (N2.2). None by default. */
  readonly offered?: readonly string[];
}

/* What the guards need: the session and membership reads, the cookie, and how to refuse. */
export type AccountGuardDeps = Pick<AccountSessionRouteDeps, 'fail' | 'readCookie' | 'production' | 'sessionFor'> & {
  readonly sessions: Pick<AccountSessions, 'session' | 'workspace'>;
};

/* The workspace a request acts in: the session's own, as its membership reads. */
export interface WorkspaceContext {
  readonly principalId: string;
  readonly workspaceId: string;
  readonly kind: string;
  readonly role: string;
  readonly createdAt: string;
}

type AccountRequest = Request & { [ACCOUNT_SESSION]?: AccountSessionState };

/* The session the guard admitted on the request, if it did. */
const admittedSession = (req: Request): AccountSessionState | undefined => (req as AccountRequest)[ACCOUNT_SESSION];

/* Where the workspace guard leaves the workspace each request acts in, for as long as the request lives. */
const workspaceContexts = new WeakMap<Request, WorkspaceContext>();

const refusal = (status: number, code: string, message: string) => Object.assign(new Error(message), { status, code });
const SIGNED_OUT = () => refusal(401, 'ACCOUNT_SIGNED_OUT', 'Sign in to continue.');
const REVERIFY = () => refusal(401, 'ACCOUNT_REVERIFY', 'Confirm your sign-in to continue.');
const NOT_FOUND = () => refusal(404, 'WORKSPACE_NOT_FOUND', 'Workspace not found.');

/* The workspace context the guard left on the request, or null where it did not admit it. */
export function workspaceContextOf(req: Request): WorkspaceContext | null {
  return workspaceContexts.get(req) ?? null;
}

/* The session cookie, with the attributes every account answer gives it. */
function accountCookie(production: () => boolean) {
  const name = (): string => accountCookieName(production());
  const write = (res: Response, value: string, maxAge: number): void => {
    const secure = production() ? '; Secure' : '';
    res.append('Set-Cookie', `${name()}=${value}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAge}${secure}`);
  };
  return { name, write, clear: (res: Response): void => write(res, '', 0) };
}

/*
 * The account guards (NX-2 S1).
 *
 * accountSession admits the session the request's cookie opens: signed out
 * (the cookie cleared when its value opens nothing), asked to verify again
 * (the cookie kept), or admitted.
 *
 * workspaceContext admits the session the same way, then reads the membership
 * of the workspace the session's row names, once, and leaves that workspace on
 * the request. It reads no header, query, path or body. A session whose
 * workspace it is no member of reads as a workspace that does not exist.
 */
export function createAccountGuards(deps: AccountGuardDeps): { readonly accountSession: RequestHandler; readonly workspaceContext: RequestHandler } {
  const cookie = accountCookie(deps.production);
  const sessionOf = (req: Request, value: string) => (deps.sessionFor ? deps.sessionFor(req, value) : deps.sessions.session(value));

  const accountSession: RequestHandler = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const value = deps.readCookie(req, cookie.name());
      const state = value ? await sessionOf(req, value) : null;
      if (!state) {
        if (value) cookie.clear(res);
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

  const workspaceContext: RequestHandler = (req: Request, res: Response, next: NextFunction) => {
    void accountSession(req, res, async () => {
      try {
        const state = admittedSession(req);
        if (!state) throw SIGNED_OUT();
        const workspace = await deps.sessions.workspace(state.principalId, state.workspaceId);
        if (!workspace) throw NOT_FOUND();
        workspaceContexts.set(req, Object.freeze({
          principalId: state.principalId, workspaceId: workspace.workspaceId, kind: workspace.kind, role: workspace.role, createdAt: workspace.createdAt
        }));
        next();
      } catch (error) {
        deps.fail(res, error);
      }
    });
  };

  return Object.freeze({ accountSession, workspaceContext });
}

function workspaceBody(workspace: Pick<AccountWorkspace, 'workspaceId' | 'kind' | 'role' | 'createdAt'>) {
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
  const cookie = accountCookie(deps.production);
  const { accountSession, workspaceContext } = createAccountGuards(deps);
  const admitted = (req: Request): AccountSessionState => {
    const state = admittedSession(req);
    if (!state) throw SIGNED_OUT();
    return state;
  };
  const acting = (req: Request): WorkspaceContext => {
    const context = workspaceContextOf(req);
    if (!context) throw SIGNED_OUT();
    return context;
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
      const signedIn = await deps.sessions.signIn({ signIn: verified, token: supplied, presented: deps.readCookie(req, cookie.name()) });
      cookie.write(res, signedIn.sessionValue, Math.max(1, Math.ceil((Date.parse(signedIn.expiresAt) - Date.now()) / 1000)));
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
      await deps.sessions.signOut(deps.readCookie(req, cookie.name()));
      cookie.clear(res);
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

  app.get('/api/workspaces/current', workspaceContext, (req: Request, res: Response) => {
    try {
      res.json({ workspace: workspaceBody(acting(req)) });
    } catch (error) {
      deps.fail(res, error);
    }
  });

  /*
   * The workspace contract (N2.2): what the signed-in workspace may show, built from the session's own row, its membership
   * and the features this deployment serves. Nothing in the request chooses any of it, and it is never cached.
   */
  app.get('/api/workspaces/current/contract', workspaceContext, (req: Request, res: Response) => {
    try {
      const context = acting(req);
      const state = admitted(req);
      res.setHeader('Cache-Control', 'no-store');
      res.json(workspaceContract({
        workspace: workspaceBody(context),
        session: { expiresAt: state.expiresAt, verifiedUntil: state.verifiedUntil },
        offered: deps.offered ?? []
      }));
    } catch (error) {
      deps.fail(res, error);
    }
  });

  /* The path names a workspace; only the session's own is answered, compared as the database writes its id. */
  app.get('/api/workspaces/:workspaceId', workspaceContext, (req: Request, res: Response) => {
    try {
      const context = acting(req);
      if (req.params.workspaceId !== context.workspaceId) throw NOT_FOUND();
      res.json({ workspace: workspaceBody(context) });
    } catch (error) {
      deps.fail(res, error);
    }
  });
}
