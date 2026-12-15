/*
 * Account mode's route policy (NX-2 S1). Where accounts sign in, every /api
 * route the deployment registers is decided here, after rate admission and
 * before the body is read or any guard or handler runs: allowed through, or
 * refused with the answer the route itself gives there today. A path or a
 * method the table does not name is refused with the API's own 404, for every
 * method. Where accounts are off the step applies only the table's retirements
 * (NX-2 closure, A3): a retired route answers 410 in every profile, and every
 * other request goes on as it always has.
 *
 * The table is a list of rules matched by an Express router, so letter case,
 * trailing slashes and percent-encodings are read exactly as the routes they
 * stand for read them. The rules are tried in the table's order, which is the
 * order the server registers the routes, so the rule a request meets first is
 * the route the server would run: neither an allowed pattern nor a refused one
 * can stand in for a route registered before it. The step reads no
 * cookie, header or body and asks the database nothing, so admission still
 * counts every request it refuses (A1) and a refusal costs no statement.
 */
import { Router } from 'express';
import type { NextFunction, Request, RequestHandler, Response } from 'express';

/* What an account-mode request to a route meets. */
export type AccountRouteRefusal =
  /* 401 AUTH_REQUIRED: a GitHub session route; no GitHub session can exist where accounts sign in. */
  | 'provider-session'
  /* 403 LEGACY_SIGN_IN_CLOSED: GitHub sign-in with a token. */
  | 'github-sign-in'
  /* 404 GITHUB_APP_DISABLED: the GitHub App flow, closed where accounts sign in. */
  | 'github-app'
  /* 404: GitHub's OAuth app, not configured where accounts sign in. */
  | 'oauth'
  /* 404: the invitation alpha, which config refuses alongside accounts. */
  | 'not-found'
  /*
   * 410 ROUTE_RETIRED, as problem+json: a route the product no longer has
   * (NX-2, the retire rows of docs/architecture/mission/NX0_LEDGER.json) --
   * editing, committing, branch and repository management, uploads, personal
   * notifications. Gone for every caller, signed in or not, old page or new.
   */
  | 'retired';
export type AccountRouteDecision = 'allow' | AccountRouteRefusal;
export type AccountRouteMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

export interface AccountRouteRule {
  readonly method: AccountRouteMethod;
  /* The route's path as registered, from /api. */
  readonly path: string;
  readonly decision: AccountRouteDecision;
}

/* How each refusal is written: the bodies the routes write today, so an old client reads the same answer. */
export type AccountRouteRefusals = Readonly<Record<AccountRouteRefusal, (res: Response) => unknown>>;

/*
 * The answer to a retired route: problem details (RFC 9457), with the code a
 * client tells it apart by and the error line an older page shows. Gone is
 * gone: it does not depend on who asks, and it is never stored.
 */
export const ROUTE_RETIRED = Object.freeze({
  type: 'about:blank', title: 'Gone', status: 410, code: 'ROUTE_RETIRED',
  error: 'This route is retired.',
  /* The same in every profile, so it names no page: the GitHub profile has no /workspace. */
  detail: 'This deployment no longer offers this operation.'
});

export function sendRouteRetired(res: Response): void {
  res.setHeader('Cache-Control', 'no-store');
  res.status(ROUTE_RETIRED.status).type('application/problem+json').json(ROUTE_RETIRED);
}

/*
 * Where accounts sign in, every request to the application's webhook intake
 * (/hooks) meets the retired answer. Elsewhere the intake is kept, read-only:
 * no hook can be created any more (the creating route is retired in every
 * profile), but the GitHub profile's live events still hear the hooks made
 * before, until they are removed from GitHub and the profile is retired
 * (NX-4). Removing them is a provider-side action this code does not take.
 */
export function retiredHookIntake(accountsSignIn: boolean): RequestHandler {
  return accountsSignIn ? (req: Request, res: Response) => { sendRouteRetired(res); } : (req: Request, res: Response, next: NextFunction) => next();
}

/*
 * Which of the table's decisions a deployment applies. Where accounts sign in,
 * all of them, and a route the table does not name is the API's 404. Elsewhere
 * (the GitHub profile, kept read-only until NX-4 replaces it) only retirement:
 * a retired route is gone for every caller in every profile, and every other
 * request goes on to the guards it has always met.
 */
export type AccountRouteScope = 'account' | 'retired-only';

const VERBS: Readonly<Record<AccountRouteMethod, 'get' | 'post' | 'put' | 'patch' | 'delete'>> = Object.freeze({
  GET: 'get', POST: 'post', PUT: 'put', PATCH: 'patch', DELETE: 'delete'
});

const isRefusal = (decision: AccountRouteDecision): decision is AccountRouteRefusal => decision !== 'allow';

/* A rule's path below the /api mount, as the router sees it. */
function belowApi(path: string): string {
  if (path !== '/api' && !path.startsWith('/api/')) throw new TypeError(`An account route rule is an /api route: ${path}`);
  return path.slice('/api'.length) || '/';
}

export function accountRoutePolicy(rules: readonly AccountRouteRule[] | null, refusals: AccountRouteRefusals, scope: AccountRouteScope = 'account'): RequestHandler {
  if (!rules) return (req: Request, res: Response, next: NextFunction) => next();
  const seen = new Set<string>();
  for (const rule of rules) {
    const key = `${rule.method} ${rule.path}`;
    if (seen.has(key)) throw new TypeError(`An account route is decided twice: ${key}`);
    seen.add(key);
    if (!(rule.method in VERBS)) throw new TypeError(`An account route rule names no method the routes use: ${key}`);
    if (rule.decision !== 'allow' && typeof refusals[rule.decision] !== 'function') throw new TypeError(`No answer is written for ${rule.decision}`);
  }
  const router = Router();
  const pass: RequestHandler = (req: Request, res: Response, next: NextFunction) => next('router');
  /* In the table's order, which is the order the server registers the routes: the rule a request meets first is the route the server would run. */
  for (const rule of rules) {
    /* Outside account mode a rule that does not retire its route lets it through, in its place, so it still shadows what it shadowed. */
    const decision: AccountRouteDecision = scope === 'account' || rule.decision === 'retired' ? rule.decision : 'allow';
    router[VERBS[rule.method]](belowApi(rule.path), isRefusal(decision) ? (req: Request, res: Response) => { refusals[decision](res); } : pass);
  }
  /* Anything else, by any method: where accounts sign in, the API's own answer to a route it does not have. */
  if (scope === 'account') {
    router.use((req: Request, res: Response) => { refusals['not-found'](res); });
    return router;
  }
  /*
   * Elsewhere, on to the routes. No route is retired for OPTIONS, and a router
   * left without an answer to OPTIONS would write its own Allow answer for any
   * path a rule matched; so OPTIONS never enters it, and meets what it met before.
   */
  return (req: Request, res: Response, next: NextFunction) => (req.method === 'OPTIONS' ? next() : router(req, res, next));
}
