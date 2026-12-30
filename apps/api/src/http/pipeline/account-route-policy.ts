/*
 * What the API answers by address alone, before a body is read or any handler
 * runs (NX-2 S1). Two steps, each given its list by the composition:
 *
 *   - an address under a retired prefix is gone: 410, by every method and for
 *     every caller. It stands before rate admission, which may ask the database
 *     whose session a request carries, so a route the product no longer has
 *     costs no read;
 *   - any other /api route is let through only where the table names its method
 *     and path, and meets the API's own 404 otherwise, whatever the method. It
 *     stands after rate admission, which counts every request it refuses (A1).
 *
 * Express matches both, so letter case, trailing slashes and percent-encodings
 * are read exactly as the routes they stand for read them. Neither step reads a
 * cookie, a header or a body, and neither asks the database anything.
 */
import { Router } from 'express';
import type { NextFunction, Request, RequestHandler, Response } from 'express';

export type AccountRouteMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
/* A route's method, and its path as registered, from /api. */
export type AccountRoute = readonly [method: AccountRouteMethod, path: string];

/*
 * The answer to a retired route: problem details (RFC 9457), with the code a
 * client tells it apart by and the error line an older page shows. Gone is
 * gone: it does not depend on who asks, and it is never stored.
 */
export const ROUTE_RETIRED = Object.freeze({
  type: 'about:blank', title: 'Gone', status: 410, code: 'ROUTE_RETIRED',
  error: 'This route is retired.',
  detail: 'This deployment no longer offers this operation.'
});

export function retiredRoute(): RequestHandler {
  return (req: Request, res: Response) => {
    res.setHeader('Cache-Control', 'no-store');
    res.status(ROUTE_RETIRED.status).type('application/problem+json').json(ROUTE_RETIRED);
  };
}

const VERBS: Readonly<Record<AccountRouteMethod, 'get' | 'post' | 'put' | 'patch' | 'delete'>> = Object.freeze({
  GET: 'get', POST: 'post', PUT: 'put', PATCH: 'patch', DELETE: 'delete'
});

export function accountRoutePolicy(routes: readonly AccountRoute[]): RequestHandler {
  const router = Router();
  const pass: RequestHandler = (req: Request, res: Response, next: NextFunction) => next('router');
  const seen = new Set<string>();
  for (const [method, path] of routes) {
    const key = `${method} ${path}`;
    if (seen.has(key)) throw new TypeError(`An account route is named twice: ${key}`);
    seen.add(key);
    if (!Object.hasOwn(VERBS, method)) throw new TypeError(`An account route names no method the routes use: ${key}`);
    if (!path.startsWith('/api/')) throw new TypeError(`An account route is an /api route: ${key}`);
    router[VERBS[method]](path.slice('/api'.length), pass);
  }
  router.use((req: Request, res: Response) => { res.status(404).json({ error: 'Not found' }); });
  return router;
}
