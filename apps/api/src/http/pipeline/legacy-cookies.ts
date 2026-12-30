/*
 * Cookies of the product's earlier sign-ins, retired on sight: the owner's,
 * from before provider authentication, and GitHub's and the invitation's, from
 * before accounts.
 *
 * Each is cleared wherever it still arrives and never adopted: a session the
 * product no longer issues says nothing about who is asking. Some of them hold
 * a provider's credential, sealed, so a browser should not go on sending them.
 */
import type { NextFunction, Request, RequestHandler, Response } from 'express';
import type { Environment } from './environment.ts';

const RETIRED_COOKIES: readonly (readonly [name: string, scope: string])[] = [
  ['nv_workspace_session', '/api/workspace'],
  ['nv_workspace_challenge', '/api/workspace'],
  ['nv_workspace_oauth', '/api/workspace'],
  ['nv_workspace_oauth_intent', '/'],
  ['nv_session', '/'],
  ['nv_oauth', '/'],
  ['nv_alpha_access', '/']
];

export function retireLegacyCookies(env: Environment): RequestHandler {
  return function retireLegacyCookiesStep(req: Request, res: Response, next: NextFunction): void {
    const cookies = String(req.headers.cookie || '').split(';').map(item => item.trim());
    for (const [name, scope] of RETIRED_COOKIES) {
      if (cookies.some(item => item.startsWith(`${name}=`))) {
        res.clearCookie(name, { path: scope, httpOnly: true, secure: env.NODE_ENV === 'production' });
      }
    }
    next();
  };
}
