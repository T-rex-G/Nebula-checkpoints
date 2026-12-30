/*
 * The account page (ADR-102): the build's account.html, served at /account
 * only where the deployment signs accounts in.
 *
 * The page is the one place the identity provider's own scripts run, so it
 * carries a policy of its own; the application's policy is unchanged. This
 * one admits what Clerk documents its sign-in needs and nothing else: the
 * instance's Frontend API, Clerk's provider images, Cloudflare's bot
 * challenge, and Clerk's abuse and fraud screening, which runs on hosts and
 * ports Clerk chooses under protect.clerk.com -- the only wildcard, and it is
 * Clerk's own domain. Clerk's two scripts are pinned by version and
 * integrity in the page's module (apps/web/src/account/clerk-scripts.ts).
 *
 * The instance's publishable key is written into the page when it is served:
 * public by design, already checked against the issuer by the configuration
 * (platform/config/config.ts), and escaped all the same. A page asked for by
 * its file name is not served: it exists at /account or not at all.
 *
 * The signed-in workspace (NX-2) is the same page at its own addresses:
 * /workspace and the paths under it, spelled as the page's routes are --
 * lower-case words and hyphens -- so an address with a dot, a file name or
 * anything else falls through to the routes after this one. Which of these
 * addresses names a page is the page's own table (apps/web/src/account/
 * workspace-routes.ts); what any of them may show is the API's, behind the
 * account route policy. Serving the page grants nothing.
 */
import type { Application, NextFunction, Request, Response } from 'express';

const KEY_PLACEHOLDER = '__NV_CLERK_PUBLISHABLE_KEY__';
const CHALLENGE_ORIGIN = 'https://challenges.cloudflare.com';
const PROVIDER_IMAGES = 'https://img.clerk.com';
/* Clerk's abuse and fraud screening: scripts and frames from its hosts, requests to them on any port. */
const PROTECT_HOSTS = 'https://*.protect.clerk.com';
const PROTECT_ANY_PORT = 'https://*.protect.clerk.com:*';
/* /workspace/... as the page's own routes spell it: lower-case words and hyphens, nothing else. */
const ACCOUNT_ADDRESS = /^\/account\/?$/;
export const WORKSPACE_ADDRESS = /^\/workspace(?:\/[a-z0-9]+(?:-[a-z0-9]+)*)*\/?$/;

export interface AccountPageRouteDeps {
  /* The build's account.html, as read at startup. */
  readonly page: string;
  /* The instance's Frontend API origin, which is also its token issuer. */
  readonly frontendApi: string;
  /* The instance's publishable key, or empty where the deployment has not been given it. */
  readonly publishableKey: string;
  production(): boolean;
}

function escapeAttribute(value: string): string {
  return value.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

export function accountPagePolicy(frontendApi: string, production: boolean): string {
  return [
    "default-src 'self'",
    `script-src 'self' ${frontendApi} ${CHALLENGE_ORIGIN} ${PROTECT_HOSTS}`,
    "style-src 'self' 'unsafe-inline'",
    "font-src 'self'",
    `img-src 'self' data: ${PROVIDER_IMAGES}`,
    "media-src 'none'",
    `connect-src 'self' ${frontendApi} ${PROTECT_ANY_PORT}`,
    "worker-src 'self' blob:",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    `frame-src ${CHALLENGE_ORIGIN} ${PROTECT_HOSTS}`,
    "manifest-src 'self'",
    "frame-ancestors 'none'",
    ...(production ? ['upgrade-insecure-requests'] : [])
  ].join('; ');
}

export function accountPageHtml(template: string, publishableKey: string): string {
  const at = template.indexOf(KEY_PLACEHOLDER);
  if (at < 0 || template.indexOf(KEY_PLACEHOLDER, at + 1) >= 0) throw new Error('The account page must name its publishable key exactly once');
  return template.slice(0, at) + escapeAttribute(publishableKey) + template.slice(at + KEY_PLACEHOLDER.length);
}

export function registerAccountPageRoute(app: Application, deps: AccountPageRouteDeps): void {
  const frontendApi = new URL(deps.frontendApi).origin;
  const html = accountPageHtml(deps.page, deps.publishableKey);
  const page = (req: Request, res: Response): void => {
    res.setHeader('Content-Security-Policy', accountPagePolicy(frontendApi, deps.production()));
    res.setHeader('Cache-Control', 'no-cache');
    res.type('html').send(html);
  };
  /* Express matches paths without regard to case; the page's addresses are lower case, so any other spelling falls through. */
  const only = (spelled: RegExp) => (req: Request, res: Response, next: NextFunction): void => {
    if (!spelled.test(req.path)) { next(); return; }
    page(req, res);
  };
  app.get('/account', only(ACCOUNT_ADDRESS));
  app.get('/workspace', only(WORKSPACE_ADDRESS));
  app.get('/workspace/{*page}', only(WORKSPACE_ADDRESS));
}
