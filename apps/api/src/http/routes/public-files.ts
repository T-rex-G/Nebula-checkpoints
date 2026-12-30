/*
 * The files every visitor may read: where to report a vulnerability (RFC
 * 9116) and what crawlers may index, the home-screen icon iOS asks for at the
 * root, and the addresses of the earlier application, which lead to the
 * account page.
 */
import type { Application, Request, Response } from 'express';
import { RETIRING_SERVICE_WORKER } from './retiring-service-worker.ts';

export interface PublicFileRouteDeps {
  /* The security contact, as configured when the file is asked for. */
  securityContact(): string;
  /* The public origin the deployment was given, if any, as configured when the file is asked for. */
  configuredOrigin(): string;
  /* Where the built browser application is served from. */
  readonly webRoot: string;
}

/* The deployment's own origin when it is configured over HTTPS, and otherwise the one the request arrived on. */
function publicOrigin(req: Request, configuredOrigin: string): string {
  const configured = configuredOrigin.replace(/\/+$/, '');
  return /^https:\/\//.test(configured) ? configured : `${req.protocol}://${String(req.get('host'))}`;
}

/*
 * The contact defaults to the repository's private advisory form and can be
 * pointed elsewhere; Expires is always six months out, so the file never
 * lapses into a stale promise.
 */
export function registerPublicFileRoutes(app: Application, deps: PublicFileRouteDeps): void {
  app.get('/.well-known/security.txt', (req: Request, res: Response) => {
    const contact = deps.securityContact();
    const expires = new Date(Date.now() + 182 * 24 * 60 * 60 * 1000);
    expires.setUTCHours(0, 0, 0, 0);
    res.setHeader('Cache-Control', 'public, max-age=86400');
    res.type('text/plain').send([
      `Contact: ${contact}`,
      `Expires: ${expires.toISOString()}`,
      'Preferred-Languages: en',
      `Canonical: ${publicOrigin(req, deps.configuredOrigin())}/.well-known/security.txt`,
      ''
    ].join('\n'));
  });
  app.get('/robots.txt', (req: Request, res: Response) => {
    res.setHeader('Cache-Control', 'public, max-age=86400');
    res.type('text/plain').send('User-agent: *\nAllow: /$\nDisallow: /api/\n');
  });

  /* iOS requests these at the root by convention when adding to home screen. Named from the web root: of a whole path every folder is looked at, and one with a dot before its name would hide the file. */
  for (const alias of ['/apple-touch-icon.png', '/apple-touch-icon-precomposed.png']) {
    app.get(alias, (req: Request, res: Response) => res.sendFile('assets/apple-touch-icon.png', { root: deps.webRoot }));
  }
}

/*
 * The way in is /account. An address of the earlier application answers with
 * it, so a bookmark, a deep link or a page an older service worker asks for
 * over the network lands there.
 */
const toAccount = (res: Response): void => {
  res.setHeader('Cache-Control', 'no-store');
  res.redirect(302, '/account');
};

export function registerWebShellRoutes(app: Application): void {
  app.get(['/', '/index.html'], (req: Request, res: Response) => toAccount(res));
  /* A browser that kept the earlier application's worker gets the one that retires it (N2.5). */
  app.get('/sw.js', (req: Request, res: Response) => {
    res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
    res.setHeader('Service-Worker-Allowed', '/');
    res.type('application/javascript').send(RETIRING_SERVICE_WORKER);
  });
}

/*
 * Last of all routes. An unknown API path is a 404. So is a path with a dot
 * segment or an extension that the static server did not find: it is a file
 * that does not exist -- /.env, /.git/HEAD, /package.json -- and an answer that
 * leads somewhere reads, to every scanner, as the file being there. Anything
 * else was a page of the earlier application.
 */
export function registerShellFallback(app: Application): void {
  app.get('/{*page}', (req: Request, res: Response) => {
    if (req.path.startsWith('/api/')) { res.status(404).json({ error: 'Not found' }); return; }
    if (/(^|\/)\.[^/]*|\.[a-z0-9]+$/i.test(req.path)) {
      res.setHeader('Cache-Control', 'no-store');
      res.status(404).type('text/plain').send('Not found\n');
      return;
    }
    toAccount(res);
  });
}
