/*
 * The staging access boundary (ADR-103).
 *
 * Installed directly after the security headers, before every route,
 * probe, public file, webhook, page and static file, so nothing the
 * deployment serves is reachable without a credential the operator issued.
 * The exceptions are the platform's liveness probe, GET or HEAD /healthz,
 * which the host calls without any credential and which reads nothing, and
 * a POST to an exact path the deployment names as a signed delivery
 * (signedDeliveries): GitHub cannot present a staging credential, and the
 * route behind it admits only a body signed with the webhook secret, checked
 * before it is parsed, and only narrows what it touches. None is named
 * unless the deployment configures the route.
 *
 * A request is admitted by one of two things and nothing else:
 *   - the x-nv-staging-token header carrying a credential whose entry has
 *     not expired. A full credential admits the request; a monitor
 *     credential admits only the deployed trust set, GET or HEAD
 *     /api/account/keys, which is all the signing-key monitor reads.
 *   - the cookie a browser receives from POST /__staging/unlock after it
 *     presented a full credential: HTTP-only, the whole site and this host
 *     only, a MAC over the key id, its own expiry and the credential's
 *     digest, never longer than eight hours or the credential's own expiry.
 * The query string is never read, so a credential cannot arrive in a URL
 * that a browser, a proxy or a log keeps. The header is removed from the
 * request once read, so nothing after this step can see or log it.
 *
 * Every refusal is the same 401 whatever was wrong, with no challenge
 * header, so a caller learns nothing about which key ids exist or which
 * expired. Refusals are counted, and once a minute at most the counts are
 * logged by reason; an unlock is logged with its key id and cookie expiry.
 * No credential, digest or cookie value is ever written anywhere.
 */
import { createHmac, timingSafeEqual } from 'node:crypto';
import type { NextFunction, Request, RequestHandler, Response } from 'express';
import {
  STAGING_TOKEN_HEADER, matchStagingToken, type StagingAccessConfig, type StagingCredential
} from '../../platform/config/staging-access.ts';

export const STAGING_UNLOCK_PATH = '/__staging/unlock';
export const STAGING_LOCK_PATH = '/__staging/lock';
export const STAGING_COOKIE_MAX_AGE_SECONDS = 8 * 60 * 60;
const SECURE_COOKIE = '__Host-nv_staging';
const LOCAL_COOKIE = 'nv_staging';
const UNLOCK_BODY_LIMIT = 512;
const REFUSAL_LOG_WINDOW_MS = 60 * 1000;
const COOKIE_VALUE = /^v1\.([a-z0-9]{4,16})\.(\d{10})\.([A-Za-z0-9_-]{43})$/;

type RefusalReason = 'missing' | 'invalid' | 'scope' | 'origin';

export interface StagingAccessOptions {
  readonly config: StagingAccessConfig;
  /* The cookie MAC key, derived for this purpose alone (KEY_PURPOSES.STAGING_ACCESS_COOKIE). */
  readonly cookieKey: Buffer;
  /* Secure, and the __Host- name, wherever the session cookie is Secure. */
  readonly secureCookies: boolean;
  readonly now?: () => number;
  readonly log?: (line: string) => void;
  /* Exact paths whose POST is a provider's signed delivery, verified by the route itself. */
  readonly signedDeliveries?: readonly string[];
}

function cookieName(secure: boolean): string {
  return secure ? SECURE_COOKIE : LOCAL_COOKIE;
}

function readCookieValue(req: Request, name: string): string {
  const header = String(req.headers.cookie || '');
  for (const part of header.split(';')) {
    const at = part.indexOf('=');
    if (at > 0 && part.slice(0, at).trim() === name) return part.slice(at + 1).trim();
  }
  return '';
}

function cookieMac(key: Buffer, credential: StagingCredential, expiresAtSeconds: number): Buffer {
  return createHmac('sha256', key).update(`v1|${credential.keyId}|${expiresAtSeconds}|${credential.digest.toString('hex')}`).digest();
}

function live(credential: StagingCredential | null | undefined, now: number): credential is StagingCredential {
  return !!credential && credential.expiresAt > now;
}

function noStore(res: Response): void {
  res.setHeader('Cache-Control', 'no-store');
}

function wantsPage(req: Request): boolean {
  return (req.method === 'GET' || req.method === 'HEAD') && String(req.headers.accept || '').includes('text/html');
}

const PAGE_STYLE = 'body{font:16px/1.5 system-ui,sans-serif;max-width:28rem;margin:4rem auto;padding:0 1rem}' +
  'input,button{font:inherit;padding:.5rem;width:100%;box-sizing:border-box;margin-top:.5rem}';

function page(title: string, body: string): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">` +
    `<meta name="robots" content="noindex,nofollow"><title>${title}</title></head><body>${body}</body></html>`;
}

function refuse(req: Request, res: Response, reason: RefusalReason): void {
  noStore(res);
  if (reason === 'scope') {
    res.status(403).json({ error: 'This credential does not reach this resource.', code: 'STAGING_ACCESS_SCOPE' });
    return;
  }
  if (reason === 'origin') {
    res.status(403).json({ error: 'The unlock request did not come from this deployment.', code: 'STAGING_ACCESS_ORIGIN' });
    return;
  }
  if (wantsPage(req)) {
    res.status(401).type('html').send(page('Restricted deployment',
      `<h1>Restricted deployment</h1><p>This deployment admits only operators holding an access credential.</p>` +
      `<p><a href="${STAGING_UNLOCK_PATH}">Unlock with a credential</a></p>`));
    return;
  }
  res.status(401).json({ error: 'This deployment is restricted.', code: 'STAGING_ACCESS_REQUIRED' });
}

/* The unlock form's body: at most 512 bytes of application/x-www-form-urlencoded, read here because no body parser runs before this step. */
function readUnlockBody(req: Request): Promise<string | null> {
  return new Promise(resolve => {
    const type = String(req.headers['content-type'] || '').split(';', 1).join('').trim().toLowerCase();
    const declared = Number(req.headers['content-length'] || 0);
    if (type !== 'application/x-www-form-urlencoded' || declared > UNLOCK_BODY_LIMIT) { resolve(null); return; }
    const chunks: Buffer[] = [];
    let size = 0;
    let settled = false;
    const settle = (value: string | null) => { if (!settled) { settled = true; resolve(value); } };
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > UNLOCK_BODY_LIMIT) { settle(null); req.destroy(); return; }
      chunks.push(chunk);
    });
    req.on('end', () => settle(Buffer.concat(chunks).toString('utf8')));
    req.on('error', () => settle(null));
  });
}

/*
 * An unlock from a page must come from this site. A browser says so in
 * Sec-Fetch-Site, whatever the referrer policy; its Origin is "null" under
 * this application's no-referrer policy, so Origin is read only from a client
 * that sends no Sec-Fetch-Site. A request with neither is a client that is not
 * a browser, judged by its credential alone.
 */
function sameSite(req: Request): boolean {
  const site = String(req.headers['sec-fetch-site'] || '').trim().toLowerCase();
  if (site) return site === 'same-origin';
  const origin = String(req.headers.origin || '').trim();
  if (!origin) return true;
  try { return new URL(origin).host === String(req.headers.host || ''); } catch { return false; }
}

export function stagingAccess(options: StagingAccessOptions): RequestHandler {
  const { config, cookieKey, secureCookies } = options;
  const now = options.now || Date.now;
  const log = options.log || (line => { console.log(line); });
  const name = cookieName(secureCookies);
  const deliveries = new Set(options.signedDeliveries ?? []);
  let windowStart = 0;
  let counts: Record<RefusalReason, number> = { missing: 0, invalid: 0, scope: 0, origin: 0 };

  function count(reason: RefusalReason): void {
    const at = now();
    if (at - windowStart >= REFUSAL_LOG_WINDOW_MS) {
      const total = counts.missing + counts.invalid + counts.scope + counts.origin;
      if (total > 0) log(JSON.stringify({ t: new Date(at).toISOString(), event: 'staging-access-refusals', windowSeconds: 60, ...counts }));
      windowStart = at;
      counts = { missing: 0, invalid: 0, scope: 0, origin: 0 };
    }
    counts[reason] += 1;
  }

  function fromCookie(req: Request): StagingCredential | null {
    const shape = COOKIE_VALUE.exec(readCookieValue(req, name));
    if (!shape || config.mode !== 'on') return null;
    const credential = config.credentials.find(each => each.keyId === shape[1]);
    const expiresAtSeconds = Number(shape[2]);
    const at = now();
    if (!live(credential, at) || credential.scope !== 'full') return null;
    if (expiresAtSeconds * 1000 <= at || expiresAtSeconds * 1000 > credential.expiresAt) return null;
    const presented = Buffer.from(shape[3] || '', 'base64url');
    const expected = cookieMac(cookieKey, credential, expiresAtSeconds);
    return presented.length === expected.length && timingSafeEqual(presented, expected) ? credential : null;
  }

  function clearCookie(res: Response): void {
    res.append('Set-Cookie', `${name}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secureCookies ? '; Secure' : ''}`);
  }

  async function unlock(req: Request, res: Response): Promise<void> {
    if (!sameSite(req)) { count('origin'); refuse(req, res, 'origin'); return; }
    let presented: unknown = req.headers[STAGING_TOKEN_HEADER];
    delete req.headers[STAGING_TOKEN_HEADER];
    if (presented === undefined) {
      const body = await readUnlockBody(req);
      presented = body === null ? undefined : new URLSearchParams(body).get('token') ?? undefined;
    }
    const credential = matchStagingToken(config, presented);
    const at = now();
    if (!live(credential, at)) { count(presented === undefined ? 'missing' : 'invalid'); refuse(req, res, 'missing'); return; }
    if (credential.scope !== 'full') { count('scope'); refuse(req, res, 'scope'); return; }
    const expiresAtSeconds = Math.floor(Math.min(at + STAGING_COOKIE_MAX_AGE_SECONDS * 1000, credential.expiresAt) / 1000);
    const maxAge = Math.max(0, expiresAtSeconds - Math.floor(at / 1000));
    const value = `v1.${credential.keyId}.${expiresAtSeconds}.${cookieMac(cookieKey, credential, expiresAtSeconds).toString('base64url')}`;
    noStore(res);
    res.append('Set-Cookie', `${name}=${value}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAge}${secureCookies ? '; Secure' : ''}`);
    log(JSON.stringify({ t: new Date(at).toISOString(), event: 'staging-access-unlocked', keyId: credential.keyId,
      cookieExpiresAt: new Date(expiresAtSeconds * 1000).toISOString(), correlationId: res.locals.correlationId }));
    res.redirect(303, '/');
  }

  return function stagingAccessStep(req: Request, res: Response, next: NextFunction): void {
    if (config.mode === 'off') return next();
    const method = req.method;
    const read = method === 'GET' || method === 'HEAD';
    if ((req.path === '/healthz' && read) || (method === 'POST' && deliveries.has(req.path))) {
      delete req.headers[STAGING_TOKEN_HEADER];
      return next();
    }
    if (req.path === STAGING_UNLOCK_PATH) {
      if (read) {
        noStore(res);
        res.status(200).type('html').send(page('Unlock deployment',
          `<h1>Unlock deployment</h1><form method="post" action="${STAGING_UNLOCK_PATH}">` +
          `<label for="token">Access credential</label><input id="token" name="token" type="password" autocomplete="off" required>` +
          `<button type="submit">Unlock</button></form><style>${PAGE_STYLE}</style>`));
        return;
      }
      if (method === 'POST') { unlock(req, res).catch(next); return; }
      res.setHeader('Allow', 'GET, HEAD, POST');
      res.status(405).end();
      return;
    }
    if (req.path === STAGING_LOCK_PATH) {
      if (method !== 'POST') { res.setHeader('Allow', 'POST'); res.status(405).end(); return; }
      noStore(res);
      clearCookie(res);
      res.redirect(303, STAGING_UNLOCK_PATH);
      return;
    }
    const header = req.headers[STAGING_TOKEN_HEADER];
    delete req.headers[STAGING_TOKEN_HEADER];
    const at = now();
    if (header !== undefined) {
      const credential = matchStagingToken(config, header);
      if (!live(credential, at)) { count('invalid'); refuse(req, res, 'missing'); return; }
      if (credential.scope === 'full') return next();
      if (read && req.path === '/api/account/keys') return next();
      count('scope');
      refuse(req, res, 'scope');
      return;
    }
    if (fromCookie(req)) return next();
    count(readCookieValue(req, name) ? 'invalid' : 'missing');
    refuse(req, res, 'missing');
  };
}
