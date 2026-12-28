/*
 * The request body and the built page's files.
 *
 * JSON bodies are parsed after the webhook route, which needs the exact bytes
 * GitHub signed and reads them raw. The browser build's files are served with
 * the cache rule each one's name earns (platform/release/web-build.ts).
 */
import * as path from 'node:path';
import express from 'express';
import type { NextFunction, Request, RequestHandler, Response } from 'express';
import { webCacheControl } from '../../platform/release/web-build.ts';

export const JSON_BODY_LIMIT = '30mb';
/*
 * Where accounts sign in, no route but one takes more than a sign-in's token (8 KiB) or a request for the native plane
 * (4 KiB), and the body is read before anyone is known. A compressed body is measured as it opens.
 */
export const ACCOUNT_JSON_BODY_LIMIT = '32kb';
/* That one takes a qualification record in the envelope that its builder signed: 64 KiB, as the native plane has it. */
export const RECORD_JSON_BODY_LIMIT = '64kb';
/* Its path, with a repository's id in it: matches "/api/code-security/v1/assets/1b4e28ba-2fa1-41d2-883f-0016d3cca427/assurance/records"; refuses "/api/code-security/v1/assurance/policies/revoke".
   https://regex101.com/?flavor=javascript&regex=%5E%5C%2Fapi%5C%2Fcode-security%5C%2Fv1%5C%2Fassets%5C%2F%5B0-9a-f-%5D%7B36%7D%5C%2Fassurance%5C%2Frecords%24 */
const RECORDS_PATH = /^\/api\/code-security\/v1\/assets\/[0-9a-f-]{36}\/assurance\/records$/;

export function jsonBody(limit: string = JSON_BODY_LIMIT, recordLimit: string = limit): RequestHandler {
  const read = express.json({ limit });
  const readRecord = express.json({ limit: recordLimit });
  return function jsonBodyStep(req: Request, res: Response, next: NextFunction): void {
    (RECORDS_PATH.test(req.path) ? readRecord : read)(req, res, next);
  };
}

/*
 * A page served by a route of its own is never served by its file name: the
 * account page is /account, with its own policy, or nothing (ADR-102). The
 * request is resolved as the static server resolves it, so no spelling of the
 * path reaches the file.
 */
const ROUTED_PAGES = Object.freeze(['account.html']);

/*
 * Where accounts sign in (NX-2 S1) the application's page is routed too: its
 * routes lead to /account, so no other spelling of index.html serves it.
 */
export function staticFiles(webRoot: string, options: { readonly routedPages?: readonly string[] } = {}): RequestHandler {
  const serve = express.static(webRoot, {
    index: false,
    setHeaders(res, filePath) { res.setHeader('Cache-Control', webCacheControl(webRoot, filePath)); }
  });
  const routed = new Set([...ROUTED_PAGES, ...(options.routedPages ?? [])].map(page => path.resolve(webRoot, page)));
  return function staticFilesStep(req: Request, res: Response, next: NextFunction): void {
    let target = '';
    try { target = path.resolve(webRoot, `.${decodeURIComponent(req.path)}`); } catch { target = ''; }
    if (routed.has(target)) { next(); return; }
    serve(req, res, next);
  };
}
