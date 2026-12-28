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

/*
 * No route takes more than a sign-in's token (8 KiB) or a request for the native plane (4 KiB), and the body is read before
 * anyone is known. A compressed body is measured as it opens.
 */
export const JSON_BODY_LIMIT = '32kb';

export function jsonBody(): RequestHandler {
  return express.json({ limit: JSON_BODY_LIMIT });
}

/*
 * A page served by a route of its own is never served by its file name: the
 * account page is /account, with its own policy, or nothing (ADR-102). The
 * request is resolved as the static server resolves it, so no spelling of the
 * path reaches the file.
 */
const ROUTED_PAGE = 'account.html';

export function staticFiles(webRoot: string): RequestHandler {
  const serve = express.static(webRoot, {
    index: false,
    setHeaders(res, filePath) { res.setHeader('Cache-Control', webCacheControl(webRoot, filePath)); }
  });
  const routed = path.resolve(webRoot, ROUTED_PAGE);
  return function staticFilesStep(req: Request, res: Response, next: NextFunction): void {
    let target = '';
    try { target = path.resolve(webRoot, `.${decodeURIComponent(req.path)}`); } catch { target = ''; }
    if (target === routed) { next(); return; }
    serve(req, res, next);
  };
}
