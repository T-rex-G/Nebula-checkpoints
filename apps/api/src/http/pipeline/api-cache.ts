/*
 * No answer of the API is ever stored.
 *
 * Said once here, and held to when the status line is written: an answer the
 * native control plane made is relayed with the headers it chose, and what it
 * says of caching does not change what this server promises.
 */
import type { NextFunction, Request, RequestHandler, Response } from 'express';

export function apiNoStore(): RequestHandler {
  return function apiNoStoreStep(req: Request, res: Response, next: NextFunction): void {
    res.setHeader('Cache-Control', 'no-store');
    const writeHead = res.writeHead;
    res.writeHead = function writeNoStore(this: Response, ...args: unknown[]): Response {
      /* A stream held back to be compressed would come late, or not until it ends. */
      res.setHeader('Cache-Control', String(res.getHeader('Content-Type')).startsWith('text/event-stream') ? 'no-store, no-transform' : 'no-store');
      const written: Response = Reflect.apply(writeHead, this, args);
      return written;
    };
    next();
  };
}
