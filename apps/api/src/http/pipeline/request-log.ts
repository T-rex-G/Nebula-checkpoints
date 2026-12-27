/*
 * The request log: one structured line per API request and per delivery of GitHub's to the native plane, written once the
 * exchange is over. It names the request by the reference its answer carries, which is what a person can quote: the native
 * plane's answers carry the plane's own, and the plane's line has the same one
 * (native/apps/nv-control-plane/src/request_log.rs).
 *
 * A stranger can send as many requests as they like, and the log is kept only so long. So a line of its own is for what was
 * counted in: an API request that the rate admission let through, and a delivery that its own limiter did. What was refused
 * before that is told once a minute, as a number for each status.
 */
import type { NextFunction, Request, RequestHandler, Response } from 'express';
import { CORRELATION_HEADER } from '../../../../../packages/contracts/src/api-envelope.ts';
import { wasAdmitted } from './rate-admission.ts';

/* What is written of a path at most: it is the sender's word, and the head of a request may be 16 KB. */
const LONGEST_PATH = 200;
const COUNTED_MS = 60_000;
const SECOND_MS = 1000;
const RATE_LIMITED = 429;

export interface RequestLogOptions {
  /* Where GitHub delivers outside /api, each path exactly: only where such a route is registered. */
  readonly deliveries?: readonly string[];
  readonly write?: (line: string) => void;
  readonly countedMs?: number;
}

export function structuredLogging({ deliveries = [], write = line => { console.log(line); }, countedMs = COUNTED_MS }: RequestLogOptions = {}): RequestHandler {
  const refused = new Map<string, number>();
  const say = (entry: Readonly<Record<string, unknown>>): void => { write(JSON.stringify({ t: new Date().toISOString(), ...entry })); };

  function count(status: string): void {
    if (!refused.size) {
      setTimeout(() => {
        say({ event: 'requests-refused', windowSeconds: countedMs / SECOND_MS, statuses: Object.fromEntries(refused) });
        refused.clear();
      }, countedMs).unref();
    }
    refused.set(status, (refused.get(status) ?? 0) + 1);
  }

  return function structuredLoggingStep(req: Request, res: Response, next: NextFunction): void {
    const t0 = Date.now();
    /* Read now: a step that is mounted on a path and answers there leaves the request without that part of it. */
    const { path } = req;
    const isDelivery = deliveries.includes(path);
    if (isDelivery || path.startsWith('/api/')) {
      /* `close` comes after every answer, and also where the exchange was cut before one, which `finish` does not. */
      res.on('close', () => {
        const status = res.headersSent ? res.statusCode : null;
        if (isDelivery ? status === RATE_LIMITED : !wasAdmitted(req)) {
          count(status === null ? 'cut' : String(status));
          return;
        }
        say({
          correlationId: res.getHeader(CORRELATION_HEADER) ?? res.locals.correlationId, m: req.method, p: path.slice(0, LONGEST_PATH),
          s: status, ...(res.writableFinished ? {} : { cut: true }), ms: Date.now() - t0
        });
      });
    }
    next();
  };
}
