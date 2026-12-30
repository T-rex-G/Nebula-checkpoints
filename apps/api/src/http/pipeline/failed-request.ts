/*
 * The last step of all: what a step or a route before it threw is answered as every failure is (http/errors.ts).
 *
 * Express's own last word writes the error to the log, and an error's words may be the request's: the parser's message
 * holds what a body that is no JSON began with. So of an error that is the request's fault nothing is written beside the
 * request's own line. Of one that is the server's own, its kind and its places in the source are, which nobody sends, and
 * its words are not.
 */
import type { ErrorRequestHandler, NextFunction, Request, Response } from 'express';
import { isFields, property } from '../../platform/values/fields.ts';
import { sendFailure } from '../errors.ts';

const CLIENT_ERROR = 400;
const SERVER_ERROR = 500;
const PLACES = 5;
/*
 * The code of a Node error or of PostgreSQL's: "ERR_INVALID_ARG_TYPE" and "57P01" are written, "no such file: x" is not.
 * https://regex101.com/?flavor=javascript&regex=%5E%5BA-Z0-9_%5D%7B2%2C60%7D%24&testString=57P01
 */
const CODE = /^[A-Z0-9_]{2,60}$/;
const textOf = (error: unknown, name: string): string => String(property(error, name) ?? '');
const OF_A_FILE = Object.freeze(['Content-Type', 'ETag', 'Last-Modified', 'Accept-Ranges'] as const);

export function failedRequest(write: (line: string) => void = line => { console.error(line); }): ErrorRequestHandler {
  /* Express knows a step for errors by its four parameters. */
  return function failedRequestStep(error: unknown, _req: Request, res: Response, _next: NextFunction): void {
    const status = property(error, 'status');
    if (!(typeof status === 'number' && status >= CLIENT_ERROR && status < SERVER_ERROR)) {
      const said = textOf(error, 'message');
      const stack = textOf(error, 'stack');
      const code = textOf(error, 'code');
      const places = stack.slice(stack.indexOf(said) + said.length).split('\n').map(line => line.trim()).filter(line => line.startsWith('at '));
      write(JSON.stringify({
        t: new Date().toISOString(), event: 'request-failed', correlationId: res.locals.correlationId,
        kind: error instanceof Error ? error.name : typeof error, ...(CODE.test(code) ? { code } : {}), at: places.slice(0, PLACES)
      }));
    }
    if (!res.headersSent) {
      /* What a file was going to be sent with says nothing true of the refusal in its place, and would have it kept for a year. */
      OF_A_FILE.forEach(name => { res.removeHeader(name); });
      res.setHeader('Cache-Control', 'no-store');
      /* What an answer of this kind has to say in its head, as Express gave it: how long a file is whose range was not. */
      const headers = property(error, 'headers');
      if (isFields(headers)) Object.entries(headers).forEach(([name, value]) => { res.setHeader(name, String(value)); });
    }
    sendFailure(res, error);
  };
}
