/*
 * A workspace's activity as it is recorded (NX-7, ADR-124): one stream for one
 * page that follows it.
 *
 * The native control plane keeps the record and decides who reads it. For each
 * stream this process asks the plane, with that page's own session, what was
 * recorded after the cursor it holds, and writes the answer as one event whose
 * id is the next cursor. So:
 *
 *   - the session is judged at every step, by the plane, and names the
 *     workspace each time. One signed out, or no longer the workspace's owner,
 *     is told within one step, and nothing of another workspace is ever asked
 *     for. A page says which workspace it shows: where the browser's session
 *     has become another account's since, nothing is written into it;
 *   - nothing is remembered here but the cursor, and the browser gives that
 *     back when it connects again, to this process or another. No record is
 *     lost between the two; one recorded in the last seconds may come twice,
 *     by the same id, and the page keeps one;
 *   - what was written has to be taken before more is asked for, so a page
 *     holds one answer here at most. One that stops reading is dropped, and
 *     one too far behind to be caught up in a few answers is told to read the
 *     record afresh.
 */
import type { Request, Response } from 'express';
import { member } from '../../../platform/values/fields.ts';
import type { LiveHub } from './live-hub.ts';
import { WRITTEN, writeLiveClient } from './live-stream.ts';

export interface ActivityStreamDeps {
  /* The native control plane's loopback origin. */
  readonly target: URL;
  /* The streams open in this process, counted for the account as for the whole. */
  readonly hub: Pick<LiveHub, 'admits' | 'add' | 'remove'>;
  /* Whose session a request carries and the workspace it is of, or null for nobody's. */
  readonly accountOf: (req: Request) => Promise<{ readonly principalId: string; readonly workspaceId: string } | null>;
  readonly fail: (res: Response, error: unknown) => unknown;
  /* The platform's fetch and the times below, unless a test hands in others. */
  readonly fetch?: typeof fetch;
  readonly tickMs?: number;
  readonly lifeMs?: number;
  readonly quietMs?: number;
  readonly stuckMs?: number;
}

const PLANE_PATH = '/api/assets/v1/activity';
/* Between two questions; while the plane does not answer, twice as long each time, up to the slowest. */
const TICK_MS = 3000;
const SLOWER = 2;
const SLOWEST_MS = 15_000;
const ASK_MS = 10_000;
/* A stream with nothing to say says so this often, so that a connection that died is noticed at either end, and the cursor moves on. */
const QUIET_MS = 15_000;
/* How long what was written may wait to be taken. */
const STUCK_MS = 30_000;
/* A stream ends after a quarter of an hour, and the browser opens the next where it ended. */
const LIFE_MS = 900_000;
const RETRY_MS = 3000;
/* The answers of two hundred records in a row before a page is told to read the record afresh instead. */
const MOST_BEHIND = 5;

const INVALID = 400;
const NOT_ALLOWED = 405;
const CONFLICT = 409;
const TOO_MANY = 429;
const FAILURES_FROM = 500;
const UNAVAILABLE = 503;
const refusal = (status: number, code: string, message: string) => Object.assign(new Error(message), { status, code });

interface Page { readonly kind: 'page'; readonly events: readonly { readonly eventId: string }[]; readonly cursor: string; readonly truncated: boolean }
interface Refused { readonly kind: 'refused'; readonly status: number; readonly body: string }
type Answer = Page | Refused | { readonly kind: 'silent' };
const SILENT: Answer = Object.freeze({ kind: 'silent' });

/* The plane's word on a request it will not serve is final; its own failures, and being asked too often, are not. */
const isFinal = (status: number): boolean => status >= INVALID && status < FAILURES_FROM && status !== TOO_MANY;

/*
 * A session is confirmed every few minutes, and has another value from then on: the plane says so of the value a stream
 * began with, and the session goes on. The stream ends without a word, and the browser connects again with the new one.
 * '{"code":"ACCOUNT_REVERIFY"}' matches; '{"code":"ACCOUNT_SIGNED_OUT"}' does not.
 * https://regex101.com/?flavor=javascript&regex=%22code%22%3A%5Cs*%22ACCOUNT_REVERIFY%22&testString=%7B%22code%22%3A%22ACCOUNT_REVERIFY%22%7D
 */
const CONFIRMED_SINCE = /"code":\s*"ACCOUNT_REVERIFY"/;

function pageOf(body: unknown): Page | null {
  if (typeof body !== 'object' || body === null) return null;
  const [events, cursor] = [member(body, 'events'), member(body, 'cursor')];
  /* The newest page says where to follow from, and what it holds is the page's own to have read. */
  const from = cursor ?? member(body, 'liveCursor');
  if (!Array.isArray(events) || typeof from !== 'string') return null;
  return { kind: 'page', events: cursor === undefined ? [] : events, cursor: from, truncated: cursor !== undefined && member(body, 'truncated') === true };
}

export function createActivityStream(deps: ActivityStreamDeps) {
  const send = deps.fetch ?? fetch;
  const { tickMs = TICK_MS, lifeMs = LIFE_MS, quietMs = QUIET_MS, stuckMs = STUCK_MS } = deps;

  const ask = async (cookie: string | undefined, query: string): Promise<Answer> => {
    try {
      const answer = await send(`${deps.target.origin}${PLANE_PATH}?${query}`, {
        headers: cookie ? { cookie } : {}, redirect: 'manual', signal: AbortSignal.timeout(ASK_MS)
      });
      const text = await answer.text();
      if (isFinal(answer.status)) return { kind: 'refused', status: answer.status, body: text };
      return answer.ok ? pageOf(JSON.parse(text)) ?? SILENT : SILENT;
    } catch {
      return SILENT;
    }
  };

  /* Writes to an open stream until its page goes, its session ends, or it has lasted long enough. */
  const run = (req: Request, res: Response, first: Page, over: () => void): void => {
    const ends = Date.now() + lifeMs;
    let { cursor } = first;
    let handed: ReadonlySet<string> = new Set();
    let said = 0;
    let misses = 0;
    let behind = 0;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let open = true;
    /* A page that has not taken the last of it holds its connection, and so its place, until it does or is dropped. */
    const close = (): void => {
      if (!open) return;
      open = false;
      clearTimeout(timer);
      timer = setTimeout(() => res.destroy(), stuckMs);
      res.end();
    };
    res.on('close', () => {
      open = false;
      clearTimeout(timer);
      over();
    });
    const say = (text: string): void => {
      said = Date.now();
      if (writeLiveClient(res, `${text}\n\n`) !== WRITTEN) close();
    };
    const tell = (event: 'activity' | 'quiet' | 'waiting' | 'resumed' | 'reset' | 'ended', data: unknown = {}): void =>
      say(`id: ${cursor}\nevent: ${event}\ndata: ${JSON.stringify(data)}`);
    const isQuiet = (): boolean => Date.now() - said >= quietMs;
    /* The next question, once what was written has been taken; a page that does not take it is dropped, and whatever waits for it with it. */
    const later = (ms: number): void => {
      if (!open) return;
      const wait = (): void => { timer = setTimeout(() => { void step(); }, ms); };
      if (!res.writableNeedDrain) { wait(); return; }
      timer = setTimeout(() => res.destroy(), stuckMs);
      res.once('drain', () => {
        clearTimeout(timer);
        if (open) wait();
      });
    };
    /* What is young is after the cursor still and is answered again: written once here, and once more to a page that connects again. */
    const hand = (page: Page): void => {
      const fresh = page.events.filter(event => !handed.has(event.eventId));
      handed = new Set(page.events.map(event => event.eventId));
      const moved = page.cursor !== cursor;
      ({ cursor } = page);
      behind = page.truncated ? behind + 1 : 0;
      if (fresh.length) tell('activity', { events: fresh });
      else if (isQuiet()) tell('quiet');
      if (behind > MOST_BEHIND) {
        tell('reset');
        close();
        return;
      }
      later(page.truncated && moved ? 0 : tickMs);
    };
    const step = async (): Promise<void> => {
      if (Date.now() >= ends) { close(); return; }
      const answer = await ask(req.headers.cookie, `after=${encodeURIComponent(cursor)}`);
      if (!open) return;
      if (answer.kind === 'refused') {
        if (!CONFIRMED_SINCE.test(answer.body)) tell('ended');
        close();
        return;
      }
      if (answer.kind === 'silent') {
        misses += 1;
        if (misses === 1 || isQuiet()) tell('waiting');
        later(Math.min(tickMs * SLOWER ** misses, SLOWEST_MS));
        return;
      }
      if (misses) tell('resumed');
      misses = 0;
      hand(answer);
    };
    /*
     * With nothing to hand over yet, the cursor goes out alone: a browser cut off before anything is recorded still says
     * where it was. Otherwise it goes with the records it is after, and never ahead of them.
     */
    say(first.events.length ? `retry: ${RETRY_MS}` : `retry: ${RETRY_MS}\nid: ${cursor}`);
    hand(first);
  };

  const follow = async (req: Request, res: Response): Promise<void> => {
    /* Answered with the stream's handler otherwise, and a stream with no body never ends. */
    if (req.method !== 'GET') {
      res.setHeader('Allow', 'GET');
      res.status(NOT_ALLOWED).end();
      return;
    }
    const { workspace, after } = req.query;
    if (typeof workspace !== 'string' || (after !== undefined && typeof after !== 'string')) {
      throw refusal(INVALID, 'ACTIVITY_REQUEST_INVALID', 'Say which workspace to follow, and at most one place to follow it from.');
    }
    /* A browser that connects again says where it was itself; the address still says where it first began. Neither is from now on. */
    const from = req.headers['last-event-id'] ?? after;
    const first = await ask(req.headers.cookie, from ? `after=${encodeURIComponent(String(from))}` : 'limit=1');
    if (first.kind === 'refused') {
      res.status(first.status).type('json').end(first.body);
      return;
    }
    const account = first.kind === 'page' ? await deps.accountOf(req) : null;
    if (first.kind === 'silent' || !account) throw refusal(UNAVAILABLE, 'ACTIVITY_UNAVAILABLE', 'Activity cannot be followed right now.');
    if (account.workspaceId !== workspace) throw refusal(CONFLICT, 'ACTIVITY_OTHER_WORKSPACE', 'This browser is signed in to another workspace now.');
    const key = `activity:${account.principalId}`;
    if (!deps.hub.admits(key)) throw refusal(TOO_MANY, 'ACTIVITY_STREAMS_FULL', 'Activity is followed in as many places as it may be.');
    if (res.destroyed) return;
    deps.hub.add(key, res, null);
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-store, no-transform');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders();
    run(req, res, first, () => deps.hub.remove(key, res));
  };

  /* Whatever a request holds, it is answered: a rejection nobody handles would end the process, for everyone. */
  return async function followActivity(req: Request, res: Response): Promise<void> {
    try {
      await follow(req, res);
    } catch (error) {
      deps.fail(res, error);
    }
  };
}
