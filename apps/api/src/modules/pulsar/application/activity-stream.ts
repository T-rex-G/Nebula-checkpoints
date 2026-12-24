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
 *     is told within one step, and nothing of another workspace is ever asked for;
 *   - nothing is remembered here but the cursor, and the browser gives that
 *     back when it connects again, to this process or another. No record is
 *     lost between the two; one recorded in the last seconds may come twice,
 *     by the same id, and the page keeps one;
 *   - a page too far behind to be caught up in a few answers is told to read
 *     the record afresh, and one that stops reading is dropped, not waited for.
 */
import type { Request, Response } from 'express';
import type { LiveHub } from './live-hub.ts';
import { WRITTEN, writeLiveClient } from './live-stream.ts';

export interface ActivityStreamDeps {
  /* The native control plane's loopback origin. */
  readonly target: URL;
  /* The streams open in this process, counted for the account as for the whole. */
  readonly hub: Pick<LiveHub, 'admits' | 'add' | 'remove'>;
  /* Whose session a request carries, or null for nobody's. */
  readonly accountOf: (req: Request) => Promise<string | null>;
  readonly fail: (res: Response, error: unknown) => unknown;
  /* The platform's fetch and the times below, unless a test hands in others. */
  readonly fetch?: typeof fetch;
  readonly tickMs?: number;
  readonly lifeMs?: number;
  readonly keepaliveMs?: number;
}

const PLANE_PATH = '/api/assets/v1/activity';
/* Between two questions; while the plane does not answer, twice as long each time, up to the slowest. */
const TICK_MS = 3000;
const SLOWER = 2;
const SLOWEST_MS = 30_000;
const ASK_MS = 10_000;
/* A stream with nothing to say still writes this often, so a page that is gone is noticed, and its cursor moves on. */
const KEEPALIVE_MS = 15_000;
/* A stream ends after a quarter of an hour, and the browser opens the next where it ended. */
const LIFE_MS = 900_000;
const RETRY_MS = 3000;
/* The answers of two hundred records in a row before a page is told to read the record afresh instead. */
const MOST_BEHIND = 5;

const REFUSALS_FROM = 400;
const FAILURES_FROM = 500;
const TOO_MANY = 429;
const UNAVAILABLE = 503;
const refusal = (status: number, code: string, message: string) => Object.assign(new Error(message), { status, code });

interface Page { readonly kind: 'page'; readonly events: readonly { readonly eventId: string }[]; readonly cursor: string; readonly truncated: boolean }
interface Refused { readonly kind: 'refused'; readonly status: number; readonly body: string }
type Answer = Page | Refused | { readonly kind: 'silent' };
const SILENT: Answer = Object.freeze({ kind: 'silent' });

/* The plane's word on a request it will not serve is final; its own failures, and being asked too often, are not. */
const isFinal = (status: number): boolean => status >= REFUSALS_FROM && status < FAILURES_FROM && status !== TOO_MANY;

function pageOf(body: unknown): Page | null {
  if (typeof body !== 'object' || body === null) return null;
  const { events, cursor, liveCursor, truncated } = body as Readonly<Record<string, unknown>>;
  /* The newest page says where to follow from, and what it holds is the page's own to have read. */
  const from = cursor ?? liveCursor;
  if (!Array.isArray(events) || typeof from !== 'string') return null;
  return { kind: 'page', events: cursor === undefined ? [] : events, cursor: from, truncated: cursor !== undefined && truncated === true };
}

export function createActivityStream(deps: ActivityStreamDeps) {
  const send = deps.fetch ?? fetch;
  const { tickMs = TICK_MS, lifeMs = LIFE_MS, keepaliveMs = KEEPALIVE_MS } = deps;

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
    let timer: ReturnType<typeof setTimeout> | null = null;
    let open = true;
    const close = (): void => {
      if (!open) return;
      open = false;
      if (timer) clearTimeout(timer);
      over();
      res.end();
    };
    res.on('close', close);
    const say = (text: string): void => {
      said = Date.now();
      if (writeLiveClient(res, `${text}\n\n`) !== WRITTEN) close();
    };
    const tell = (event: 'activity' | 'waiting' | 'resumed' | 'reset' | 'ended', data: unknown = {}): void => say(`event: ${event}\ndata: ${JSON.stringify(data)}`);
    /* What is young is after the cursor still and is answered again: written once here, and once more to a page that connects again. */
    const hand = (page: Page): void => {
      const fresh = page.events.filter(event => !handed.has(event.eventId));
      handed = new Set(page.events.map(event => event.eventId));
      const moved = page.cursor !== cursor;
      ({ cursor } = page);
      behind = page.truncated ? behind + 1 : 0;
      if (fresh.length) say(`id: ${cursor}\nevent: activity\ndata: ${JSON.stringify({ events: fresh })}`);
      else if (Date.now() - said >= keepaliveMs) say(`: nothing new\nid: ${cursor}`);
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
        tell('ended');
        close();
        return;
      }
      if (answer.kind === 'silent') {
        misses += 1;
        if (misses === 1) tell('waiting');
        later(Math.min(tickMs * SLOWER ** misses, SLOWEST_MS));
        return;
      }
      if (misses) tell('resumed');
      misses = 0;
      hand(answer);
    };
    const later = (ms: number): void => { if (open) timer = setTimeout(() => { void step(); }, ms); };
    say(`retry: ${RETRY_MS}`);
    hand(first);
  };

  return async function followActivity(req: Request, res: Response): Promise<void> {
    /* A browser that connects again says where it was itself; the address still says where it first began. Neither is from now on. */
    const from = req.headers['last-event-id'] ?? req.query.after;
    const first = await ask(req.headers.cookie, from === undefined ? 'limit=1' : `after=${encodeURIComponent(String(from))}`);
    if (first.kind === 'refused') {
      res.status(first.status).type('json').end(first.body);
      return;
    }
    const account = first.kind === 'page' ? await deps.accountOf(req).catch(() => null) : null;
    if (first.kind === 'silent' || !account) {
      deps.fail(res, refusal(UNAVAILABLE, 'ACTIVITY_UNAVAILABLE', 'Activity cannot be followed right now.'));
      return;
    }
    const key = `activity:${account}`;
    if (!deps.hub.admits(key)) {
      deps.fail(res, refusal(TOO_MANY, 'ACTIVITY_STREAMS_FULL', 'Activity is followed in as many places as it may be.'));
      return;
    }
    if (res.destroyed) return;
    deps.hub.add(key, res, null);
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders();
    run(req, res, first, () => deps.hub.remove(key, res));
  };
}
