/*
 * What a page does when the service says that it was asked too often (429): it waits, asks again, and after so many
 * refusals in a row leaves that to its reader. No DOM here.
 *
 * The service counts all that a session asks, so where one read is refused the others would be too. All reads of the
 * workspace therefore go through one gate. A refusal shuts it; when it is time one read asks for all of them, and once that
 * is answered the others follow, one after another. A service that goes on refusing is asked what was under way when it
 * began, and MOST_AGAIN times more, however many parts the page has. What changes something goes past the gate, and is
 * never sent twice.
 */
import type { Answer } from './assets-model.ts';

const TOO_MANY = 429;
/* How many times in a row it is asked again before that is the reader's. */
export const MOST_AGAIN = 5;
/* The first wait where the service names none or next to none, and how much longer each is than the one before; and the longest it may ask for. */
const FIRST_MS = 2_000;
const EACH_LONGER = 2;
const LONGEST_MS = 120_000;
/* How much later than the service asks for: those that it refused together are not to come back together. */
const SPREAD_MS = 5_000;
const SECOND_MS = 1_000;

/* A number of seconds: matches "30"; refuses "", "-1", "1.5". A larger one than the most is read as that, which is still a moment that can be written.
   https://regex101.com/?flavor=javascript&regex=%5E%5Cd%2B%24&testString=30%0A-1%0A1.5 */
const SECONDS = /^\d+$/;
const MOST_SECONDS = 999_999_999;
/* A moment, which begins with its day: matches "Wed, 21 Oct 2026 07:28:00 GMT"; refuses "2026-10-21".
   https://regex101.com/?flavor=javascript&regex=%5E%5BA-Z%5D%5Ba-z%5D%7B2%7D%2C%20&testString=Wed%2C%2021%20Oct%202026%2007%3A28%3A00%20GMT%0A2026-10-21 */
const MOMENT = /^[A-Z][a-z]{2}, /;
/*
 * How long a Retry-After header asks to wait, from now, or null where it says nothing that can be read. Where the clock
 * here is wrong a moment is wrong too: the wait is then this page's own, or the reader's to end.
 */
export function askedToWait(header: string | null | undefined, now: number): number | null {
  const said = header?.trim() ?? '';
  if (SECONDS.test(said)) return Math.min(Number(said), MOST_SECONDS) * SECOND_MS;
  const at = MOMENT.test(said) ? Date.parse(said) : Number.NaN;
  return Number.isNaN(at) ? null : Math.max(at - now, 0);
}

/*
 * How long to wait before asking for the `nth` time again, or null where the page does not do so by itself. Never less than
 * was asked for, and longer each time where that is little. `random` is from 0 up to 1.
 */
export function waitBefore(nth: number, asked: number | null, random: number): number | null {
  if (nth > MOST_AGAIN || (asked ?? 0) > LONGEST_MS) return null;
  const own = Math.min(FIRST_MS * EACH_LONGER ** (nth - 1) * (1 + random), LONGEST_MS);
  return asked === null ? own : Math.max(own, asked + SPREAD_MS * random);
}

/* Until when the page waits; or that it asks no more by itself, and what moment the service named last. */
export type Waiting = { readonly kind: 'waiting'; readonly until: number } | { readonly kind: 'stopped'; readonly until: number | null };
/* The same in words; nothing where nobody waits. */
export function waitingText(waiting: Waiting | null, when: (at: string) => string): string {
  if (!waiting) return '';
  const at = waiting.until === null ? '' : when(new Date(waiting.until).toISOString());
  if (waiting.kind === 'waiting') return `The service was asked too often, so this page waits. It asks again by itself at ${at}.`;
  return `The service still says that it was asked too often, so this page has stopped asking by itself.${at ? ` The service said to try again at ${at}.` : ''}`;
}

type Api = (method: 'GET' | 'POST' | 'DELETE', path: string, body?: unknown) => Promise<Answer>;
interface Waiter { readonly resolve: (answer: Answer) => void; readonly reject: (error: unknown) => void }

export interface GateDeps {
  readonly api: Api;
  readonly now?: () => number;
  readonly random?: () => number;
  readonly setTimer?: (run: () => void, ms: number) => unknown;
  readonly clearTimer?: (timer: unknown) => void;
}

export type Gate = ReturnType<typeof createGate>;
export function createGate({
  api, now = Date.now, random = Math.random, setTimer = (run, ms) => setTimeout(run, ms), clearTimer = timer => clearTimeout(timer as ReturnType<typeof setTimeout>)
}: GateDeps) {
  /* The reads that wait, by their address and in the order they came: one that is asked for twice is sent once. */
  const held = new Map<string, Waiter[]>();
  const listeners = new Set<() => void>();
  /* Until when nothing is asked; null while the gate is open. */
  let until: number | null = null;
  let hasStopped = false;
  /* Whether the reader has pressed something since it stopped, and nothing was asked for that yet. */
  let hasPressed = false;
  let refusals = 0;
  let last: Answer = { status: TOO_MANY, body: null };
  /* Whether one read is asking for all of them. */
  let isAsking = false;
  let isInView = true;
  let timer: unknown = null;
  let told: Waiting | null = null;
  /* How often a page was left, and what was still wanted when the last one was. */
  let left = 0;
  let isWanted = (_path: string): boolean => false;

  /* Nothing is said while nobody waits, nor of a time that was past before anybody did. */
  const tell = (): void => {
    const isLong = until !== null && (until > now() || told?.kind === 'waiting');
    const waiting: Waiting | null = until !== null && isLong && held.size ? { kind: 'waiting', until } : null;
    const next: Waiting | null = hasStopped ? { kind: 'stopped', until } : waiting;
    if (told?.kind === next?.kind && told?.until === next?.until) return;
    told = next;
    listeners.forEach(heard => heard());
  };
  /* One timer for all that waits, and none while nobody does or nobody looks. Never longer than the longest wait: the clock may have been put back since. */
  const arm = (): void => {
    if (timer !== null) clearTimer(timer);
    timer = null;
    if (hasStopped || isAsking || !isInView || !held.size) return;
    timer = setTimer(() => { timer = null; void askForAll(); }, Math.min(Math.max((until ?? 0) - now(), 0), LONGEST_MS + SPREAD_MS));
  };
  const letGo = (isKept: (path: string) => boolean): void => {
    [...held].filter(([path]) => !isKept(path)).forEach(([path, waiters]) => {
      held.delete(path);
      waiters.forEach(one => one.resolve(last));
    });
  };
  /* A refusal counts where it is another one, and not where the same moment refused several. */
  const refused = (answer: Answer, isAnother: boolean): void => {
    last = answer;
    if (isAnother) refusals += 1;
    const asked = askedToWait(answer.retryAfter, now());
    const wait = waitBefore(refusals, asked, random());
    if (wait === null) {
      hasStopped = true;
      until = asked === null ? null : now() + asked;
      letGo(() => false);
    } else {
      until = Math.max(until ?? 0, now() + wait);
    }
    arm();
    tell();
  };
  const hold = (path: string): Promise<Answer> => new Promise((resolve, reject) => {
    held.set(path, [...(held.get(path) ?? []), { resolve, reject }]);
    arm();
    tell();
  });
  const askForAll = async (): Promise<void> => {
    const [path] = held.keys();
    if (path === undefined) return;
    isAsking = true;
    let settle: (one: Waiter) => void;
    try {
      const answer = await api('GET', path);
      isAsking = false;
      if (answer.status === TOO_MANY) { refused(answer, true); return; }
      settle = one => one.resolve(answer);
    } catch (error) {
      isAsking = false;
      settle = one => one.reject(error);
    }
    until = null;
    refusals = 0;
    const waiters = held.get(path) ?? [];
    held.delete(path);
    waiters.forEach(settle);
    tell();
    if (isInView) await askForAll();
  };
  const first = async (path: string): Promise<Answer> => {
    const before = left;
    const answer = await api('GET', path);
    if (answer.status !== TOO_MANY) return answer;
    if (!hasStopped) refused(answer, until === null);
    /* Nobody waits for what was under way when its page was left. */
    const isOver = left !== before && !isWanted(path);
    return hasStopped || isOver ? answer : hold(path);
  };
  /* After it stopped, one read asks for all again: it does so at once, and one more refusal stops it again. */
  const goOn = (): void => {
    if (!hasStopped) return;
    hasStopped = false;
    hasPressed = false;
    until = now();
  };
  const read = (path: string): Promise<Answer> => {
    if (hasStopped && !hasPressed) return Promise.resolve(last);
    goOn();
    return until === null && !isAsking && !held.size ? first(path) : hold(path);
  };

  return Object.freeze({
    api: ((method, path, body) => (method === 'GET' ? read(path) : api(method, path, body))) as Api,
    subscribe: (heard: () => void): (() => void) => { listeners.add(heard); return () => { listeners.delete(heard); }; },
    waiting: (): Waiting | null => told,
    /* The reader has pressed something. Once it stopped, that is one question more, for whatever is asked for next. */
    pressed: (): void => { hasPressed = hasStopped; },
    /* The reader does not want to wait. */
    askNow: (): void => { if (until !== null && !hasStopped) until = now(); arm(); tell(); },
    /* The page is in view, or is not: then nothing is asked, and what waits is asked for once it is again. */
    seen: (isSeen: boolean): void => { isInView = isSeen; if (isSeen) goOn(); arm(); tell(); },
    /* What waits is wanted by nobody any more, but for what is kept. The gate stays shut until its time for whatever comes next. */
    leave: (isKept: (path: string) => boolean = () => false): void => {
      left += 1;
      isWanted = isKept;
      letGo(isKept);
      goOn();
      arm();
      tell();
    }
  });
}
