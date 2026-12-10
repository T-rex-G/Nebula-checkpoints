/*
 * The tabs of one browser taking turns to exchange a Clerk token (ADR-102).
 *
 * Every tab of a browser shares one Clerk session and one server cookie, and
 * Clerk gives one token a second for a session: two tabs confirming in the
 * same second are given the same token, and the server spends a token once,
 * so the second tab's exchange is refused. The server is right to refuse it;
 * the tabs avoid meeting it. Each exchange runs under a lock of the browser's
 * (the Web Locks API), so the tabs exchange one after another, and each
 * mints only once a second has passed since the last mint any tab of the
 * browser made, which they record where all of them can read it. A tab whose
 * turn comes after another tab confirmed the same Clerk session relies on
 * that confirmation, which the server shows it, rather than confirming
 * again (account-flow.ts): twenty tabs opened at once make one exchange.
 *
 * Neither is needed for safety, only for the second tab not to be refused: a
 * browser without the lock, a lock that cannot be had within its bound (a
 * tab frozen or stopped while holding it), or storage that cannot be read
 * leaves each tab exchanging on its own, and a refused tab mints again after
 * the second has passed (account-flow.ts). The work's own failure is its
 * answer; only the lock's failure lets the work run without it.
 */

/* The part of the browser's lock manager the page uses. */
export interface LockManagerLike {
  request(name: string, options: { readonly signal?: AbortSignal }, callback: () => Promise<unknown>): Promise<unknown>;
}

/* When this browser last minted a token, as every tab of it reads it: whether another tab made that mint, and for which Clerk session. */
export interface MintClock {
  read(): number;
  byAnotherTab(): boolean;
  session(): string;
  write(at: number, session: string): void;
}

export const EXCHANGE_LOCK = 'nv-account-exchange';
/* The longest a tab waits for its turn before it exchanges without one. */
export const EXCHANGE_LOCK_WAIT_MS = 20_000;
export const MINT_CLOCK_KEY = 'nv-account-last-mint';

export interface ExchangeCoordinatorDeps {
  readonly locks: LockManagerLike | null;
  readonly timeout?: (ms: number) => AbortSignal;
  readonly waitMs?: number;
}

/* Runs one exchange while no other tab of this browser runs one; without a lock to be had, runs it at once. */
export function createExchangeCoordinator(deps: ExchangeCoordinatorDeps) {
  const timeout = deps.timeout || ((ms: number) => AbortSignal.timeout(ms));
  const waitMs = deps.waitMs ?? EXCHANGE_LOCK_WAIT_MS;
  return async function coordinate<T>(work: () => Promise<T>): Promise<T> {
    const locks = deps.locks;
    if (!locks) return work();
    const run: { started: boolean; outcome: { readonly value: T } | null } = { started: false, outcome: null };
    try {
      await locks.request(EXCHANGE_LOCK, { signal: timeout(waitMs) }, async () => {
        run.started = true;
        run.outcome = { value: await work() };
      });
    } catch (error) {
      /* The work ran and failed: that is the answer. The lock could not be had: the work runs without it. */
      if (run.started) throw error;
      return work();
    }
    if (run.outcome) return run.outcome.value;
    /* A lock manager that answered without running the work: the work runs without it. */
    if (!run.started) return work();
    throw new Error('The exchange ran and left no answer');
  };
}

/* The browser's lock manager, if it has one the page can use. */
export function browserLocks(nav: unknown): LockManagerLike | null {
  const locks: unknown = nav && typeof nav === 'object' ? Reflect.get(nav, 'locks') : null;
  if (!locks || typeof locks !== 'object' || typeof Reflect.get(locks, 'request') !== 'function') return null;
  return {
    request: (name, options, callback) => Promise.resolve(Reflect.apply(Reflect.get(locks, 'request'), locks, [name, options, callback]))
  };
}

/*
 * When this browser last minted a token: the later of what this page last
 * did and what any tab recorded, with the tab that recorded it (a random name
 * each page gives itself) and the Clerk session it minted for (its id, which
 * the page holds anyway). Storage that cannot be read or written is this
 * page's own record alone. No token and no value of a session is kept.
 */
const CLERK_SESSION_ID = /^sess_[A-Za-z0-9]{1,64}$/;
export function createMintClock(storage: () => Storage | null, key = MINT_CLOCK_KEY, tab = randomTabName()): MintClock {
  let own = { at: 0, session: '' };
  const recorded = (): { readonly at: number; readonly by: string; readonly session: string } => {
    try {
      const [at, by, named = ''] = String(storage()?.getItem(key) || '').split(':');
      const value = Number(at);
      /* A record naming no session still paces the mints; only one naming a well-formed Clerk session id says which session. */
      const session = CLERK_SESSION_ID.test(named) ? named : '';
      return Number.isFinite(value) && value > 0 && by ? { at: value, by, session } : { at: 0, by: '', session: '' };
    } catch {
      return { at: 0, by: '', session: '' };
    }
  };
  const latest = () => { const last = recorded(); return last.at > own.at ? last : { ...own, by: tab }; };
  return {
    read: () => latest().at,
    byAnotherTab: () => latest().by !== tab,
    session: () => latest().session,
    write: (at, session) => {
      own = { at, session: CLERK_SESSION_ID.test(session) ? session : '' };
      try { storage()?.setItem(key, `${at}:${tab}:${own.session}`); } catch { /* this page's own record only */ }
    }
  };
}

function randomTabName(): string {
  const bytes = new Uint8Array(8);
  globalThis.crypto.getRandomValues(bytes);
  return [...bytes].map(byte => byte.toString(16).padStart(2, '0')).join('');
}
