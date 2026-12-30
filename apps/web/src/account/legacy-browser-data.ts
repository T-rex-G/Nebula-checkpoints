/*
 * What the earlier application left in this browser (NX-2 closure, A4):
 * commits queued in IndexedDB to send later, drafts, offline repository lists
 * and the other things it saved in storage. They may hold source in plain
 * text.
 *
 * Here they are counted, never read: no value is opened, nothing is sent, and
 * the workspace uses none of it. Counting deletes nothing. Whether it is kept
 * is the person's decision about their own browser: the account page tells
 * them it is there, and the workspace's Privacy page removes it when they ask
 * (clearLegacyHoldings) -- the earlier application's keys and its queue's
 * database, nothing of the workspace's own, and still without reading any of it.
 */

/* The earlier application's queue of commits to send. */
export const LEGACY_QUEUE_DATABASE = 'nebulaverse';
const LEGACY_QUEUE_STORE = 'queue';
const DRAFT_PREFIX = 'nv_draft:';
const OFFLINE_PREFIX = 'nv_offline_repos:';
/* What it kept in storage for a person, by the start of each key. The code that wrote them is gone, so this is the one list of them. */
const KEPT_PREFIXES: readonly string[] = Object.freeze(['nv_snap_', 'nv_incident_', DRAFT_PREFIX, 'nv_recent:', OFFLINE_PREFIX, 'nv_neural_layout', 'nv_audit:', 'nv_view:']);
const isKept = (key: string): boolean => KEPT_PREFIXES.some(prefix => key.startsWith(prefix));

export interface LegacyHoldings {
  /* Commits queued and never sent; null when they could not be counted without creating the database. */
  readonly queued: number | null;
  readonly drafts: number;
  readonly offline: number;
  readonly other: number;
}

interface KeyedStore {
  readonly length: number;
  key(index: number): string | null;
}

/* The earlier application's keys in a storage area, by kind: names only, never values. */
export function storedHoldings(store: KeyedStore | null): Pick<LegacyHoldings, 'drafts' | 'offline' | 'other'> {
  const keys = store ? Array.from({ length: store.length }, (_, index) => store.key(index) ?? '') : [];
  const kept = keys.filter(isKept);
  const drafts = kept.filter(key => key.startsWith(DRAFT_PREFIX)).length;
  const offline = kept.filter(key => key.startsWith(OFFLINE_PREFIX)).length;
  return { drafts, offline, other: kept.length - drafts - offline };
}

/* How long the count may take before it is given up as unknown, and the clock it is measured on. */
export interface CountBound {
  readonly waitMs: number;
  readonly later: (run: () => void, ms: number) => unknown;
  readonly cancel: (timer: unknown) => void;
}

const COUNT_WAIT_MS = 3000;
const DEFAULT_BOUND: CountBound = { waitMs: COUNT_WAIT_MS, later: (run, ms) => setTimeout(run, ms), cancel: timer => clearTimeout(timer as ReturnType<typeof setTimeout>) };

/*
 * How many commits wait in the earlier queue. Opening a database that does
 * not exist would create it, so it is opened only where the browser lists it;
 * a browser that cannot list its databases leaves the count unknown.
 *
 * Every way it can end settles it once, and closes what it opened:
 *  - opening or reading throws at once (a sandboxed or private page, a closing database);
 *  - the open is blocked by another tab, refused, or finds a version to upgrade
 *    (one this code does not know, or a database removed between the listing
 *    and the open: its creation is aborted, so counting never makes it);
 *  - the read errs or its transaction aborts;
 *  - nothing answers within the bound, the listing included. A listing that
 *    answers after that opens nothing; a database that opens after that is
 *    closed at once.
 * Each of those is unknown, never a failure, and never a count.
 */
export async function queuedCommits(factory: IDBFactory | undefined, bound: CountBound = DEFAULT_BOUND): Promise<number | null> {
  if (!factory || typeof factory.databases !== 'function') return null;
  return new Promise(resolve => {
    let settled = false;
    let opened: IDBDatabase | null = null;
    const close = (): void => { try { opened?.close(); } catch { /* already closing */ } opened = null; };
    const settle = (count: number | null): void => {
      if (settled) return;
      settled = true;
      bound.cancel(timer);
      close();
      resolve(count);
    };
    const timer = bound.later(() => settle(null), bound.waitMs);
    /* The listing is under the same bound as the read: a browser whose listing never answers leaves the count unknown, and one that answers after that opens nothing. */
    Promise.resolve().then(() => factory.databases()).then(listed => {
      if (settled) return;
      if (!listed.some(database => database.name === LEGACY_QUEUE_DATABASE)) settle(0);
      else count();
    }, () => settle(null));
    function count(): void {
    let request: IDBOpenDBRequest;
    try { request = factory!.open(LEGACY_QUEUE_DATABASE); } catch { settle(null); return; }
    request.onerror = () => settle(null);
    request.onblocked = () => settle(null);
    request.onupgradeneeded = () => { try { request.transaction?.abort(); } catch { /* already ending */ } settle(null); };
    request.onsuccess = () => {
      opened = request.result;
      /* Opened after the count was given up: closed, not read. */
      if (settled) { close(); return; }
      try {
        if (!opened.objectStoreNames.contains(LEGACY_QUEUE_STORE)) { settle(0); return; }
        const transaction = opened.transaction(LEGACY_QUEUE_STORE, 'readonly');
        transaction.onabort = () => settle(null);
        const counted = transaction.objectStore(LEGACY_QUEUE_STORE).count();
        counted.onsuccess = () => settle(counted.result);
        counted.onerror = () => settle(null);
      } catch {
        settle(null);
      }
    };
    }
  });
}

const plural = (count: number, one: string, many: string): string => `${count} ${count === 1 ? one : many}`;

/*
 * What the person is told, or null when the earlier application left nothing
 * here. A queue this browser could not count is said as such, never as none:
 * unsent commits may be there (NX-3 C3).
 */
function queuedPart(queued: number | null): string {
  if (queued === null) return 'commits it may have queued and never sent, which this browser could not count';
  return queued ? plural(queued, 'unsent commit', 'unsent commits') : '';
}

export function legacyNotice(held: LegacyHoldings): string | null {
  const parts = [
    queuedPart(held.queued),
    held.drafts ? plural(held.drafts, 'draft', 'drafts') : '',
    held.offline ? plural(held.offline, 'offline repository list', 'offline repository lists') : '',
    held.other ? plural(held.other, 'other saved item', 'other saved items') : ''
  ].filter(Boolean);
  if (!parts.length) return null;
  return `This browser still keeps what the earlier application saved here: ${parts.join(', ')}. ` +
    'It stays in this browser, unread and unsent: this workspace does not use it and sends it nowhere. ' +
    'Whether it is kept is your decision: Privacy, in your account menu, removes it from this browser once you are signed in.';
}

interface ClearableStore extends KeyedStore {
  removeItem(key: string): void;
}

export interface Cleared {
  /* How many of the earlier application's keys were removed from storage. */
  readonly keys: number;
  /* The queue's database: removed, not there, or not known to be gone. */
  readonly queue: 'removed' | 'absent' | 'unknown';
}

/*
 * Remove what the earlier application left in this browser, on the person's own request: its keys in each storage
 * area given (by name, as storedHoldings counts them, none of them read), and its queue's database: where the browser
 * lists its databases, only when listed; where it cannot list them, deleted directly, which never creates one (deleting
 * a database that is not there succeeds). A deletion another tab holds open, or
 * that does not answer within the bound, is unknown, never said to be done.
 */
export async function clearLegacyHoldings(areas: readonly (ClearableStore | null)[], factory: IDBFactory | undefined, bound: CountBound = DEFAULT_BOUND): Promise<Cleared> {
  let keys = 0;
  for (const area of areas) {
    if (!area) continue;
    const named = Array.from({ length: area.length }, (_, index) => area.key(index) ?? '').filter(isKept);
    for (const key of named) {
      try { area.removeItem(key); keys += 1; } catch { /* a store that refuses keeps it, and it is not counted as removed */ }
    }
  }
  return { keys, queue: await deleteQueue(factory, bound) };
}

function deleteQueue(factory: IDBFactory | undefined, bound: CountBound): Promise<Cleared['queue']> {
  if (!factory) return Promise.resolve('unknown');
  return new Promise(resolve => {
    let settled = false;
    const settle = (said: Cleared['queue']): void => {
      if (settled) return;
      settled = true;
      bound.cancel(timer);
      resolve(said);
    };
    const timer = bound.later(() => settle('unknown'), bound.waitMs);
    const remove = (): void => {
      let request: IDBOpenDBRequest;
      try { request = factory.deleteDatabase(LEGACY_QUEUE_DATABASE); } catch { settle('unknown'); return; }
      request.onsuccess = () => settle('removed');
      request.onerror = () => settle('unknown');
      request.onblocked = () => settle('unknown');
    };
    if (typeof factory.databases !== 'function') { remove(); return; }
    Promise.resolve().then(() => factory.databases()).then(listed => {
      if (settled) return;
      if (!listed.some(database => database.name === LEGACY_QUEUE_DATABASE)) { settle('absent'); return; }
      remove();
    }, () => settle('unknown'));
  });
}
