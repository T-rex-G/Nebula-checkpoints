/*
 * What the earlier application left in this browser (NX-2 closure, A4):
 * commits queued in IndexedDB to send later, drafts, offline repository lists
 * and the other things it saved in storage. They may hold source in plain
 * text.
 *
 * Here they are counted, never read: no value is opened, nothing is sent, and
 * the workspace uses none of it. Nothing here deletes it either -- whether it
 * is kept or removed is an owner's retention decision -- so the person is told
 * it is there, and what removes it.
 */
import { PRIVATE_STORAGE_PREFIXES } from '../features/access/account-boundary.ts';

/* The earlier application's queue of commits to send (features/workbench/commit-queue-store.ts). */
export const LEGACY_QUEUE_DATABASE = 'nebulaverse';
const LEGACY_QUEUE_STORE = 'queue';
const DRAFT_PREFIX = 'nv_draft:';
const OFFLINE_PREFIX = 'nv_offline_repos:';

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
  const kept = keys.filter(key => PRIVATE_STORAGE_PREFIXES.some(prefix => key.startsWith(prefix)));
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
    'Whether it is kept or removed has not been decided; clearing this site\'s data in your browser removes it, and signs you out here.';
}
