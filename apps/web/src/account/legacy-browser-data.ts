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

/*
 * How many commits wait in the earlier queue. Opening a database that does
 * not exist would create it, so it is opened only where the browser lists it;
 * a browser that cannot list its databases leaves the count unknown.
 */
export async function queuedCommits(factory: IDBFactory | undefined): Promise<number | null> {
  if (!factory || typeof factory.databases !== 'function') return null;
  try {
    if (!(await factory.databases()).some(database => database.name === LEGACY_QUEUE_DATABASE)) return 0;
  } catch {
    return null;
  }
  /* Opening or reading can also throw at once (a sandboxed page, a closing database): that is unknown too, never a failure. */
  return new Promise(resolve => {
    let request: IDBOpenDBRequest;
    try { request = factory.open(LEGACY_QUEUE_DATABASE); } catch { resolve(null); return; }
    request.onerror = () => resolve(null);
    /* A newer version than any this code knows is not this queue's to read. */
    request.onupgradeneeded = () => { request.transaction?.abort(); resolve(null); };
    request.onsuccess = () => {
      const database = request.result;
      try {
        if (!database.objectStoreNames.contains(LEGACY_QUEUE_STORE)) { database.close(); resolve(0); return; }
        const counted = database.transaction(LEGACY_QUEUE_STORE, 'readonly').objectStore(LEGACY_QUEUE_STORE).count();
        counted.onsuccess = () => { database.close(); resolve(counted.result); };
        counted.onerror = () => { database.close(); resolve(null); };
      } catch {
        database.close();
        resolve(null);
      }
    };
  });
}

const plural = (count: number, one: string, many: string): string => `${count} ${count === 1 ? one : many}`;

/* What the person is told, or null when the earlier application left nothing this page can count. */
export function legacyNotice(held: LegacyHoldings): string | null {
  const parts = [
    held.queued ? plural(held.queued, 'unsent commit', 'unsent commits') : '',
    held.drafts ? plural(held.drafts, 'draft', 'drafts') : '',
    held.offline ? plural(held.offline, 'offline repository list', 'offline repository lists') : '',
    held.other ? plural(held.other, 'other saved item', 'other saved items') : ''
  ].filter(Boolean);
  if (!parts.length) return null;
  return `This browser still keeps what the earlier application saved here: ${parts.join(', ')}. ` +
    'It stays in this browser, unread and unsent: this workspace does not use it and sends it nowhere. ' +
    'Whether it is kept or removed has not been decided; clearing this site\'s data in your browser removes it, and signs you out here.';
}
