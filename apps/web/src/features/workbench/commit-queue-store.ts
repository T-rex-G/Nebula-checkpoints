/*
 * The offline commit queue as this browser keeps it: one IndexedDB store of
 * the commits made while offline, each under an id of its own, read and
 * written a transaction at a time. The account boundary clears the same
 * store, so a commit queued for one account is never sent with another's
 * credentials.
 */

export const QUEUE_DATABASE = 'nebulaverse';
export const QUEUE_STORE = 'queue';

/* A commit as it waits: a file put, or a batch of operations, for one repository and branch. */
export interface QueuedCommit {
  readonly id?: number;
  readonly kind?: unknown;
  readonly owner?: unknown;
  readonly repo?: unknown;
  readonly branch?: unknown;
  readonly message?: unknown;
  readonly path?: unknown;
  readonly content?: unknown;
  readonly sha?: unknown;
  readonly expectedHeadSha?: unknown;
  readonly ops?: unknown;
  readonly ts?: number;
  /* Why the provider refused it, once it has. */
  readonly err?: string;
  readonly [field: string]: unknown;
}

export interface QueueStore {
  all(): Promise<QueuedCommit[]>;
  get(id: number): Promise<QueuedCommit | undefined>;
  add(commit: QueuedCommit): Promise<void>;
  put(commit: QueuedCommit): Promise<void>;
  remove(id: number): Promise<void>;
}

/* The queue's database, made the first time it is opened. */
export function openQueueDatabase(factory: IDBFactory): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = factory.open(QUEUE_DATABASE, 1);
    request.onupgradeneeded = () => request.result.createObjectStore(QUEUE_STORE, { keyPath: 'id', autoIncrement: true });
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

export function createQueueStore(open: () => Promise<IDBDatabase>): QueueStore {
  /* A change, done once its transaction is: refused if the transaction fails or is let go of. */
  async function change(act: (store: IDBObjectStore) => void): Promise<void> {
    const db = await open();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(QUEUE_STORE, 'readwrite');
      act(tx.objectStore(QUEUE_STORE));
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error);
    });
  }
  /* A reading, done once its request is. */
  async function read<T>(ask: (store: IDBObjectStore) => IDBRequest): Promise<T> {
    const db = await open();
    return new Promise<T>((resolve, reject) => {
      const request = ask(db.transaction(QUEUE_STORE).objectStore(QUEUE_STORE));
      request.onsuccess = () => resolve(request.result as T);
      request.onerror = () => reject(request.error);
    });
  }
  return {
    async all() {
      const found = await read<QueuedCommit[] | undefined>(store => store.getAll());
      return Array.isArray(found) ? found : [];
    },
    get: id => read<QueuedCommit | undefined>(store => store.get(id)),
    add: commit => change(store => { store.add(commit); }),
    put: commit => change(store => { store.put(commit); }),
    remove: id => change(store => { store.delete(id); })
  };
}
