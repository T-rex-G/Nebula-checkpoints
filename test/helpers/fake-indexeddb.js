'use strict';

/*
 * An IndexedDB small enough to read: databases of object stores keyed by an
 * id they hand out; requests that answer a turn later, in the order they
 * were made, as the browser's do; and transactions that complete once their
 * requests have been answered. The next opening, request or transaction made
 * can be told to fail (`failNext`), and every database opened is kept, so a
 * test can see what a page left in it (`rows`).
 */

const later = run => setImmediate(run);

function createFakeIndexedDB() {
  const databases = new Map();
  const refusals = [];
  /* Whether the next thing of this kind made is to fail: decided when it is made, not when it ends. */
  const doomed = kind => {
    const at = refusals.indexOf(kind);
    if (at === -1) return false;
    refusals.splice(at, 1);
    return true;
  };

  function transaction(table) {
    const tx = { error: null, oncomplete: null, onerror: null, onabort: null };
    const fails = doomed('transaction');
    /* A transaction that fails takes back what it wrote, as the browser's does. */
    const before = fails ? { rows: new Map(table.rows), next: table.next } : null;
    let pending = 0;
    let ended = false;
    const end = () => {
      if (pending || ended) return;
      ended = true;
      later(() => {
        if (fails) {
          table.rows = before.rows;
          table.next = before.next;
          tx.error = new Error('The transaction was refused');
          if (tx.onerror) tx.onerror();
          return;
        }
        if (tx.oncomplete) tx.oncomplete();
      });
    };
    const request = run => {
      const req = { result: undefined, error: null, onsuccess: null, onerror: null };
      const refused = doomed('request');
      pending += 1;
      later(() => {
        if (refused) {
          req.error = new Error('The request was refused');
          if (req.onerror) req.onerror();
        } else {
          req.result = run();
          if (req.onsuccess) req.onsuccess();
        }
        pending -= 1;
        end();
      });
      return req;
    };
    const copy = value => (value === undefined ? undefined : JSON.parse(JSON.stringify(value)));
    tx.objectStore = () => ({
      add: value => request(() => { const id = table.next++; table.rows.set(id, { ...copy(value), id }); return id; }),
      put: value => request(() => { const id = value.id == null ? table.next++ : value.id; table.rows.set(id, { ...copy(value), id }); return id; }),
      delete: id => request(() => { table.rows.delete(id); }),
      clear: () => request(() => { table.rows.clear(); }),
      get: id => request(() => copy(table.rows.get(id))),
      getAll: () => request(() => [...table.rows.values()].map(copy))
    });
    return tx;
  }

  function database(name) {
    const db = databases.get(name);
    return {
      createObjectStore(table, options) { db.set(table, { options, rows: new Map(), next: 1 }); },
      transaction(table) {
        if (!db.has(table)) throw new Error(`No store ${table}`);
        return transaction(db.get(table));
      }
    };
  }

  return {
    open(name) {
      const req = { result: undefined, error: null, onsuccess: null, onerror: null, onupgradeneeded: null };
      const refused = doomed('open');
      later(() => {
        if (refused) {
          req.error = new Error('The database would not open');
          if (req.onerror) req.onerror();
          return;
        }
        const fresh = !databases.has(name);
        if (fresh) databases.set(name, new Map());
        req.result = database(name);
        if (fresh && req.onupgradeneeded) req.onupgradeneeded();
        if (req.onsuccess) req.onsuccess();
      });
      return req;
    },
    /* Fails the next opening ('open'), request ('request') or transaction ('transaction'). */
    failNext(kind) { refusals.push(kind); },
    rows(name, table) {
      const db = databases.get(name);
      const store = db && db.get(table);
      return store ? [...store.rows.values()] : [];
    }
  };
}

module.exports = { createFakeIndexedDB };
