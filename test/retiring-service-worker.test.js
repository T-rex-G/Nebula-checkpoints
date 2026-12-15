'use strict';

/*
 * The service worker a stale client meets where accounts sign in
 * (apps/api/src/http/routes/retiring-service-worker.ts, NX-2 N2.5), run
 * against stand-ins for a worker's globals:
 *
 *   - installed, it takes over without waiting for a tab to close;
 *   - activated, it deletes the application's caches (nv-) and no other,
 *     unregisters itself and reloads each tab it controlled, and a tab that
 *     cannot be reloaded stops nothing;
 *   - it answers no request, and it neither opens nor deletes IndexedDB: the
 *     queued commits there are kept, unsent.
 */
const assert = require('node:assert/strict');
const vm = require('node:vm');
const { RETIRING_SERVICE_WORKER } = require('../apps/api/src/http/routes/retiring-service-worker.ts');

async function main() {
  const listeners = {};
  const log = [];
  const stored = ['nv-static-1.2.3', 'nv-api-2-scope', 'someone-else', 'nv-static-old'];
  const self = {
    addEventListener(type, listener) { listeners[type] = listener; },
    skipWaiting() { log.push('skipWaiting'); return Promise.resolve(); },
    registration: { unregister() { log.push('unregister'); return Promise.resolve(true); } },
    clients: {
      matchAll(options) {
        log.push(`matchAll ${options.type}`);
        return Promise.resolve([
          { url: 'https://nv.example/workspace/findings', navigate(url) { log.push(`navigate ${url}`); return Promise.resolve(); } },
          { url: 'https://nv.example/account', navigate() { log.push('navigate refused'); return Promise.reject(new TypeError('not controlled')); } }
        ]);
      }
    }
  };
  const caches = {
    keys: () => Promise.resolve([...stored]),
    delete(key) { log.push(`delete ${key}`); return Promise.resolve(true); }
  };
  const indexedDB = new Proxy({}, { get(_target, name) { throw new Error(`IndexedDB touched: ${String(name)}`); } });
  vm.runInNewContext(RETIRING_SERVICE_WORKER, { self, caches, indexedDB, Promise });

  assert.deepEqual(Object.keys(listeners).sort(), ['activate', 'install'], 'no fetch handler: it answers no request');
  listeners.install({});
  assert.deepEqual(log, ['skipWaiting']);

  let work = null;
  listeners.activate({ waitUntil(promise) { work = promise; } });
  await work;
  assert.deepEqual(log.slice(1), [
    'delete nv-static-1.2.3', 'delete nv-api-2-scope', 'delete nv-static-old',
    'unregister', 'matchAll window',
    'navigate https://nv.example/workspace/findings', 'navigate refused'
  ]);
  assert(!log.includes('delete someone-else'), 'a cache the application did not keep is left alone');

  /* A cache that cannot be deleted, or caches that cannot be listed, do not keep the worker registered. */
  for (const failing of [{ keys: () => Promise.resolve(['nv-static-x']), delete: () => Promise.reject(new Error('quota')) }, { keys: () => Promise.reject(new Error('blocked')), delete: () => Promise.resolve(true) }]) {
    const seen = [];
    const handlers = {};
    const worker = {
      addEventListener(type, listener) { handlers[type] = listener; },
      skipWaiting() { return Promise.resolve(); },
      registration: { unregister() { seen.push('unregister'); return Promise.resolve(true); } },
      clients: { matchAll() { return Promise.resolve([]); } }
    };
    vm.runInNewContext(RETIRING_SERVICE_WORKER, { self: worker, caches: failing, Promise });
    let pending = null;
    handlers.activate({ waitUntil(promise) { pending = promise; } });
    await pending;
    assert.deepEqual(seen, ['unregister'], 'it unregisters whatever the caches answer');
  }

  /* A refused unregister still reloads the tabs; a refused tab list still settles. */
  for (const refusing of [{ unregister: true, list: false }, { unregister: false, list: true }]) {
    const seen = [];
    const handlers = {};
    const worker = {
      addEventListener(type, listener) { handlers[type] = listener; },
      skipWaiting() { return Promise.resolve(); },
      registration: { unregister() { seen.push('unregister'); return refusing.unregister ? Promise.reject(new Error('gone')) : Promise.resolve(true); } },
      clients: {
        matchAll() {
          seen.push('matchAll');
          if (refusing.list) return Promise.reject(new Error('blocked'));
          return Promise.resolve([{ url: 'https://nv.example/account', navigate(url) { seen.push(`navigate ${url}`); return Promise.resolve(); } }]);
        }
      }
    };
    vm.runInNewContext(RETIRING_SERVICE_WORKER, { self: worker, caches: { keys: () => Promise.resolve([]), delete: () => Promise.resolve(true) }, Promise });
    let pending = null;
    handlers.activate({ waitUntil(promise) { pending = promise; } });
    await pending;
    assert.deepEqual(seen, refusing.list ? ['unregister', 'matchAll'] : ['unregister', 'matchAll', 'navigate https://nv.example/account']);
  }
  assert.doesNotMatch(RETIRING_SERVICE_WORKER, /indexedDB|deleteDatabase|fetch\(|postMessage/, 'it neither reads nor deletes the queue, and sends nothing');
  console.log('retiring service worker tests passed');
}

main().catch(error => { console.error(error); process.exitCode = 1; });
