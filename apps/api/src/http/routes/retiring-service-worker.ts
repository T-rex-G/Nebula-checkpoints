/*
 * The service worker a stale client meets where accounts sign in (NX-2 N2.5).
 *
 * The application's page installed a service worker at /sw.js, scope /. On a
 * browser that once ran it, that worker still answers the page's navigations
 * -- /account and /workspace among them -- and, offline, answers them with
 * the application's page it kept, whose boot reads a GitHub session and
 * sends its queued commits. Where accounts sign in the server serves this
 * script at /sw.js instead. A browser compares the script with the one it has
 * at its next navigation, installs this one in its place, and this one:
 *
 *   - takes over at once (it waits for no tab to close);
 *   - deletes the caches the application's worker kept -- its copy of the
 *     page and files, and its private readings -- and only those, by their
 *     nv- prefix: they are copies of what the server serves, so nothing is
 *     lost that the server does not still hold;
 *   - unregisters itself, so nothing answers the page's requests but the
 *     server from then on;
 *   - reloads the tabs it controlled, which load the account page afresh.
 *
 * It answers no request. It does not touch IndexedDB: the commits the
 * application queued there are a person's own unsent work, kept where they
 * are and never sent -- no page served here reads them, and the routes they
 * were queued for are retired. Deleting them is an owner's decision, not this
 * script's.
 */
export const RETIRING_SERVICE_WORKER = `/* Retires the application's service worker where accounts sign in (NX-2 N2.5). */
self.addEventListener('install', function () { self.skipWaiting(); });
self.addEventListener('activate', function (event) {
  event.waitUntil((async function () {
    /* A cache that cannot be listed or deleted does not keep the worker: it unregisters whatever the caches answer. */
    var keys = await caches.keys().catch(function () { return []; });
    await Promise.all(keys.filter(function (key) { return key.indexOf('nv-') === 0; }).map(function (key) { return caches.delete(key).catch(function () { return false; }); }));
    /* A refused unregister or tab list still settles: the worker answers no request either way. */
    await self.registration.unregister().catch(function () { return false; });
    var open = await self.clients.matchAll({ type: 'window' }).catch(function () { return []; });
    await Promise.all(open.map(function (client) { return client.navigate(client.url).catch(function () { return null; }); }));
  })());
});
`;
