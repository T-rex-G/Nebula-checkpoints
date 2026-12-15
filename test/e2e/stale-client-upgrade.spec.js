'use strict';

/*
 * A browser that kept the application's service worker, upgraded for real
 * (NX-2 closure, A4). No stand-in for the browser's own worker update: a local
 * server serves the built application and its worker, then, as a deployment
 * where accounts sign in does, the worker that retires it at the same address.
 *
 *   - the page is controlled by the application's own worker, with what that
 *     worker and the page keep: caches, a commit queued in IndexedDB, a draft
 *     and an offline list in storage -- synthetic, every one;
 *   - when the browser asks for the worker again it is given the retiring
 *     one, which takes over, deletes the application's caches, unregisters and
 *     reloads the tab;
 *   - afterwards no worker controls the page or is registered, no `nv-` cache
 *     is left, and the queued commit, the draft and the offline list are where
 *     they were: kept, unread and unsent. Nothing but GET was asked of the
 *     server, so nothing was replayed.
 */
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { test, expect } = require('@playwright/test');
const { RETIRING_SERVICE_WORKER } = require('../../apps/api/src/http/routes/retiring-service-worker.ts');

const WEB = path.join(__dirname, '..', '..', 'dist', 'web');
const TYPES = Object.freeze({ '.html': 'text/html', '.js': 'application/javascript', '.css': 'text/css', '.json': 'application/json',
  '.webmanifest': 'application/manifest+json', '.svg': 'image/svg+xml', '.png': 'image/png', '.woff2': 'font/woff2', '.txt': 'text/plain' });
/* A page of the application's origin that registers its worker only when asked, as the application page did. */
const FIXTURE_PAGE = '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>stale client</title></head><body><main>stale client</main></body></html>';

function serve() {
  const asked = [];
  const state = { worker: 'application' };
  const server = http.createServer((req, res) => {
    const pathname = new URL(req.url, 'http://127.0.0.1').pathname;
    asked.push(`${req.method} ${pathname}`);
    if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405).end(); return; }
    if (pathname === '/sw.js') {
      const body = state.worker === 'application' ? fs.readFileSync(path.join(WEB, 'sw.js')) : RETIRING_SERVICE_WORKER;
      res.writeHead(200, { 'content-type': 'application/javascript', 'cache-control': 'no-store' }).end(body);
      return;
    }
    if (pathname === '/stale.html') { res.writeHead(200, { 'content-type': 'text/html', 'cache-control': 'no-store' }).end(FIXTURE_PAGE); return; }
    const file = path.join(WEB, pathname === '/' ? 'index.html' : pathname);
    if (!file.startsWith(WEB + path.sep) || !fs.existsSync(file) || !fs.statSync(file).isFile()) { res.writeHead(404).end(); return; }
    res.writeHead(200, { 'content-type': TYPES[path.extname(file)] || 'application/octet-stream' }).end(fs.readFileSync(file));
  });
  return new Promise(resolve => server.listen(0, '127.0.0.1', () => resolve({
    origin: `http://127.0.0.1:${server.address().port}`, asked, state, close: () => new Promise(done => server.close(done))
  })));
}

/* What the page's origin holds, read without reading any value that was kept. */
const holdings = page => page.evaluate(async () => {
  const count = () => new Promise(resolve => {
    const request = indexedDB.open('nebulaverse');
    request.onsuccess = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains('queue')) { db.close(); resolve(-1); return; }
      const counted = db.transaction('queue', 'readonly').objectStore('queue').count();
      counted.onsuccess = () => { db.close(); resolve(counted.result); };
      counted.onerror = () => { db.close(); resolve(-1); };
    };
    request.onerror = () => resolve(-1);
  });
  return {
    registrations: (await navigator.serviceWorker.getRegistrations()).length,
    controlled: Boolean(navigator.serviceWorker.controller),
    caches: (await caches.keys()).filter(key => key.startsWith('nv-')).sort(),
    queued: await count(),
    stored: Object.keys(localStorage).filter(key => key.startsWith('nv_draft:') || key.startsWith('nv_offline_repos:')).sort()
  };
});

test('a browser that kept the application\'s worker is moved off it, and keeps its queued work unsent', async ({ page, browserName }) => {
  test.skip(browserName !== 'chromium', 'the projects run Chromium');
  const server = await serve();
  try {
    await page.goto(`${server.origin}/stale.html`);
    /* The application's worker, registered as the page registered it, then in control of the page. */
    await page.evaluate(async () => { await navigator.serviceWorker.register('/sw.js'); await navigator.serviceWorker.ready; });
    await page.reload();
    await expect.poll(() => page.evaluate(() => Boolean(navigator.serviceWorker.controller))).toBe(true);
    /* What a reader of the application would have left here: synthetic, every one. */
    await page.evaluate(async () => {
      await (await caches.open('nv-api-fixture')).put('/api/fixture', new Response('synthetic'));
      await new Promise((resolve, reject) => {
        const request = indexedDB.open('nebulaverse', 1);
        request.onupgradeneeded = () => request.result.createObjectStore('queue', { keyPath: 'id', autoIncrement: true });
        request.onsuccess = () => {
          const tx = request.result.transaction('queue', 'readwrite');
          tx.objectStore('queue').add({ branch: 'main', message: 'synthetic queued commit', ops: [{ op: 'put', path: 'synthetic.txt', content: 'synthetic' }] });
          tx.oncomplete = () => { request.result.close(); resolve(); };
          tx.onerror = () => reject(tx.error);
        };
        request.onerror = () => reject(request.error);
      });
      localStorage.setItem('nv_draft:octo/demo@main:synthetic.txt', 'synthetic draft');
      localStorage.setItem('nv_offline_repos:fixture-scope', '[]');
    });
    const before = await holdings(page);
    expect(before).toMatchObject({ registrations: 1, controlled: true, queued: 1 });
    expect(before.caches).toContain('nv-api-fixture');
    expect(before.caches.some(key => key.startsWith('nv-static-'))).toBe(true);
    expect(before.stored).toHaveLength(2);

    /* The deployment now serves the worker that retires it; the browser asks for it as it does for any update. */
    server.state.worker = 'retiring';
    const reloaded = page.waitForEvent('load');
    await page.evaluate(() => navigator.serviceWorker.getRegistration().then(registration => registration.update()));
    await reloaded;
    await expect.poll(() => holdings(page).then(held => held.registrations)).toBe(0);

    const after = await holdings(page);
    expect(after).toEqual({ registrations: 0, controlled: false, caches: [], queued: 1, stored: before.stored });
    expect(server.asked.filter(line => line === 'GET /sw.js').length).toBeGreaterThanOrEqual(2);
    expect(server.asked.filter(line => !line.startsWith('GET ') && !line.startsWith('HEAD '))).toEqual([]);

    /* And it stays off: a later visit is not controlled, and no worker comes back. */
    await page.reload();
    expect(await holdings(page)).toEqual(after);
  } finally {
    await server.close();
  }
});
