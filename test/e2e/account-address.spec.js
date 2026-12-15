'use strict';

/*
 * The account page's address bar in a real browser (NX-2 closure, A5):
 * apps/web/src/account/account-address.ts, which account-main.ts runs. The
 * identity provider's scripts load with their integrity pinned, so they cannot
 * be stood in for; the address keeper is served on its own, its modules
 * stripped of their types by Node as they are asked for, and driven through
 * the states the account flow reports. Real history, real per-tab storage,
 * real back and forward, real page lifecycle events.
 *
 *   - a workspace page asked for while signed out leaves the bar for /account
 *     and is kept for this tab; signing in opens it, once;
 *   - signing out keeps nothing; signed in at /account with nothing kept,
 *     or with something kept that is no workspace page, opens the home;
 *   - another tab keeps its own;
 *   - back or forward into a workspace address while signed out is placed
 *     again; while signed in the shell keeps the address;
 *   - a page shown again from the browser's cache is looked at afresh, and a
 *     page loaded anew is not.
 */
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { stripTypeScriptTypes } = require('node:module');
const { test, expect } = require('@playwright/test');

const ROOT = path.join(__dirname, '..', '..');
const SERVED = [path.join(ROOT, 'apps', 'web', 'src') + path.sep, path.join(ROOT, 'packages', 'contracts', 'src') + path.sep];
const RETURN_TO = 'nv-workspace-return';
/* What account-main.ts does with the keeper, with the flow's state set by the test instead of the identity provider. */
const HARNESS = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>address</title></head><body><main>address</main>
<script type="module">
  import { createAddressKeeper } from '/apps/web/src/account/account-address.ts';
  const keeper = createAddressKeeper(window);
  window.__refreshed = 0;
  window.__state = { kind: 'loading' };
  window.__place = kind => { window.__state = { kind }; keeper.place(window.__state); };
  keeper.watch(() => window.__state, () => { window.__refreshed += 1; });
  window.__ready = true;
</script></body></html>`;

function serve() {
  const server = http.createServer((req, res) => {
    const pathname = new URL(req.url, 'http://127.0.0.1').pathname;
    if (pathname.endsWith('.ts')) {
      const file = path.join(ROOT, pathname);
      if (!SERVED.some(prefix => file.startsWith(prefix)) || !fs.existsSync(file)) { res.writeHead(404).end(); return; }
      res.writeHead(200, { 'content-type': 'text/javascript', 'cache-control': 'no-store' }).end(stripTypeScriptTypes(fs.readFileSync(file, 'utf8')));
      return;
    }
    if (pathname === '/elsewhere') { res.writeHead(200, { 'content-type': 'text/html' }).end('<!doctype html><title>elsewhere</title><p>elsewhere</p>'); return; }
    res.writeHead(200, { 'content-type': 'text/html' }).end(HARNESS);
  });
  return new Promise(resolve => server.listen(0, '127.0.0.1', () => resolve({
    origin: `http://127.0.0.1:${server.address().port}`, close: () => new Promise(done => server.close(done))
  })));
}

let server;
test.beforeAll(async () => { server = await serve(); });
test.afterAll(async () => { await server.close(); });

async function open(page, address) {
  await page.goto(`${server.origin}${address}`);
  await page.waitForFunction(() => window.__ready === true);
}
const place = (page, kind) => page.evaluate(state => window.__place(state), kind);
const at = page => new URL(page.url()).pathname;
const kept = page => page.evaluate(key => sessionStorage.getItem(key), RETURN_TO);

test('a workspace page asked for while signed out is kept for this tab, and opened once signed in', async ({ page }) => {
  await open(page, '/workspace/findings');
  await place(page, 'signed-out');
  expect(at(page)).toBe('/account');
  expect(await kept(page)).toBe('/workspace/findings');
  await place(page, 'signed-in');
  expect(at(page)).toBe('/workspace/findings');
  expect(await kept(page)).toBeNull();
  /* Once: a later sign-in at /account opens the home. */
  await page.evaluate(() => history.replaceState(null, '', '/account'));
  await place(page, 'signed-in');
  expect(at(page)).toBe('/workspace');
});

test('signing out keeps nothing, and what is kept is followed only when it is a workspace page', async ({ page }) => {
  await open(page, '/workspace/security/code');
  await place(page, 'signing-out');
  expect(at(page)).toBe('/account');
  expect(await kept(page)).toBeNull();
  await place(page, 'signed-in');
  expect(at(page)).toBe('/workspace');
  for (const foreign of ['//elsewhere.example/workspace', 'https://elsewhere.example/', '/account', '/workspace/../api/me', 'javascript:alert(1)']) {
    await page.evaluate(([key, value]) => { sessionStorage.setItem(key, value); history.replaceState(null, '', '/account'); }, [RETURN_TO, foreign]);
    await place(page, 'signed-in');
    expect(at(page), `${foreign} is not followed`).toBe('/workspace');
    expect(await kept(page)).toBeNull();
  }
});

test('each tab keeps its own page to return to', async ({ page, context }) => {
  await open(page, '/workspace/agents');
  await place(page, 'signed-out');
  const other = await context.newPage();
  await open(other, '/account');
  expect(await kept(other)).toBeNull();
  await place(other, 'signed-in');
  expect(at(other)).toBe('/workspace');
  expect(await kept(page)).toBe('/workspace/agents');
  await other.close();
});

test('back or forward into a workspace address is placed again while signed out, and left to the shell while signed in', async ({ page }) => {
  await open(page, '/workspace/assets');
  await place(page, 'signed-in');
  await page.evaluate(() => history.pushState(null, '', '/workspace/agents'));
  await page.goBack();
  expect(at(page), 'signed in, back is the shell\'s to show').toBe('/workspace/assets');
  await page.goForward();
  await place(page, 'signed-out');
  expect(at(page)).toBe('/account');
  expect(await kept(page)).toBe('/workspace/agents');
  await page.goBack();
  await expect.poll(() => at(page)).toBe('/account');
  expect(await kept(page), 'back into a workspace address while signed out is placed again, and remembered').toBe('/workspace/assets');
});

test('a page shown again from the browser\'s cache is looked at afresh, and one loaded anew is not', async ({ page }) => {
  await open(page, '/workspace');
  await place(page, 'signed-in');
  /* The event the browser fires for each, as it fires it. */
  await page.evaluate(() => {
    window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: false }));
    window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }));
  });
  expect(await page.evaluate(() => window.__refreshed)).toBe(1);
  /* And for real: away and back. Restored from the cache, the page that was here is looked at once more; loaded anew, not at all. */
  await page.evaluate(() => { window.__marker = 'kept'; window.__refreshed = 0; });
  await page.goto(`${server.origin}/elsewhere`);
  await page.goBack();
  await page.waitForFunction(() => window.__ready === true);
  const { restored, refreshed } = await page.evaluate(() => ({ restored: window.__marker === 'kept', refreshed: window.__refreshed }));
  expect(refreshed).toBe(restored ? 1 : 0);
});
