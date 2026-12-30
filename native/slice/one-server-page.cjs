'use strict';

/*
 * How soon the first figures stand on the workspace's first page, in Chromium with nothing in its store: the release
 * before's own measurement (ADR-128), made again for one-server.cjs. The page is the built one. Only the shell that signs
 * in at the identity provider is left out, as in vertical-slice.cjs, and nothing in the browser is intercepted, since that
 * would turn its store off: a server of this file stands before the product's and hands on what it does not serve itself.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { chromium } = require('playwright');
const { accountPagePolicy } = require('../../apps/api/src/modules/identity-access/http/account-page-route.ts');
const { ISSUER, ROOT, wait } = require('./one-server-lab.cjs');
const { spread, startMeter } = require('./one-server-meter.cjs');

/* An account is answered 300 times a minute, and each load asks several times: four loads, and then a rest. */
const [AT_ONCE, REST_MS] = [4, 20_000];

function builtPage(state) {
  const web = path.join(ROOT, 'dist', 'web');
  const shell = fs.readdirSync(path.join(web, 'build')).find(name => /^WorkspaceShell-[\w-]+\.js$/.test(name));
  assert(shell, 'No built WorkspaceShell chunk in dist/web/build: run node scripts/build-web.js');
  const html = fs.readFileSync(path.join(web, 'account.html'), 'utf8').replace(/<script type="module"[^>]*><\/script>/g, '').replace('__NV_CLERK_PUBLISHABLE_KEY__', '')
    .replace('</head>', '<script type="module" src="/__perf-harness.js"></script></head>');
  const harness = `
    import { mountWorkspaceShell } from '/build/${shell}';
    const api = async (method, where, body) => {
      const headers = { 'x-nv': '1' };
      if (body !== undefined) headers['content-type'] = 'application/json';
      const response = await fetch(where, { method, headers, credentials: 'same-origin', cache: 'no-store', redirect: 'error', body: body === undefined ? undefined : JSON.stringify(body) });
      let read = null;
      try { read = await response.json(); } catch { read = null; }
      return { status: response.status, body: read };
    };
    const host = document.getElementById('nvWorkspace');
    document.body.dataset.view = 'workspace';
    host.hidden = false;
    mountWorkspaceShell(host, { api, signOut: () => {}, reauthenticate: () => {} }).update(${JSON.stringify(state)});`;
  return { html, harness };
}

async function inFront({ origin, note }, account) {
  const { html, harness } = builtPage(account.state);
  const target = new URL(origin);
  const server = http.createServer((request, response) => {
    const say = (type, text, more = {}) => { response.writeHead(200, { 'content-type': type, 'cache-control': 'no-cache', ...more }); response.end(text); };
    if (/^\/workspace(?:[/?]|$)/.test(request.url)) return say('text/html', html, { 'content-security-policy': accountPagePolicy(ISSUER, false) });
    if (request.url === '/__perf-harness.js') return say('text/javascript', harness);
    if (request.url.startsWith('/api/')) note(account);
    const on = http.request({ host: target.hostname, port: target.port, path: request.url, method: request.method, headers: { ...request.headers, host: target.host, 'x-forwarded-for': account.address } },
      answer => { response.writeHead(answer.statusCode, answer.headers); answer.pipe(response); });
    on.on('error', () => { if (!response.headersSent) response.writeHead(502); response.end(); });
    request.pipe(on);
    response.on('close', () => on.destroy());
  });
  await new Promise(resolve => { server.listen(0, '127.0.0.1', resolve); });
  return { url: `http://localhost:${server.address().port}`, close: () => { server.closeAllConnections(); server.close(); } };
}

/* In the page, before anything of it runs: when one of the key figures first held a number, and was painted. */
const WATCH = () => {
  window.__figures = null;
  let seen = false;
  new MutationObserver(() => {
    if (seen || ![...document.querySelectorAll('.ws-kpi-figure')].some(one => /\d/.test(one.textContent))) return;
    seen = true;
    requestAnimationFrame(() => setTimeout(() => { window.__figures = performance.now(); }));
  }).observe(document, { subtree: true, childList: true, characterData: true });
};

async function page(run) {
  const { lab, plan } = run;
  const one = run.of('twin');
  const front = await inFront(lab, one.account);
  const executablePath = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
  let browser = null;
  try {
    browser = await chromium.launch(executablePath ? { executablePath } : {});
    const meter = await startMeter(lab);
    const times = [];
    const asked = new Map();
    for (let n = 0; n < plan.loads; n += 1) {
      const context = await browser.newContext({ baseURL: front.url, serviceWorkers: 'block', viewport: { width: 1440, height: 900 } });
      await context.addCookies([{ name: 'nv_account', value: one.account.cookie.slice(one.account.cookie.indexOf('=') + 1), domain: 'localhost', path: '/', httpOnly: true, secure: false, sameSite: 'Strict' }]);
      const tab = await context.newPage();
      await tab.addInitScript(WATCH);
      await tab.goto('/workspace');
      times.push(await (await tab.waitForFunction(() => window.__figures, null, { timeout: 30_000 })).jsonValue());
      /* What stands there is this workspace's: as many are open as the rows say. */
      const open = `${one.expected.open.toLocaleString('en')} open`;
      await tab.getByRole('region', { name: 'Open by severity and validation' }).getByText(open, { exact: true }).first().waitFor({ timeout: 10_000 }).catch(() => run.wrong(`the page does not say ${open}`));
      /* What the page asked the service for, and from when to when: which of it the figures waited for. */
      for (const [name, from, to] of await tab.evaluate(() => performance.getEntriesByType('resource').filter(({ name }) => name.includes('/api/')).map(({ name, startTime, responseEnd }) => [new URL(name).pathname, startTime, responseEnd]))) {
        asked.set(name, [...(asked.get(name) ?? []), [from, to]]);
      }
      await context.close();
      if (n % AT_ONCE === AT_ONCE - 1 && n + 1 < plan.loads) await wait(REST_MS);
    }
    const middle = (all, n) => spread(all.map(one => one[n])).p50;
    return { browser: browser.version(), firstFiguresMs: spread(times), askedMs: Object.fromEntries([...asked].map(([name, all]) => [name, { from: middle(all, 0), to: middle(all, 1) }])), cost: await meter.stop() };
  } finally {
    await browser?.close().catch(() => {});
    front.close();
  }
}

module.exports = { page };
