// @ts-check
'use strict';

/*
 * The signed-in workspace in a real browser, for the tests that stand on it. The account page loads Clerk's scripts by
 * their pinned digests, so a stand-in Clerk cannot be served to it, and a sign-in cannot be completed here. Instead the
 * built shell -- the very chunk the page loads once the server opens a workspace -- is mounted into the built account
 * page, under the account page's own Content Security Policy, at the workspace's own addresses; the contract it reads
 * is built by the contract's own code and served where the API serves it, and a workspace with something in it is
 * answered from a synthetic fixture in the plane's own form: the small one of workspace-fixtures.js, whose figures are
 * known by heart, or one of workspace-dense.js, whose every figure and list is counted from one set of records.
 *
 * With NV_WORKSPACE_SCREENSHOTS set, the pages are captured there, for each project, with synthetic data only.
 */
const fs = require('node:fs');
const path = require('node:path');
const { expect } = require('@playwright/test');
const { default: AxeBuilder } = require('@axe-core/playwright');
const { workspaceContract } = require('../../packages/contracts/src/workspace-contract.ts');
const { accountPagePolicy } = require('../../apps/api/src/modules/identity-access/http/account-page-route.ts');
const fixtures = require('./workspace-fixtures.js');
const siteFixtures = require('./site-fixtures.js');
const { workspace } = require('./workspace-dense.js');

const ROOT = path.join(__dirname, '..', '..');
const SHOTS = process.env.NV_WORKSPACE_SCREENSHOTS;
const WORKSPACE_ID = '6f1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f90';
const FACTS = {
  workspace: { id: WORKSPACE_ID, kind: 'personal', role: 'owner', createdAt: '2026-12-14T10:00:00.000Z' },
  session: { expiresAt: '2026-12-14T22:00:00.000Z', verifiedUntil: '2026-12-14T10:10:00.000Z' },
  offered: []
};
const STATE = {
  kind: 'signed-in', email: 'fixture.person@example.test',
  body: {
    account: { provider: 'clerk', subject: 'user_fixture' },
    workspace: FACTS.workspace,
    session: { ...FACTS.session, providerSession: 'sess_fixture' }
  }
};
const RELEASE = workspaceContract(FACTS);
const HOSTED = workspaceContract({ ...FACTS, offered: fixtures.HOSTED_FEATURES });
const SHELL = fs.readdirSync(path.join(ROOT, 'dist', 'web', 'build')).find(name => /^WorkspaceShell-[\w-]+\.js$/.test(name));
/* Both workspaces are of one moment, and so is their page's clock: a proof, a policy or an acceptance in them is not another day's to end. Its timers run on. */
const POPULATED_AT = new Date('2026-12-20T10:20:00Z');

/*
 * The built account page at every workspace address, without its own script, with one that mounts the built shell for
 * the signed-in state as the page does; the contract answered as `answer` says, each request for it counted, and, for
 * a workspace with something in it, the plane's other answers as `store` gives them of a request, or null.
 */
async function openShell(page, address, answer = () => ({ status: 200, body: RELEASE }), store = null) {
  if (!SHELL) throw new Error('No built WorkspaceShell chunk in dist/web/build: run node scripts/build-web.js');
  const built = fs.readFileSync(path.join(ROOT, 'dist', 'web', 'account.html'), 'utf8')
    .replace(/<script type="module"[^>]*><\/script>/g, '')
    .replace('__NV_CLERK_PUBLISHABLE_KEY__', '')
    .replace('</head>', '<script type="module" src="/__workspace-harness.js"></script></head>');
  const policy = accountPagePolicy('https://fixture-instance.clerk.accounts.dev', false);
  await page.route(url => url.pathname === '/workspace' || url.pathname.startsWith('/workspace/'), route => route.fulfill({
    status: 200, contentType: 'text/html', headers: { 'content-security-policy': policy, 'cache-control': 'no-cache' }, body: built
  }));
  await page.route('**/__workspace-harness.js', route => route.fulfill({ status: 200, contentType: 'text/javascript', body: `
    import { mountWorkspaceShell } from '/build/${SHELL}';
    const calls = window.__calls = { signOut: 0, reauthenticate: 0 };
    const api = async (method, where, sent) => {
      const headers = sent === undefined ? { 'x-nv': '1' } : { 'x-nv': '1', 'content-type': 'application/json' };
      const response = await fetch(where, { method, headers, cache: 'no-store', body: sent === undefined ? undefined : JSON.stringify(sent) });
      let body = null;
      try { body = await response.json(); } catch { body = null; }
      return { status: response.status, body };
    };
    const host = document.getElementById('nvWorkspace');
    document.body.dataset.view = 'workspace';
    host.hidden = false;
    window.__shell = mountWorkspaceShell(host, { api, signOut: () => { calls.signOut += 1; }, reauthenticate: () => { calls.reauthenticate += 1; } });
    window.__shell.update(${JSON.stringify(STATE)});
  ` }));
  if (store) {
    await page.route(url => url.pathname.startsWith('/api/') && url.pathname !== '/api/workspaces/current/contract', route => {
      const fixed = store(route.request());
      return fixed ? route.fulfill({ status: fixed.status, contentType: 'application/json', body: JSON.stringify(fixed.body) }) : route.fulfill({ status: 404, body: '{}' });
    });
    await page.clock.setFixedTime(POPULATED_AT);
  }
  const asked = { count: 0 };
  await page.route('**/api/workspaces/current/contract', route => {
    asked.count += 1;
    const { status, body } = answer(asked.count);
    return route.fulfill({ status, contentType: 'application/json', headers: { 'cache-control': 'no-store' }, body: JSON.stringify(body) });
  });
  await page.goto(address);
  return asked;
}
const hosted = () => ({ status: 200, body: HOSTED });
/* The small workspace, which keeps what is done in it: a site registered, a watch turned on. */
const openPopulated = (page, address, contract = HOSTED) => {
  const [siteAnswer, watchAnswer] = [siteFixtures.siteStore(), fixtures.watchStore()];
  return openShell(page, address, () => ({ status: 200, body: contract }), request => {
    const sent = request.postDataJSON();
    return siteAnswer(request.url(), request.method(), sent) ?? watchAnswer(request.url(), request.method(), sent) ?? fixtures.answer(request.url());
  });
};
/* One counted from its records: 'dense' has twelve repositories of two accounts and four months, 'sparse' one repository of a week, 'empty' none, and 'failing' serves nothing. */
const openCounted = (page, address, kind = 'dense') => openShell(page, address, hosted, request => workspace(kind).answer(request.url()));

/* The reader comes back to the page ten minutes later. */
async function comeBack(page) {
  await page.clock.setFixedTime(new Date(POPULATED_AT.getTime() + 600_000));
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
}
/* Leaves the page that is open with whatever it still asks for, so that what a test counts from here is asked by the next one. */
const leave = page => page.goto('about:blank');
/* A timer that has run may have a request on its way still: two that the test makes after it are answered after it. */
const settled = page => page.evaluate(async () => { for (let nth = 0; nth < 2; nth += 1) await fetch(window.location.href); });

const heading = page => page.getByRole('heading', { level: 1 });
const nav = page => page.getByRole('navigation', { name: 'Workspace' });
const isPhone = info => info.project.name === 'mobile';

async function shoot(page, info, name) {
  if (!SHOTS) return;
  fs.mkdirSync(SHOTS, { recursive: true });
  await page.screenshot({ path: path.join(SHOTS, `workspace-${name}-${info.project.name}.png`), fullPage: true });
}
async function noGraveViolation(page) {
  /*
   * Contrast is read once nothing is half faded in. Each animation is put at its end, and not waited for: a page that has
   * drawn its last frame may leave one unfinished for good. One without an end cannot be, and goes on.
   */
  await page.evaluate(() => { for (const one of document.getAnimations()) if (Number.isFinite(one.effect.getComputedTiming().endTime)) one.finish(); });
  const results = await new AxeBuilder({ page }).analyze();
  const blocking = results.violations.filter(violation => ['critical', 'serious'].includes(violation.impact || ''));
  expect(blocking.map(violation => `${violation.id}: ${violation.nodes.map(node => node.target.join(' ')).join(', ')}`)).toEqual([]);
}
/*
 * Against the size that was asked for: on a phone a page that is too wide makes the window it is measured against as wide.
 * A chart is drawn anew a frame after the window has changed, so it is the page come to rest that must not be too wide.
 */
const noSidewaysScroll = (page, said = 'nothing beside the page to scroll to') => expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth), said).toBeLessThanOrEqual(page.viewportSize().width);

/* In the browser's own place, streams that a test speaks through: each one opened is kept, with its address, and the last is the one spoken to. */
const followable = page => page.addInitScript(() => {
  window.__streams = [];
  window.EventSource = class extends EventTarget {
    static CLOSED = 2;

    constructor(url) {
      super();
      this.url = url;
      this.readyState = 0;
      window.__streams.push(this);
    }

    close() { this.readyState = 2; }
  };
});
const [CONNECTING, OPEN, CLOSED] = [0, 1, 2];
const FOLLOWING = `/api/assets/v1/activity/stream?workspace=${WORKSPACE_ID}`;
const tell = (page, name, { data, id = '', state = OPEN } = {}) => page.evaluate(([named, body, lastEventId, at]) => {
  const stream = window.__streams.at(-1);
  stream.readyState = at;
  stream.dispatchEvent(new MessageEvent(named, { data: JSON.stringify(body), lastEventId }));
}, [name, data ?? {}, id, state]);
const streams = page => page.evaluate(() => window.__streams.map(({ url, readyState }) => ({ url, readyState })));

module.exports = {
  CLOSED, CONNECTING, FACTS, FOLLOWING, HOSTED, POPULATED_AT, RELEASE, STATE, WORKSPACE_ID,
  comeBack, followable, heading, isPhone, leave, nav, noGraveViolation, noSidewaysScroll, openCounted, openPopulated, openShell, settled, shoot, streams, tell
};
