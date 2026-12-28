// @ts-check
'use strict';

/*
 * The built workspace opened on Neural, for the tests of it (neural.spec.js) and for its measurements
 * (neural-measure.js): the shell mounted into the built account page under that page's own policy, as
 * account-workspace.spec.js has it, with the synthetic answers of the plane and those that a test puts in their place.
 */
const fs = require('node:fs');
const path = require('node:path');
const { workspaceContract } = require('../../packages/contracts/src/workspace-contract.ts');
const { accountPagePolicy } = require('../../apps/api/src/modules/identity-access/http/account-page-route.ts');
const fixtures = require('./workspace-fixtures.js');
const siteFixtures = require('./site-fixtures.js');

const ROOT = path.join(__dirname, '..', '..');
const AT = new Date('2026-12-20T10:20:00Z');
const WORKSPACE_ID = '6f1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f90';
const FACTS = {
  workspace: { id: WORKSPACE_ID, kind: 'personal', role: 'owner', createdAt: '2026-12-14T10:00:00.000Z' },
  session: { expiresAt: '2026-12-20T22:00:00.000Z', verifiedUntil: '2026-12-20T10:30:00.000Z' }
};
const STATE = {
  kind: 'signed-in', email: 'fixture.person@example.test',
  body: { account: { provider: 'clerk', subject: 'user_fixture' }, workspace: FACTS.workspace, session: { ...FACTS.session, providerSession: 'sess_fixture' } }
};
const INVESTIGATION = '/api/code-security/v1/investigation';
const answered = (route, status, body) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });

/* `answer` is asked first, with the address and the method: a body, a [status, body], or nothing where the fixtures answer. */
async function openNeural(page, address, answer = () => undefined, offered = fixtures.HOSTED_FEATURES) {
  const shell = fs.readdirSync(path.join(ROOT, 'dist', 'web', 'build')).find(name => /^WorkspaceShell-[\w-]+\.js$/.test(name));
  if (!shell) throw new Error('No built WorkspaceShell chunk in dist/web/build: run node scripts/build-web.js');
  const built = fs.readFileSync(path.join(ROOT, 'dist', 'web', 'account.html'), 'utf8').replace(/<script type="module"[^>]*><\/script>/g, '')
    .replace('__NV_CLERK_PUBLISHABLE_KEY__', '').replace('</head>', '<script type="module" src="/__neural-harness.js"></script></head>');
  const policy = accountPagePolicy('https://fixture-instance.clerk.accounts.dev', false);
  await page.route(url => url.pathname === '/workspace' || url.pathname.startsWith('/workspace/'),
    route => route.fulfill({ status: 200, contentType: 'text/html', headers: { 'content-security-policy': policy, 'cache-control': 'no-cache' }, body: built }));
  await page.route('**/__neural-harness.js', route => route.fulfill({ status: 200, contentType: 'text/javascript', body: `
    import { mountWorkspaceShell } from '/build/${shell}';
    const api = async (method, where, sent) => {
      const response = await fetch(where, { method, headers: { 'x-nv': '1' }, cache: 'no-store', body: sent === undefined ? undefined : JSON.stringify(sent) });
      let body = null;
      try { body = await response.json(); } catch { body = null; }
      return { status: response.status, body };
    };
    const host = document.getElementById('nvWorkspace');
    document.body.dataset.view = 'workspace';
    host.hidden = false;
    window.__shell = mountWorkspaceShell(host, { api, signOut: () => {}, reauthenticate: () => {} });
    window.__shell.update(${JSON.stringify(STATE)});
  ` }));
  const siteAnswer = siteFixtures.siteStore(), asked = [];
  await page.route(url => url.pathname.startsWith('/api/'), async route => {
    const request = route.request(), where = new URL(request.url());
    if (where.pathname === '/api/workspaces/current/contract') { await answered(route, 200, workspaceContract({ ...FACTS, offered })); return; }
    asked.push(`${where.pathname}${where.search}`);
    const own = await answer(where, request.method(), asked);
    if (Array.isArray(own)) { await answered(route, own[0], own[1] ?? { code: 'X', error: 'x' }); return; }
    if (own) { await answered(route, 200, own); return; }
    const fixed = siteAnswer(request.url(), request.method(), request.postDataJSON()) ?? fixtures.answer(request.url());
    await answered(route, fixed ? fixed.status : 404, fixed ? fixed.body : {});
  });
  await page.clock.setFixedTime(AT);
  await page.goto(address);
  return asked;
}

/* A stream of activity that a test speaks on. */
const followable = page => page.addInitScript(() => {
  window.__streams = [];
  window.EventSource = class extends EventTarget {
    static CLOSED = 2;

    constructor(url) { super(); this.url = url; this.readyState = 0; window.__streams.push(this); }

    close() { this.readyState = 2; }
  };
});
const tell = (page, name, data = {}) => page.evaluate(([named, body]) => {
  const stream = window.__streams.at(-1);
  stream.readyState = 1;
  stream.dispatchEvent(new MessageEvent(named, { data: JSON.stringify(body), lastEventId: '' }));
}, [name, data]);

module.exports = { AT, INVESTIGATION, WORKSPACE_ID, followable, openNeural, tell };
