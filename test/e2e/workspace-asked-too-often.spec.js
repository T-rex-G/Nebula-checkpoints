// @ts-check
'use strict';

/*
 * The workspace against a service that answers that it was asked too often (429), in a real browser and by a clock that
 * the test moves (apps/web/src/features/assets/asked-too-often.ts, whose unit test holds the waits themselves). The built
 * shell is mounted as account-workspace.spec.js mounts it; each question that reaches the service is counted, with the
 * page's own time.
 *
 *   - However many parts a page has and however long it is refused, the service gets what was under way when it began and
 *     five questions more, none sooner than it asked for.
 *   - The page says that it waits and until when, or that it has stopped; the reader may ask at once.
 *   - Nothing is asked for a page that was left, is not looked at, or whose session has ended.
 *   - What changes something is sent once.
 */
const fs = require('node:fs');
const path = require('node:path');
const { test, expect } = require('@playwright/test');
const { default: AxeBuilder } = require('@axe-core/playwright');
const { workspaceContract } = require('../../packages/contracts/src/workspace-contract.ts');
const { accountPagePolicy } = require('../../apps/api/src/modules/identity-access/http/account-page-route.ts');
const fixtures = require('./workspace-fixtures.js');
const siteFixtures = require('./site-fixtures.js');

test.use({ serviceWorkers: 'block' });

const WEB = path.join(__dirname, '..', '..', 'dist', 'web');
const SHELL = fs.readdirSync(path.join(WEB, 'build')).find(name => /^WorkspaceShell-[\w-]+\.js$/.test(name));
const FACTS = {
  workspace: { id: '6f1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f90', kind: 'personal', role: 'owner', createdAt: '2026-12-14T10:00:00.000Z' },
  session: { expiresAt: '2026-12-20T22:00:00.000Z', verifiedUntil: '2026-12-20T10:30:00.000Z' }, offered: fixtures.HOSTED_FEATURES
};
const STATE = {
  kind: 'signed-in', email: 'fixture.person@example.test',
  body: { account: { provider: 'clerk', subject: 'user_fixture' }, workspace: FACTS.workspace, session: { ...FACTS.session, providerSession: 'sess_fixture' } }
};
const CONTRACT = '/api/workspaces/current/contract';
const AT = new Date('2026-12-20T10:20:00Z');
const MOST_AGAIN = 5;
const WAIT_MS = 30_000;
const MINUTE = 60_000;

/*
 * The shell at an address, by a clock of the test's, and what the service was asked. It answers from the fixtures, but for
 * the next `refuses` questions, which it answers with 429 and to come again in half a minute; the contract is always given.
 * `retell` changes what the results of the checks are told as, and `least` is how many reads the page begins with. With
 * `isShut` the contract is refused as anything else is.
 */
async function open(page, address, { refuses = 0, retell = body => body, least = 1, isShut = false } = {}) {
  const service = { refuses, asked: [] };
  const built = fs.readFileSync(path.join(WEB, 'account.html'), 'utf8').replace(/<script type="module"[^>]*><\/script>/g, '')
    .replace('__NV_CLERK_PUBLISHABLE_KEY__', '').replace('</head>', '<script type="module" src="/__workspace-harness.js"></script></head>');
  const policy = accountPagePolicy('https://fixture-instance.clerk.accounts.dev', false);
  await page.route(url => url.pathname === '/workspace' || url.pathname.startsWith('/workspace/'), route => route.fulfill({
    status: 200, contentType: 'text/html', headers: { 'content-security-policy': policy }, body: built
  }));
  await page.route('**/__workspace-harness.js', route => route.fulfill({ status: 200, contentType: 'text/javascript', body: `
    import { mountWorkspaceShell } from '/build/${SHELL}';
    window.__underWay = 0;
    const api = async (method, where, sent) => {
      window.__underWay += 1;
      const headers = { 'x-at': String(Date.now()), ...(sent === undefined ? {} : { 'content-type': 'application/json' }) };
      try {
        const response = await fetch(where, { method, headers, cache: 'no-store', body: sent === undefined ? undefined : JSON.stringify(sent) });
        let body = null;
        try { body = await response.json(); } catch { body = null; }
        return { status: response.status, body, retryAfter: response.headers.get('retry-after') };
      } finally { window.__underWay -= 1; }
    };
    const host = document.getElementById('nvWorkspace');
    document.body.dataset.view = 'workspace';
    host.hidden = false;
    window.__shell = mountWorkspaceShell(host, { api, signOut: () => {}, reauthenticate: () => {} });
    window.__shell.update(${JSON.stringify(STATE)});
  ` }));
  const [siteAnswer, watchAnswer] = [siteFixtures.siteStore(), fixtures.watchStore()];
  await page.route(url => url.pathname.startsWith('/api/'), async route => {
    const request = route.request(), { pathname, search } = new URL(request.url());
    const question = { method: request.method(), path: pathname, where: pathname + search, at: Number(request.headers()['x-at'] ?? 0) - AT.getTime(), status: 0 };
    const give = (status, body, headers = {}) => { question.status = status; return route.fulfill({ status, contentType: 'application/json', headers, body: JSON.stringify(body) }); };
    const isContract = pathname === CONTRACT;
    if (isContract && !isShut) { await give(200, workspaceContract(FACTS)); return; }
    service.asked.push(question);
    if (service.refuses > 0) {
      service.refuses -= 1;
      await give(429, { error: 'Rate limit: slow down a little' }, { 'retry-after': String(WAIT_MS / 1000) });
    } else {
      const sent = request.postDataJSON();
      const { status, body } = (isContract ? { status: 200, body: workspaceContract(FACTS) } : null) ?? siteAnswer(request.url(), request.method(), sent) ?? watchAnswer(request.url(), request.method(), sent) ?? fixtures.answer(request.url()) ?? { status: 404, body: {} };
      await give(status, pathname.endsWith('/v1/assurance') ? retell(body) : body);
    }
  });
  await page.clock.install({ time: AT });
  await page.goto(address);
  await expect.poll(() => reads(service).length).toBeGreaterThanOrEqual(least);
  await settled(page);
  return service;
}
/* The stream of the activity is no read: it is refused here, and the page goes on without. */
const reads = service => service.asked.filter(one => one.method === 'GET' && !one.path.endsWith('/stream'));
/* How many questions are out, as the page itself has it: one that has just left is not yet known to the service. */
const underWay = page => page.evaluate(() => window.__underWay);
/* Whatever was asked is answered, and drawn. */
async function settled(page) {
  await expect.poll(() => underWay(page)).toBe(0);
  await page.evaluate(() => new Promise(resolve => { const { port1, port2 } = new MessageChannel(); port1.onmessage = () => resolve(null); port2.postMessage(null); }));
}
/* Time passes a second at a time, and whatever is asked in one is answered in it. */
async function pass(page, ms) {
  for (let left = ms; left > 0; left -= 1000) {
    await page.clock.runFor(Math.min(left, 1000));
    if (await underWay(page)) await settled(page);
  }
  await settled(page);
}
const look = (page, state) => page.evaluate(now => {
  Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => now });
  document.dispatchEvent(new Event('visibilitychange'));
}, state);
const notice = page => page.locator('.ws-main > .ws-contents .ws-notice');
const heading = page => page.getByRole('heading', { level: 1 });

/* Each page, with how many reads it begins with at the least. */
for (const [name, address, least] of [
  ['Overview', '/workspace', 3], ['Code review', '/workspace/security/code', 1], ['Scan history', '/workspace/security/code/scans', 1], ['Assurance', '/workspace/security/code/assurance', 2],
  ['Dependencies', '/workspace/security/code/dependencies', 2], ['Findings', '/workspace/findings', 1], ['Activity', '/workspace/activity', 1], ['Domains & sites', '/workspace/assets/sites', 1],
  ['Neural', '/workspace/neural', 1]
]) {
  test(`${name}: a service that refuses a hundred times is asked what was under way and five times more`, async ({ page }) => {
    const service = await open(page, address, { refuses: 100, least });
    const first = reads(service).length;
    await expect(notice(page)).toContainText('The service was asked too often, so this page waits. It asks again by itself at');
    await pass(page, 20 * MINUTE);
    const asked = reads(service);
    expect(asked.length).toBe(first + MOST_AGAIN);
    asked.slice(first).forEach((one, nth) => expect(one.at - (asked[first + nth - 1]?.at ?? 0)).toBeGreaterThanOrEqual(WAIT_MS));
    expect(service.refuses).toBe(100 - first - MOST_AGAIN);
    await expect(notice(page)).toContainText('so this page has stopped asking by itself');
    await expect(page.locator('.ws-page')).toContainText(/Rate limit: slow down a little|status 429/);
  });
}

/* Nothing was asked about yet since something changed, so nothing is said to stand. */
const unasked = body => ({ ...body, assets: body.assets.map(one => ({ ...one, asked: false, claims: one.claims.map(claim => ({ ...claim, state: claim.state === 'current' ? null : claim.state })) })) });
for (const [name, address, retell] of [
  ['a scan that is still going', '/workspace/security/code/scans', undefined],
  ['a result that is being asked about', '/workspace/security/code/assurance', unasked]
]) {
  test(`a page that asks again by itself for ${name} waits as long as it is told to, and stops`, async ({ page }) => {
    const service = await open(page, address, { retell });
    const byItself = async () => {
      const before = reads(service).length;
      await pass(page, MINUTE);
      return reads(service).length - before;
    };
    const each = await byItself();
    expect(each, 'it does ask again by itself').toBeGreaterThan(5);
    service.refuses = Infinity;
    const from = reads(service).length;
    await pass(page, 30 * MINUTE);
    const asked = reads(service).slice(from);
    const together = asked.filter(one => one.at - asked[0].at < 5_000).length;
    expect(asked.length, asked.map(one => `${one.path} ${one.at}`).join('\n')).toBe(together + MOST_AGAIN);
    asked.slice(together).forEach((one, nth) => expect(one.at - asked[together + nth - 1].at).toBeGreaterThanOrEqual(WAIT_MS));
    /* Once the reader has it asked and is answered, it goes on by itself as before. */
    service.refuses = 0;
    await notice(page).getByRole('button', { name: 'Read this page again' }).click();
    await settled(page);
    await expect(notice(page)).toHaveCount(0);
    expect(await byItself()).toBeGreaterThan(5);
  });
}

test('what was refused comes by itself once the service answers, and the notice goes', async ({ page }) => {
  const service = await open(page, '/workspace', { refuses: 5, least: 3 });
  await expect(notice(page)).toContainText('It asks again by itself at');
  expect((await new AxeBuilder({ page }).include('.ws-main').analyze()).violations.filter(one => ['critical', 'serious'].includes(one.impact ?? ''))).toEqual([]);
  await expect(page.locator('.ws-main > [role=status]')).toContainText('so this page waits');
  await pass(page, 3 * MINUTE);
  await expect(notice(page)).toHaveCount(0);
  await expect(page.locator('.ws-page')).not.toContainText('Rate limit');
  await expect(page.locator('.ws-page')).toContainText('octo-owner/payments-api');
  /* Five refusals; then each that was refused is answered, once and before anything else: the one that asked for all of them first. In which order the others were refused is the network's to say. */
  const [refused, answered] = [reads(service).filter(one => one.status === 429), reads(service).filter(one => one.status !== 429)].map(all => all.map(one => one.where));
  const waited = [...new Set(refused)];
  expect([refused.length, waited.length]).toEqual([5, 3]);
  expect(answered.slice(0, waited.length).sort()).toEqual([...waited].sort());
  expect(answered[0]).toBe(refused.at(-1));
  /* What the page asks for once its figures are there or refused waited with them, and was never refused. */
  for (const later of ['/api/code-security/v1/trends', '/api/code-security/v1/watches', '/api/assets/v1/sites']) expect(answered.some(one => one.split('?')[0] === later), later).toBe(true);
});

test('the reader asks at once, and what they press is one question', async ({ page }) => {
  const service = await open(page, '/workspace/findings', { refuses: 2 });
  expect(reads(service).length).toBe(1);
  const button = notice(page).getByRole('button', { name: 'Ask now' });
  await button.focus();
  await page.keyboard.press('Enter');
  await pass(page, 1000);
  expect(reads(service).length, 'refused once more').toBe(2);
  await expect(button).toBeFocused();
  await page.keyboard.press('Enter');
  await pass(page, 1000);
  expect(reads(service).length).toBeGreaterThanOrEqual(3);
  await expect(notice(page)).toHaveCount(0);
  await expect(heading(page)).toBeFocused();
  await expect(page.locator('.ws-page')).toContainText('SQL query built from request input');
});

test('once it has stopped, one press is one question', async ({ page }) => {
  const service = await open(page, '/workspace/activity', { refuses: 100 });
  await pass(page, 20 * MINUTE);
  const stopped = reads(service).length;
  await page.locator('.ws-page').getByRole('button', { name: 'Try again' }).click();
  await pass(page, 5 * MINUTE);
  expect(reads(service).length).toBe(stopped + 1);
  await notice(page).getByRole('button', { name: 'Read this page again' }).click();
  await pass(page, 5 * MINUTE);
  expect(reads(service).length).toBe(stopped + 2);
  service.refuses = 0;
  await page.locator('.ws-page').getByRole('button', { name: 'Try again' }).click();
  await pass(page, 1000);
  await expect(notice(page)).toHaveCount(0);
});

test('nothing is asked for a page that is not looked at, was left, or whose session has ended', async ({ page }) => {
  const service = await open(page, '/workspace', { refuses: 100, least: 3 });
  const first = reads(service).length;
  await look(page, 'hidden');
  await pass(page, 10 * MINUTE);
  expect(reads(service).length, 'hidden').toBe(first);
  await look(page, 'visible');
  await pass(page, 1000);
  expect(reads(service).length, 'looked at again, its time is past').toBe(first + 1);
  /* Another page: what the first one waited for goes with it, and the new one waits out the same time. */
  await page.evaluate(() => { window.history.pushState(null, '', '/workspace/activity'); window.dispatchEvent(new PopStateEvent('popstate')); });
  await expect(heading(page)).toHaveText('Activity');
  await pass(page, 20_000);
  expect(reads(service).length, 'not before its time').toBe(first + 1);
  await pass(page, 20_000);
  expect(reads(service).slice(first + 1).map(one => one.path)).toEqual(['/api/assets/v1/activity']);
  await page.evaluate(() => window.__shell.update(null));
  await pass(page, 20 * MINUTE);
  expect(reads(service).length, 'signed out').toBe(first + 2);
});

test('a page that is left while its reads wait in turn asks for none of them, and the next page does not say that it waits', async ({ page }) => {
  const service = await open(page, '/workspace/security/code/assurance', { least: 2 });
  service.refuses = Infinity;
  /* A detail of one card is opened, and the page read again while that is out. */
  const folds = page.locator('.ws-fold[aria-expanded="false"]');
  await expect(folds.first()).toBeVisible();
  while (await folds.count()) await folds.first().click();
  await page.getByText('Components it rests on', { exact: true }).first().click();
  await page.getByRole('button', { name: 'Refresh assurance' }).click();
  await settled(page);
  await expect(notice(page)).toContainText('so this page waits');
  const asked = reads(service).length;
  /* Appearance reads nothing itself. */
  await page.evaluate(() => { window.history.pushState(null, '', '/workspace/account/appearance'); window.dispatchEvent(new PopStateEvent('popstate')); });
  await expect(heading(page)).toHaveText('Appearance');
  await pass(page, 10 * MINUTE);
  expect(reads(service).length).toBe(asked);
  await expect(notice(page)).toHaveCount(0);
});

test('refused before it knows what the workspace has, the page waits all the same, and opens once it is answered', async ({ page }) => {
  const service = await open(page, '/workspace/activity', { refuses: 100, isShut: true });
  await expect(notice(page)).toContainText('so this page waits');
  await pass(page, 20 * MINUTE);
  expect(reads(service).map(one => one.path)).toEqual(Array(1 + MOST_AGAIN).fill(CONTRACT));
  await expect(notice(page)).toContainText('so this page has stopped asking by itself');
  service.refuses = 0;
  await notice(page).getByRole('button', { name: 'Read this page again' }).click();
  await expect(page.locator('.ws-page')).toContainText('octo-owner/payments-api');
  await expect(notice(page)).toHaveCount(0);
  await expect(heading(page)).toBeFocused();
});

test('what changes something is sent once, whatever it is answered', async ({ page }) => {
  const service = await open(page, '/workspace/security/code/scans', { least: 4 });
  service.refuses = 100;
  await page.getByRole('button', { name: 'Scan again: octo-owner/website' }).click();
  await settled(page);
  await expect(page.locator('.ws-page')).toContainText('Rate limit: slow down a little');
  await pass(page, 10 * MINUTE);
  expect(service.asked.filter(one => one.method === 'POST').length).toBe(1);
});
