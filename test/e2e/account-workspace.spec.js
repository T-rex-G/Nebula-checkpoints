// @ts-check
'use strict';

/*
 * The signed-in workspace shell (NX-2, NX-6) in a real browser, on desktop and on a phone. The account page loads
 * Clerk's scripts by their pinned digests, so a stand-in Clerk cannot be served to it, and a sign-in cannot be
 * completed here. Instead the built shell -- the very chunk the page loads once the server opens a workspace -- is
 * mounted into the built account page, under the account page's own Content Security Policy, at the workspace's own
 * addresses; the contract it reads is built by the contract's own code (packages/contracts/src/workspace-contract.ts)
 * and served where the API serves it, and a populated workspace's answers come from the synthetic fixture
 * (test/e2e/workspace-fixtures.js) in the plane's own form. What the account flow would do (sign out, look at the
 * session again) is counted. The server's side -- that the contract is the session's own and refused without one --
 * is held by test/account-route-policy-server.test.js.
 *
 * What is checked is what a person meets:
 *
 *   - the rail: each entry its mark, name and line, the page in view an ink pill, the person's own pages not in it,
 *     what is not open here folded once with how many, narrowed to its marks on request and kept so after a reload;
 *   - the overview says where security stands, what to look at first and what changed, from one answer of the service
 *     and of one moment, never the workspace's id or the session's times, and with no critical or serious axe violation in
 *     either theme; its figures open the records they count, over the days and of the repository its address names;
 *   - a page not open here says its state, what it needs and, for a page of results, that nothing was checked;
 *   - a direct address, a refresh, links, back and forward land on the page they name, with its heading focused and
 *     its name in the title; an address that is no page says so;
 *   - Findings keeps its filters and the finding opened in the address, so a reload opens the same view;
 *   - the account menu holds the person's own pages and signing out; the appearance and motion chosen are kept;
 *   - the command palette opens on Ctrl+K, goes where it is told, and gives focus back when closed;
 *   - on a phone the drawer is modal: the page behind is inert, and Escape, its close control and a swipe close it,
 *     focus going back to the menu's button;
 *   - the server's word decides: a refused session is handed back to the flow once, a contract of another version
 *     says the page is out of date, an unreadable one shows nothing as available and can be asked again;
 *   - the shell reflows at 320 CSS pixels, drawer open or not, and nothing moves with reduced motion.
 *
 * With NV_WORKSPACE_SCREENSHOTS set, the pages are captured there, for each project, with synthetic data only.
 */
const fs = require('node:fs');
const path = require('node:path');
const { test, expect } = require('@playwright/test');
const { default: AxeBuilder } = require('@axe-core/playwright');
const { workspaceContract } = require('../../packages/contracts/src/workspace-contract.ts');
const { PRODUCT_NAME } = require('../../packages/contracts/src/product.ts');
const { accountPagePolicy } = require('../../apps/api/src/modules/identity-access/http/account-page-route.ts');
const fixtures = require('./workspace-fixtures.js');
const siteFixtures = require('./site-fixtures.js');

test.use({ serviceWorkers: 'block' });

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

/*
 * The built account page at every workspace address, without its own script, with one that mounts the built shell for
 * the signed-in state as the page does; the contract answered as `answer` says, each request for it counted, and, for
 * a populated workspace, the plane's other answers from the fixture.
 */
async function openShell(page, address, answer = () => ({ status: 200, body: RELEASE }), { populated = false } = {}) {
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
  if (populated) {
    const siteAnswer = siteFixtures.siteStore();
    const watchAnswer = fixtures.watchStore();
    await page.route(url => url.pathname.startsWith('/api/') && url.pathname !== '/api/workspaces/current/contract', route => {
      const request = route.request();
      const sent = request.postDataJSON();
      const fixed = siteAnswer(request.url(), request.method(), sent) ?? watchAnswer(request.url(), request.method(), sent) ?? fixtures.answer(request.url());
      return fixed ? route.fulfill({ status: fixed.status, contentType: 'application/json', body: JSON.stringify(fixed.body) }) : route.fulfill({ status: 404, body: '{}' });
    });
  }
  const asked = { count: 0 };
  await page.route('**/api/workspaces/current/contract', route => {
    asked.count += 1;
    const { status, body } = answer(asked.count);
    return route.fulfill({ status, contentType: 'application/json', headers: { 'cache-control': 'no-store' }, body: JSON.stringify(body) });
  });
  /* The populated workspace is of one moment, and so is its page's clock: a proof, a policy or an acceptance in it is not another day's to end. Its timers run on. */
  if (populated) await page.clock.setFixedTime(POPULATED_AT);
  await page.goto(address);
  return asked;
}
const POPULATED_AT = new Date('2026-12-20T10:20:00Z');
const openPopulated = (page, address) => openShell(page, address, () => ({ status: 200, body: HOSTED }), { populated: true });
/* The reader comes back to the page ten minutes later. */
async function comeBack(page) {
  await page.clock.setFixedTime(new Date(POPULATED_AT.getTime() + 600_000));
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
}

const heading = page => page.getByRole('heading', { level: 1 });
const nav = page => page.getByRole('navigation', { name: 'Workspace' });
const isPhone = info => info.project.name === 'mobile';
const accountButton = page => page.getByRole('button', { name: 'Account: fixture.person@example.test' });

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

test('the rail is the workspace\'s, and what is not open here is folded once', async ({ page }, info) => {
  await openShell(page, '/workspace');
  await expect(heading(page)).toHaveText('Overview');
  await expect(heading(page)).toBeFocused();
  await expect(page).toHaveTitle(`Overview — ${PRODUCT_NAME}`);
  if (isPhone(info)) await page.getByRole('button', { name: 'Menu' }).click();
  /* What is open: the overview and the workspace's administration; the overview is the page in view, an ink pill. */
  const current = nav(page).getByRole('link', { name: /^Overview/ });
  await expect(current).toHaveAttribute('aria-current', 'page');
  const ink = await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue('--ink').trim());
  expect(await current.evaluate(link => getComputedStyle(link).backgroundColor)).toBe(await page.evaluate(colour => {
    const probe = document.createElement('span');
    probe.style.color = colour;
    document.body.append(probe);
    const said = getComputedStyle(probe).color;
    probe.remove();
    return said;
  }, ink));
  await expect(current).toContainText('Posture and next steps');
  await expect(nav(page).getByRole('link', { name: /^Workspace administration/ })).toBeVisible();
  /* The person's own pages are the account menu's, not the workspace's. */
  for (const own of ['Profile & security', 'Sessions', 'Appearance', 'Privacy']) await expect(nav(page).getByRole('link', { name: new RegExp(`^${own}`) })).toHaveCount(0);
  /* What is not open is listed once, folded, with how many; never called retired. */
  const fold = nav(page).getByRole('button', { name: 'Not in this workspace' });
  await expect(fold).toHaveAttribute('aria-expanded', 'false');
  await expect(fold).toContainText('15');
  await expect(nav(page).getByRole('link', { name: /^Agent Center/ })).toHaveCount(0);
  await fold.click();
  await expect(fold).toHaveAttribute('aria-expanded', 'true');
  await expect(nav(page).getByRole('link', { name: /^Agent Center/ })).toContainText('Not available');
  await expect(nav(page).getByRole('link', { name: /^Code Security/ })).toBeVisible();
  await expect(nav(page).getByRole('link', { name: /^Secrets & Exposure/ })).toHaveCount(0);
  await expect(nav(page)).not.toContainText(/retired|coming soon/i);
  await shoot(page, info, 'rail');
});

test('the overview says where security stands, what to look at first and what changed, and keeps identifiers out of it', async ({ page }, info) => {
  await openPopulated(page, '/workspace');
  const posture = page.getByRole('region', { name: 'Security posture' });
  await expect(posture).toContainText('5 open findings in 2 repositories with a result; 2 decided');
  /* How grave and how sure are told apart, and time apart from both. */
  await expect(posture.getByRole('list', { name: 'Open findings' }).getByRole('listitem')).toHaveText([/^Critical1.*1 confirmed$/, /^Serious3.*1 confirmed$/, /^Warning1.*0 confirmed$/, /^Past due1.*1 with no day known$/]);
  await expect(posture).toContainText('2 confirmed');
  await expect(posture).toContainText('3 need validation');
  /* Coverage counted once per repository. */
  await expect(posture).toContainText('1 read in full');
  await expect(posture).toContainText('2 last scan did not finish');
  await expect(posture).toContainText('1 result is not current');
  const first = page.getByRole('region', { name: 'Look at first' }).getByRole('listitem');
  await expect(first.first()).toContainText('SQL query built from request input');
  await expect(first.first()).toContainText('Critical, confirmed. First found');
  await expect(first.nth(1)).toContainText('The last scan of 2 repositories did not finish');
  const changed = page.getByRole('region', { name: 'What changed in 30 days' });
  await expect(changed).toContainText('12 of 15 results were compared with the one before; 1 was a first result');
  await expect(changed).toContainText('Not the same as repaired');
  await expect(page.getByRole('region', { name: 'Known advisories' })).toContainText('It covers every package that was compared with it.');
  await expect(page.getByRole('region', { name: 'Earlier results' })).toContainText('of 4; 2 by a record alone');
  await expect(page.getByRole('region', { name: 'Automatic scans' })).toContainText('No repository is followed automatically');
  const repositories = page.getByRole('region', { name: 'Open findings by repository' });
  await expect(repositories).toContainText('Counted from an earlier scan: a newer scan did not finish with a result');
  await expect(repositories).toContainText('Last scan failed');
  await expect(repositories).toContainText('Scanning');
  /* The counts are of an earlier result, and of a part: when it was, how much it read, and where what it did not reach is told. */
  const partly = repositories.locator('tr, .ws-mini').filter({ hasText: 'octo-owner/website' }).filter({ visible: true });
  await expect(partly).toContainText('Result of');
  await expect(partly).toContainText('1,200 of 1,904 eligible files read. What it did not reach is not counted.');
  await expect(partly.getByRole('link', { name: 'What it did not reach in octo-owner/website: see that scan' })).toHaveAttribute('href', new RegExp(`/workspace/security/code\\?asset=${fixtures.REPOSITORIES[1].assetId}&scan=[0-9a-f-]{36}$`));
  await expect(repositories.getByText('eligible files read').filter({ visible: true }), 'and one that read everything says nothing of it').toHaveCount(1);
  const steps = page.getByRole('region', { name: 'Next steps' });
  await expect(steps).toContainText('3 of 5 done');
  await expect(steps.locator('[aria-current="step"]')).toContainText('Review findings');
  await expect(steps).toContainText('4 of 5 listed repositories selected for scanning.');
  await expect(steps).toContainText('2 names registered.');
  await expect(steps).toContainText('2 with a last scan that did not finish, 1 scanning');
  await expect(page.getByRole('region', { name: 'Domains & sites' })).toContainText('of 2 registered');
  /* What came of things is here; the steps on the way are on the Activity page. */
  const recent = page.getByRole('region', { name: 'Recent changes' });
  await expect(recent).toContainText('Finding decision');
  await expect(recent).not.toContainText('files listed');
  /* Not the workspace's id, not the session's times, not a capability inventory, not a score. */
  const main = page.getByRole('main');
  await expect(main).not.toContainText(WORKSPACE_ID);
  await expect(main).not.toContainText(/Confirmed until|Session ends|capabilities are available|trust score|0 findings|no findings/i);
  await noGraveViolation(page);
  await shoot(page, info, 'overview');
  /* The identifiers have their place: the workspace's administration, with a copy control. */
  await page.goto('/workspace/management/workspace');
  await expect(heading(page)).toHaveText('Workspace administration');
  await expect(page.getByRole('main')).toContainText(WORKSPACE_ID);
  await expect(page.getByRole('button', { name: 'Copy the workspace id' })).toBeVisible();
  /* And in light, the same holds. */
  await page.emulateMedia({ colorScheme: 'light' });
  await page.goto('/workspace');
  await expect(page.getByRole('region', { name: 'Security posture' })).toContainText('in 2 repositories with a result');
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
  await noGraveViolation(page);
  await shoot(page, info, 'overview-light');
});

test('the overview\'s figures open the records they count, over the days and of the repository its address names', async ({ page }) => {
  const [payments] = fixtures.REPOSITORIES;
  await openPopulated(page, '/workspace');
  const posture = page.getByRole('region', { name: 'Security posture' });
  const repository = page.getByRole('combobox', { name: 'Repository' });
  await page.getByRole('button', { name: '90 days' }).click();
  await repository.selectOption({ label: payments.fullName });
  await expect(page).toHaveURL(new RegExp(`/workspace\\?days=90&repo=${payments.assetId}$`));
  await expect(posture).toContainText('4 open findings in 1 repository with a result');
  await expect(page.getByRole('region', { name: 'What changed in 90 days' })).toContainText('13 of 15 results were compared');
  /* What is the whole workspace's is not shown as one repository's. */
  await expect(page.getByRole('region', { name: 'Next steps' })).toHaveCount(0);
  await expect(page.getByRole('region', { name: 'Domains & sites' })).toHaveCount(0);
  await page.reload();
  await expect(page.getByRole('button', { name: '90 days' })).toHaveAttribute('aria-pressed', 'true');
  await expect(repository).toHaveValue(payments.assetId);
  await expect(posture).toContainText('4 open findings in 1 repository with a result');
  /* As many findings as the figure says, of the same repository; and Back is the view that was left. */
  for (const [figure, count, kept] of [['2 open, serious: see them', 2, /severity=serious&repo=/], ['1 open, past due: see them', 1, /due=overdue&repo=/]]) {
    await posture.getByRole('link', { name: figure }).click();
    await expect(heading(page)).toHaveText('Findings');
    await expect(page).toHaveURL(kept);
    await expect(page.locator('.ws-finding-row')).toHaveCount(count);
    await page.goBack();
    await expect(posture).toContainText('4 open findings in 1 repository with a result');
  }
  /* The first of what to look at opens that finding itself. */
  await page.getByRole('region', { name: 'Look at first' }).getByRole('link', { name: 'SQL query built from request input' }).click();
  await expect(page.getByRole('heading', { name: 'SQL query built from request input' })).toBeVisible();
  await page.goto(`/workspace?days=90&repo=${payments.assetId}`);
  /* Clearing leaves the focus where it was pressed, and the plain address. */
  const clear = page.getByRole('button', { name: 'Clear' });
  await clear.click();
  await expect(page).toHaveURL(/\/workspace$/);
  await expect(clear).toBeFocused();
  await expect(clear).toHaveAttribute('aria-disabled', 'true');
  await expect(posture).toContainText('5 open findings in 2 repositories with a result');
});

test('the overview never shows one view\'s figures as another\'s, and says when they could not be read', async ({ page }) => {
  await openPopulated(page, '/workspace');
  const posture = page.getByRole('region', { name: 'Security posture' });
  const alert = page.getByRole('alert');
  await expect(posture).toBeVisible();
  let failing = true;
  await page.route(url => url.pathname === '/api/code-security/v1/posture', route => (failing
    ? route.fulfill({ status: 503, contentType: 'application/json', body: JSON.stringify({ code: 'ASSETS_UNAVAILABLE', error: 'Connected assets are unavailable right now.' }) }) : route.fallback()));
  /* Read again and refused: what is shown stays, and is said to be of the moment before. */
  await page.getByRole('button', { name: 'Read again: the figures' }).click();
  await expect(alert).toContainText('What is shown is of the moment above, and may no longer be so.');
  await expect(posture).toContainText('5 open findings');
  /* Other days, and no answer about them: the figures of the days before are not theirs. */
  await page.getByRole('button', { name: '7 days' }).click();
  await expect(alert.getByRole('button', { name: 'Try again' })).toBeVisible();
  await expect(posture).toHaveCount(0);
  await expect(page.getByRole('region', { name: 'Next steps' })).toContainText('Not known how many are done');
  failing = false;
  await alert.getByRole('button', { name: 'Try again' }).click();
  await expect(page.getByRole('region', { name: 'What changed in 7 days' })).toBeVisible();
  await expect(alert).toHaveCount(0);
  /* A repository that is not this workspace's: refused as one that is not there, with the way back at hand. */
  await page.goto('/workspace?repo=5a1b2c3d-0000-4000-8000-0000000000ff');
  await expect(alert).toContainText('No such asset.');
  await expect(posture).toHaveCount(0);
  await page.getByRole('button', { name: 'Clear' }).click();
  await expect(posture).toContainText('5 open findings');
  /* What the address may not say is not asked for. */
  await page.goto('/workspace?days=31&repo=../../admin');
  await expect(page.getByRole('button', { name: '30 days' })).toHaveAttribute('aria-pressed', 'true');
  await expect(posture).toContainText('5 open findings');
});

/* An answer about the first page after which nothing is to come that nobody tells of, so that the page asks for nothing by itself: the packages of each repository are compared with the feed as it is now. */
const atRest = body => ({ ...body, assets: body.assets.map(one => ({ ...one, known: { affected: 0, possible: 0, compared: 'all', ...one.known, current: true, all: true } })) });

test('the overview moves when a scan is published or an advisory changes, and says of which moment it is', async ({ page }) => {
  await followable(page);
  await openPopulated(page, '/workspace');
  await leave(page);
  const [payments] = fixtures.REPOSITORIES;
  const cursor = '1766226000123450_00000000-0000-0000-0000-000000000000';
  let told = atRest;
  let reads = 0;
  await page.route(url => url.pathname === '/api/assets/v1/activity', route => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ...fixtures.ACTIVITY, liveCursor: cursor }) }));
  await page.route(url => url.pathname === '/api/code-security/v1/posture', route => {
    reads += 1;
    return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(told(structuredClone(fixtures.answer(route.request().url()).body))) });
  });
  await page.goto('/workspace');
  const posture = page.getByRole('region', { name: 'Security posture' });
  await expect(posture).toContainText('5 open findings');
  await expect.poll(async () => (await streams(page)).at(-1)?.url, 'followed from where the activity left off').toBe(`${FOLLOWING}&after=${cursor}`);
  expect(reads, 'following costs no second read').toBe(1);
  await tell(page, 'open');
  /* The scan's steps come in a burst: one read is of them all, and the critical finding is no longer found. */
  const critical = one => one.severity === 'critical';
  told = body => ({ ...atRest(body), asOf: '2026-12-20T10:21:00Z', open: body.open.filter(one => !critical(one)), first: body.first.filter(one => !critical(one)) });
  const event = n => ({ at: '2026-12-20T10:20:58Z', stage: 'scan', decision: 'record', reason: n ? 'published' : 'tree_listed', actor: 'service', assetId: payments.assetId, fullName: payments.fullName,
    scanId: '9c1b2c3d-0000-4000-8000-000000000012', eventId: `e0a1b2c3-0000-4000-8000-0000000000b${n}`, scanStage: null, findingId: null });
  await tell(page, 'activity', { data: { events: [event(0)] } });
  await tell(page, 'activity', { data: { events: [event(1)] } });
  await expect(posture).toContainText('4 open findings');
  await expect(page.getByRole('region', { name: 'Look at first' })).not.toContainText('SQL query built from request input');
  await expect(page.locator('.ws-asof time')).toHaveAttribute('datetime', '2026-12-20T10:21:00Z');
  expect(reads).toBe(2);
  /* An advisory that names what is in use changes the figures, and no code was read for it. */
  told = body => ({ ...body, advisories: { ...body.advisories, open: [{ severity: 'critical', affected: 3, possible: 0 }] } });
  await tell(page, 'activity', { data: { events: [{ ...event(2), stage: 'advisory', reason: 'advisory_changed', scanId: null }] } });
  await expect(page.getByRole('region', { name: 'Known advisories' })).toContainText('3 rated critical or high');
  await expect(page.getByRole('region', { name: 'Look at first' })).toContainText('3 advisories rated critical or high name a package in use');
});

test('the overview tells what it does not know as that, and what was cut as a part', async ({ page }) => {
  await openPopulated(page, '/workspace');
  const [payments, website] = fixtures.REPOSITORIES;
  let told = body => body;
  await page.route(url => url.pathname === '/api/code-security/v1/posture', route => {
    const { status, body } = fixtures.answer(route.request().url());
    return route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(status === 200 ? told(structuredClone(body)) : body) });
  });
  const region = name => page.getByRole('region', { name });
  const row = name => region('Open findings by repository').locator('tr, .ws-mini').filter({ hasText: name }).filter({ visible: true });
  /* No repository was ever compared with the feed, no result names its days, earlier results of the first repository alone fit in, and nobody looks at what is followed. */
  told = body => ({
    ...body, looks: false, assuranceTruncated: true, assurance: body.assurance.filter(one => one.assetId === payments.assetId), followed: { ...body.followed, active: 2, lookedAt: '2026-12-01T09:00:00Z' },
    advisories: { ...body.advisories, open: [], begun: 0, ended: [] }, assets: body.assets.map(one => ({ ...one, known: null })), open: body.open.map(one => ({ ...one, overdue: 0, soon: 0, undated: one.open }))
  });
  await page.goto('/workspace');
  await expect(region('Security posture').getByRole('listitem').filter({ hasText: 'Past due' })).toHaveText(/Past due\s*Not known\s*The days to act are not known/);
  await expect(region('Known advisories').locator('dl')).toHaveCount(0);
  await expect(region('Known advisories')).toContainText('2 of 2 repositories have yet to be compared with it');
  await expect(row(website.fullName)).toContainText(/not compared/i);
  await expect(region('Earlier results')).toContainText('At least 2');
  await expect(region('Earlier results')).toContainText('Of 1 repository alone: this answer has no room for the others.');
  await expect(region('Earlier results')).not.toContainText('all checked here');
  await expect(row(website.fullName)).toContainText(/not told here/i);
  await expect(region('Automatic scans')).toContainText('None at present');
  await expect(region('Automatic scans')).toContainText('On for 2 of 4 selected');
  await expect(region('Automatic scans')).toContainText('This service makes no automatic scans at present');
  /* Each count of a repository leads to where it is counted. */
  await row(payments.fullName).getByRole('link', { name: `earlier results of ${payments.fullName}` }).click();
  await expect(page).toHaveURL(new RegExp(`/workspace/security/code/assurance\\?repo=${payments.assetId}$`));
  /* A result that read every eligible file can be a part all the same: what limits it is its scan's to say, and no file is said to be left out. */
  told = body => ({ ...body, assets: body.assets.map(one => (one.assetId === website.assetId ? { ...one, latestSucceeded: { ...one.latestSucceeded, coverage: { ...one.latestSucceeded.coverage, read: one.latestSucceeded.coverage.eligible, skipped: {}, limits: ['skipped_symlink'] } } } : one)) });
  await page.goto('/workspace');
  await expect(row(website.fullName)).toContainText('Every eligible file was read. What else limits this result.');
  await expect(row(website.fullName)).not.toContainText('is not counted');
  /* Of one repository, the way to its scans is to that one's. */
  await page.goto(`/workspace?repo=${website.assetId}`);
  await expect(region('Automatic scans').getByRole('link', { name: /^Code review/ })).toHaveAttribute('href', `/workspace/security/code?asset=${website.assetId}`);
  /* Every repository with a result was given up: nothing is counted, and it is not said that nothing was ever read. */
  told = body => ({ ...body, assets: body.assets.map(one => ({ ...one, selected: false })), open: [], first: [], assurance: [] });
  await page.goto('/workspace');
  await expect(region('Security posture')).toContainText('No repository that is selected and listed now has a result, so there is no figure to show. Earlier results are kept and not counted.');
  /* A repository that the list does not have is what the page is of all the same, and its filter says so. */
  await page.goto('/workspace?repo=5a1b2c3d-0000-4000-8000-0000000000ff');
  await expect(page.getByRole('combobox', { name: 'Repository' }).locator('option:checked')).toHaveText('The repository in the address');
  await expect(page.locator('.ws-asof')).toContainText('Not read');
});

test('what the overview could not read again is said, and the focus goes on when it can', async ({ page }) => {
  await openPopulated(page, '/workspace');
  let failing = false;
  const refused = { status: 503, contentType: 'application/json', body: JSON.stringify({ code: 'ASSETS_UNAVAILABLE', error: 'Connected assets are unavailable right now.' }) };
  const others = ['/api/assets/v1/activity', '/api/assets/v1/overview'];
  for (const path of others) await page.route(url => url.pathname === path, route => (failing ? route.fulfill(refused) : route.fallback()));
  const alert = page.getByRole('alert');
  const again = page.getByRole('button', { name: 'Read again: the figures' });
  await expect(page.getByRole('region', { name: 'Recent changes' })).toBeVisible();
  /* The figures are of now, and two of the other parts are not: each is said by its name, and what is shown of them stays. */
  failing = true;
  await again.click();
  await expect(alert).toHaveText(new RegExp(['Connected assets', 'Recent changes'].map(name => `${name}: Connected assets are unavailable right now\\. What is shown of it is from the read before\\.`).join(' ')));
  await expect(page.getByRole('region', { name: 'Recent changes' }).getByRole('listitem').first()).toBeVisible();
  failing = false;
  await alert.getByRole('button', { name: 'Try again' }).focus();
  await page.keyboard.press('Enter');
  await expect(alert).toHaveCount(0);
  await expect(again).toBeFocused();
  /* One that was turned away asks once more by itself, and no more than that. */
  let reads = 0;
  await page.route(url => url.pathname === '/api/code-security/v1/posture', route => { reads += 1; return route.fulfill(refused); });
  await again.click();
  await expect(alert).toContainText('What is shown is of the moment above, and may no longer be so.');
  expect(reads).toBe(1);
  await expect.poll(() => reads, { timeout: 12_000 }).toBe(2);
  await page.waitForTimeout(9000);
  expect(reads).toBe(2);
});

test('what is about to be known is asked for again, and what had the focus and is gone leaves it at its card', async ({ page }) => {
  await openPopulated(page, '/workspace');
  await leave(page);
  const [payments, website] = fixtures.REPOSITORIES;
  /* One repository's results wait to be asked about, and what came of another's is not written down yet. */
  let told = body => ({ ...atRest(body), assurance: body.assurance.map(one => (one.assetId === payments.assetId ? { ...one, asked: false, holds: 0, stated: 0, unasked: 3, unknown: 0 }
    : { ...one, asked: false, reviewedAt: null, holds: 0, stated: 0, failed: 0, again: 0, unasked: 0, unknown: 0 })) });
  let reads = 0;
  await page.route(url => url.pathname === '/api/code-security/v1/posture', async route => {
    await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(told(structuredClone(fixtures.answer(route.request().url()).body))) });
    reads += 1;
  });
  const region = name => page.getByRole('region', { name });
  const row = name => region('Open findings by repository').locator('tr, .ws-mini').filter({ hasText: name }).filter({ visible: true });
  await page.clock.install();
  await page.goto('/workspace');
  await expect(row(payments.fullName)).toContainText(/3 being asked about/i);
  await expect(row(website.fullName)).toContainText(/being written down/i);
  await expect(region('Earlier results')).toContainText('what was checked of 1 repository was not asked about yet');
  /* The card says so too: they neither stand nor are in doubt, and something about them did change. */
  await expect(region('Earlier results')).toContainText(/Still stand\s*Not known yet\s*of 3; 3 being asked about/);
  await expect(region('Earlier results')).toContainText(/In doubt\s*Not known yet\s*3 being asked about/);
  expect(reads).toBe(1);
  /* Nothing is recorded where asking changed nothing: the page asks by itself, and no more once there is nothing to come. */
  told = atRest;
  await page.clock.runFor(6000);
  await expect.poll(() => reads).toBe(2);
  await expect(row(payments.fullName)).toContainText(/2 of 3 stand, 2 as stated/i);
  await page.clock.runFor(60_000);
  await settled(page);
  expect(reads, 'and no more').toBe(2);
  /* A count that is none by the next answer leads nowhere any more: whoever was at it is at the heading of its card, and not at the top of the page. */
  const again = page.getByRole('button', { name: 'Read again: the figures' });
  const posture = region('Security posture');
  await posture.getByRole('link', { name: '1 open, critical: see them' }).focus();
  told = body => ({ ...atRest(body), open: body.open.filter(one => one.severity !== 'critical'), first: body.first.filter(one => one.severity !== 'critical') });
  await again.evaluate(button => button.click());
  await expect(posture.getByRole('listitem').first()).toHaveText(/^Critical0/);
  await expect(posture.getByRole('heading', { name: 'Security posture' })).toBeFocused();
  /* So is whoever was at a line of what to look at that was dealt with. */
  const look = region('Look at first');
  await look.getByRole('link').last().focus();
  told = body => ({ ...atRest(body), first: [] });
  await again.evaluate(button => button.click());
  await expect(look.getByRole('listitem')).toHaveCount(2);
  await expect(look.getByRole('heading', { name: 'Look at first' })).toBeFocused();
  /* Whoever left it behind and reads elsewhere is not moved to it; and a window that is left, which tells of a blur too, forgets nothing. */
  told = atRest;
  await again.evaluate(button => button.click());
  await expect(look.getByRole('listitem'), 'the lines are there again').not.toHaveCount(2);
  await look.getByRole('link').last().focus();
  await page.evaluate(() => { document.activeElement.dispatchEvent(new FocusEvent('focusout', { bubbles: true })); window.scrollTo(0, document.body.scrollHeight); });
  const from = await page.evaluate(() => window.scrollY);
  expect(from, 'the card is out of view').toBeGreaterThan(200);
  told = body => ({ ...atRest(body), first: [] });
  await again.evaluate(button => button.click());
  await expect(look.getByRole('heading', { name: 'Look at first' })).toBeFocused();
  expect(await page.evaluate(() => window.scrollY)).toBeGreaterThan(200);
  /* One result in doubt says nothing of the others: they are being asked about. */
  told = body => ({ ...body, assurance: body.assurance.map(one => (one.assetId === payments.assetId ? { ...one, asked: false, holds: 0, stated: 0, again: 1, unasked: 2, unknown: 0 } : one)) });
  await again.evaluate(button => button.click());
  await expect(row(payments.fullName)).toContainText(/1 of 3 cannot be relied on, 2 being asked about/i);
  /* And where no card with figures is left, at the button that reads again. */
  await region('Known advisories').getByRole('link').first().focus();
  told = body => ({ ...atRest(body), assets: body.assets.map(one => ({ ...one, selected: false })), open: [], first: [], assurance: [] });
  await again.evaluate(button => button.click());
  await expect(region('Known advisories')).toHaveCount(0);
  await expect(again).toBeFocused();
  /* So is whoever was at a next step when the first result arrives, and the steps go further down. */
  told = body => ({ ...atRest(body), assets: body.assets.map(one => ({ ...one, latestSucceeded: null })), open: [], first: [], assurance: [] });
  await again.evaluate(button => button.click());
  await expect(page.locator('.ws-overview > .ws-contents').getByRole('region', { name: 'Next steps' }), 'the steps come first').toHaveCount(1);
  await region('Next steps').getByRole('link').first().focus();
  told = atRest;
  await again.evaluate(button => button.click());
  await expect(region('Known advisories')).toHaveCount(1);
  await expect(again).toBeFocused();
});

test('a list that was cut is read whole for the repository it is narrowed to, and says so where it is not', async ({ page }) => {
  await openPopulated(page, '/workspace');
  const [payments, website] = fixtures.REPOSITORIES;
  const { STANDING } = fixtures;
  const of = assetId => list => list.filter(one => one.assetId === assetId);
  const asked = [];
  let alone = 200;
  /* The answer about all of them had no room for the website's one finding, which the first page counts. */
  await page.route(url => url.pathname === '/api/code-security/v1/findings', route => {
    const assetId = new URL(route.request().url()).searchParams.get('assetId');
    asked.push(assetId);
    const body = assetId ? { ...STANDING, tracked: of(assetId)(STANDING.tracked), resolved: [], assets: of(assetId)(STANDING.assets) }
      : { ...STANDING, tracked: of(payments.assetId)(STANDING.tracked), trackedTruncated: true };
    return route.fulfill({ status: assetId ? alone : 200, contentType: 'application/json', body: JSON.stringify(assetId && alone !== 200 ? { code: 'ASSETS_UNAVAILABLE', error: 'x' } : body) });
  });
  await page.getByRole('region', { name: 'Open findings by repository' }).getByRole('link', { name: `1 open in ${website.fullName}: see them` }).click();
  await expect(page.locator('.ws-finding-row')).toHaveCount(1);
  await expect(page.locator('.ws-finding-row')).toContainText(website.fullName);
  expect(asked.filter(Boolean)).toEqual([website.assetId]);
  /* So does the finding that the first page names: it opens once it is there, and its heading has the focus. */
  await page.goto('/workspace');
  await page.getByRole('region', { name: 'Look at first' }).getByRole('link', { name: 'Private key committed to the repository' }).click();
  await expect(page.locator('#wsFindingTitle')).toHaveText('Private key committed to the repository');
  await expect(page.locator('#wsFindingTitle')).toBeFocused();
  /* Of the others it still knows what it was told, and does not say that there is no more. */
  await page.goto('/workspace/findings?severity=warning&q=nothing-is-called-this');
  await expect(page.getByRole('main')).toContainText(/None of the first \d+ findings that the service returned matches these filters\. There are more/);
  alone = 503;
  await page.goto(`/workspace/findings?repo=${website.assetId}`);
  await expect(page.getByRole('alert')).toContainText('This repository has more findings than are listed here, and the rest could not be read.');
  /* One with no finding, or that nobody knows, is still what the list is narrowed to, and can be undone. */
  const repository = page.getByRole('combobox', { name: 'Repository' });
  if (await page.getByRole('button', { name: /^Filters/ }).isVisible()) await page.getByRole('button', { name: /^Filters/ }).click();
  await expect(repository.locator('option:checked')).toHaveText(website.fullName);
  await repository.selectOption({ label: 'All repositories' });
  await expect(page.locator('.ws-finding-row')).not.toHaveCount(0);
});

test('of many repositories, those that an advisory names have their packages shown first, and any other can be asked for', async ({ page }) => {
  await openPopulated(page, '/workspace');
  const [payments] = fixtures.REPOSITORIES;
  const base = fixtures.STANDING.assets.find(one => one.assetId === payments.assetId);
  const id = n => `5a1b2c3d-0000-4000-8000-0000000001${String(n).padStart(2, '0')}`;
  const name = n => `octo-owner/service-${String(n).padStart(2, '0')}`;
  const assets = Array.from({ length: 15 }, (_, n) => ({ ...base, assetId: id(n), fullName: name(n), known: n === 14 ? { affected: 1, possible: 0, current: true, all: true, compared: 'all' } : null }));
  await page.route(url => url.pathname === '/api/code-security/v1/findings', route => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ...fixtures.STANDING, tracked: [], resolved: [], assets }) }));
  await page.goto('/workspace/security/code/dependencies');
  const packages = page.getByRole('region', { name: 'Packages and advisories' });
  const shown = packages.getByRole('region', { name: /^octo-owner\/service-/ });
  await expect(shown).toHaveCount(12);
  await expect(shown.first()).toHaveAccessibleName(name(14));
  await expect(packages).toContainText('Showing 12 of 15 repositories: first those that an advisory names');
  await expect(packages.getByRole('region', { name: name(13) })).toHaveCount(0);
  await packages.getByRole('combobox', { name: 'Show one of the others first' }).selectOption({ label: name(13) });
  await expect(shown.first()).toHaveAccessibleName(name(13));
  await expect(shown).toHaveCount(12);
});

test('the overview fits every width with all of it open, and is read and worked without a pointer', async ({ page }, info) => {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  for (const [width, height] of isPhone(info) ? [[320, 640], [390, 844]] : [[768, 1024], [1024, 768], [1440, 900]]) {
    await page.setViewportSize({ width, height });
    await openPopulated(page, '/workspace');
    await expect(page.getByRole('region', { name: 'Recent changes' })).toBeVisible();
    await page.evaluate(() => document.querySelectorAll('main details').forEach(one => { one.open = true; }));
    await noSidewaysScroll(page);
    expect(await page.evaluate(() => document.getAnimations().length), 'and nothing moves').toBe(0);
    await noGraveViolation(page);
    await shoot(page, info, `overview-${width}`);
    await page.unrouteAll({ behavior: 'ignoreErrors' });
  }
  /* The drawing is not read out: its days are a table, opened by the keyboard. */
  await openPopulated(page, '/workspace');
  const changed = page.getByRole('region', { name: 'What changed in 30 days' });
  await expect(changed.locator('.ws-days-plot')).toHaveAttribute('aria-hidden', 'true');
  await expect(changed).toContainText(/Most in one day: 4 new or back, on .*18.*; 2 no longer found/);
  await expect(changed.getByRole('table')).toBeHidden();
  await changed.getByText('These days as a table').focus();
  await page.keyboard.press('Enter');
  await expect(changed.getByRole('row')).toHaveCount(12);
  await expect(changed.getByRole('row').filter({ hasText: 'Not known' }), 'a day with a first result alone, and one of which no result could be compared').toHaveCount(2);
  await page.getByRole('button', { name: '7 days' }).focus();
  await page.keyboard.press('Space');
  await expect(page.getByRole('region', { name: 'What changed in 7 days' })).toBeVisible();
  await expect(page.getByRole('button', { name: '7 days' })).toBeFocused();
});

test('a workspace that has read nothing is told how to begin, and shows no figure and no chart', async ({ page }) => {
  await openShell(page, '/workspace', () => ({ status: 200, body: HOSTED }));
  await page.unroute('**/api/**').catch(() => {});
  await page.route(url => url.pathname.startsWith('/api/') && url.pathname !== '/api/workspaces/current/contract', route => {
    const told = fixtures.answer(route.request().url(), { empty: true });
    return route.fulfill(told ? { status: told.status, contentType: 'application/json', body: JSON.stringify(told.body) }
      : { status: 200, contentType: 'application/json', body: JSON.stringify({ sites: [], checks: 'on' }) });
  });
  await page.goto('/workspace');
  const regions = page.getByRole('main').getByRole('region');
  await expect(page.getByRole('region', { name: 'Security posture' })).toContainText('Nothing has been read here yet, so there is no figure to show. That is not a clean result.');
  await expect(regions.first()).toContainText('Next steps');
  await expect(regions.first().locator('[aria-current="step"]')).toContainText('Connect GitHub');
  for (const name of [/^What changed/, 'Look at first', 'Known advisories', 'Earlier results', 'Automatic scans', 'Open findings by repository']) await expect(page.getByRole('region', { name })).toHaveCount(0);
  await expect(page.locator('.ws-days')).toHaveCount(0);
  await noGraveViolation(page);
});

test('a direct address, links, refresh, back and forward land on the page they name', async ({ page }, info) => {
  await openShell(page, '/workspace/findings');
  await expect(heading(page)).toHaveText('Findings');
  await expect(heading(page)).toBeFocused();
  await expect(page).toHaveTitle(`Findings — ${PRODUCT_NAME}`);
  const state = page.getByRole('region', { name: 'Not available' });
  await expect(state).toContainText('Findings is not available in this workspace.');
  await expect(state).toContainText('That is not the same as a clean result.');
  await expect(page.locator('body')).not.toContainText(/coming soon|next release|0 findings|no findings/i);
  await shoot(page, info, 'findings-closed');

  if (isPhone(info)) await page.getByRole('button', { name: 'Menu' }).click();
  await nav(page).getByRole('button', { name: 'Not in this workspace' }).click();
  await nav(page).getByRole('link', { name: /^Agent Center/ }).click();
  await expect(page).toHaveURL(/\/workspace\/agents$/);
  await expect(heading(page)).toHaveText('Agent Center');
  await expect(heading(page)).toBeFocused();
  await expect(page).toHaveTitle(`Agent Center — ${PRODUCT_NAME}`);
  await expect(page.getByRole('region', { name: 'Not available' })).toContainText('Agents open only once their tools and approvals have been qualified');
  if (isPhone(info)) await expect(page.getByRole('button', { name: 'Menu' })).toHaveAttribute('aria-expanded', 'false');

  await page.goBack();
  await expect(page).toHaveURL(/\/workspace\/findings$/);
  await expect(heading(page)).toHaveText('Findings');
  await expect(heading(page)).toBeFocused();
  await page.goForward();
  await expect(heading(page)).toHaveText('Agent Center');
  await page.reload();
  await expect(heading(page)).toHaveText('Agent Center');
  await expect(heading(page)).toBeFocused();

  await page.getByRole('link', { name: 'Back to Overview' }).click();
  await expect(page).toHaveURL(/\/workspace$/);
  await expect(heading(page)).toHaveText('Overview');

  await page.goto('/workspace/no-such-page');
  await expect(heading(page)).toHaveText('Page not found');
  await expect(page).toHaveTitle(`Page not found — ${PRODUCT_NAME}`);
  await page.getByRole('link', { name: 'Go to Overview' }).click();
  await expect(heading(page)).toHaveText('Overview');
});

test('findings keep their filters and the finding opened in the address', async ({ page }, info) => {
  await openPopulated(page, '/workspace/findings');
  await expect(page.getByRole('heading', { level: 2, name: 'Where things stand' })).toBeVisible();
  /* On a phone the filters past the search wait behind a button that says how many are set. */
  const more = page.getByRole('button', { name: /^Filters/ });
  if (isPhone(info)) { await expect(page.getByRole('combobox', { name: 'Severity' })).toBeHidden(); await more.click(); } else await expect(more).toBeHidden();
  await page.getByRole('combobox', { name: 'Severity' }).selectOption('serious');
  if (isPhone(info)) await expect(more).toHaveText('Filters (1)');
  await expect(page).toHaveURL(/[?&]severity=serious/);
  await expect(page.getByRole('status').filter({ hasText: 'Showing' })).toHaveText('Showing 3 of 7');
  await page.locator('.ws-finding-row').filter({ hasText: 'Private key committed' }).click();
  await expect(page.getByRole('heading', { level: 2, name: 'Private key committed to the repository' })).toBeFocused();
  await expect(page).toHaveURL(/[?&]finding=5a1b2c3d-0000-4000-8000-000000000002%2Ff-key-website/);
  await page.reload();
  await expect(page.getByRole('heading', { level: 2, name: 'Private key committed to the repository' })).toBeFocused();
  await shoot(page, info, 'findings');
  /* On a phone the finding opened is the whole page; back to the list, its filters are as they were. */
  if (isPhone(info)) { await page.getByRole('button', { name: 'Back to the list' }).click(); await more.click(); }
  await expect(page.getByRole('combobox', { name: 'Severity' })).toHaveValue('serious');
  /* An address naming what is not there opens the default view. */
  await page.goto('/workspace/findings?severity=catastrophic&finding=%3Cscript%3E%2Fx');
  if (isPhone(info)) await more.click();
  await expect(page.getByRole('combobox', { name: 'Severity' })).toHaveValue('all');
  await expect(page.locator('#wsFindingDetail')).toHaveCount(0);
  /* A finding of the right shape that is not listed opens nothing, and the page says so rather than nothing. */
  await page.goto('/workspace/findings?finding=5a1b2c3d-0000-4000-8000-000000000001%2F_gone');
  await expect(page.getByRole('main')).toContainText('The finding this address names is not among the findings listed here, so nothing is opened.');
  await expect(page.locator('#wsFindingDetail')).toHaveCount(0);
  /* Secrets & Exposure is the same view, narrowed to its area. */
  await page.goto('/workspace/security/code/exposure');
  await expect(heading(page)).toHaveText('Secrets & Exposure');
  await expect(page.locator('.ws-finding-row')).toHaveCount(1);
  await expect(page.getByRole('main')).toContainText('no secret is tried against its service');
  /* Scan history: every scan, the failed one with no result rather than a nought. */
  await page.goto('/workspace/security/code/scans');
  const scans = page.getByRole('region', { name: 'octo-owner/mobile-app' });
  await expect(scans).toContainText('Showing 2 of 2');
  await expect(scans.getByText('No result', { exact: true }).first()).toBeVisible();
  await noGraveViolation(page);
});

test('the account menu holds the person\'s own pages, and what they choose is kept', async ({ page }, info) => {
  await openPopulated(page, '/workspace');
  const button = accountButton(page);
  await button.click();
  await expect(button).toHaveAttribute('aria-expanded', 'true');
  for (const own of ['Profile & security', 'Sessions', 'Appearance', 'Privacy']) await expect(page.getByRole('link', { name: own, exact: true })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Sign out' })).toBeVisible();
  await shoot(page, info, 'account-menu');
  await page.keyboard.press('Escape');
  await expect(button).toHaveAttribute('aria-expanded', 'false');
  await expect(button).toBeFocused();
  /* Tabbing on past its last item closes it: it is never left drawn over what focus moved on to. */
  await button.click();
  await page.getByRole('button', { name: 'Sign out', exact: true }).focus();
  await page.keyboard.press('Shift+Tab');
  await expect(button).toHaveAttribute('aria-expanded', 'true');
  await page.getByRole('button', { name: 'Sign out', exact: true }).focus();
  await page.keyboard.press('Tab');
  await expect(button).toHaveAttribute('aria-expanded', 'false');
  await expect(page.getByRole('button', { name: 'Sign out', exact: true })).toHaveCount(0);
  /* No bare Sign out stands in the bar. */
  await expect(page.locator('.ws-top').getByRole('button', { name: 'Sign out' })).toHaveCount(0);

  await button.click();
  await page.getByRole('link', { name: 'Appearance', exact: true }).click();
  await expect(heading(page)).toHaveText('Appearance');
  await expect(page.getByRole('navigation', { name: 'Your account' }).getByRole('link', { name: 'Appearance' })).toHaveAttribute('aria-current', 'page');
  await page.getByRole('radio', { name: 'Light' }).click();
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
  const motion = page.getByRole('switch', { name: 'Animate the interface' });
  await expect(motion).toHaveAttribute('aria-checked', 'true');
  await motion.click();
  await expect(motion).toHaveAttribute('aria-checked', 'false');
  await expect(page.locator('html')).toHaveAttribute('data-motion', 'off');
  await page.reload();
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
  await expect(page.locator('html')).toHaveAttribute('data-motion', 'off');
  await expect(page.getByRole('radio', { name: 'Light' })).toHaveAttribute('aria-checked', 'true');
  await noGraveViolation(page);
  await shoot(page, info, 'appearance');
  /* The arrow keys move the choice, as in any radio group. */
  await page.getByRole('radio', { name: 'Light' }).focus();
  await page.keyboard.press('ArrowRight');
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');

  await page.getByRole('navigation', { name: 'Your account' }).getByRole('link', { name: 'Sessions' }).click();
  await expect(page.getByRole('main')).toContainText('sess_fixture');
  await page.getByRole('button', { name: 'Sign out of this browser' }).click();
  expect(await page.evaluate(() => window.__calls.signOut)).toBe(1);
  await page.getByRole('navigation', { name: 'Your account' }).getByRole('link', { name: 'Privacy' }).click();
  await expect(page.getByRole('main')).toContainText('It left nothing in this browser.');
  /* Privacy names what the workspace keeps in this browser, the sign-in exchange's record among them (exchange-lock.ts). */
  await expect(page.getByRole('main').locator('code', { hasText: /^nv-account-last-mint$/ })).toHaveCount(1);
  await button.click();
  await page.getByRole('button', { name: 'Sign out' }).click();
  expect(await page.evaluate(() => window.__calls.signOut)).toBe(2);
});

test('the command palette goes where it is told, and gives focus back', async ({ page }) => {
  await openPopulated(page, '/workspace');
  /* Its name starts with the words it shows, so a person who speaks to the page can say them. */
  const search = page.getByRole('button', { name: 'Search or jump to: pages and actions' });
  await search.click();
  const dialog = page.getByRole('dialog', { name: 'Search the workspace' });
  await expect(dialog).toBeVisible();
  const box = dialog.getByRole('combobox', { name: 'Go to a page or run an action' });
  await expect(box).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(dialog).toBeHidden();
  await expect(search).toBeFocused();
  await page.keyboard.press('Control+k');
  await expect(box).toBeFocused();
  /* The entry the arrows mark is scrolled into the list's view, never chosen unseen. */
  const options = dialog.getByRole('option');
  for (let at = 1; at < await options.count(); at += 1) {
    await page.keyboard.press('ArrowDown');
    await expect(options.nth(at)).toHaveAttribute('aria-selected', 'true');
    await expect(options.nth(at)).toBeInViewport();
  }
  await box.fill('scan hist');
  await expect(dialog.getByRole('option').first()).toContainText('Scan history');
  await expect(dialog.getByRole('option').first()).toHaveAttribute('aria-selected', 'true');
  await page.keyboard.press('Enter');
  await expect(page).toHaveURL(/\/workspace\/security\/code\/scans$/);
  await expect(heading(page)).toHaveText('Scan history');
  await expect(heading(page)).toBeFocused();
  /* What is not open is never offered. */
  await page.keyboard.press('Control+k');
  await box.fill('agent');
  await expect(dialog.getByRole('option')).toHaveText([/Nothing matches/]);
});

test('the rail narrows to its marks and stays so; the keyboard reaches everything with focus seen', async ({ page }, info) => {
  test.skip(isPhone(info), 'A phone has the drawer, which does not narrow.');
  await openPopulated(page, '/workspace');
  await page.getByRole('button', { name: 'Narrow the sidebar to its marks' }).click();
  await expect(page.locator('.ws')).toHaveAttribute('data-rail', 'collapsed');
  await expect.poll(async () => Math.round((await nav(page).boundingBox())?.width ?? 0)).toBe(72);
  await page.reload();
  await expect(page.locator('.ws')).toHaveAttribute('data-rail', 'collapsed');
  /* Narrowed, every entry keeps its name, and a pointer is told it. */
  await expect(nav(page).getByRole('link', { name: /^Findings/ })).toHaveAttribute('title', 'Findings — Everything open, triaged');
  await shoot(page, info, 'narrowed');
  /* A group's heading is a rule while narrowed: nothing to press, and nothing the keyboard stops on. */
  await expect(nav(page).locator('.ws-rail-head-button:visible')).toHaveCount(0);
  /* One name, and whether it is on is its pressed state: never "Widen", pressed. */
  const narrow = page.getByRole('button', { name: 'Narrow the sidebar to its marks' });
  await expect(narrow).toHaveAttribute('aria-pressed', 'true');
  await narrow.click();
  await expect(page.locator('.ws')).toHaveAttribute('data-rail', 'wide');
  await expect(narrow).toHaveAttribute('aria-pressed', 'false');

  /* Once around the page from its heading, where focus starts: every stop seen. */
  const reached = [];
  for (let n = 0; n < 80; n += 1) {
    await page.keyboard.press('Tab');
    const focus = await page.evaluate(() => {
      const active = document.activeElement;
      if (!active || active === document.body) return null;
      const style = getComputedStyle(active);
      return { text: (active.getAttribute('aria-label') || active.textContent || '').trim(), outline: style.outlineStyle, shadow: style.boxShadow };
    });
    if (!focus) continue;
    if (focus.text === 'Skip to content' && reached.includes(focus.text)) break;
    expect(focus.outline !== 'none' || focus.shadow !== 'none', `focus on ${focus.text} is seen`).toBe(true);
    reached.push(focus.text);
  }
  expect(reached).toEqual(expect.arrayContaining(['Skip to content', 'Search or jump to: pages and actions', 'Account: fixture.person@example.test', 'Narrow the sidebar to its marks']));
  for (const label of ['Overview', 'Assets', 'Findings', 'Code review', 'Scan history', 'Integrations', 'Workspace administration', 'Review findings']) {
    expect(reached.some(text => text.startsWith(label)), `the keyboard reaches ${label}`).toBe(true);
  }
  await page.getByRole('link', { name: 'Skip to content' }).focus();
  await page.keyboard.press('Enter');
  await expect(heading(page)).toBeFocused();
});

test('on a phone the drawer is modal, and closes every way a drawer closes', async ({ page }, info) => {
  test.skip(!isPhone(info), 'The drawer is the narrow screen\'s.');
  await openPopulated(page, '/workspace');
  const menu = page.getByRole('button', { name: 'Menu' });
  await expect(nav(page)).toBeHidden();
  await menu.focus();
  await page.keyboard.press('Enter');
  await expect(menu).toHaveAttribute('aria-expanded', 'true');
  await expect(nav(page).getByRole('link', { name: /^Overview/ })).toBeFocused();
  await expect(page.locator('#wsMain')).toHaveAttribute('inert', '');
  await expect(page.locator('.ws-top')).toHaveAttribute('inert', '');
  /* Tab stays in the drawer: the page behind it is inert. */
  for (let n = 0; n < 30; n += 1) {
    await page.keyboard.press('Tab');
    expect(await page.evaluate(() => document.activeElement === document.body || Boolean(document.activeElement?.closest('#wsNav'))), 'focus stays in the drawer').toBe(true);
  }
  await shoot(page, info, 'drawer');
  await page.keyboard.press('Escape');
  await expect(menu).toHaveAttribute('aria-expanded', 'false');
  await expect(menu).toBeFocused();
  await expect(page.locator('#wsMain')).not.toHaveAttribute('inert', '');
  /* The palette opened from the drawer gives focus back to the menu's button, not to a link no longer shown. */
  await menu.click();
  await expect(nav(page).getByRole('link', { name: /^Overview/ })).toBeFocused();
  await page.keyboard.press('Control+k');
  await expect(page.getByRole('dialog', { name: 'Search the workspace' })).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(menu).toBeFocused();
  /* Its own close control. */
  await menu.click();
  await nav(page).getByRole('button', { name: 'Close navigation' }).click();
  await expect(menu).toBeFocused();
  await expect(nav(page)).toBeHidden();
  /* The scrim. */
  await menu.click();
  await page.mouse.click(380, 400);
  await expect(nav(page)).toBeHidden();
  /* A swipe to the left. */
  await menu.click();
  await expect(nav(page)).toBeVisible();
  await nav(page).evaluate(drawer => {
    const at = (type, x) => drawer.dispatchEvent(new PointerEvent(type, { pointerType: 'touch', clientX: x, clientY: 300, bubbles: true, isPrimary: true }));
    at('pointerdown', 260);
    at('pointermove', 230);
    at('pointermove', 120);
    at('pointerup', 40);
  });
  await expect(nav(page)).toBeHidden();
  await expect(menu).toBeFocused();
  /* A link in the drawer goes, and the drawer closes. */
  await menu.click();
  await nav(page).getByRole('link', { name: /^Findings/ }).click();
  await expect(heading(page)).toHaveText('Findings');
  await expect(menu).toHaveAttribute('aria-expanded', 'false');
  /* Tables become cards on a phone: the same rows, each a few short lines. */
  await page.goto('/workspace');
  await expect(page.getByRole('list', { name: 'Open findings by repository' })).toBeVisible();
  expect(await page.locator('table:visible').count()).toBe(0);
  /* A card has no column heads: each count says its severity. */
  await expect(page.getByRole('list', { name: 'Open findings by repository' }).locator('.ws-mini-counts').first()).toContainText(/\d+ critical.*\d+ warning/);
});

test('the server\'s word decides what the shell shows', async ({ page }) => {
  /* A refused session goes back to the flow once; a second refusal in a row is reported, not asked again. */
  await openShell(page, '/workspace', () => ({ status: 401, body: { code: 'ACCOUNT_SIGNED_OUT' } }));
  await expect.poll(() => page.evaluate(() => window.__calls.reauthenticate)).toBe(1);
  await expect(page.getByRole('status').filter({ hasText: 'Reading what this workspace can do…' })).toBeVisible();
  await expect(page.getByText('Not available')).toHaveCount(0);
  await page.evaluate(state => window.__shell.update({ ...state, body: { ...state.body, session: { ...state.body.session, verifiedUntil: '2026-12-14T10:20:00.000Z' } } }), STATE);
  await expect(page.getByRole('alert')).toContainText('could not be read, so nothing is shown as available');
  expect(await page.evaluate(() => window.__calls.reauthenticate)).toBe(1);
  await page.unrouteAll({ behavior: 'ignoreErrors' });

  /* Another version: this page is out of date. */
  await openShell(page, '/workspace', () => ({ status: 200, body: { ...RELEASE, version: RELEASE.version + 1 } }));
  await expect(page.getByRole('alert')).toContainText(`This page is out of date: ${PRODUCT_NAME} has changed since it loaded.`);
  await expect(page.getByRole('button', { name: 'Reload' })).toBeVisible();
  await page.unrouteAll({ behavior: 'ignoreErrors' });

  /* A fault: nothing is shown as available, and the contract can be asked again. */
  const asked = await openShell(page, '/workspace/findings', count => (count === 1 ? { status: 500, body: { error: 'fault' } } : { status: 200, body: RELEASE }));
  await expect(page.getByRole('alert')).toContainText('could not be read');
  await page.getByRole('button', { name: 'Try again' }).click();
  await expect(page.getByRole('region', { name: 'Not available' })).toBeVisible();
  expect(asked.count).toBe(2);
  await page.unrouteAll({ behavior: 'ignoreErrors' });

  /* A contract for another workspace than the session's is not shown: the flow looks again. */
  await openShell(page, '/workspace', () => ({ status: 200, body: workspaceContract({ ...FACTS, workspace: { ...FACTS.workspace, id: '0a1b2c3d-0000-4000-8000-000000000000' } }) }));
  await expect.poll(() => page.evaluate(() => window.__calls.reauthenticate)).toBe(1);
  await expect(page.getByText('0a1b2c3d-0000-4000-8000-000000000000')).toHaveCount(0);
  await page.evaluate(state => window.__shell.update({ ...state, body: { ...state.body, session: { ...state.body.session, verifiedUntil: '2026-12-14T10:20:00.000Z' } } }), STATE);
  await expect(page.getByRole('alert')).toContainText('could not be read');
  expect(await page.evaluate(() => window.__calls.reauthenticate)).toBe(1);
  await page.unrouteAll({ behavior: 'ignoreErrors' });

  /* A workspace the contract does not recognise has only its session; a role that may not use a page is told so. */
  await openShell(page, '/workspace', () => ({ status: 200, body: workspaceContract({ ...FACTS, workspace: { ...FACTS.workspace, role: 'auditor' } }) }));
  await expect(page.getByRole('region', { name: 'Not available' })).toContainText(`This workspace is not one this version of ${PRODUCT_NAME} recognises`);
  await page.unrouteAll({ behavior: 'ignoreErrors' });
  const ownerOnly = { ...RELEASE, capabilities: RELEASE.capabilities.map(one => (one.family === 'management' ? { ...one, state: 'denied', reason: 'owner_only' } : one)) };
  await openShell(page, '/workspace/management/audit', () => ({ status: 200, body: ownerOnly }));
  await expect(page.getByRole('region', { name: 'Owner only' })).toContainText('Only this workspace\'s owner can open Audit.');
});

test('the shell reflows at 320 CSS pixels and keeps still with reduced motion', async ({ page }, info) => {
  await page.setViewportSize({ width: 320, height: 640 });
  await page.emulateMedia({ reducedMotion: 'reduce' });
  for (const address of ['/workspace', '/workspace/findings', '/workspace/security/code/scans', '/workspace/management/workspace', '/workspace/account/appearance']) {
    await openPopulated(page, address);
    await expect(heading(page)).toBeFocused();
    await page.waitForLoadState('networkidle');
    const widths = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, view: window.innerWidth }));
    expect(widths.scroll, `nothing beside ${address} to scroll to`).toBeLessThanOrEqual(widths.view);
    await page.unrouteAll({ behavior: 'ignoreErrors' });
  }
  await openShell(page, '/workspace/management/ai-providers');
  await page.getByRole('button', { name: 'Menu' }).click();
  await expect(nav(page)).toBeVisible();
  const open = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, view: window.innerWidth, moving: document.getAnimations().length }));
  expect(open.scroll, 'nor with the drawer open').toBeLessThanOrEqual(open.view);
  expect(open.moving, 'and the drawer arrives without moving').toBe(0);
  const transition = await nav(page).getByRole('link', { name: /^Overview/ }).evaluate(link => getComputedStyle(link).transitionDuration);
  expect(transition.split(',').every(part => parseFloat(part) === 0), `no animated entry (${transition})`).toBe(true);
  await page.keyboard.press('Escape');
  await shoot(page, info, '320');
});

test('a repository\'s long name wraps at 320 CSS pixels instead of running past the page', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 640 });
  /* A name as long as GitHub allows a part to be, with no hyphen in it: nothing but a break inside it keeps it on the page. */
  const long = `${fixtures.OWNER}/${'terraform_provider_azurerm_examples_'.repeat(2)}x`;
  for (const address of ['/workspace/security/code/scans', '/workspace/security/code/dependencies']) {
    await openPopulated(page, address);
    await page.route(url => url.pathname.startsWith('/api/') && url.pathname !== '/api/workspaces/current/contract', route => {
      const fixed = fixtures.answer(route.request().url());
      if (!fixed) return route.fallback();
      return route.fulfill({ status: fixed.status, contentType: 'application/json', body: JSON.stringify(fixed.body).replaceAll(`${fixtures.OWNER}/infra`, long) });
    });
    await page.reload();
    await expect(page.getByRole('region', { name: long, exact: true })).toBeVisible();
    await page.waitForLoadState('networkidle');
    const widths = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, view: window.innerWidth }));
    expect(widths.scroll, `nothing beside ${address} to scroll to`).toBeLessThanOrEqual(widths.view);
    await page.unrouteAll({ behavior: 'ignoreErrors' });
  }
});

/* ---- Investigation, coverage and scan history (NX-6) ----------------------------------------- */

test('a finding opened by its address survives a reload, side by side with the list on a wide screen and alone on a phone', async ({ page }, info) => {
  const address = '/workspace/findings?verdict=needs-validation&finding=5a1b2c3d-0000-4000-8000-000000000001%2Ff-path-download';
  await openPopulated(page, address);
  const detail = page.locator('#wsFindingDetail');
  const title = page.getByRole('heading', { level: 2, name: 'A file path is taken from the request' });
  await expect(title).toBeFocused();
  await page.reload();
  await expect(title).toBeFocused();
  await expect(page).toHaveURL(/[?&]verdict=needs-validation/);
  if (!isPhone(info)) await expect(page.getByRole('status').filter({ hasText: 'Showing' })).toHaveText('Showing 3 of 7');
  /* Severity and how sure the engine is are said apart; the engine's guard wording is made honest. */
  await expect(detail.locator('.ws-chip')).toContainText('Needs validation');
  await expect(detail).toContainText('A check on line 21 (src/files/download.ts) may guard this — validate it.');
  await expect(detail).not.toContainText('A test on the value runs first');
  /* The flow, step by step with its roles, where it is reached from and its standards. */
  const trace = detail.getByRole('list', { name: /^Flow in 3 steps/ });
  await expect(trace.getByRole('listitem')).toHaveCount(3);
  await expect(trace).toContainText('Enters');
  await expect(trace).toContainText('src/files/download.ts:27');
  await expect(detail).toContainText('GET /files/:name');
  await expect(detail).toContainText('CWE-22');
  await expect(detail).toContainText('OWASP A01:2021');
  /* The fixture's stored rank is 5 and has no year. What is told is each edition's own place of the weakness. */
  await expect(detail).toContainText('CWE Top 25: 2026 #7, 2025 #6');
  /* Identifiers are kept to a disclosure with copy controls. */
  await expect(detail.getByText('5a1b2c3d-0000-4000-8000-000000000001', { exact: true })).toBeHidden();
  await detail.getByText('Identifiers').click();
  await expect(detail.getByRole('button', { name: /^Copy the finding id/ })).toBeVisible();
  /* A copy says how it went to a screen reader, whether the clipboard took it or not. */
  await detail.getByRole('button', { name: /^Copy the finding id/ }).click();
  await expect(detail.getByRole('status').filter({ hasText: /copied/ })).toHaveCount(1);
  const list = page.locator('.ws-investigate-list');
  if (isPhone(info)) {
    /* On a phone the finding is the page; back returns to the list, on the row it came from. */
    await expect(list).toBeHidden();
    await expect(page.getByRole('heading', { level: 2, name: 'Where things stand' })).toBeHidden();
    await shoot(page, info, 'finding-alone');
    await page.getByRole('button', { name: 'Back to the list' }).click();
    await expect(detail).toHaveCount(0);
    await expect(list).toBeVisible();
    await expect(page.locator('[data-finding="5a1b2c3d-0000-4000-8000-000000000001/f-path-download"]')).toBeFocused();
    await expect(page).not.toHaveURL(/finding=/);
    await expect(page.getByRole('status').filter({ hasText: 'Showing' })).toHaveText('Showing 3 of 7');
    /* Opened from the list, the finding is a page of its own: the system's back returns to the list, not out of Findings. */
    await page.locator('[data-finding="5a1b2c3d-0000-4000-8000-000000000001/f-path-download"]').click();
    await expect(detail).toBeVisible();
    await expect(page).toHaveURL(/finding=/);
    await page.goBack();
    await expect(page).toHaveURL(/\/workspace\/findings\?verdict=needs-validation$/);
    await expect(list).toBeVisible();
    await expect(detail).toHaveCount(0);
  } else {
    const [listBox, detailBox] = [await list.boundingBox(), await detail.boundingBox()];
    expect(detailBox.x, 'the detail stands beside the list').toBeGreaterThan(listBox.x + listBox.width - 1);
    await expect(page.getByRole('button', { name: 'Back to the list' })).toBeHidden();
    /* Another finding opens in place of the first, and the address follows. */
    await page.locator('.ws-finding-row').filter({ hasText: 'Install step runs a script' }).click();
    await expect(page.getByRole('heading', { level: 2, name: 'Install step runs a script fetched over the network' })).toBeFocused();
    await expect(page).toHaveURL(/f-install-script/);
    await shoot(page, info, 'finding-split');
  }
  await noGraveViolation(page);
});

test('findings and reports name every repository\'s coverage, and nothing unread is called clean', async ({ page }, info) => {
  await openPopulated(page, '/workspace/findings');
  const coverage = page.getByRole('region', { name: 'Coverage by repository' });
  await expect(coverage).toContainText('4 selected repositories, by where the latest scan left them');
  await expect(coverage).toContainText('1,200 of 1,904 eligible files');
  await expect(coverage).toContainText('Not current: a newer scan did not finish with a result.');
  await expect(coverage).toContainText('Dependency advisories, at the latest result of 2 repositories: checked in full for 0, in part for 1, not checked for 1.');
  await expect(coverage.getByText('No result yet').filter({ visible: true })).toHaveCount(2);
  /* infra's latest scan stopped answering with attempts left: when it may be tried again, from the findings answer. */
  await expect(coverage.getByText(/^Waiting to try again, from /).filter({ visible: true })).toHaveCount(1);
  /*
   * Each open finding's day: first seen plus its severity's days, payments-api's from its audit policy file. The rest
   * name none, which is no days set or a result from before days were kept: not known, never the defaults.
   */
  const standing = page.getByRole('region', { name: 'Where things stand' });
  await expect(standing).toContainText('Past due');
  await expect(standing).toContainText("on the repositories' audit policy files");
  await expect(standing).toContainText('more with no day known');
  /* What an earlier scan found and the latest result does not hold: gone only after a whole scan, and never called fixed. */
  const gone = page.getByRole('region', { name: 'No longer in the latest results' });
  await expect(gone.getByRole('listitem').filter({ hasText: 'Any origin may read responses' })).toContainText('stood 9 days');
  await expect(gone.getByRole('listitem').filter({ hasText: 'API token in a config file' })).toContainText('Not seen by the latest scan');
  await expect(gone.getByRole('listitem').filter({ hasText: 'API token in a config file' })).not.toContainText('stood');
  await expect(gone).toContainText('so it is not said to be fixed');
  /* From the figure to the findings it counts, kept in the address. */
  await standing.getByRole('button', { name: /^See \d+ past due$/ }).click();
  await expect(page).toHaveURL(/[?&]due=overdue/);
  await expect(page.locator('[data-finding$="/f-install-script"]')).toBeVisible();
  await expect(page.locator('[data-finding$="/f-key-website"]')).toHaveCount(0);
  await page.goto('/workspace');
  await expect(page.getByRole('link', { name: '1 open, past due: see them' })).toHaveAttribute('href', '/workspace/findings?due=overdue');
  await page.goto('/workspace/findings');
  await expect(page.locator('[data-finding$="/f-sql-orders"] time[datetime="2026-12-23T09:41:12.000Z"]')).toHaveCount(1);
  await expect(page.locator('[data-finding$="/f-key-website"] time')).toHaveCount(0);
  await expect(page.locator('[data-finding$="/f-install-script"]')).toContainText('Overdue since');
  await page.locator('[data-finding$="/f-install-script"]').click();
  const detail = page.locator('#wsFindingDetail');
  await expect(detail).toContainText('Overdue since');
  await expect(detail).toContainText("2 days from first seen, on the repository's audit policy file: critical 3, serious 2, warning 60 days");
  await noGraveViolation(page);
  await page.goto('/workspace/reports');
  /* The bill of materials is Dependencies' CycloneDX download, never "not available yet". */
  const sbom = page.getByRole('region', { name: 'Software bill of materials' });
  await expect(sbom).toContainText('CycloneDX 1.7');
  await expect(sbom).not.toContainText('Not available yet');
  await expect(sbom.getByRole('link', { name: 'Go to Dependencies' })).toHaveAttribute('href', '/workspace/security/code/dependencies');
  const report = page.getByRole('region', { name: 'What the report covers' });
  await expect(report).toContainText('octo-owner/mobile-app');
  await expect(report).toContainText('Last scan failed');
  await expect(page.getByRole('region', { name: 'Assessment report' })).toContainText('In scope: 4 repositories selected and listed by GitHub');
  await noGraveViolation(page);
  await shoot(page, info, 'reports');
});

test('scan history says each scan\'s state, attempt, stages and what to do, and cancels and asks again', async ({ page }, info) => {
  const posted = [];
  await openPopulated(page, '/workspace/security/code/scans');
  await page.route(url => url.pathname.startsWith('/api/code-security/v1/scans') && url.pathname !== '/api/code-security/v1/scans', async (route, request) => {
    if (request.method() !== 'POST') return route.fallback();
    posted.push(new URL(request.url()).pathname);
    return route.fulfill({ status: 202, contentType: 'application/json', body: JSON.stringify({ state: 'running' }) });
  });
  await page.route(url => url.pathname === '/api/code-security/v1/scans', async (route, request) => {
    if (request.method() !== 'POST') return route.fallback();
    /* The harness's api() carries no body, so only the address is checked here; the body is test/scan-model.test.js's. */
    posted.push(new URL(request.url()).pathname);
    return route.fulfill({ status: 202, contentType: 'application/json', body: JSON.stringify({ scanId: '9c1b2c3d-0000-4000-8000-000000000099', state: 'queued' }) });
  });
  /* A scan that ran out of attempts: attempt 3 of 3, where it stopped, what to do; the partial result before it stays. */
  const website = page.getByRole('region', { name: 'octo-owner/website' });
  const spent = website.locator('.ws-scan-entry').first();
  await spent.locator('summary').click();
  await expect(spent).toContainText('Attempt 3 of 3');
  await expect(spent).toContainText('It was tried as many times as a scan may be, and did not finish.');
  await expect(spent).toContainText('It stopped while analysing the code.');
  await expect(spent).toContainText('What to do: Scan again.');
  const stages = spent.getByRole('list', { name: /^Stages of the scan/ });
  await expect(stages.getByRole('listitem')).toHaveCount(8);
  await expect(stages.locator('[data-state="stopped"]').first()).toContainText('Code analysed');
  /* Where it stopped says so in words, its time recorded or not: the dot's colour is not the only sign. */
  await expect(stages.locator('[data-state="stopped"]').first()).toContainText('Stopped here');
  await expect(stages.locator('[data-state="skipped"]')).toHaveCount(2);
  await expect(website.locator('.ws-scan-entry').nth(1)).toContainText('1 finding');
  /* Cancelled, and stopped before it started: never a nought for a result. */
  const mobile = page.getByRole('region', { name: 'octo-owner/mobile-app' });
  await expect(mobile.locator('.ws-scan-entry').nth(1)).toContainText('Cancelled');
  await expect(mobile.locator('.ws-scan-entry').nth(1)).toContainText('No result');
  const infra = page.getByRole('region', { name: 'octo-owner/infra' });
  const fenced = infra.locator('.ws-scan-entry').nth(1);
  await fenced.locator('summary').click();
  await expect(fenced).toContainText('Access to the repository changed while it waited or ran. It never started running.');
  await expect(fenced).toContainText('Check that the repository is still selected');
  /* A scan whose worker stopped answering: open, with when it will be tried again, and it can be cancelled. */
  const lapsed = infra.locator('.ws-scan-entry').first();
  await expect(lapsed.locator('details')).toHaveAttribute('open', '');
  await expect(lapsed).toContainText('The last attempt stopped answering while analysing the code.');
  await expect(lapsed).toContainText('Waiting to try again, from ');
  /* It ran until its lease ran out (09:31:04 to 09:35:10), not on to the plane's clock (09:45:00). */
  await expect(lapsed).toContainText(/Ran for\s*4 min 6 s/);
  /* Waiting to try again, nothing is in progress: the stage its last attempt reached is where it stopped (0d365cf0). */
  await expect(lapsed.locator('[data-state="current"]')).toHaveCount(0);
  await expect(lapsed.locator('[data-state="stopped"]')).toContainText('Code analysed');
  await expect(lapsed.locator('[data-state="stopped"]')).toContainText('Stopped here');
  await expect(infra.getByRole('button', { name: 'Scan again: octo-owner/infra' })).toBeDisabled();
  /* What changed: the plane's exact counts with the paths it names; one succeeded scan is nothing to compare, never a nought. */
  const payments = page.getByRole('region', { name: 'octo-owner/payments-api' });
  await payments.getByText('What changed', { exact: true }).click();
  await expect(payments.locator('.ws-stat').filter({ hasText: 'Modified' })).toContainText('103');
  await expect(payments.getByRole('list', { name: 'Modified paths' }).getByRole('listitem')).toHaveCount(100);
  await expect(payments).toContainText('The first 100 of 103, in byte order.');
  await expect(payments).toContainText('whether they changed is not known');
  await website.getByText('What changed', { exact: true }).click();
  await expect(website).toContainText('fewer than two succeeded scans');
  await expect(website.locator('.ws-stat')).toHaveCount(0);
  await noGraveViolation(page);
  await shoot(page, info, 'history');
  /* Read back once cancelled, the scan it ended stays open under the reader: a read that finds it ended does not shut it. */
  const LAPSED = '9c1b2c3d-0000-4000-8000-000000000041';
  const ended = value => {
    if (Array.isArray(value)) value.forEach(ended);
    else if (value && typeof value === 'object') {
      if (value.scanId === LAPSED) Object.assign(value, { state: 'cancelled', retryAt: null, lapsedAt: null });
      Object.values(value).forEach(ended);
    }
  };
  await page.route(url => url.pathname === '/api/code-security/v1/scans', async (route, request) => {
    if (request.method() !== 'GET' || !posted.some(one => one.endsWith('/cancel'))) return route.fallback();
    const fixed = structuredClone(fixtures.answer(request.url()));
    ended(fixed.body);
    return route.fulfill({ status: fixed.status, contentType: 'application/json', body: JSON.stringify(fixed.body) });
  });
  /* By keyboard: the button pressed goes with the scan it cancelled, so focus goes to the repository's heading, not the page's start. */
  await infra.getByRole('button', { name: /^Cancel the scan of octo-owner\/infra/ }).focus();
  await page.keyboard.press('Enter');
  await expect(page.locator('.ws-notice').filter({ hasText: 'Cancelling the scan of octo-owner/infra was asked for.' })).toBeVisible();
  await expect(lapsed.locator('summary')).toContainText('Cancelled');
  await expect(lapsed.locator('details')).toHaveAttribute('open', '');
  await expect(infra.getByRole('heading', { level: 2 })).toBeFocused();
  await website.getByRole('button', { name: 'Scan again: octo-owner/website' }).focus();
  await page.keyboard.press('Enter');
  await expect(page.locator('.ws-notice').filter({ hasText: 'A scan of octo-owner/website was requested: queued.' })).toBeVisible();
  await expect(website.getByRole('heading', { level: 2 })).toBeFocused();
  expect(posted).toEqual(['/api/code-security/v1/scans/9c1b2c3d-0000-4000-8000-000000000041/cancel', '/api/code-security/v1/scans']);
  /* One repository, kept in the address. */
  await page.getByRole('combobox', { name: 'Repository' }).selectOption({ label: 'octo-owner/website' });
  await expect(page).toHaveURL(/[?&]repo=5a1b2c3d-0000-4000-8000-000000000002/);
  await page.reload();
  await expect(page.getByRole('region', { name: /^octo-owner\// })).toHaveCount(1);
});

test('code review, secrets and dependencies say what each scan read, and claim nothing more', async ({ page }, info) => {
  await openPopulated(page, '/workspace/security/code');
  const repositories = page.getByRole('region', { name: 'Repositories' });
  await expect(repositories).toContainText('Uranus 3.0.0');
  await expect(repositories).toContainText('files past the budget not read');
  /* What is known of a repository's packages now is beside the result it was scanned to. */
  await expect(repositories).toContainText('1 advisory names a version this repository uses, and 1 more may.');
  await expect(repositories.getByRole('link', { name: 'See the packages of octo-owner/payments-api' }).filter({ visible: true })).toHaveAttribute('href', `/workspace/security/code/dependencies?repo=${fixtures.REPOSITORIES[0].assetId}`);
  await repositories.getByRole('button', { name: 'Show scans: octo-owner/website' }).click();
  await expect(repositories.getByRole('button', { name: 'Shown below: octo-owner/website' })).toHaveAttribute('aria-pressed', 'true');
  await expect(page.getByRole('heading', { level: 2, name: 'Scan of octo-owner/website' })).toBeVisible();
  await expect(page.getByRole('region', { name: 'Scan of octo-owner/website' })).toContainText('Attempt 3 of 3');
  await noGraveViolation(page);
  await shoot(page, info, 'code');
  await page.goto('/workspace/security/code/exposure');
  const secret = page.locator('.ws-finding-row').filter({ hasText: 'Private key committed' });
  await expect(secret).toContainText('PEM private key');
  await secret.click();
  const detail = page.locator('#wsFindingDetail');
  await expect(detail).toContainText('Credential kind');
  await expect(detail).toContainText('Redacted.');
  await expect(detail).toContainText('a different credential in the same place is a new finding');
  await expect(detail).toContainText('1 place, on line 1');
  await expect(detail).toContainText('private-key');
  await expect(detail).toContainText('deploy/tls/site.pem:1');
  await expect(detail.getByRole('button', { name: 'Record decision' })).toBeVisible();
  await noGraveViolation(page);
  await shoot(page, info, 'exposure');
  await page.goto('/workspace/security/code/dependencies');
  const packages = page.getByRole('region', { name: 'Packages and advisories' });
  const payments = packages.getByRole('region', { name: 'octo-owner/payments-api' });
  await expect(payments).toContainText('1 package has advisories in OSV. Not every package was checked, so there may be more.');
  await expect(payments).toContainText('2 of 3 packages checked against OSV.');
  await expect(payments).toContainText('OSV (osv.dev), deps.dev');
  await layOpen(payments, /^Each package: 3$/);
  await expect(payments.getByRole(info.project.name === 'mobile' ? 'list' : 'table', { name: /^Packages in octo-owner\/payments-api/ })).toContainText('GHSA-35jh-r3h4-6jhm');
  await expect(payments.getByText('Scan\'s lookup quota used up').filter({ visible: true })).toBeVisible();
  const [bom] = await Promise.all([page.waitForEvent('download'), payments.getByRole('button', { name: /^Download SBOM/ }).click()]);
  /* A name of fixed words and the commit: nothing a repository or a person named. */
  expect(bom.suggestedFilename()).toBe('nebulavisory-sbom-3f9a1c2.cdx.json');
  expect(JSON.parse(fs.readFileSync(await bom.path(), 'utf8'))).toMatchObject({ bomFormat: 'CycloneDX', specVersion: '1.7' });
  const website = packages.getByRole('region', { name: 'octo-owner/website' });
  await expect(website).toContainText('No consent has been given');
  await expect(website).toContainText('The scan did not read the whole repository (files past the budget not read), so packages may be missing.');
  await layOpen(website, /^Each package: 1$/);
  await expect(website.getByText('Not asked (no consent)', { exact: true }).filter({ visible: true }).first()).toBeVisible();
  await expect(packages.getByRole('region', { name: 'octo-owner/mobile-app' })).toContainText('No scan of this repository has succeeded yet');
  await expect(page.getByRole('main')).not.toContainText(/No known advisory|clean result for dependencies|CVSS/);
  await noGraveViolation(page);
  await shoot(page, info, 'dependencies');
});

/* Opens a disclosure of a section by its line, which is what a reader presses. */
const layOpen = (section, line) => section.locator('summary').filter({ hasText: line }).click();
const THIRD_PARTIES = /^Third parties that may be asked about its packages/;

test('a package is found among many by a word, by its ecosystem or by an advisory that names it, and a link may name one', async ({ page }, info) => {
  await openPopulated(page, '/workspace');
  const [payments, website] = fixtures.REPOSITORIES;
  const path = `/api/code-security/v1/assets/${payments.assetId}/dependencies`;
  const read = fixtures.answer(`http://fixture.test${path}`).body;
  const [lodash] = read.components;
  const none = { ...lodash.advisory, status: 'not_asked', lookupId: null, complete: false };
  const others = Array.from({ length: 120 }, (_, n) => ({
    ...lodash, ordinal: 100 + n, ecosystem: n % 2 ? 'PyPI' : 'npm', name: `made-${String(n).padStart(3, '0')}`, version: `1.${n}.0`, purl: null, path: n % 2 ? 'uv.lock' : 'package-lock.json', advisory: none, advisories: []
  }));
  await page.route(url => url.pathname === path, route => route.fulfill({
    status: 200, contentType: 'application/json', body: JSON.stringify({ ...read, components: [...others, ...read.components], scan: { ...read.scan, listed: 123, kept: 123 } })
  }));
  /* The repository that the address names is laid open, and the others are not. */
  await page.goto(`/workspace/security/code/dependencies?repo=${payments.assetId}`);
  const section = page.getByRole('region', { name: payments.fullName });
  const packages = section.locator('.ws-opened').first();
  const rows = packages.locator(isPhone(info) ? '.ws-mini' : 'tbody tr');
  await expect(rows).toHaveCount(50);
  await expect(page.getByRole('region', { name: website.fullName }).getByRole('searchbox')).toBeHidden();
  /* What an advisory names comes first, whoever said it, and of the rest it is said that none known here names them. */
  await expect(rows.first()).toContainText('lodash');
  await expect(rows.first(), 'how grave it is stands in words, and not in a colour alone').toContainText('High, affected: GHSA-35jh-r3h4-6jhm');
  await expect(packages.getByRole('status')).toHaveText('The first 50 of 123 are listed.');
  const more = packages.getByRole('button', { name: 'Show 50 more' });
  await more.click();
  await expect(rows).toHaveCount(100);
  await packages.getByRole('button', { name: 'Show 23 more' }).click();
  await expect(rows).toHaveCount(123);
  await expect(packages.getByRole('status'), 'the button is gone, and focus is not lost with it').toBeFocused();
  const named = packages.getByRole('group', { name: 'Packages by whether an advisory names them' });
  await named.getByRole('button', { name: 'Named by an advisory 2' }).click();
  await expect(rows).toHaveCount(2);
  await named.getByRole('button', { name: 'All 123' }).click();
  await packages.getByRole('combobox', { name: 'Ecosystem' }).selectOption('PyPI');
  await packages.getByRole('searchbox', { name: 'Find a package' }).fill('made 11');
  await expect(rows).toHaveCount(6);
  await expect(packages.getByRole('status')).toHaveText('6 of 123 packages are listed.');
  await noGraveViolation(page);
  /* A link from elsewhere names a package, and nothing it could hold is taken for anything but words. */
  await page.goto(`/workspace/security/code/dependencies?repo=${payments.assetId}&package=${encodeURIComponent('made-007')}`);
  await expect(rows).toHaveCount(1);
  await expect(rows).toContainText('made-007 1.7.0');
  await page.goto(`/workspace/security/code/dependencies?repo=${payments.assetId}&package=${encodeURIComponent('<img src=x onerror=alert(1)>')}`);
  await expect(packages.getByRole('status')).toHaveText('0 of 123 packages are listed.');
  await expect(rows).toHaveCount(0);
});

test('a scan leads from each finding to where it is decided, and only where the finding is counted from it', async ({ page }) => {
  await openPopulated(page, '/workspace');
  const [payments] = fixtures.REPOSITORIES;
  await page.goto(`/workspace/security/code?asset=${payments.assetId}`);
  const repositories = page.getByRole('region', { name: 'Repositories' });
  await expect(repositories.getByRole('link', { name: `2 new since the result before: ${payments.fullName}` }).filter({ visible: true }))
    .toHaveAttribute('href', `/workspace/findings?since=new&repo=${payments.assetId}`);
  const findings = page.getByRole('region', { name: 'Findings', exact: true });
  await expect(findings.getByRole('link', { name: 'Search and decide in Findings' })).toHaveAttribute('href', `/workspace/findings?repo=${payments.assetId}`);
  /* The findings come before the account of what was read, the gravest first. */
  const order = await page.locator('main h2').allTextContents();
  expect(order.indexOf('Findings')).toBeLessThan(order.indexOf('Coverage'));
  await expect(findings.locator('summary').first()).toContainText('Critical');
  await findings.getByRole('link', { name: 'A file path is taken from the request' }).click();
  await expect(page.locator('#wsFindingDetail')).toContainText('A file path is taken from the request');
  /* An earlier scan is told as it was, and leads nowhere: what it found may be decided about, or gone, since. */
  await page.goto(`/workspace/security/code?asset=${payments.assetId}&scan=${fixtures.SCANS[payments.assetId][1].scanId}`);
  await expect(findings).toContainText('findings are counted from another scan, so what was found here is told as it was then.');
  await expect(findings.getByRole('listitem').first()).toBeVisible();
  await expect(findings.getByRole('link')).toHaveCount(0);
});

test('results are narrowed by whether they stand, in the address, and a record\'s word is counted apart', async ({ page }) => {
  await openPopulated(page, '/workspace');
  const [payments, website, , , docs] = fixtures.REPOSITORIES;
  await page.goto('/workspace/security/code/assurance');
  const summary = page.getByRole('region', { name: 'What can be relied on now' });
  /* As many as the first page counts: what was checked of a repository that was given up is told after the others, and is in no figure. */
  await expect(summary).toContainText('2 of 4 earlier results still stand, by a record\'s word alone. 1 repository is no longer selected or listed: what was checked of it is kept below, and is not counted.');
  const given =page.getByRole('region', { name: docs.fullName });
  await expect(given).toContainText('It is no longer selected, or its installation no longer lists it. What was checked of it is kept, and is in no figure.');
  await expect(page.locator('main section.ws-card').last()).toHaveAccessibleName(docs.fullName);
  const kinds = summary.getByRole('group', { name: 'Results by whether they stand' });
  await expect(kinds.getByRole('button')).toHaveText(['All 4', 'To check again 0', 'Failed 0', 'Not known 2', 'Hold as stated 2', 'Hold as signed 0', 'Hold 0']);
  await kinds.getByRole('button', { name: /^Hold as stated/ }).click();
  await expect(page).toHaveURL(/\/assurance\?state=stated$/);
  await expect(page.getByRole('region', { name: payments.fullName }).locator('.ws-claims > li')).toHaveCount(2);
  await expect(page.getByRole('region', { name: website.fullName })).toHaveCount(0);
  await expect(given, 'the bar counts none of its results, so narrowing by it shows none').toHaveCount(0);
  await expect(summary).toContainText('what was checked of it is not shown while a kind is chosen, and is not counted.');
  await page.goto(`/workspace/security/code/assurance?repo=${docs.assetId}&state=stated`);
  await expect(summary.locator('.ws-summary')).toHaveText('1 repository is no longer selected or listed: what was checked of it is kept below, and is not counted.');
  await expect(kinds).toHaveCount(0);
  await expect(given.locator('.ws-claims > li')).toHaveCount(1);
  await page.goto('/workspace/security/code/assurance?state=stated');
  await page.reload();
  await expect(kinds.getByRole('button', { name: /^Hold as stated/ })).toHaveAttribute('aria-pressed', 'true');
  await summary.getByRole('combobox', { name: 'Repository' }).selectOption({ label: website.fullName });
  await expect(page).toHaveURL(new RegExp(`\\?repo=${website.assetId}&state=stated$`));
  await expect(page.getByRole('main')).toContainText('No result of this repository is of that kind now.');
  await kinds.getByRole('button', { name: /^All/ }).click();
  await expect(page.getByRole('region', { name: website.fullName })).toBeVisible();
  await expect(summary).toContainText('The only earlier result does not stand now.');
});

test('code review, dependencies, assurance and activity fit every width with all of it open, in either theme', async ({ page }, info) => {
  test.slow();
  await page.emulateMedia({ reducedMotion: 'reduce' });
  const pages = [['/workspace/security/code', 'Scans of octo-owner/payments-api'], ['/workspace/security/code/dependencies', 'Known advisories'],
    ['/workspace/security/code/assurance', 'What can be relied on now'], ['/workspace/activity?show=all', 'Recorded activity']];
  for (const width of isPhone(info) ? [320, 390] : [768, 1024, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    for (const [address, title] of pages) {
      await openPopulated(page, address);
      await expect(page.getByRole('heading', { name: title }).first()).toBeVisible();
      await page.waitForLoadState('networkidle');
      await page.evaluate(() => document.querySelectorAll('main details').forEach(one => { one.open = true; }));
      await noSidewaysScroll(page);
      await noGraveViolation(page);
      await page.unrouteAll({ behavior: 'ignoreErrors' });
    }
  }
  await openPopulated(page, '/workspace/account/appearance');
  await page.getByRole('radio', { name: /Light/ }).check();
  for (const [address, title] of pages) {
    await page.goto(address);
    await expect(page.getByRole('heading', { name: title }).first()).toBeVisible();
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
    await noGraveViolation(page);
  }
});

test('consent and the SBOM keep keyboard focus, and a read that fails after consent is withdrawn takes nothing said away', async ({ page }) => {
  await openPopulated(page, '/workspace');
  const [payments] = fixtures.REPOSITORIES;
  const path = `/api/code-security/v1/assets/${payments.assetId}/dependencies`;
  const read = fixtures.answer(`http://fixture.test${path}`).body;
  /* Withdrawn, the next read fails; asked again, it answers with the consent withdrawn. */
  let after = null;
  await page.route(url => url.pathname === `${path}/consent`, (route, request) => {
    if (request.method() !== 'DELETE') return route.fallback();
    after = 'failed';
    return route.fulfill({ status: 204, body: '' });
  });
  await page.route(url => url.pathname === path, route => {
    if (after === null) return route.fallback();
    if (after === 'failed') return route.fulfill({ status: 500, contentType: 'application/json', body: '{}' });
    const consent = { ...read.consent, sources: [], registry: false, decidedAt: '2026-12-20T10:00:00Z' };
    return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ...read, consent }) });
  });
  await page.goto('/workspace/security/code/dependencies');
  const section = page.getByRole('region', { name: 'Packages and advisories' }).getByRole('region', { name: 'octo-owner/payments-api' });
  /* The SBOM's button keeps focus while it reads. */
  const sbom = section.getByRole('button', { name: /^Download SBOM/ });
  await sbom.focus();
  await Promise.all([page.waitForEvent('download'), page.keyboard.press('Enter')]);
  await expect(sbom).toBeFocused();
  /* Withdrawing takes its button away with the consent: focus goes to the consent's heading, not the page's start. */
  await layOpen(section, THIRD_PARTIES);
  await section.getByRole('button', { name: 'Withdraw consent' }).focus();
  await page.keyboard.press('Enter');
  const consentHeading = section.getByRole('heading', { name: 'Consent to ask third parties' });
  await expect(consentHeading).toBeFocused();
  await expect(section.locator('p.ws-notice')).toHaveText('Consent withdrawn. No later scan asks any third party.');
  /* The read after it failed: said, with a way to ask again; what was said and shown stays, named as the earlier read. */
  await expect(section.getByRole('alert')).toContainText('The request was not completed (status 500). What is shown below is from the earlier read.');
  await expect(section.locator('p.ws-notice')).toHaveText('Consent withdrawn. No later scan asks any third party.');
  await expect(consentHeading).toBeFocused();
  after = 'withdrawn';
  await section.getByRole('alert').getByRole('button', { name: 'Try again' }).click();
  await expect(section.getByRole('alert')).toHaveCount(0);
  await expect(section).toContainText('Withdrawn');
  await expect(section.getByRole('button', { name: 'Withdraw consent' })).toHaveCount(0);
});

test('dependencies, consent, the SBOM and what changed say when an answer failed or could not be read, and claim nothing', async ({ page }) => {
  await openPopulated(page, '/workspace');
  const [payments] = fixtures.REPOSITORIES;
  const base = `/api/code-security/v1/assets/${payments.assetId}`;
  const good = where => fixtures.answer(`http://fixture.test${base}${where}`).body;
  /* Each address set here answers as said: 'failed' is the service's own failure, anything else a body in no form the plane writes. */
  const answers = new Map();
  await page.route(url => answers.has(url.pathname), route => {
    const how = answers.get(new URL(route.request().url()).pathname);
    return route.fulfill({ status: how === 'failed' ? 500 : 200, contentType: 'application/json', body: how === 'failed' ? '{}' : JSON.stringify(how) });
  });
  let downloads = 0;
  page.on('download', () => { downloads += 1; });
  const FAILED = 'The request was not completed (status 500).';
  /* Nothing about the repository's packages or consent is claimed: no count, no verdict, no "no consent", no download. */
  const CLAIMS = /consent|package|advisor|checked|SBOM|clean/i;

  /* The dependencies: failed, then a consent in no form the plane writes; each said, with a way to ask again that works. */
  answers.set(`${base}/dependencies`, 'failed');
  await page.goto('/workspace/security/code/dependencies');
  const section = page.getByRole('region', { name: 'Packages and advisories' }).getByRole('region', { name: 'octo-owner/payments-api' });
  await expect(section.getByRole('alert')).toContainText(FAILED);
  await expect(section).not.toContainText(CLAIMS);
  answers.set(`${base}/dependencies`, { ...good('/dependencies'), consent: { sources: ['nowhere'], registry: false, decidedAt: '2026-12-19T12:00:00Z', byYou: true } });
  await section.getByRole('button', { name: 'Try again' }).click();
  await expect(section.getByRole('alert')).toContainText('The answer about this repository\'s dependencies could not be read.');
  await expect(section).not.toContainText(CLAIMS);
  answers.delete(`${base}/dependencies`);
  await section.getByRole('button', { name: 'Try again' }).click();
  await expect(section).toContainText('2 of 3 packages checked against OSV.');

  /* Consent granted or withdrawn when the service fails: the failure is said, never that it was recorded; the read stands. */
  answers.set(`${base}/dependencies/consent`, 'failed');
  await layOpen(section, THIRD_PARTIES);
  await section.getByRole('checkbox', { name: 'OSV (osv.dev)' }).check();
  await section.getByRole('button', { name: 'Grant consent' }).click();
  await expect(section.locator('p.ws-notice')).toHaveText(FAILED);
  await section.getByRole('button', { name: 'Withdraw consent' }).click();
  await expect(section.locator('p.ws-notice')).toHaveText(FAILED);
  await expect(section).not.toContainText(/Consent (recorded|withdrawn)/);
  await expect(section.getByRole('button', { name: 'Withdraw consent' })).toBeVisible();

  /* The SBOM failed, then in no form CycloneDX has: nothing is saved either time. */
  const sbom = section.getByRole('button', { name: /^Download SBOM/ });
  answers.set(`${base}/dependencies/sbom`, 'failed');
  await sbom.click();
  await expect(section.locator('p.ws-notice')).toHaveText([FAILED, FAILED]);
  answers.set(`${base}/dependencies/sbom`, { bomFormat: 'SPDX', specVersion: '2.3' });
  await sbom.click();
  await expect(section.locator('p.ws-notice').first()).toHaveText('The bill of materials could not be read, so nothing was saved.');
  expect(downloads).toBe(0);

  /* What changed: failed, then an answer that compares with no changes in it; never a nought, and asked again it reads. */
  answers.set(`${base}/changes`, 'failed');
  await page.goto('/workspace/security/code/scans');
  const history = page.getByRole('region', { name: 'octo-owner/payments-api' });
  const changed = history.locator('details', { has: page.locator('summary', { hasText: /^What changed$/ }) });
  await changed.locator('summary').click();
  await expect(changed.getByRole('alert')).toContainText(FAILED);
  await expect(changed.locator('.ws-stat')).toHaveCount(0);
  answers.set(`${base}/changes`, { ...good('/changes'), changes: null });
  await changed.getByRole('button', { name: 'Try again' }).click();
  await expect(changed.getByRole('alert')).toContainText('What changed between the scans of this repository could not be read.');
  await expect(changed.locator('.ws-stat')).toHaveCount(0);
  await expect(changed).not.toContainText(/\b0\b/);
  answers.delete(`${base}/changes`);
  await changed.getByRole('button', { name: 'Try again' }).click();
  await expect(changed.locator('.ws-stat').filter({ hasText: 'Modified' })).toContainText('103');
  /* Two succeeded scans are one comparison: there is nothing to pick. */
  await expect(changed.getByRole('combobox')).toHaveCount(0);
});

test('what changed is asked from the earlier scan a reader picks, says what stands out, and previews going back without offering it', async ({ page }, info) => {
  await openPopulated(page, '/workspace');
  const [payments] = fixtures.REPOSITORIES;
  const [latest, before] = fixtures.SCANS[payments.assetId];
  const oldest = { ...before, scanId: '9c1b2c3d-0000-4000-8000-000000000009', commit: 'a'.repeat(40), requestedAt: '2026-12-11T08:00:00Z', startedAt: '2026-12-11T08:00:02Z', listedAt: '2026-12-11T08:00:04Z', finishedAt: '2026-12-11T08:01:00Z', stageAt: '2026-12-11T08:01:00Z' };
  await page.route(url => url.pathname === '/api/code-security/v1/scans' && url.searchParams.get('assetId') === payments.assetId, route => route.fulfill({ json: { scans: [latest, before, oldest] } }));
  const asked = [];
  await page.route(url => url.pathname.endsWith(`${payments.assetId}/changes`), route => {
    const since = new URL(route.request().url()).searchParams.get('from');
    asked.push(since);
    const usual = fixtures.answer(route.request().url()).body;
    const none = { count: 0, workflows: 0, credentialNames: 0, paths: [] };
    return route.fulfill({ json: since === null ? usual : {
      ...usual, from: { scanId: oldest.scanId, commitSha: oldest.commit, finishedAt: oldest.finishedAt, listedAt: oldest.listedAt, treeTruncated: false },
      changes: { added: none, removed: { count: 1, workflows: 0, credentialNames: 1, paths: ['deploy/server.pem'] }, modified: none, uncompared: none }
    } });
  });
  await page.goto('/workspace/security/code/scans');
  const changed = page.getByRole('region', { name: 'octo-owner/payments-api' }).locator('details', { has: page.locator('summary', { hasText: /^What changed$/ }) });
  await changed.locator('summary').click();
  await expect(changed).toContainText('Among them: 2 files under .github/workflows and 1 file named like a key or an environment file.');
  await expect(changed).toContainText('1 file would come back.');
  await expect(changed).toContainText('2 files added since would be kept.');
  await expect(changed).toContainText('nothing can be restored from here');
  await expect(changed.getByRole('button')).toHaveCount(0);
  const picker = changed.getByRole('combobox', { name: 'Compare the latest succeeded scan with' });
  await expect(picker.getByRole('option')).toHaveCount(2);
  await picker.selectOption(oldest.scanId);
  await expect(changed.getByRole('list', { name: 'Removed paths' })).toContainText('deploy/server.pem');
  await expect(changed.locator('.ws-stat').filter({ hasText: 'Modified' })).toContainText('0');
  expect(asked).toEqual([null, oldest.scanId]);
  await noGraveViolation(page);
  await shoot(page, info, 'history-compare');
});

/* ---- Reports' exports, Activity and Neural (NX-6 sections 6 and 7) ------------------------------------------------ */

/* What a download held, read back from the browser's file. */
async function downloaded(page, button) {
  const [file] = await Promise.all([page.waitForEvent('download'), button.click()]);
  /* A name of fixed words and the day: nothing a repository or a person named. */
  /* An assessment, or findings named by their scope: nebulavisory-findings-all-2026-12-21.csv matches; nebulavisory-findings-2026-12-21.csv does not. */
  expect(file.suggestedFilename()).toMatch(/^nebulavisory-(assessment|findings-(all|shown))-\d{4}-\d{2}-\d{2}\.(json|csv|sarif)$/);
  return { name: file.suggestedFilename(), text: fs.readFileSync(await file.path(), 'utf8') };
}

/* The CSV's rows as cells: quoted cells may hold commas; the fixture's hold no quote or line break of their own. */
const csvRows = text => text.trim().split('\r\n').map(line => [...line.matchAll(/("(?:[^"]|"")*"|[^,]*)(?:,|$)/g)].map(cell => cell[1].replace(/^"|"$/g, '')).slice(0, -1));

test('the assessment exports hold the same repositories, findings and counts, and the findings exports say they are only findings', async ({ page }, info) => {
  await openPopulated(page, '/workspace/reports');
  const assessment = page.getByRole('group', { name: 'Export the assessment' });
  const json = JSON.parse((await downloaded(page, assessment.getByRole('button', { name: 'Assessment JSON' }))).text);
  const csv = csvRows((await downloaded(page, assessment.getByRole('button', { name: 'Summary CSV' }))).text);
  const sarif = JSON.parse((await downloaded(page, assessment.getByRole('button', { name: 'SARIF 2.1.0' }))).text);

  expect(json.schema).toBe('nebulavisory.assessment/1');
  expect(json.scope.workspace).toBe(WORKSPACE_ID);
  expect(json.counts).toMatchObject({ assessed: 4, scanned: 2, complete: 1, failed: 2, inProgress: 1, withFindings: 1, stale: 1 });
  expect(json.engine).toEqual({ name: 'uranus', version: '3.0.0', rulesetDigests: [fixtures.STANDING.tracked[0].ruleset] });
  /* One row a repository in scope, findings or not; the failed and the scanning ones are there too, with why. */
  const [head, ...rows] = csv;
  const col = name => head.indexOf(name);
  expect(rows.map(row => row[col('asset')]).sort()).toEqual(json.assets.map(one => one.fullName).sort());
  expect(rows.find(row => row[col('asset')] === 'octo-owner/website')).toEqual(expect.arrayContaining(['failed', 'yes', 'newer_scan_unsuccessful']));
  expect(rows.find(row => row[col('asset')] === 'octo-owner/infra')[col('status')]).toBe('in_progress');
  /* SARIF: a run for each scan that ended and is assessed; a failed one did not execute, says why, and has no results. */
  expect(sarif.version).toBe('2.1.0');
  const runs = sarif.runs.map(run => [run.properties.asset, run.properties.state, run.invocations[0].executionSuccessful]);
  expect(runs).toEqual([['octo-owner/payments-api', 'succeeded', true], ['octo-owner/website', 'succeeded', true], ['octo-owner/website', 'failed', false],
    ['octo-owner/mobile-app', 'failed', false]]);
  for (const run of sarif.runs.filter(one => !one.invocations[0].executionSuccessful)) {
    expect(run.results).toBeUndefined();
    expect(run.invocations[0].toolExecutionNotifications.map(one => one.level)).toEqual(['error']);
  }
  /* The same findings in each: the JSON's findings are SARIF's results, a decided one a suppression with its reason. */
  const results = sarif.runs.flatMap(run => run.results ?? []);
  const fingerprint = one => one.partialFingerprints['nebulavisory/findingId'];
  expect(results.filter(one => one.kind !== 'open').map(fingerprint).sort()).toEqual(json.findings.map(one => one.findingId).sort());
  /* A finding an incomplete scan did not see is not fixed: SARIF's "open", the JSON's not_seen_not_fixed. */
  expect(results.filter(one => one.kind === 'open').map(fingerprint))
    .toEqual(json.notSeenInLatestScan.filter(one => one.status === 'not_seen_not_fixed').map(one => one.findingId));
  const decided = results.filter(one => one.suppressions?.length);
  expect(decided.map(fingerprint).sort()).toEqual(['f-debug-log', 'f-md5-token']);
  expect(decided.every(one => one.suppressions.every(s => s.justification))).toBe(true);
  /* The CSV's figures are the JSON's. */
  const total = key => rows.reduce((sum, row) => sum + Number(row[col(key)] || 0), 0);
  expect(total('accepted_risk') + total('false_positive')).toBe(decided.length);
  expect(total('not_seen')).toBe(json.notSeenInLatestScan.filter(one => one.status === 'not_seen_not_fixed').length);

  /* The findings exports are findings only, and say so. */
  const only = page.getByRole('group', { name: 'Export every finding, findings only' });
  const findingsJson = JSON.parse((await downloaded(page, only.getByRole('button', { name: 'Findings JSON' }))).text);
  expect(JSON.stringify(findingsJson)).toMatch(/findings only|only the findings/i);
  const findingsCsv = csvRows((await downloaded(page, only.getByRole('button', { name: 'Findings CSV' }))).text);
  expect(findingsCsv.length - 1).toBe(json.findings.length);
  await noGraveViolation(page);
  await shoot(page, info, 'reports-exports');
});

/* The activity in pages of PAGE, newest first, narrowed as the plane narrows it, with its cursor (microseconds, then the id). */
const PAGE = 14;
function pagedActivity(url) {
  const where = new URL(url);
  const by = ['stage', 'decision', 'assetId', 'scanId'].filter(key => where.searchParams.get(key));
  const all = fixtures.ACTIVITY.events.filter(one => by.every(key => one[key] === where.searchParams.get(key)));
  const before = where.searchParams.get('before');
  const from = before ? all.findIndex(one => before.endsWith(one.eventId)) + 1 : 0;
  const events = all.slice(from, from + PAGE);
  const last = events.at(-1);
  const more = from + PAGE < all.length;
  return { events, truncated: more, nextCursor: more && last ? `${Date.parse(last.at) * 1000}_${last.eventId}` : null };
}

test('activity reads day by day, narrows with figures, reads older records and one scan\'s, and leads to what each is about', async ({ page }, info) => {
  const asked = [];
  await openPopulated(page, '/workspace');
  await page.route(url => url.pathname === '/api/assets/v1/activity', route => {
    asked.push(new URL(route.request().url()).search);
    return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(pagedActivity(route.request().url())) });
  });
  /* What came of things is what the page opens with; each step on the way is one press away, and kept in the address. */
  await page.goto('/workspace/activity');
  const card = page.getByRole('region', { name: 'Recorded activity' });
  await expect(card).toContainText('The newest 14 records read; older ones are kept and can be read below.');
  const outcomes = await card.locator('.ws-activity-item').count();
  expect(outcomes).toBeGreaterThan(0);
  expect(outcomes).toBeLessThan(PAGE);
  await expect(card.getByRole('status')).toContainText(`${outcomes} of 14 shown. ${PAGE - outcomes} steps on the way are not listed: Every record has them.`);
  await expect(card).not.toContainText('an attempt started');
  await card.getByRole('button', { name: 'Every record', exact: true }).click();
  await expect(page).toHaveURL(/\/workspace\/activity\?show=all$/);
  await expect(card).toContainText('an attempt started');
  /* Each day a region named with how many records it holds. */
  await expect(card.getByRole('region', { name: /, 14 records$/ })).toHaveCount(1);
  const items = card.locator('.ws-activity-item');
  await expect(items).toHaveCount(PAGE);
  /* A refusal in words: what was refused, where the scan stood, what followed, who; and a way to the scan. */
  const decisions = card.getByRole('group', { name: 'Decision, of the 14 read' });
  await expect(decisions.getByRole('button', { name: /^Refused 1$/ })).toBeVisible();
  await decisions.getByRole('button', { name: /^Refused/ }).click();
  await expect(decisions.getByRole('button', { name: /^Refused/ })).toHaveAttribute('aria-pressed', 'true');
  await expect(items).toHaveCount(1);
  await expect(items.first()).toContainText('Scan: files unavailable from GitHub, at reading files');
  await expect(items.first()).toContainText('GitHub did not serve the files, so the scan has no result.');
  await expect(items.first()).toContainText('The service · octo-owner/mobile-app');
  const toScan = items.first().getByRole('link', { name: /^Open the scan: Scan, files unavailable from GitHub, octo-owner\/mobile-app$/ });
  await expect(toScan).toHaveAttribute('href', /\/workspace\/security\/code\?asset=5a1b2c3d-0000-4000-8000-000000000003&scan=/);
  await expect(card.getByRole('status')).toContainText('1 of 14 shown.');
  /* Stage and repository narrow together, each choice with how many it would show. */
  await decisions.getByRole('button', { name: /^Everything/ }).click();
  const stage = card.getByRole('combobox', { name: 'Stage' });
  await expect(stage.locator('option', { hasText: 'Scan requested (4)' })).toHaveCount(1);
  await stage.selectOption({ label: 'Scan (9)' });
  const repository = card.getByRole('combobox', { name: 'Repository' });
  await repository.selectOption({ label: 'octo-owner/website (4)' });
  await expect(items).toHaveCount(4);
  /* The view is in the address: a reload, or a link that somebody sends, opens the same. */
  await expect(page).toHaveURL(/\?stage=scan&repo=5a1b2c3d-0000-4000-8000-000000000002&show=all$/);
  await page.reload();
  await expect(items).toHaveCount(4);
  await expect(stage).toHaveValue('scan');
  await card.getByRole('button', { name: 'Clear filters' }).click();
  await expect(items).toHaveCount(PAGE);
  /* The button pressed goes with the filters it cleared: focus goes on to Read again, not to the page's start. */
  await expect(card.getByRole('button', { name: 'Read again' })).toBeFocused();
  await noGraveViolation(page);
  await shoot(page, info, 'activity');
  /* Older records, below what is shown, each once; then the oldest is said. */
  await card.getByRole('button', { name: 'Read older records' }).click();
  await expect(items).toHaveCount(fixtures.ACTIVITY.events.length);
  await expect(card).toContainText(`${fixtures.ACTIVITY.events.length} records, newest first.`);
  await expect(card).toContainText('That is the oldest record kept.');
  /* The last page read takes the button's place, and focus with it. */
  await expect(card.getByText('That is the oldest record kept.')).toBeFocused();
  expect(asked.at(-1)).toMatch(/^\?before=\d+_e0a1b2c3-0000-4000-8000-000000000040$/);
  await expect(card.locator('.ws-activity-item').filter({ hasText: 'GitHub delivery: no connection matched' })).toContainText('matched no connection here, so it changed nothing');
  /* One scan's whole history is the plane's to narrow to. */
  await items.filter({ hasText: 'Scan: no attempts left' }).getByRole('button', { name: 'Only this scan' }).click();
  await expect(card).toContainText('Every record of one scan of octo-owner/website, as the plane keeps them.');
  expect(asked.at(-1)).toBe('?scanId=9c1b2c3d-0000-4000-8000-000000000022');
  await expect(items).toHaveCount(3);
  /* The button pressed is gone with the narrowing: focus goes on to the way back, then to the records' heading. */
  await expect(card.getByRole('button', { name: 'Every scan' })).toBeFocused();
  await card.getByRole('button', { name: 'Every scan' }).click();
  await expect(items).toHaveCount(PAGE);
  await expect(card.getByRole('heading', { name: 'Recorded activity' })).toBeFocused();
  /* A decision that names its finding leads to that finding, opened, whatever its status. */
  const toFinding = card.getByRole('link', { name: /^Open the finding: Finding decision, marked a false positive, octo-owner\/payments-api$/ });
  await expect(toFinding).toHaveAttribute('href', /\/workspace\/findings\?status=all&repo=5a1b2c3d-0000-4000-8000-000000000001&finding=5a1b2c3d-0000-4000-8000-000000000001%2Ff-md5-token$/);
  await toFinding.click();
  await expect(page.getByRole('heading', { name: 'Weak hash used for a token' })).toBeVisible();
});

/* From here on a wait of three quarters of a minute or more is over when the test says so, and not before: for what comes of waiting. */
const holdWaits = page => page.evaluate(() => {
  const [wait, stop] = [window.setTimeout.bind(window), window.clearTimeout.bind(window)];
  const held = new Map();
  window.setTimeout = (run, ms, ...rest) => {
    if (!(ms >= 45_000)) return wait(run, ms, ...rest);
    const id = -1 - held.size - Math.floor(performance.now() * 1000);
    held.set(id, run);
    return id;
  };
  window.clearTimeout = id => (held.delete(id) ? undefined : stop(id));
  window.__outwait = () => { const runs = [...held.values()]; held.clear(); runs.forEach(run => run()); return runs.length; };
});
const outwait = page => page.evaluate(() => window.__outwait());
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
const inView = (page, visible) => page.evaluate(state => {
  Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => state });
  document.dispatchEvent(new Event('visibilitychange'));
}, visible ? 'visible' : 'hidden');

/* Leaves the page that is open with whatever it still asks for, so that what a test counts from here is asked by the next one. */
const leave = page => page.goto('about:blank');

test('activity is told as it is recorded, each record once, and the page says whether it is being told', async ({ page }, info) => {
  let reads = 0;
  const cursor = nth => `176622600012345${nth}_00000000-0000-0000-0000-000000000000`;
  await followable(page);
  await openPopulated(page, '/workspace');
  await leave(page);
  await page.route(url => url.pathname === '/api/assets/v1/activity', route => {
    reads += 1;
    return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ...pagedActivity(route.request().url()), liveCursor: cursor(reads) }) });
  });
  await page.goto('/workspace/activity?show=all');
  const card = page.getByRole('region', { name: 'Recorded activity' });
  const items = card.locator('.ws-activity-item');
  await expect(items).toHaveCount(PAGE);
  await expect(card).toContainText('New records do not appear just now. None is lost');
  expect((await streams(page)).at(-1).url, 'followed from where the read left off').toBe(`${FOLLOWING}&after=${cursor(reads)}`);
  await tell(page, 'open');
  await expect(card).toContainText('New records appear here as they are written, within seconds.');

  /* A result that is published comes with what it changed, its commit, and where it leads. */
  const [payments] = fixtures.REPOSITORIES;
  const published = {
    at: '2026-12-20T10:19:58Z', stage: 'scan', decision: 'allow', reason: 'published', actor: 'service', assetId: payments.assetId, fullName: payments.fullName,
    scanId: '9c1b2c3d-0000-4000-8000-000000000012', eventId: 'e0a1b2c3-0000-4000-8000-0000000000a1', scanStage: 'publishing', findingId: null, commit: 'e5a7c9b1'.repeat(5),
    change: { findings: 7, complete: true, since: '3f9a1c2d'.repeat(5), added: 2, gone: 1, alike: true }
  };
  await tell(page, 'activity', { data: { events: [published] } });
  await expect(items).toHaveCount(PAGE + 1);
  await expect(items.first()).toContainText('Scan: result published');
  await expect(items.first()).toContainText('New since the last read');
  await expect(items.first()).toContainText('7 findings. New since 3f9a1c2: 2. No longer found since 3f9a1c2: 1.');
  await expect(items.first()).toContainText(`${payments.fullName} at e5a7c9b`);
  await expect(items.first().getByRole('link', { name: /^Open the scan/ })).toHaveAttribute('href', /scan=9c1b2c3d-0000-4000-8000-000000000012$/);
  await expect(card.getByRole('status')).toContainText('1 new since the last read.');
  /* The stream may bring it again, and what the page had read: each stays once. */
  await tell(page, 'activity', { data: { events: [published, fixtures.ACTIVITY.events[0]] } });
  await tell(page, 'activity', { data: { events: [{ ...published, reason: 'attempt_started', change: null, at: '2026-12-20T10:19:40Z', eventId: 'e0a1b2c3-0000-4000-8000-0000000000a0' }] } });
  await expect(items).toHaveCount(PAGE + 2);
  await expect(items.first()).toContainText('Scan: result published');
  await expect(items.nth(1)).toContainText('Scan: an attempt started');
  await noGraveViolation(page);
  await shoot(page, info, 'activity-live');
  /* Narrowing is no read: what has come since the read is still new since it, and still counted. */
  await card.getByRole('button', { name: /^Refused/ }).click();
  await expect(card.getByRole('status')).toContainText('2 new since the last read.');
  await card.getByRole('button', { name: /^Everything/ }).click();
  await expect(items.first()).toContainText('New since the last read');

  /* Cut off, the browser connects again on its own, and it is said; told that too much was missed, the page reads afresh and follows from there. */
  await tell(page, 'error', { state: CONNECTING });
  await expect(card).toContainText('None is lost: they come once this page is connected again.');
  await tell(page, 'open');
  const before = reads;
  await tell(page, 'reset');
  await expect.poll(() => reads).toBe(before + 1);
  await expect(items).toHaveCount(PAGE);
  await expect.poll(async () => (await streams(page)).at(-1).url).toContain(cursor(reads));
  await tell(page, 'open');
  await expect(card).toContainText('within seconds.');

  /* One page in view, one stream; none for a page that is not. */
  const open = async () => (await streams(page)).filter(one => one.readyState !== CLOSED).length;
  expect(await open()).toBe(1);
  await inView(page, false);
  await expect.poll(open).toBe(0);
  await inView(page, true);
  await expect.poll(open).toBe(1);

  /* Refused, the page is not told, says so, and works by reading again. */
  await tell(page, 'error', { state: CLOSED });
  await expect(card).toContainText('New records do not appear on their own. Read again to see them.');
  await card.getByRole('button', { name: 'Read again' }).click();
  await expect.poll(() => reads).toBeGreaterThan(before + 1);
});

test('what interrupts a page that follows takes nothing from it, and what it cannot follow it says', async ({ page }) => {
  /* It draws a thousand records at its end, which a busy machine takes long over. */
  test.slow();
  let reads = 0;
  let down = false;
  /* What a read waits for before it is answered: a state that lasts only until the answer can then be looked at. */
  let held = Promise.resolve();
  const cursor = nth => `17662260001234${String(nth).padStart(2, '0')}_00000000-0000-0000-0000-000000000000`;
  const [payments] = fixtures.REPOSITORIES;
  const nth = n => ({
    at: '2026-12-20T10:19:58Z', stage: 'scan', decision: 'record', reason: 'attempt_started', actor: 'service', assetId: payments.assetId, fullName: payments.fullName,
    scanId: null, eventId: `f1a1b2c3-0000-4000-8000-${String(n).padStart(12, '0')}`, scanStage: null, findingId: null
  });
  await followable(page);
  await openPopulated(page, '/workspace');
  await leave(page);
  await page.route(url => url.pathname === '/api/assets/v1/activity', async route => {
    const older = route.request().url().includes('before=');
    reads += older ? 0 : 1;
    await held;
    if (down) return route.fulfill({ status: 503, contentType: 'application/json', body: JSON.stringify({ code: 'ASSETS_UNAVAILABLE', error: 'The service did not answer.' }) });
    return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ...pagedActivity(route.request().url()), ...(!older && { liveCursor: cursor(reads) }) }) });
  });
  await page.goto('/workspace/activity?show=all');
  const card = page.getByRole('region', { name: 'Recorded activity' });
  const items = card.locator('.ws-activity-item');
  const last = async () => (await streams(page)).at(-1).url;
  await expect(items).toHaveCount(PAGE);
  await tell(page, 'open');
  await card.getByRole('button', { name: 'Read older records' }).click();
  await expect.poll(() => items.count()).toBeGreaterThan(PAGE);
  const all = await items.count();
  await holdWaits(page);
  await tell(page, 'activity', { data: { events: [nth(1)] }, id: 'where-1' });
  await expect(items).toHaveCount(all + 1);

  /* Not heard from for longer than the service is ever silent: the connection may be dead with nobody told, so another is opened, from the last message. */
  expect(await outwait(page)).toBe(1);
  await expect.poll(last).toBe(`${FOLLOWING}&after=where-1`);
  /* One that never opens is given up the same. */
  const unopened = (await streams(page)).length;
  expect(await outwait(page)).toBe(1);
  await expect.poll(async () => (await streams(page)).length).toBe(unopened + 1);
  await expect(card).toContainText('New records do not appear just now.');
  await tell(page, 'open');
  await expect(card).toContainText('within seconds.');
  await tell(page, 'quiet', { id: 'where-2' });
  expect(await outwait(page)).toBe(1);
  await expect.poll(last).toBe(`${FOLLOWING}&after=where-2`);
  await tell(page, 'open');
  await expect(items, 'the older records opened, and what came, stay').toHaveCount(all + 1);
  expect(reads, 'and nothing was read again').toBe(1);

  /* What it cannot read is not passed over: the page reads again, says that it could not, and does so once more when the service is heard. */
  down = true;
  await tell(page, 'activity', { data: { events: [{ ...nth(2), actor: 'someone-new' }] } });
  await expect(card.getByRole('alert')).toContainText('The records below are from the earlier read.');
  await expect(items).toHaveCount(all + 1);
  down = false;
  /* Where it goes on from is looked at before it is heard: heard, it reads again, and goes on from there at once. */
  const reopened = async from => {
    const opened = (await streams(page)).length;
    expect(await outwait(page)).toBe(1);
    await expect.poll(async () => (await streams(page)).length).toBe(opened + 1);
    expect(await last()).toBe(`${FOLLOWING}&after=${from}`);
    await tell(page, 'open');
  };
  await reopened('where-2');
  await expect(card.getByRole('alert')).toHaveCount(0);
  await expect.poll(last).toBe(`${FOLLOWING}&after=${cursor(reads)}`);

  /* Its session over, it says so, aloud as well, until it has read again and follows from there. */
  await tell(page, 'open');
  let answer;
  held = new Promise(resolve => { answer = resolve; });
  await tell(page, 'ended');
  await expect(card.locator('[aria-live="polite"]')).toHaveText('New records do not appear on their own. Read again to see them.');
  answer();
  await expect.poll(last, 'it has read again, and has another place to go on from').toBe(`${FOLLOWING}&after=${cursor(reads)}`);
  await tell(page, 'open');
  await expect(card.locator('[aria-live="polite"]')).toHaveText('New records appear here as they are written, within seconds.');
  await tell(page, 'error', { state: CONNECTING });
  await expect(card.locator('[aria-live="polite"]'), 'and is not left standing once it is no longer so').toHaveText('');
  await tell(page, 'open');

  /* A message it cannot read may be ahead of wherever it reads again from: it waits before it follows, and does not go round. */
  const before = { reads, opened: (await streams(page)).length };
  await tell(page, 'activity', { data: { events: [{ ...nth(3), actor: 'someone-new' }] } });
  await expect.poll(() => reads).toBe(before.reads + 1);
  await expect(card).toContainText('New records do not appear just now.');
  expect((await streams(page)).length, 'though it has another place to go on from').toBe(before.opened);
  await reopened(cursor(reads));

  /* More than a page is told of is not told: it stops, says so, and keeps what it shows. */
  await expect(items).toHaveCount(PAGE);
  for (let batch = 0; batch < 5; batch += 1) await tell(page, 'activity', { data: { events: Array.from({ length: 200 }, (_, i) => nth(1000 + batch * 200 + i)) } });
  await expect(items).toHaveCount(PAGE + 1000);
  await tell(page, 'activity', { data: { events: [nth(9000)] } });
  await expect(card).toContainText('New records do not appear on their own. Read again to see them.');
  await expect(items).toHaveCount(PAGE + 1000);
  await card.getByRole('button', { name: 'Read again' }).click();
  await expect(items).toHaveCount(PAGE);
});

test('a workspace with nothing recorded says whether it is being told, and can be read again', async ({ page }) => {
  let events = [];
  await followable(page);
  await openPopulated(page, '/workspace');
  await page.route(url => url.pathname === '/api/assets/v1/activity', route => route.fulfill({
    status: 200, contentType: 'application/json', body: JSON.stringify({ events, truncated: false, nextCursor: null, liveCursor: '1766226000123456_00000000-0000-0000-0000-000000000000' })
  }));
  await page.goto('/workspace/activity?show=all');
  const empty = page.getByRole('region', { name: 'Nothing recorded yet' });
  await expect(empty).toContainText('New records do not appear just now.');
  await tell(page, 'error', { state: CLOSED });
  await expect(empty).toContainText('New records do not appear on their own. Read again to see them.');
  await noGraveViolation(page);
  ({ events } = fixtures.ACTIVITY);
  await empty.getByRole('button', { name: 'Read again' }).click();
  const card = page.getByRole('region', { name: 'Recorded activity' });
  await expect(card.locator('.ws-activity-item')).toHaveCount(events.length);
  await expect(card.getByRole('button', { name: 'Read again' }), 'focus goes on with the page').toBeFocused();
});

/* The code is read once: what is known of its packages changes on its own, and the page says so within the message that tells it (ADR-125). */
test('an advisory that changes is seen in the dependencies without a scan, and what it changed is said', async ({ page }, info) => {
  const [payments, website] = fixtures.REPOSITORIES;
  const pathOf = one => `/api/code-security/v1/assets/${one.assetId}/dependencies`;
  let answer = fixtures.answer(`http://fixture.test${pathOf(payments)}`).body;
  const reads = { [pathOf(payments)]: 0, [pathOf(website)]: 0 };
  await followable(page);
  await openPopulated(page, '/workspace');
  await page.route(url => url.pathname in reads, async route => {
    const { pathname } = new URL(route.request().url());
    reads[pathname] += 1;
    if (pathname !== pathOf(payments)) { await route.fallback(); return; }
    await route.fulfill({ contentType: 'application/json', body: JSON.stringify(answer) });
  });
  await page.goto('/workspace/security/code/dependencies');
  const section = page.getByRole('region', { name: 'Packages and advisories' }).getByRole('region', { name: payments.fullName });
  const list = section.getByRole('list', { name: `Known advisories in ${payments.fullName}` });
  await expect(section).toContainText('1 advisory names a version this repository uses, and 1 more may.');
  await expect(section).toContainText('By OSV.dev, as of');
  /* Each advisory once, with every version that it names. */
  const advisories = list.locator(':scope > li');
  await expect(advisories).toHaveCount(2);
  await expect(advisories.first()).toContainText('lodash 4.17.20, resolved by a lockfile');
  await expect(advisories.first(), 'a lockfile declares nothing').toContainText('found in package-lock.json');
  await expect(advisories.first()).toContainText('Affected. Fixed in 4.17.21.');
  await expect(advisories.last()).toContainText('May be affected: only a range is declared');
  /* Narrowed to those of one severity; one that was given none is not among the low. */
  const severities = section.getByRole('group', { name: 'Advisories by the severity they were given' });
  await severities.getByRole('button', { name: 'High 1' }).click();
  await expect(advisories).toHaveCount(1);
  await severities.getByRole('button', { name: 'Low 0' }).click();
  await expect(section).toContainText('None of those listed was given that severity.');
  await severities.getByRole('button', { name: 'All 2' }).click();
  await section.getByText('No longer said of this repository: 1').click();
  await expect(section).toContainText('GHSA-synt-hetc-0003, express 4.21.2: the advisory was withdrawn');
  /* Where nobody gave the deployment a feed, or no scan succeeded, nothing is said of one. */
  await expect(page.getByRole('region', { name: website.fullName })).not.toContainText('Known advisories');
  await expect.poll(async () => (await streams(page)).at(-1)?.url, 'from now on').toBe(FOLLOWING);
  await tell(page, 'open');
  await expect.poll(() => Object.values(reads)).toEqual([2, 2]);

  const { known } = answer;
  const [lodash, padding] = known.found;
  const added = { ...lodash, judgementId: 'judged-new', advisoryId: 'GHSA-synt-hetc-0004', aliases: [], summary: 'Published since the scan', name: 'express', version: '4.21.2', fixed: '4.21.3', brought: 'advisory', inFindings: false };
  answer = { ...answer, known: { ...known, judged: { ...known.judged, found: 3, kept: 3 }, found: [lodash, added, padding] } };
  const recorded = {
    at: '2026-12-20T10:19:58Z', stage: 'advisory', decision: 'record', reason: 'advisory_changed', actor: 'service', assetId: payments.assetId, fullName: payments.fullName,
    scanId: fixtures.SCANS[payments.assetId][0].scanId, eventId: 'e0a1b2c3-0000-4000-8000-0000000000c1', scanStage: null, findingId: null, advisories: { begun: 1, ended: 0 }
  };
  await tell(page, 'activity', { data: { events: [recorded] } });
  await expect(section).toContainText('2 advisories name a version this repository uses, and 1 more may.');
  const come = advisories.filter({ hasText: 'GHSA-synt-hetc-0004' });
  await expect(come).toContainText('when the advisories changed, and the code did not.');
  expect(Object.values(reads), 'only what it is about is read again').toEqual([3, 2]);
  /* What is none of its packages' concern has nothing read. */
  await tell(page, 'activity', { data: { events: [{ ...recorded, stage: 'triage', reason: 'accepted_risk', advisories: null, eventId: 'e0a1b2c3-0000-4000-8000-0000000000c2' }] } });
  await tell(page, 'activity', { data: { events: [{ ...recorded, stage: 'scan', reason: 'published', advisories: null, eventId: 'e0a1b2c3-0000-4000-8000-0000000000c3' }] } });
  await expect.poll(() => reads[pathOf(payments)]).toBe(4);

  /* A feed that could not be taken is said, and takes nothing away. */
  answer = { ...answer, known: { ...answer.known, feed: { ...known.feed, problem: 'feed_unreadable', old: true }, judged: { ...known.judged, whole: false } } };
  await tell(page, 'activity', { data: { events: [{ ...recorded, eventId: 'e0a1b2c3-0000-4000-8000-0000000000c4' }] } });
  await expect(section).toContainText('What is said here is by the one taken last.');
  await expect(section).toContainText('What the feed has of these packages is more than a week old');
  await expect(section).toContainText('none is said to be over because it was not read');
  await expect(advisories).toHaveCount(3);
  await noGraveViolation(page);
  await shoot(page, info, 'known-advisories');
  /* One that names nothing here any more goes while its link has the focus: that goes on at the heading. */
  await come.getByRole('link', { name: /^Investigate GHSA-synt-hetc-0004 / }).focus();
  answer = { ...answer, known: { ...answer.known, found: [lodash, padding] } };
  await tell(page, 'activity', { data: { events: [{ ...recorded, eventId: 'e0a1b2c3-0000-4000-8000-0000000000c5' }] } });
  await expect(come).toHaveCount(0);
  await expect(section.getByRole('heading', { name: 'Known advisories' })).toBeFocused();
});

const answered = path => fixtures.answer(`http://fixture.test${path}`).body;
/* A feed is silent of a package that it does not cover, and that is no good news: not of the package, nor of its repository, nor in a figure (ADR-125). */
test('what the feed does not cover is said wherever it is told of, and each advisory is the word of whoever stated it', async ({ page }, info) => {
  const [payments] = fixtures.REPOSITORIES;
  const packagesPath = `/api/code-security/v1/assets/${payments.assetId}/dependencies`;
  const { known, ...rest } = answered(packagesPath);
  const [lodash, padding] = known.found;
  /* Beside the export, the list of its releases that a project publishes, which is never all of what is known of it. */
  const runtime = { source: 'nodejs', ecosystem: 'npm', sha256: 'b'.repeat(64), asOf: '2026-12-19T00:00:00Z', complete: false, absent: 0 };
  await openPopulated(page, '/workspace');
  await page.route(url => url.pathname === packagesPath, route => route.fulfill({
    contentType: 'application/json', body: JSON.stringify({ ...rest, known: { ...known, judged: { ...known.judged, uncovered: [2], sources: [...known.judged.sources, runtime] }, found: [lodash, { ...padding, statedBy: null }] } })
  }));
  await page.goto('/workspace/security/code/dependencies');
  const section = page.getByRole('region', { name: 'Packages and advisories' }).getByRole('region', { name: payments.fullName });
  await expect(section).toContainText('The feed does not cover 1 of its 3 packages: that one was not compared.');
  await section.getByText('Each package: 3').click();
  const left = section.locator('tr, .ws-mini').filter({ hasText: 'left-pad 1.3.0' }).filter({ hasText: 'Not covered by the feed' }).filter({ visible: true });
  await expect(left).toHaveCount(1);
  await expect(section.getByText('Not covered by the feed', { exact: true }).filter({ visible: true })).toHaveCount(1);
  await section.getByText('Where these advisories are from').click();
  await expect(section).toContainText('The feed was made from the export of OSV.dev, which gathers the GitHub Advisory Database');
  /* Each source with its own date, and with whether it was read whole. */
  await expect(section).toContainText('The feed was made from the list of its releases that the Node.js project publishes.');
  const made = section.getByRole('listitem').filter({ hasText: 'SHA-256' });
  await expect(made).toHaveCount(2);
  await expect(made.first()).toContainText(/^npm, from osv: as of .*, all that its source had by then, as that source's own list of its records says\. SHA-256 a{64}$/);
  await expect(made.last()).toContainText(/^npm, from nodejs: as of .*, not known to be all that its source had, so where it says nothing nothing is known\. SHA-256 b{64}$/);
  await expect(section).toContainText('1 advisory listed here was stated by a feed that did not say where it is from.');
  await noGraveViolation(page);
  await shoot(page, info, 'advisory-sources');

  /* Some of its packages were compared: a nought is a reading, and what was left out is said. None was: there is no figure. */
  let compared = 'some';
  await page.route(url => url.pathname === '/api/code-security/v1/posture', route => {
    const posture = answered('/api/code-security/v1/posture');
    const assets = posture.assets.map(one => (one.known ? { ...one, known: { ...one.known, affected: 0, possible: 0, compared } } : one));
    return route.fulfill({ contentType: 'application/json', body: JSON.stringify({ ...posture, assets, advisories: { ...posture.advisories, open: [] } }) });
  });
  const figures = page.getByRole('region', { name: 'Known advisories' });
  const row = page.getByRole('region', { name: 'Open findings by repository' }).locator('tr, .ws-mini').filter({ hasText: payments.fullName }).filter({ visible: true });
  await page.goto('/workspace');
  await expect(figures).toContainText(/Not every package of 1 of \d repositories was compared with it: of those nothing is said but what an earlier feed stated\./);
  await expect(figures.getByText('Affected', { exact: true })).toHaveCount(1);
  await expect(row).toContainText(/none named, not all compared/i);
  compared = 'none';
  await page.goto('/workspace');
  await expect(row).toContainText(/not compared/i);
  await expect(row).not.toContainText(/none named/i);
  await expect(figures).toContainText('of those nothing is said but what an earlier feed stated.');
  await expect(figures.getByText('Affected', { exact: true })).toHaveCount(0);
});

/* A judgement that changes nothing is recorded nowhere, so nobody tells of it: the page asks for one that is due, and does not ask for ever. */
const FINDINGS_PATH = '/api/code-security/v1/findings';
/* A timer that has run may have a request on its way still: two that the test makes after it are answered after it. */
const settled = page => page.evaluate(async () => { for (let nth = 0; nth < 2; nth += 1) await fetch(window.location.href); });
test('Code Security asks again for a count that is not by the latest scan yet', async ({ page }) => {
  const [payments] = fixtures.REPOSITORIES;
  const standing = answered(FINDINGS_PATH);
  let current = false;
  let reads = 0;
  await followable(page);
  await openPopulated(page, '/workspace');
  await page.route(url => url.pathname === FINDINGS_PATH, async route => {
    const assets = standing.assets.map(one => (one.known ? { ...one, known: { ...one.known, current } } : one));
    await route.fulfill({ contentType: 'application/json', body: JSON.stringify({ ...standing, assets }) });
    reads += 1;
  });
  await page.clock.install();
  await page.goto('/workspace/security/code');
  const count = page.getByText('1 advisory names a version this repository uses, and 1 more may.', { exact: false }).filter({ visible: true });
  await expect(count, payments.fullName).toContainText('That is as it was last judged, and not by its latest scan');
  const before = reads;
  current = true;
  await page.clock.runFor(6000);
  await expect.poll(() => reads).toBe(before + 1);
  await expect(count).not.toContainText('That is as it was last judged');
  await page.clock.runFor(60_000);
  await settled(page);
  expect(reads, 'and no more').toBe(before + 1);
});
test('a judgement that is due is asked for a few times, and what goes from the page gives its focus on', async ({ page }) => {
  const [payments] = fixtures.REPOSITORIES;
  const path = `/api/code-security/v1/assets/${payments.assetId}/dependencies`;
  /* More repositories than the page shows, none with an open finding, and the address names the last of them. */
  const standing = answered(FINDINGS_PATH);
  const [asset] = standing.assets;
  const others = Array.from({ length: 13 }, (_, n) => ({ ...asset, assetId: `5a1b2c3d-0000-4000-8000-0000000009${10 + n}`, fullName: `octo-owner/zz-${10 + n}`, known: null }));
  const last = others.at(-1);
  const body = fixtures.answer(`http://fixture.test${path}`).body;
  const [lodash] = body.known.found;
  const saying = (current, count) => ({
    ...body, known: { ...body.known, judged: { ...body.known.judged, current }, found: Array.from({ length: count }, (_, i) => ({ ...lodash, judgementId: `judged-${i}`, advisoryId: `GHSA-made-${i}` })) }
  });
  let answer = saying(false, 21);
  let reads = 0;
  let down = false;
  await followable(page);
  await openPopulated(page, '/workspace');
  await page.route(url => url.pathname === FINDINGS_PATH, route => route.fulfill({ contentType: 'application/json', body: JSON.stringify({ ...standing, assets: [...standing.assets, ...others] }) }));
  await page.route(url => url.pathname === path, async route => {
    const failed = { status: 503, body: JSON.stringify({ code: 'ASSETS_UNAVAILABLE', error: 'The service did not answer.' }) };
    await route.fulfill({ contentType: 'application/json', ...(down ? failed : { body: JSON.stringify(answer) }) });
    reads += 1;
  });
  await page.clock.install();
  await page.goto(`/workspace/security/code/dependencies?repo=${last.assetId}`);
  const packages = page.getByRole('region', { name: 'Packages and advisories' });
  await expect(packages.getByRole('region').first(), 'the one the address names comes first').toHaveAccessibleName(last.fullName);
  const section = packages.getByRole('region', { name: payments.fullName });
  const due = 'A newer scan or feed has not been judged yet';
  await expect(section).toContainText(due);
  expect(reads).toBe(1);
  /* Each wait is twice the last, past the minute after which the service tries again itself; a read that fails ends none of it. */
  for (const [nth, wait] of [6000, 12_000, 24_000, 48_000].entries()) {
    down = nth === 1;
    await page.clock.runFor(wait - 1000);
    await settled(page);
    expect(reads, `not before ${wait}`).toBe(nth + 1);
    await page.clock.runFor(1000);
    await expect.poll(() => reads).toBe(nth + 2);
    await expect(section).toContainText(due);
    await expect(section.getByText('What is shown below is from the earlier read.')).toHaveCount(down ? 1 : 0);
  }
  await page.clock.runFor(200_000);
  await settled(page);
  expect(reads, 'and no more').toBe(5);
  const recorded = {
    at: '2026-12-20T10:19:58Z', stage: 'scan', decision: 'allow', reason: 'published', actor: 'service', assetId: payments.assetId, fullName: payments.fullName,
    scanId: fixtures.SCANS[payments.assetId][0].scanId, eventId: 'e0a1b2c3-0000-4000-8000-0000000000d1', scanStage: null, findingId: null
  };
  /* As the filters of the findings below change the address. */
  await page.evaluate(() => window.history.replaceState(window.history.state, '', window.location.pathname));
  await tell(page, 'activity', { data: { events: [recorded] } });
  await expect.poll(() => reads, 'told of a result, it begins again').toBe(6);
  await expect(packages.getByRole('region').first(), 'and stays there').toHaveAccessibleName(last.fullName);
  await section.getByRole('button', { name: 'Show all 21' }).click();
  await expect(section.getByRole('button', { name: 'Show the first 20 only' })).toBeFocused();
  answer = saying(true, 20);
  await page.clock.runFor(6000);
  await expect.poll(() => reads).toBe(7);
  await expect(section).not.toContainText(due);
  await expect(section.getByRole('heading', { name: 'Known advisories' })).toBeFocused();
  await page.clock.runFor(60_000);
  await settled(page);
  expect(reads, 'nothing is due any more').toBe(7);
});

test('a scan that begins elsewhere is shown at once, without asking', async ({ page }) => {
  const [payments] = fixtures.REPOSITORIES;
  const begun = { ...fixtures.SCANS[payments.assetId][0], scanId: '9c1b2c3d-0000-4000-8000-0000000000b1', state: 'queued', stage: 'queued', reason: 'admitted', findingCount: null, finishedAt: null };
  let scans = fixtures.SCANS[payments.assetId];
  let reads = 0;
  let down = false;
  await followable(page);
  await openPopulated(page, '/workspace');
  await leave(page);
  await page.route(url => url.pathname === '/api/code-security/v1/scans', async route => {
    const answer = down ? { status: 503, body: JSON.stringify({ code: 'ASSETS_UNAVAILABLE', error: 'The service did not answer.' }) } : { status: 200, body: JSON.stringify({ scans }) };
    await route.fulfill({ contentType: 'application/json', ...answer });
    reads += 1;
  });
  await page.goto('/workspace/security/code');
  const list = page.getByRole('region', { name: `Scans of ${payments.fullName}` });
  await expect(list.locator('.ws-scan-row, li').first()).toBeVisible();
  expect((await streams(page)).at(-1).url, 'from now on').toBe(FOLLOWING);
  /* What an open stream reads once more is read before anything changes, so that only the record can bring the change. */
  await expect.poll(() => reads).toBe(1);
  await tell(page, 'open');
  await expect.poll(() => reads).toBe(2);
  await expect(list).not.toContainText('Queued');
  const recorded = {
    at: '2026-12-20T10:19:58Z', stage: 'admission', decision: 'allow', reason: 'admitted', actor: 'member', assetId: payments.assetId, fullName: payments.fullName, scanId: begun.scanId,
    eventId: 'e0a1b2c3-0000-4000-8000-0000000000b2', scanStage: null, findingId: null
  };
  scans = [begun, ...scans];
  await tell(page, 'activity', { data: { events: [recorded] } });
  await expect(list).toContainText('Queued');
  expect(reads).toBe(3);

  /* A read nobody asked for that fails takes nothing away, and can be asked for. */
  down = true;
  await tell(page, 'activity', { data: { events: [{ ...recorded, eventId: 'e0a1b2c3-0000-4000-8000-0000000000b3' }] } });
  await expect(list.getByRole('alert')).toContainText('What is shown is from the earlier read.');
  await expect(list).toContainText('Queued');
  down = false;
  await list.getByRole('button', { name: 'Read it again' }).click();
  await expect(list.getByRole('alert')).toHaveCount(0);
  await expect(list.getByRole('heading', { name: `Scans of ${payments.fullName}` })).toBeFocused();
  /* The service was away and is heard again on the same stream: what failed meanwhile is read once more. */
  down = true;
  await tell(page, 'waiting');
  await tell(page, 'activity', { data: { events: [{ ...recorded, eventId: 'e0a1b2c3-0000-4000-8000-0000000000b4' }] } });
  await expect(list.getByRole('alert')).toBeVisible();
  down = false;
  await tell(page, 'resumed');
  await expect(list.getByRole('alert')).toHaveCount(0);

  /* A repository selected elsewhere can be chosen here at once, in the summary as in the list. */
  const added = { ...fixtures.REPOSITORIES[1], assetId: '5a1b2c3d-0000-4000-8000-0000000000c9', fullName: 'octo-owner/added' };
  await page.route(url => url.pathname === '/api/assets/v1/overview', async route => {
    const { body } = fixtures.answer(route.request().url());
    const like = body.repositories.find(one => one.assetId === fixtures.REPOSITORIES[1].assetId);
    await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ...body, repositories: [...body.repositories, { ...like, assetId: added.assetId, fullName: added.fullName }] }) });
  });
  await tell(page, 'activity', { data: { events: [{ ...recorded, stage: 'select', reason: 'granted', scanId: null, assetId: added.assetId, fullName: added.fullName, eventId: 'e0a1b2c3-0000-4000-8000-0000000000b5' }] } });
  await expect(page.getByLabel('Selected repository').locator('option', { hasText: added.fullName })).toHaveCount(1);

  /* Too much missed to be told of: it reads once more and follows from now on, at once. */
  const opened = (await streams(page)).length;
  await tell(page, 'reset');
  await expect.poll(async () => (await streams(page)).length).toBe(opened + 1);
  expect((await streams(page)).at(-1)).toEqual({ url: FOLLOWING, readyState: CONNECTING });
});

test('the branch is checked when asked, and what it says is of that moment', async ({ page }, info) => {
  const sent = [];
  const assetId = fixtures.REPOSITORIES[0].assetId;
  const moved = { branch: 'main', sha: 'e'.repeat(40), checkedAt: '2026-12-20T11:30:00Z' };
  await openPopulated(page, '/workspace/security/code');
  let answer = { status: 503, body: { code: 'ASSETS_UNAVAILABLE', error: 'GitHub did not answer in time.' } };
  await page.route(url => url.pathname === `/api/code-security/v1/assets/${assetId}/head`, route => {
    sent.push(route.request().method());
    return route.fulfill({ status: answer.status, contentType: 'application/json', body: JSON.stringify(answer.body) });
  });
  await page.route(url => url.pathname === '/api/code-security/v1/findings', route => {
    const body = structuredClone(fixtures.STANDING);
    if (answer.status === 200) body.assets.find(one => one.assetId === assetId).head = moved;
    return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
  });
  const start = page.getByRole('region', { name: 'Start a scan' });
  await expect(start).toContainText(/main was at 3f9a1c2\w* when checked .+: the commit of the result shown\./);
  expect(sent, 'nothing is asked of GitHub until the button is pressed').toEqual([]);
  const check = start.getByRole('button', { name: 'Check for newer commits' });
  await check.click();
  await expect(start.getByRole('alert')).toContainText('GitHub did not answer in time.');
  await expect(start).toContainText('the commit of the result shown');
  answer = { status: 200, body: { assetId, head: moved } };
  await check.click();
  await expect(start.getByRole('alert')).toHaveCount(0);
  await expect(start).toContainText(/main was at eeeeeee\w* when checked .+start a scan to read it\./);
  await expect(page.getByRole('region', { name: 'Repositories' })).toContainText('newer commit when last checked');
  expect(sent).toEqual(['POST', 'POST']);
  /* One never checked is not known, and says so. */
  await page.getByLabel('Selected repository').selectOption({ label: `${fixtures.OWNER}/website` });
  await expect(start).toContainText('Whether main has newer commits than the result shown is not known: it has not been checked.');
  await noGraveViolation(page);
  await shoot(page, info, 'code-branch');
});

test('a repository is scanned on its own only once its owner asks, and what a push brought is shown and said without a reload', async ({ page }, info) => {
  const store = fixtures.watchStore();
  const sent = [];
  let refusal = null;
  /* How often the page has asked how automatic scans stand, and whether the service answers that. */
  let asked = 0;
  let silent = false;
  const assetId = fixtures.REPOSITORIES[0].assetId;
  await openPopulated(page, '/workspace');
  await page.route(url => url.pathname.startsWith('/api/code-security/v1/'), (route, request) => {
    const body = request.postDataJSON();
    const { pathname } = new URL(request.url());
    if (request.method() !== 'GET') sent.push([request.method(), pathname, body]);
    if (pathname.endsWith('/watches')) {
      asked += 1;
      if (silent) return route.fulfill({ status: 503, contentType: 'application/json', body: JSON.stringify({ code: 'ASSETS_UNAVAILABLE', error: 'Connected assets are unavailable right now.' }) });
    }
    const fixed = refusal && request.method() !== 'GET' ? refusal : store(request.url(), request.method(), body);
    return fixed ? route.fulfill({ status: fixed.status, contentType: 'application/json', body: JSON.stringify(fixed.body) }) : route.fallback();
  });
  /* The clock goes on, a look of the page at a time, until what is meant to be there is: while a read is on its way no timer stands for a jump to reach. */
  const looks = check => expect(async () => {
    await page.clock.fastForward(15_000);
    await check({ timeout: 1000 });
  }).toPass();
  const says = text => looks(quick => expect(page.locator('.ws-notice')).toHaveText(text, quick));
  await page.goto(`/workspace/security/code?asset=${assetId}`);
  const own = page.getByRole('region', { name: 'Automatic scans' });
  await expect(own).toContainText('Off. This repository is scanned only when you ask.');
  await expect(own.getByRole('button')).toHaveText(['Turn on for 90 days']);
  expect(sent, 'nothing is turned on by looking').toEqual([]);
  /* Neither a push nor a schedule is nothing to turn on. */
  await own.getByLabel('When its default branch moves').uncheck();
  await expect(own.getByRole('button', { name: 'Turn on for 90 days' })).toBeDisabled();
  await own.getByLabel('When its default branch moves').check();
  await own.getByLabel('And on a schedule').selectOption({ label: 'Yes, every day' });
  /* Refused, it says why in the service's words and stays off. */
  refusal = { status: 409, body: { code: 'WATCH_LIMIT', error: 'This workspace has automatic scans on for as many repositories as it may. Turn them off for one first.' } };
  await own.getByRole('button', { name: 'Turn on for 90 days' }).click();
  await expect(own.getByRole('alert')).toContainText('automatic scans on for as many repositories as it may');
  await expect(own).toContainText('Off. This repository');
  refusal = null;
  await own.getByRole('button', { name: 'Turn on for 90 days' }).click();
  await expect(own).toContainText(/Scanned when main moves, and every day, until .+\./);
  await expect(own, 'a schedule scans a commit again').not.toContainText('scanned once');
  await expect(own).toContainText('GitHub has told of no push yet. Until it does, main is looked at about once an hour.');
  await expect(own.getByRole('alert')).toHaveCount(0);
  await expect(page.locator('.ws-notice')).toContainText('octo-owner/payments-api: Scanned when main moves, and every day');
  await expect(own.getByRole('button')).toHaveText(['Renew for 90 days', 'Pause', 'Turn off']);
  expect(sent.at(-1)).toEqual(['POST', `/api/code-security/v1/assets/${assetId}/watch`, { onPush: true, every: 'day' }]);
  /* A push arrives while the page is open: its scan is said and listed at the page's next read, with no reload, and the scan the reader has open stays open. */
  store.push(assetId);
  await says(/An automatic scan of octo-owner\/payments-api at e5a7c9b\w*, after a push: queued\./);
  const listed = page.getByRole('region', { name: 'Scans of octo-owner/payments-api' }).getByRole('listitem');
  await expect(listed).toHaveCount(3);
  await expect(listed.first()).toContainText(/Queued.*after a push/s);
  await expect(page.getByRole('region', { name: 'Findings' })).toBeVisible();
  await expect(own).toContainText('A scan is under way. main is looked at again once it ends.');
  /* What the service learned of, from which commit to which, what came of it, and the way to its scan. */
  await own.getByText('Changes the service learned of').click();
  const moved = own.getByRole('listitem');
  await expect(moved).toHaveCount(1);
  await expect(moved).toContainText(/main went from 3f9a1c2\w* to e5a7c9b\w*/);
  await expect(moved).toContainText(/GitHub told of a push, .+\. A scan was queued, of the commit the branch was then at\./s);
  await noGraveViolation(page);
  await shoot(page, info, 'code-automatic');
  await moved.getByRole('button', { name: /^Show its scan/ }).click();
  await expect(page.getByRole('heading', { name: 'Scan of octo-owner/payments-api' })).toBeFocused();
  await expect(page.getByRole('region', { name: 'Scan of octo-owner/payments-api' })).toContainText('Queued on its own');
  await expect(page.getByRole('region', { name: 'Scan of octo-owner/payments-api' }), 'its state says it is queued; nothing repeats that as a reason').not.toContainText('recorded the reason');
  /* It ends while the reader has another scan open: said, and the list shows it. */
  await listed.nth(1).getByRole('button').click();
  await expect(page.getByRole('region', { name: 'Findings' })).toBeVisible();
  store.end(assetId);
  await says(/An automatic scan of octo-owner\/payments-api at e5a7c9b\w*, after a push: finished\./);
  await expect(listed.first()).toContainText('Finished');
  /* While the page is not seen it asks nothing. Seen again, it says what a push brought meanwhile, though its scan is over already, and the open list of changes has both. */
  const seen = state => page.evaluate(now => {
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => now });
    document.dispatchEvent(new Event('visibilitychange'));
  }, state);
  await seen('hidden');
  const before = asked;
  store.push(assetId, 'succeeded');
  await page.clock.fastForward(60_000);
  expect(asked, 'nothing is asked for a page nobody sees').toBe(before);
  await seen('visible');
  await says(/An automatic scan of octo-owner\/payments-api at a1c3e5f\w*, after a push: finished\./);
  await expect(listed).toHaveCount(4);
  await expect(moved).toHaveCount(2);
  await expect(moved.first()).toContainText(/main went from e5a7c9b\w* to a1c3e5f\w*/);
  /* A read that fails takes nothing from what is shown, is said, and is tried again on its own. */
  silent = true;
  const failed = page.getByRole('alert').filter({ hasText: 'What is shown of automatic scans is what the service last said.' });
  await looks(quick => expect(failed).toBeVisible(quick));
  await expect(own).toContainText('Scanned when main moves, and every day');
  silent = false;
  await looks(quick => expect(failed).toHaveCount(0, quick));
  /* One that ends and one that begins between two reads are both said. */
  store.push(assetId);
  await says(/at b2d4f6a\w*, after a push: queued\./);
  store.end(assetId);
  store.push(assetId);
  await says(/at b2d4f6a\w*, after a push: finished\. .+ at c4e6a8b\w*, after a push: queued\./);
  /* Turned off elsewhere, a pause is refused; the page says why and reads again how things stand. */
  refusal = { status: 409, body: { code: 'WATCH_NOT_ON', error: 'This repository\'s automatic scans are off or have ended. Turn them on first.' } };
  const reads = asked;
  await own.getByRole('button', { name: 'Pause' }).click();
  await expect(own.getByRole('alert')).toContainText('off or have ended');
  await expect.poll(() => asked).toBe(reads + 1);
  refusal = null;
  /* Paused and resumed by keyboard, focus staying on the button; turned off, its button goes and focus goes to the heading. */
  await own.getByRole('button', { name: 'Pause' }).focus();
  await page.keyboard.press('Enter');
  await expect(own.getByRole('button', { name: 'Resume' })).toBeFocused();
  await expect(own).toContainText('Paused: nothing is scanned on its own until you resume it.');
  /* The scan under way goes on through the pause, and its end is said. */
  store.end(assetId);
  await says(/at c4e6a8b\w*, after a push: finished\./);
  await expect(listed.first()).toContainText('Finished');
  await page.keyboard.press('Enter');
  await expect(own.getByRole('button', { name: 'Pause' })).toBeFocused();
  await own.getByRole('button', { name: 'Turn off' }).click();
  await expect(own.getByRole('heading', { name: 'Automatic scans' })).toBeFocused();
  await expect(own).toContainText('Turned off by its owner. This repository is scanned only when you ask.');
  await expect(own.getByRole('button', { name: 'Turn on for 90 days' })).toBeVisible();
  expect(sent.slice(-3).map(([method, , body]) => [method, body]), 'a pause renews and changes nothing').toEqual([['POST', { paused: true }], ['POST', { paused: false }], ['DELETE', null]]);
});

test('an advisory recalls the result that rests on it and no other, and the patched build brings it back with its history kept', async ({ page }, info) => {
  const store = fixtures.assuranceStore();
  const [payments] = fixtures.REPOSITORIES;
  const sent = [];
  const asks = [];
  const details = () => asks.filter(path => path.endsWith(`/assets/${payments.assetId}/assurance`)).length;
  await followable(page);
  await openPopulated(page, '/workspace');
  await page.route(url => url.pathname.includes('/assurance'), (route, request) => {
    const body = request.postDataJSON();
    const { pathname } = new URL(request.url());
    if (request.method() !== 'GET') sent.push([request.method(), pathname]);
    else asks.push(pathname);
    const answer = store(request.url(), request.method(), body);
    return answer ? route.fulfill({ status: answer.status, contentType: 'application/json', body: JSON.stringify(answer.body) }) : route.fallback();
  });
  await page.goto(`/workspace/security/code/assurance?repo=${payments.assetId}`);
  await expect(heading(page)).toHaveText('Assurance');
  const card = page.getByRole('region', { name: payments.fullName, exact: true });
  /* What asks for something is laid open, and what still stands is counted and opened on request. */
  const results = card.getByRole('list', { name: `Results of ${payments.fullName}`, exact: true });
  const every = results.locator(':scope > .ws-mini');
  const result = title => every.filter({ hasText: title });
  const server = result('The server\'s tests pass');
  const core = result('The native core\'s tests pass');
  const deployed = result('What is deployed is what was checked');
  const fold = card.locator('.ws-fold');
  await expect(every).toHaveCount(1);
  await expect(server).toHaveCount(0);
  await expect(fold).toHaveText('The 2 results that still stand');
  await expect(page.locator('.ws-page')).toContainText('What an earlier feed stated counts until it is taken back.');
  await expect(fold).toHaveAttribute('aria-expanded', 'false');
  await fold.click();
  await expect(fold).toHaveAttribute('aria-expanded', 'true');
  await expect(every).toHaveCount(3);
  await expect(server).toBeVisible();
  await expect(card.locator('.ws-card-head .ws-chip')).toHaveText('1 not known');
  /* What a record says is told as its word, and not in the words, or the colour, of a check this service made. */
  await expect(server.locator('.ws-chip')).toHaveText('Holds as stated');
  await expect(server.locator('.ws-chip')).toHaveAttribute('data-tone', 'neutral');
  await expect(server).toContainText('The record says that it passed on');
  await expect(server).toContainText('at commit 3f9a1c2, by release gate 24. 464 programs.');
  await expect(server).toContainText('It is its author\'s word: nobody signed it, and this service did not check it. This service has scanned the commit that the record names: it is one of this repository.');
  await expect(deployed.locator('.ws-chip')).toHaveText('Not known');
  await expect(deployed).toContainText('node, deployed, was not observed when this was checked. The record says: nobody looked at what is deployed');
  await expect(deployed).toContainText('What to do: Look at node, deployed, check again, and add the new record here.');
  await expect(server.getByText('What to do')).toHaveCount(0);
  /* What it rests on is read when it is asked for, and once for the whole card. */
  await server.getByText('What it rests on', { exact: true }).click();
  await expect(server.getByRole('listitem')).toHaveText(['node (npm), installed: 26.15.0']);
  await core.getByText('What it rests on', { exact: true }).click();
  await expect(core.getByRole('listitem')).toHaveCount(2);
  await card.getByText('What became of each result', { exact: true }).click();
  const history = card.getByRole('list', { name: `What became of each result of ${payments.fullName}, the newest check first` });
  await expect(history.locator(':scope > li').first()).toContainText('The server\'s tests pass: holds as stated');
  expect(details(), 'one read tells all of it').toBe(1);

  /* An advisory names the runtime. Until the service has asked about the results again, none is said to hold, not even one that will. */
  await expect.poll(async () => (await streams(page)).at(-1)?.url).toBe(FOLLOWING);
  store.affect();
  await page.getByRole('button', { name: 'Read which results still stand again' }).click();
  const rests = core.getByText('What it rests on', { exact: true });
  await rests.focus();
  await expect(server.locator('.ws-chip')).toHaveText('Being asked about');
  await expect(core.locator('.ws-chip')).toHaveText('Being asked about');
  await expect(card.locator('.ws-card-head .ws-chip')).toHaveText('Being asked about');
  await expect(history.locator(':scope > li').first(), 'nor is that read before').toContainText('The server\'s tests pass: being asked about');
  await expect(card).not.toContainText('Holds');
  /* It has: the open page is told, and one result changes. */
  store.review();
  await tell(page, 'activity', { data: { events: [{
    at: '2026-12-20T10:19:58Z', stage: 'assurance', decision: 'record', reason: 'claims_changed', actor: 'service', assetId: payments.assetId, fullName: payments.fullName, scanId: null,
    eventId: 'e0a1b2c3-0000-4000-8000-0000000000d1', scanStage: null, findingId: null, claims: { recalled: 1, restored: 0, changed: 1 }
  }] } });
  await expect(server.locator('.ws-chip')).toHaveText('To check again');
  await expect(card.locator('.ws-card-head .ws-chip')).toHaveText('1 to check again');
  await expect(server).toContainText('The record says that it passed on');
  await expect(server).toContainText('GHSA-synt-hetc-node names node 26.15.0, installed in the build, which it rests on. Fixed in 26.15.1.');
  await expect(server).toContainText('An advisory names a version. Whether the fault can be reached in this repository is not said here.');
  await expect(server).toContainText('What to do: Build with node 26.15.1 or later, check again, and add the new record here.');
  await expect(core.locator('.ws-chip'), 'what does not rest on it stands').toHaveText('Holds as stated');
  await expect(core).not.toContainText('GHSA');
  await expect(results.locator(':scope > li').first(), 'what asks for something is read first').toContainText('The server\'s tests pass');
  /* It stood, was asked about and stands again: what the reader had opened in it is open, the fold is, and the focus is where it was. */
  await expect(fold).toHaveText('The result that still stands');
  await expect(fold).toHaveAttribute('aria-expanded', 'true');
  await expect(core.getByRole('listitem')).toHaveCount(2);
  await expect(rests).toBeFocused();

  /* What is declared, installed and deployed are three questions, and the one nobody asked says so. */
  await card.getByText('What the build is made of', { exact: true }).click();
  const made = card.getByRole(isPhone(info) ? 'list' : 'table', { name: `What the build of ${payments.fullName} is made of` });
  await expect(made.getByRole(isPhone(info) ? 'listitem' : 'row').filter({ hasText: 'node' }))
    .toHaveText(isPhone(info) ? 'node npmDeclared: 26.15.0Resolved: Not statedInstalled: 26.15.0Deployed: Not observed' : 'node npm26.15.0Not stated26.15.0Not observed');
  await noGraveViolation(page);
  await shoot(page, info, 'assurance-recalled');

  /* A file that is no record is not sent, and one the service refuses is answered in its words. */
  await card.getByText('Add a record, or take a policy back').click();
  const choose = document => card.getByLabel(/^Add a qualification record, by itself or as its builder signed it/)
    .setInputFiles({ name: 'record.json', mimeType: 'application/json', buffer: Buffer.from(typeof document === 'string' ? document : JSON.stringify(document)) });
  await choose('{');
  await expect(card.getByRole('alert')).toHaveText('The file is not JSON.');
  expect(sent).toEqual([]);
  const patched = fixtures.qualification('2026-12-20T09:30:00Z', '26.15.1', 2);
  await choose({ ...patched, schema: 'another/1' });
  await expect(card.getByRole('alert')).toContainText('not a qualification record in the form that is read here');

  /* The patched build, of which only the server was checked again: its result holds, the core's own still does, and what is deployed is still not known. */
  await choose({ ...patched, claims: patched.claims.filter(one => one.key === 'server.tests') });
  await expect(page.locator('.ws-notice').first()).toContainText('the record was added. What it says is asked about now.');
  await expect(card.getByRole('alert')).toHaveCount(0);
  /* The page asks again by itself until it is known. */
  const comesTo = said => expect(async () => {
    await page.clock.fastForward(3000);
    await expect(server.locator('.ws-chip')).toHaveText(said, { timeout: 1000 });
  }).toPass();
  await comesTo('Holds as stated');
  await expect(every).toHaveCount(3);
  await expect(server).toContainText('under policy release-gate 2');
  await expect(core).toContainText('under policy release-gate 1');
  await expect(deployed.locator('.ws-chip')).toHaveText('Not known');

  /* From the claim to the change, and from the old evidence to the new: nothing of it is lost. */
  await expect(history.locator(':scope > li')).toHaveCount(4);
  const old = history.locator(':scope > li').filter({ hasText: 'The server\'s tests pass: replaced by a newer check' });
  await expect(old).toContainText('The record says that it passed on');
  const steps = old.getByRole('listitem');
  await expect(steps).toHaveCount(3);
  await expect(steps.nth(0)).toContainText(': holds as stated.');
  await expect(steps.nth(1)).toContainText(': to check again. GHSA-synt-hetc-node names node 26.15.0');
  await expect(steps.nth(2)).toContainText(/: replaced by a newer check\. The check of .+ took its place, record 2222222\./);
  await noGraveViolation(page);
  await shoot(page, info, 'assurance-history');
  const widths = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, view: window.innerWidth }));
  expect(widths.scroll, 'nothing runs off the page').toBeLessThanOrEqual(widths.view);
  const wide = await card.evaluate(box => [...box.children].filter(one => one.getBoundingClientRect().right > box.getBoundingClientRect().right).length);
  expect(wide, 'nor out of its card').toBe(0);

  /* A policy is taken back with a reason, and recalls what was made under it. */
  await card.getByRole('button', { name: 'Take back policy release-gate 2' }).click();
  const dialog = page.getByRole('dialog', { name: 'Take back policy release-gate 2?' });
  await expect(dialog.getByRole('button', { name: 'Take it back', exact: true }), 'not without a reason').toBeDisabled();
  await dialog.getByRole('button', { name: 'Cancel' }).click();
  await expect(dialog).toBeHidden();
  await card.getByRole('button', { name: 'Take back policy release-gate 2' }).click();
  await dialog.getByLabel('Why').fill('It let a runtime by.');
  await dialog.getByRole('button', { name: 'Take it back' }).click();
  await comesTo('To check again');
  await expect(server).toContainText('The policy it was made under was taken back: release-gate 2.');
  await expect(core.locator('.ws-chip')).toHaveText('Holds as stated');
  await expect(card.getByRole('button', { name: 'Take back policy release-gate 2' })).toHaveCount(0);
  await expect(card.getByRole('heading', { level: 2 }), 'the button that was pressed is gone, and focus is not lost with it').toBeFocused();

  /* Checked again, it fails: the failure is what is said of it now, and what passed before stays what it was. */
  const third = fixtures.qualification('2026-12-20T10:00:00Z', '26.15.1', 3);
  await choose({ ...third, claims: third.claims.filter(one => one.key === 'server.tests').map(one => ({ ...one, outcome: 'fail' })) });
  await comesTo('Failed as stated');
  await expect(card.locator('.ws-card-head .ws-chip'), 'by the record\'s word alone').toHaveText('1 failed as stated');
  await expect(server).toContainText('The record says that it failed on');
  await expect(server.getByText('What to do')).toHaveCount(0);
  await expect(history.locator(':scope > li').filter({ hasText: 'The server\'s tests pass: replaced by a newer check' })).toHaveCount(2);
  await expect(history.locator(':scope > li').filter({ hasText: 'The server\'s tests pass: failed' })).toHaveCount(1);
  expect(sent.map(([, path]) => path.split('/').slice(-1)[0])).toEqual(['records', 'records', 'revoke', 'records']);
});

test('what was checked here, what a builder signed and what a record only states are told apart by word and by mark, and a key taken back ends the second alone', async ({ page }, info) => {
  test.slow();
  await page.emulateMedia({ reducedMotion: 'reduce' });
  const store = fixtures.assuranceStore();
  /* The longest name that a builder may have here, in one word. */
  store.signer = 'Release-Builder-'.padEnd(80, 'x');
  const [payments, website] = fixtures.REPOSITORIES;
  await openPopulated(page, '/workspace');
  await page.route(url => url.pathname.includes('/assurance'), (route, request) => {
    const answer = store(request.url(), request.method(), request.postDataJSON());
    if (!answer) return route.fallback();
    for (const claim of answer.body.assets?.find(one => one.assetId === website.assetId)?.claims ?? []) claim.outcome = 'pass';
    return route.fulfill({ status: answer.status, contentType: 'application/json', body: JSON.stringify(answer.body) });
  });
  await page.goto('/workspace/security/code/assurance');
  const card = page.getByRole('region', { name: payments.fullName, exact: true });
  const summary = page.getByRole('region', { name: 'What can be relied on now' });
  const result = ({ fullName }, title) => page.getByRole('region', { name: fullName, exact: true }).locator('.ws-claims > li').filter({ hasText: title });
  const [checked, signed, stated] = [result(website, 'No critical or serious finding in the code'), result(payments, 'The native core\'s tests pass'), result(payments, 'The server\'s tests pass')];
  /* What still stands is folded away in each card. */
  const folds = page.locator('.ws-fold[aria-expanded="false"]');
  const unfold = async () => { while (await folds.count()) await folds.first().click(); };
  const boundary = page.getByText('A signature says who wrote a record, and that nobody changed it since. It does not say that it is so, nor how the build was made, nor what is deployed.');
  await expect(card).toBeVisible();
  await expect(boundary, 'nothing here is signed, and nothing is said of signatures').toHaveCount(0);

  /* The record of a newer build in the envelope of its signature, which claims the one check. */
  const newer = fixtures.qualification('2026-12-20T09:30:00Z', '26.15.1', 2);
  const statement = { predicate: { record: { ...newer, claims: newer.claims.filter(one => one.key === 'native.tests') } } };
  const envelope = { payloadType: 'application/vnd.in-toto+json', payload: Buffer.from(JSON.stringify(statement)).toString('base64'), signatures: [{ keyid: '', sig: 'AA==' }] };
  await card.getByText('Add a record, or take a policy back').click();
  await card.getByLabel(/^Add a qualification record, by itself or as its builder signed it/).setInputFiles({ name: 'record.dsse.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(envelope)) });
  await expect(page.locator('.ws-notice').first()).toContainText(`the record was added, signed by ${store.signer}. What it says is asked about now.`);
  const kinds = summary.getByRole('group', { name: 'Results by whether they stand' });
  const comesTo = counts => expect(async () => {
    await page.clock.fastForward(3000);
    await expect(kinds.getByRole('button')).toHaveText(counts, { timeout: 1000 });
  }).toPass();
  await comesTo(['All 4', 'To check again 0', 'Failed 0', 'Not known 1', 'Hold as stated 1', 'Hold as signed 1', 'Hold 1']);
  await expect(summary).toContainText('3 of 4 earlier results still stand, 1 of them as a trusted builder signed and 1 of them by a record\'s word alone.');
  await unfold();

  const levels = [[checked, 'Holds', 'good'], [signed, `Holds, signed by ${store.signer}`, 'info'], [stated, 'Holds as stated', 'neutral']];
  const marks = [];
  for (const [one, label, tone] of levels) {
    const chip = one.locator('.ws-chip');
    await expect(chip).toHaveText(label);
    await expect(chip).toHaveAttribute('data-tone', tone);
    marks.push(await chip.locator('svg path').first().getAttribute('d'));
  }
  expect(new Set(marks).size, 'the mark differs, and not the colour alone').toBe(3);
  await expect(signed).toContainText(`${store.signer} signed it with the key 5e5e5e5, and it was received on `);
  await expect(signed).toContainText('This service did not check what it says.');
  await expect(stated).toContainText('nobody signed it, and this service did not check it.');
  await expect(checked).not.toContainText('signed');
  await expect(boundary, 'what a signature proves is said once').toHaveCount(1);
  await page.setViewportSize({ width: isPhone(info) ? 390 : 1440, height: 900 });
  for (const colorScheme of ['dark', 'light']) {
    await page.emulateMedia({ colorScheme, reducedMotion: 'reduce' });
    await expect(page.locator('html')).toHaveAttribute('data-theme', colorScheme);
    await noSidewaysScroll(page);
    await noGraveViolation(page);
    await shoot(page, info, `assurance-signed-${colorScheme}`);
  }

  /* By keyboard: the kinds are three buttons after each other, and what was signed is shown by itself. */
  await kinds.getByRole('button', { name: /^Hold as stated/ }).focus();
  await page.keyboard.press('Tab');
  await expect(kinds.getByRole('button', { name: /^Hold as signed/ })).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page).toHaveURL(/\/assurance\?state=signed$/);
  await expect(page.locator('.ws-claims > li')).toHaveCount(1);
  await expect(signed).toBeVisible();
  await kinds.getByRole('button', { name: /^All/ }).click();

  /* The key is taken back as of before the record came: what passed by it is not known, and neither of the others changes. */
  store.takeBack('2026-12-19T00:00:00Z', 'The machine that held it was taken over.');
  await page.getByRole('button', { name: 'Read which results still stand again' }).click();
  await comesTo(['All 4', 'To check again 0', 'Failed 0', 'Not known 2', 'Hold as stated 1', 'Hold as signed 0', 'Hold 1']);
  await unfold();
  await expect(signed.locator('.ws-chip')).toHaveText('Not known');
  await expect(signed).toContainText(`It was signed with a key of ${store.signer} that was taken back as of before it was received here, so whose word it is is not known.`);
  await expect(signed).toContainText('That signature does not count now: that key was taken back as of ');
  await expect(signed).toContainText('What to do: Make the check again, have it signed by a key that is trusted for this repository, and add that here.');
  await expect(checked.locator('.ws-chip')).toHaveText('Holds');
  await expect(stated.locator('.ws-chip')).toHaveText('Holds as stated');
  /* What was said of it then is kept, by the name as the operator wrote it. */
  await card.getByText('What became of each result', { exact: true }).click();
  const became = card.getByRole('list', { name: `What became of each result of ${payments.fullName}, the newest check first` }).locator(':scope > li').first().getByRole('listitem');
  await expect(became.last()).toContainText(`: not known. It was signed with a key of ${store.signer} that was taken back`);
  await expect(became.first()).toContainText(`: holds, signed by ${store.signer}.`);
  await noSidewaysScroll(page);
});

test('a repository that one answer leaves out is not said to be unchecked, and a workspace that cannot be read is not said to be empty', async ({ page }) => {
  const [payments, website] = fixtures.REPOSITORIES;
  let whole = false;
  let overview = 200;
  /* What became of the one left out since: its result came, and nobody asked about it, and then somebody did. */
  let since = {};
  await openPopulated(page, '/workspace');
  await page.route(url => url.pathname === '/api/assets/v1/overview', route =>
    (overview === 200 ? route.fallback() : route.fulfill({ status: overview, contentType: 'application/json', body: JSON.stringify({ code: 'ASSETS_UNAVAILABLE', error: 'Connected assets are unavailable right now.' }) })));
  await page.route(url => url.pathname.includes('/assurance'), (route, request) => {
    const answer = fixtures.assuranceStore()(request.url());
    if (!answer) return route.fallback();
    const body = structuredClone(answer.body);
    if (new URL(request.url()).pathname === '/api/code-security/v1/assurance') {
      body.assets = whole ? [] : body.assets.filter(one => one.assetId === payments.assetId);
      body.truncated = !whole;
    }
    for (const one of body.assets.filter(({ assetId }) => assetId === website.assetId)) {
      Object.assign(one, since);
      Object.assign(one.claims[0], since.asked === false ? { state: null, since: null } : {}, since.reviewedAt ? { outcome: 'pass' } : {});
    }
    return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
  });
  await page.goto(`/workspace/security/code/assurance?repo=${website.assetId}`);
  const card = page.getByRole('region', { name: website.fullName, exact: true });
  await expect(card).toContainText('There are more repositories than one answer lists. What was checked of this one is not shown.');
  await expect(card).not.toContainText('Nothing was checked');
  /* Nor is it counted: no bar of noughts, whatever the address narrows it to. */
  const summary = page.getByRole('region', { name: 'What can be relied on now' });
  const untold = 'What was checked of this repository is not in this answer, and is not counted here.';
  await expect(summary).toContainText(untold);
  await expect(summary.getByRole('group', { name: 'Results by whether they stand' })).toHaveCount(0);
  await page.goto(`/workspace/security/code/assurance?repo=${website.assetId}&state=failed`);
  await expect(summary).toContainText(untold);
  await expect(page.getByRole('main')).not.toContainText('is of that kind now');
  await card.getByRole('button', { name: `Read its results: ${website.fullName}` }).click();
  await expect(card.locator('.ws-card-head .ws-chip')).toHaveText('1 not known');
  await expect(card).toContainText('No critical or serious finding in the code');
  await expect(card.getByRole('heading', { level: 2 }), 'the button that was pressed is gone').toBeFocused();
  await expect(page.getByRole('region', { name: payments.fullName, exact: true })).toHaveCount(0);

  /* Read once it is read again with the page, and then by itself until it is known. After minutes in which nobody could ask, that is said, and the page goes on asking. */
  const passes = async seconds => { for (let at = 0; at < seconds; at += 10) { await page.clock.runFor(10_000); await page.waitForTimeout(20); } };
  since = { asked: false };
  await page.getByRole('button', { name: 'Read which results still stand again' }).click();
  await expect(card.locator('.ws-card-head .ws-chip')).toHaveText('Being asked about');
  await expect(card).not.toContainText('has not been able to ask');
  await passes(450);
  await page.clock.setFixedTime(new Date(POPULATED_AT.getTime() + 450_000));
  await passes(40);
  await expect(card).toContainText('for minutes the service has not been able to ask about them again. Until it has, none is said to hold.');
  /* A feed that nobody has compared its packages with yet has no result to say so: the repository does, and is not marked as well. */
  since = { asked: true, reviewedAt: '2026-12-20T10:30:00Z', uncompared: true };
  await passes(40);
  await expect(card.locator('.ws-card-head .ws-chip')).toHaveText('1 holds, packages not compared yet');
  await expect(card).toContainText('have not been compared with the feed of advisories as it is now');
  since = { asked: true, reviewedAt: '2026-12-20T10:30:00Z' };
  await passes(40);
  await expect(card.locator('.ws-card-head .ws-chip'), 'the page asked again by itself').toHaveText('It holds');
  await expect(card).not.toContainText('have not been compared');
  await expect(card).not.toContainText('has not been able to ask');
  since = {};

  /* Nothing has a result, and which repositories are selected cannot be read: that is no empty workspace. */
  whole = true;
  overview = 503;
  await page.goto('/workspace/security/code/assurance');
  await expect(page.getByRole('alert').first()).toContainText('unavailable right now');
  await expect(page.getByText('none is selected')).toHaveCount(0);
  overview = 200;
  await page.getByRole('button', { name: 'Try again' }).first().click();
  await expect(page.getByRole('region', { name: website.fullName, exact: true })).toContainText('Nothing was checked yet.');
});

test('a page of earlier results that stays open says what is so by now, and what it could not read can be asked for again', async ({ page }) => {
  const [payments, website, added] = fixtures.REPOSITORIES;
  const store = fixtures.assuranceStore();
  const named = (advisory, then) => ({ why: 'advisory_affects', layer: 'installed', kind: 'npm', name: 'lodash', then, advisory, fixed: '4.17.21' });
  const both = [named('GHSA-b', '4.17.15'), named('GHSA-b', '4.17.20')];
  /* What the service says now: the reasons of the first result, when it asked, whether its details can be read, and what is left out of them. */
  let because = both;
  let reviewedAt = '2026-12-20T10:05:00Z';
  let detail = 200;
  let cut = false;
  let selected = false;
  let lists = 0;
  let release = null;
  await followable(page);
  await openPopulated(page, '/workspace');
  await page.route(url => url.pathname === '/api/assets/v1/overview', route =>
    route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ...fixtures.OVERVIEW, repositories: fixtures.REPOSITORIES.filter(one => one !== added || selected).map(one => ({ ...one, selected: true, presence: 'listed' })) }) }));
  await page.route(url => /^\/api\/.+\/assurance$/.test(url.pathname), async (route, request) => {
    const { pathname } = new URL(request.url());
    const own = pathname.includes('/assets/');
    if (!own) lists += 1;
    if (own && release) await new Promise(resolve => { release = resolve; });
    if (own && detail !== 200) {
      await route.fulfill({ status: detail, contentType: 'application/json', body: JSON.stringify({ code: 'ASSETS_UNAVAILABLE', error: 'Connected assets are unavailable right now.' }) });
      return;
    }
    const body = structuredClone(store(request.url()).body);
    /* The other repository first, so that this one's card is not the first of the page. */
    body.assets.reverse();
    const one = body.assets.find(({ assetId }) => assetId === payments.assetId);
    one.reviewedAt = reviewedAt;
    Object.assign(one.claims[0], { state: 'stale', because });
    if (own && cut) { one.claims[1].changes = []; one.claims.pop(); }
    await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
  });
  await page.goto('/workspace/security/code/assurance');
  const card = page.getByRole('region', { name: payments.fullName, exact: true });
  const again = page.getByRole('button', { name: 'Read which results still stand again' });
  const reasons = card.getByRole('list', { name: 'Why: The server\'s tests pass' }).getByRole('listitem');

  /* One advisory names two versions of a package, another comes before it, and the first is withdrawn: each time the reasons are those there are. */
  await expect(reasons).toHaveCount(2);
  because = [named('GHSA-a', '4.17.15'), ...both];
  await again.click();
  await expect(reasons).toHaveCount(3);
  because = because.slice(0, 1);
  await again.click();
  await expect(reasons).toHaveText([/^GHSA-a names lodash 4\.17\.15/]);

  /* An advisory that names what a scan listed is a result of its own: the page hears of it. The link of a reason that is another by then has the focus, which goes on at its card. */
  await expect.poll(async () => (await streams(page)).at(-1)?.url).toBe(FOLLOWING);
  await reasons.getByRole('link', { name: /^Investigate GHSA-a / }).focus();
  because = [named('GHSA-b', '4.17.20')];
  const before = lists;
  await tell(page, 'activity', { data: { events: [{
    at: '2026-12-20T10:19:58Z', stage: 'advisory', decision: 'record', reason: 'advisories_named', actor: 'service', assetId: payments.assetId, fullName: payments.fullName, scanId: null,
    eventId: 'e0a1b2c3-0000-4000-8000-0000000000d7', scanStage: null, findingId: null, advisories: { begun: 1, ended: 0 }
  }] } });
  await expect.poll(() => lists).toBeGreaterThan(before);
  await expect(reasons).toHaveText([/^GHSA-b names lodash 4\.17\.20/]);
  await expect(card.getByRole('heading', { level: 2 })).toBeFocused();

  /* A repository that was selected since is there once the page is read again. */
  await expect(page.getByRole('region', { name: added.fullName, exact: true })).toHaveCount(0);
  selected = true;
  await again.click();
  await expect(page.getByRole('region', { name: added.fullName, exact: true })).toContainText('Nothing was checked yet.');

  /* The dialog is named by its own question, wherever its card is on the page. */
  await card.getByText('Add a record, or take a policy back').click();
  await card.getByRole('button', { name: 'Take back policy release-gate 1' }).click();
  const dialog = page.getByRole('dialog', { name: 'Take back policy release-gate 1?' });
  await expect(dialog).toBeVisible();
  await dialog.getByRole('button', { name: 'Cancel' }).click();

  /* The details could not be read again: that is said beside what was read before, and they can be asked for. The button is there until they come, and the focus goes on from it. */
  const opener = card.getByText('What became of each result', { exact: true });
  await opener.click();
  const history = card.getByRole('list', { name: /^What became of each result of/ });
  await expect(history.locator(':scope > li')).toHaveCount(3);
  detail = 503;
  reviewedAt = '2026-12-20T10:06:00Z';
  await again.click();
  const failed = card.locator('details').filter({ has: page.getByText('What became of each result', { exact: true }) }).getByRole('alert');
  await expect(failed).toContainText('What is shown is from the read before, and may no longer be so.');
  await expect(history.locator(':scope > li')).toHaveCount(3);
  detail = 200;
  cut = true;
  release = () => {};
  const retry = failed.getByRole('button');
  await retry.click();
  await expect(retry).toHaveText('Trying again…');
  await expect(retry).toBeFocused();
  release();
  await expect(failed).toHaveCount(0);
  await expect(opener).toBeFocused();

  /* What is left out of them is said to be left out, and not that there is nothing. */
  await expect(history.locator(':scope > li')).toHaveCount(2);
  await expect(history.locator(':scope > li').nth(1)).toContainText('What was before is kept, and not listed here.');
  const deployed = card.getByRole('list', { name: `Results of ${payments.fullName}` }).locator(':scope > li').filter({ hasText: 'What is deployed is what was checked' });
  await deployed.getByText('What it rests on', { exact: true }).click();
  await expect(deployed).toContainText('What it rests on is not in what was read of this repository, and is not listed here.');
  await expect(page.getByRole('region', { name: website.fullName, exact: true })).toBeVisible();
});

test('an export of everything reads what the answer was cut short of, and says so when it cannot', async ({ page }) => {
  await openPopulated(page, '/workspace/reports');
  const assetId = fixtures.REPOSITORIES[0].assetId;
  let whole = true;
  await page.route(url => url.pathname === '/api/code-security/v1/findings', route => {
    const only = new URL(route.request().url()).searchParams.get('assetId');
    const body = structuredClone(fixtures.STANDING);
    if (only && !whole) return route.fulfill({ status: 503, contentType: 'application/json', body: '{}' });
    if (only) { body.tracked = body.tracked.filter(one => one.assetId === only); body.assets = body.assets.filter(one => one.assetId === only); }
    else { body.tracked = body.tracked.filter(one => one.assetId !== assetId || one.severity === 'critical'); body.trackedTruncated = true; }
    return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
  });
  await page.goto('/workspace/reports');
  await expect(page.getByRole('region', { name: 'Assessment report' })).toContainText('At least');
  const assessment = page.getByRole('group', { name: 'Export the assessment' });
  const all = JSON.parse((await downloaded(page, assessment.getByRole('button', { name: 'Assessment JSON' }))).text);
  expect(all.findings.map(one => one.findingId).sort()).toEqual(fixtures.STANDING.tracked.map(one => one.findingId).sort());
  expect(all.truncated.findings).toBe(false);
  whole = false;
  const cut = JSON.parse((await downloaded(page, assessment.getByRole('button', { name: 'Assessment JSON' }))).text);
  expect(cut.findings.length).toBeLessThan(all.findings.length);
  expect(cut.truncated.findings).toBe(true);
});

test('code review says when its summary of every repository could not be read, and asks again', async ({ page }) => {
  await openPopulated(page, '/workspace');
  await expect(heading(page)).toHaveText('Overview');
  let failing = true;
  await page.route(url => /^\/api\/code-security\/v1\/(findings|posture)$/.test(url.pathname), route => (failing
    ? route.fulfill({ status: 500, contentType: 'application/json', body: '{}' }) : route.fallback()));
  /* The overview's next steps: what could not be read is not counted as not done. */
  await page.goto('/workspace');
  await expect(page.getByRole('region', { name: 'Next steps' })).toContainText('Not known how many are done');
  await expect(page.getByRole('region', { name: 'Next steps' })).not.toContainText(/\d+ of \d+ done/);
  await page.goto('/workspace/security/code');
  const alert = page.getByRole('alert').filter({ has: page.getByRole('button', { name: 'Try again' }) });
  await expect(alert).toContainText('The request was not completed (status 500).');
  await expect(page.getByRole('region', { name: 'Repositories' })).toHaveCount(0);
  failing = false;
  await alert.getByRole('button', { name: 'Try again' }).click();
  await expect(page.getByRole('region', { name: 'Repositories' })).toBeVisible();
  await expect(alert).toHaveCount(0);
});

test('neural says which reads failed, asks them again, and never calls a workspace it could not read empty', async ({ page }) => {
  await openPopulated(page, '/workspace');
  await expect(heading(page)).toHaveText('Overview');
  let failing = true;
  const reads = ['/api/assets/v1/overview', '/api/code-security/v1/findings', '/api/assets/v1/activity'];
  await page.route(url => reads.includes(url.pathname), route => (failing
    ? route.fulfill({ status: 500, contentType: 'application/json', body: '{}' }) : route.fallback()));
  await page.goto('/workspace/neural');
  const alert = page.getByRole('alert').filter({ has: page.getByRole('button', { name: 'Try again' }) });
  await expect(alert).toContainText('The request was not completed (status 500).');
  await expect(page.getByText('Nothing to relate yet')).toHaveCount(0);
  await expect(page.getByText('Connect GitHub to start')).toHaveCount(0);
  failing = false;
  await alert.getByRole('button', { name: 'Try again' }).click();
  await expect(page.getByRole('region', { name: 'How this workspace connects' })).toBeVisible();
  await expect(alert).toHaveCount(0);
});

/* Out of the record in focus: on a wide screen from the line above the views, on a narrow one from the detail that took their place. */
const leaveFocus = async card => {
  const everything = card.getByRole('button', { name: 'Show everything' });
  await ((await everything.isVisible()) ? everything : card.getByRole('button', { name: 'Back to the records' })).click();
};
/* On a narrow screen the filters wait behind a button. */
const openFilters = async card => {
  await expect(card.getByRole('searchbox', { name: 'Search' })).toBeVisible();
  const toggle = card.getByRole('button', { name: /^Filters/ });
  if (await toggle.isVisible() && (await toggle.getAttribute('aria-expanded')) === 'false') await toggle.click();
};

test('neural opens on the hub, reads a repository only when it is opened, and is a way through by keyboard alone', async ({ page }, info) => {
  const asked = [];
  page.on('request', request => {
    const where = new URL(request.url());
    if (where.pathname.startsWith('/api/')) asked.push(where.pathname);
  });
  const payments = fixtures.REPOSITORIES[0].assetId;
  const readsOf = assetId => asked.filter(where => where === `/api/code-security/v1/assets/${assetId}/relationships`).length;
  await openPopulated(page, '/workspace/neural');
  const card = page.getByRole('region', { name: 'How this workspace connects' });
  await expect(card).toContainText('Inferred: joined by the rule shown with it, not by a record.');
  await expect(card).toContainText('6 records and 5 relations, with no repository opened.');
  /* The hub is the overview alone: no repository's findings, scans, events or relationships are asked for yet. */
  expect(asked.filter(where => /\/(findings|activity|scans|relationships)(\/|$)/.test(where))).toEqual([]);
  await shoot(page, info, 'neural-hub');

  /* By keyboard alone: the list view, a repository opened (its relationships read once), a finding, a path asked for. */
  const view = card.getByRole('group', { name: 'View' });
  await view.getByRole('button', { name: 'List' }).focus();
  await page.keyboard.press('Enter');
  await expect(view.getByRole('button', { name: 'List' })).toHaveAttribute('aria-pressed', 'true');
  const list = card.locator('.ws-neural-list');
  /* Chosen in the list, the choice is said. Beside the list, the row keeps focus; on a phone the detail takes its place, and Back returns to the row. */
  const row = list.getByRole('button', { name: /octo-owner\/payments-api/ }).first();
  await row.focus();
  await page.keyboard.press('Enter');
  const repository = page.getByRole('complementary', { name: 'octo-owner/payments-api' });
  await expect(repository).toContainText('How its records relate is shown');
  await expect(card.getByRole('status').filter({ hasText: 'Focused on repository octo-owner/payments-api.' })).toHaveCount(1);
  if (isPhone(info)) {
    await expect(list).toBeHidden();
    await expect(repository.getByRole('heading', { name: 'octo-owner/payments-api' })).toBeInViewport();
  } else {
    await expect(row).toHaveAttribute('aria-pressed', 'true');
    await expect(row).toBeFocused();
  }
  expect(readsOf(payments)).toBe(1);
  /* A relation says what it is, how it is known and what holds it. */
  await expect(repository.getByRole('listitem').filter({ hasText: 'Verified' }).first()).toContainText(/^Listed by: .*Held by the access verified with GitHub, /);
  await shoot(page, info, 'neural-repository');
  if (isPhone(info)) {
    await repository.getByRole('button', { name: 'Back to the records' }).click();
    await expect(row).toBeFocused();
  }

  await list.getByRole('button', { name: /^Title f-sql-1/ }).first().focus();
  await page.keyboard.press('Enter');
  const first = page.getByRole('complementary', { name: 'Title f-sql-1' });
  await expect(first).toContainText('Rule');
  await expect(first.getByRole('listitem').filter({ hasText: 'Observed' }).first()).toBeVisible();
  const inferred = first.getByRole('listitem').filter({ hasText: 'Inferred' });
  await expect(inferred).toContainText(/^Same rule as: .*By a rule, not a record: Findings of the same rule in this repository/);
  await expect(first.getByRole('listitem').filter({ hasText: 'Found by:' })).toContainText('Held by the scan\'s findings');
  await expect(page).toHaveURL(/open=.*&node=finding/);
  /* A relation followed from the detail moves focus to what it leads to. */
  await inferred.getByRole('button', { name: /Title f-sql-2/ }).focus();
  await page.keyboard.press('Enter');
  const finding = page.getByRole('complementary', { name: 'Title f-sql-2' });
  await expect(finding.getByRole('heading', { name: 'Title f-sql-2' })).toBeFocused();
  /* How the finding is joined to a package, step by step, each said observed, verified or inferred. */
  const toward = finding.getByRole('combobox', { name: 'How it is joined to' });
  const lodash = (await toward.locator('option').filter({ hasText: 'lodash' }).first().textContent()) ?? '';
  await toward.selectOption({ label: lodash.trim() });
  const route = finding.getByRole('list', { name: /^Path in \d+ steps?$/ });
  await expect(route.getByRole('listitem').nth(1)).toContainText('Scan found the finding (observed)');
  await expect(route).toContainText('Scan listed the package (observed)');
  await expect(route).not.toContainText('inferred');
  await shoot(page, info, 'neural-path');

  /* Opened again, the repository is not read again, until that is asked for: then a read that fails takes nothing from what is shown. */
  await leaveFocus(card);
  await list.getByRole('button', { name: /octo-owner\/payments-api/ }).first().click();
  await expect(repository).toContainText('How its records relate is shown');
  expect(readsOf(payments)).toBe(1);
  await page.route(url => url.pathname === `/api/code-security/v1/assets/${payments}/relationships`, route_ => route_.fulfill({ status: 500, contentType: 'application/json', body: '{}' }), { times: 1 });
  const again = repository.getByRole('button', { name: 'Read again' });
  await again.click();
  await expect(repository.getByRole('alert')).toContainText('What is shown is from the read before, and may no longer be so.');
  await expect(again).toBeFocused();
  await expect(repository).toContainText('How its records relate is shown');
  await again.click();
  await expect(repository.getByRole('alert')).toHaveCount(0);
  /* No identifier is printed but in its copy affordance. */
  await expect(list).not.toContainText(/[0-9a-f]{8}-[0-9a-f]{4}-/);
  await noGraveViolation(page);
  await shoot(page, info, 'neural-list');
  if (!isPhone(info)) {
    /* The map draws what was read: the grant's listing verified, the same-rule chain inferred. */
    await leaveFocus(card);
    await view.getByRole('button', { name: 'Map' }).click();
    await expect(card.locator('.ws-neural-edge[data-basis="inferred"]')).toHaveCount(1);
    expect(await card.locator('.ws-neural-edge[data-basis="verified"]').count()).toBeGreaterThanOrEqual(1);
    await noGraveViolation(page);
    await shoot(page, info, 'neural-map');
  }
});

test('neural narrows, searches and dates what was read, and says what a search does not reach', async ({ page }, info) => {
  const payments = fixtures.REPOSITORIES[0].assetId;
  await openPopulated(page, `/workspace/neural?open=${payments}&view=list`);
  const card = page.getByRole('region', { name: 'How this workspace connects' });
  const list = card.locator('.ws-neural-list');
  await expect(card.getByRole('region', { name: 'Findings, 3' })).toBeVisible();
  /* A full commit, a package's URL and a rule find their records, though no row prints them. */
  const search = card.getByRole('searchbox', { name: 'Search' });
  await search.fill('pkg:npm/lodash@4.17.20');
  await expect(list.getByRole('button')).toHaveCount(1);
  await expect(card.getByRole('status').filter({ hasText: 'matches the search' })).toContainText('1 record matches the search. 4 repositories are not opened, so their records are not searched.');
  await search.fill('nothing-of-this-name');
  await expect(card.getByRole('status').filter({ hasText: 'No record shown matches the search.' })).toHaveCount(1);
  await search.fill('');
  /* A kind hidden keeps its count, so it is not read as none. */
  await openFilters(card);
  const kinds = card.getByRole('group', { name: 'Show' });
  await kinds.getByRole('button', { name: 'Findings 3' }).click();
  await expect(kinds.getByRole('button', { name: 'Findings 3' })).toHaveAttribute('aria-pressed', 'false');
  await expect(card.getByRole('region', { name: /^Findings/ })).toHaveCount(0);
  await card.getByRole('button', { name: 'Clear filters' }).click();
  await expect(search).toBeFocused();
  await expect(card.getByRole('region', { name: 'Findings, 3' })).toBeVisible();
  /* A filter keeps the record in focus while it shows it, and says so when it does not. */
  await page.goto(`/workspace/neural?open=${payments}&view=list&severity=critical`);
  await expect(card.getByRole('region', { name: 'Finding, 1' })).toContainText('Title f-sql-1');
  await expect(page).toHaveURL(/severity=critical/);
  await list.getByRole('button', { name: /^Title f-sql-1/ }).click();
  const finding = page.getByRole('complementary', { name: 'Title f-sql-1' });
  await expect(finding).toBeVisible();
  if (!isPhone(info)) {
    await openFilters(card);
    await card.getByRole('combobox', { name: 'Relations' }).selectOption('recorded');
    await expect(finding.getByRole('listitem').filter({ hasText: 'Inferred' })).toHaveCount(0);
    await card.getByRole('combobox', { name: 'Severity' }).selectOption('warning');
    await expect(finding).toHaveCount(0);
    await expect(card.getByRole('status').filter({ hasText: 'Title f-sql-1 is not in what these filters show, so it is no longer in focus.' })).toHaveCount(1);
  }
  /* By day, newest first; what gives no time stands apart and is not dated by another. */
  await page.goto(`/workspace/neural?open=${payments}&view=timeline`);
  const undated = card.getByRole('region', { name: /^No time recorded/ });
  await expect(undated).toContainText('src/db.js');
  await expect(card.getByRole('region', { name: /2026, \d+ records?$/ }).first()).toBeVisible();
  await noGraveViolation(page);
  await shoot(page, info, 'neural-timeline');
});

test('neural opens the record an address names, keeps it through a reload, and never draws one it did not read', async ({ page }, info) => {
  const asked = [];
  page.on('request', request => { const { pathname } = new URL(request.url()); if (pathname.endsWith('/relationships')) asked.push(pathname); });
  const [payments] = fixtures.REPOSITORIES;
  const read = `/api/code-security/v1/assets/${payments.assetId}/relationships`;
  await openPopulated(page, `/workspace/neural?open=${payments.assetId}&node=finding:${payments.assetId}/f-sql-1`);
  const finding = page.getByRole('complementary', { name: 'Title f-sql-1' });
  await expect(finding).toContainText('src/db.js');
  expect(asked).toEqual([read]);
  await page.reload();
  await expect(finding).toContainText('src/db.js');
  await finding.getByRole('link', { name: /^Open the finding/ }).click();
  await page.goBack();
  await expect(finding).toBeVisible();

  /* An id of nothing here opens nothing, is asked of nobody, and is said to be missing rather than empty. */
  asked.length = 0;
  await page.goto(`/workspace/neural?open=${payments.assetId},ffffffff-0000-4000-8000-00000000000f&node=finding:${payments.assetId}/gone`);
  const card = page.getByRole('region', { name: 'How this workspace connects' });
  await expect(card).toContainText('The record this address names is not in what was read.');
  await expect(page.getByRole('complementary')).toHaveCount(0);
  expect(asked).toEqual([read]);
  await noGraveViolation(page);
  await shoot(page, info, 'neural-missing');
  await card.getByRole('button', { name: 'Show everything' }).click();
  await expect(card).not.toContainText('is not in what was read');

  /* A finding, a scan and a repository each lead here. */
  await page.goto('/workspace/findings?status=all');
  await page.locator('[data-finding$="/f-sql-orders"]').click();
  await expect(page.getByRole('link', { name: /^See how it relates/ })).toHaveAttribute('href', `/workspace/neural?open=${payments.assetId}&node=finding%3A${payments.assetId}%2Ff-sql-orders`);
  await page.goto('/workspace/security/code');
  await expect(page.getByRole('link', { name: `See how it relates: ${payments.fullName}` })).toHaveAttribute('href', `/workspace/neural?open=${payments.assetId}&node=repository%3A${payments.assetId}`);
});

test('neural says what a read left out, and asks again for a read that failed', async ({ page }, info) => {
  await openPopulated(page, '/workspace/neural');
  const card = page.getByRole('region', { name: 'How this workspace connects' });
  await card.getByRole('group', { name: 'View' }).getByRole('button', { name: 'List' }).click();
  const list = card.locator('.ws-neural-list');
  const choose = async name => {
    if (await page.getByRole('complementary').count()) await leaveFocus(card);
    await list.getByRole('button', { name: new RegExp(`octo-owner/${name}`) }).first().click();
  };
  await choose('website');
  await expect(card).toContainText('octo-owner/website is shown in part');
  await expect(card).toContainText('No verified access covers this repository now');
  await choose('infra');
  await expect(card).toContainText('the newest 20 scans');
  await choose('docs');
  await expect(card).toContainText('No scan of it has succeeded');

  /* mobile-app's read fails: said beside the button, which keeps focus; asked again, what is read takes its place. */
  const [, , mobileApp, infra] = fixtures.REPOSITORIES;
  await choose('mobile-app');
  const mobile = page.getByRole('complementary', { name: 'octo-owner/mobile-app' });
  await expect(mobile.getByRole('alert')).toContainText('Connected assets are unavailable right now.');
  const again = mobile.getByRole('button', { name: 'Read it again' });
  await expect(again).toBeVisible();
  const recovered = JSON.stringify(fixtures.RELATIONSHIPS[infra.assetId]).replaceAll(infra.assetId, mobileApp.assetId)
    .replaceAll(infra.fullName, mobileApp.fullName);
  await page.route(url => url.pathname === `/api/code-security/v1/assets/${mobileApp.assetId}/relationships`,
    route => route.fulfill({ status: 200, contentType: 'application/json', body: recovered }));
  await again.focus();
  await page.keyboard.press('Enter');
  await expect(mobile.getByText(/How its records relate is shown/)).toBeFocused();
  await expect(mobile.getByRole('alert')).toHaveCount(0);
  await noGraveViolation(page);
  await shoot(page, info, 'neural-partial');
});

/* ---- Domains & sites, and Neural's Security Assessments (NX-6 continuation, ADR-119) ------------------------------- */

/* By the width that the page was given: a phone's browser widens its own window to whatever runs off it, so that would hold of any page. */
const noSidewaysScroll = async page => {
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize().width);
};

test('domains & sites: a name is registered, proven, monitored, observed and removed, and every refusal says what to do', async ({ page }, info) => {
  const sent = [];
  page.on('request', request => {
    const { pathname } = new URL(request.url());
    if (pathname.startsWith('/api/assets/v1/sites') && request.method() !== 'GET') sent.push(`${request.method()} ${pathname.split('/').at(-1)}`);
  });
  await openPopulated(page, '/workspace/assets/sites');
  await expect(heading(page)).toHaveText('Domains & sites');
  const list = page.getByRole('region', { name: 'Your sites' });
  await expect(list).toContainText('example-fixture.com');
  await expect(list).toContainText('2 medium, 4 low');
  await expect(list).toContainText('Not yet proven');
  await shoot(page, info, 'sites');
  /* The workspace's own sites come first; registering another waits behind its name, with what is and is not read. */
  await page.getByText('Register another site').click();
  await expect(page.getByText('No scan of arbitrary addresses is offered', { exact: false })).toBeVisible();

  /* A name that is an address is refused in the page's words, beside its field. */
  const name = page.getByRole('textbox', { name: 'Name' });
  await page.getByRole('combobox', { name: 'Kind' }).selectOption('host');
  await name.fill('https://www.new-fixture.com/shop');
  await page.getByRole('button', { name: 'Register', exact: true }).click();
  await expect(page.getByRole('alert')).toContainText('Enter the name alone, without https://');
  await expect(name).toHaveAttribute('aria-invalid', 'true');
  await name.fill('www.new-fixture.com');
  await page.getByRole('button', { name: 'Register', exact: true }).click();
  const site = page.getByRole('region', { name: 'www.new-fixture.com' });
  await expect(site.getByRole('heading', { name: 'www.new-fixture.com', level: 2 })).toBeFocused();
  await expect(page).toHaveURL(new RegExp(`\\?site=${siteFixtures.REGISTERED}$`));

  /* Nothing to verify until a challenge is issued; then its instructions are shown once, and gone once it is proven. */
  await expect(site.getByRole('combobox', { name: 'Method' }).locator('option')).toHaveText(['DNS TXT record', 'File served over HTTPS']);
  await expect(site.getByRole('button', { name: /^Observe now/ })).toHaveCount(0);
  await site.getByRole('button', { name: 'Verify' }).click();
  await expect(site.getByRole('alert')).toContainText('There is no open challenge to verify');
  await site.getByRole('button', { name: 'Issue a challenge' }).click();
  await expect(site.getByRole('heading', { name: 'Publish this DNS TXT record' })).toBeFocused();
  await expect(site).toContainText('_nebulavisory-challenge.www.new-fixture.com');
  await expect(site).toContainText(siteFixtures.TOKEN);
  await expect(site).toContainText('kept nowhere');
  await noGraveViolation(page);
  await shoot(page, info, 'sites-challenge');
  await site.getByRole('button', { name: 'Verify' }).click();
  await expect(site.getByText(siteFixtures.TOKEN, { exact: false })).toHaveCount(0);
  await expect(site).toContainText('Proof stands until');
  await expect(page.getByText('Prove you control it next.')).toHaveCount(0);

  /* No check is chosen for the owner: none is approved that was not. */
  const steps = site.getByRole('list', { name: 'Where www.new-fixture.com stands' });
  await expect(steps.getByRole('listitem').nth(1)).toContainText('Control proven, done');
  await expect(steps.locator('[aria-current="step"]')).toContainText('Policy approved');
  const checks = site.getByRole('group', { name: 'Checks it allows' }).getByRole('checkbox');
  await expect(checks).toHaveCount(3);
  for (const check of await checks.all()) await expect(check).not.toBeChecked();
  await site.getByRole('button', { name: 'Approve policy' }).click();
  await expect(site).toContainText('Choose at least one check.');
  await expect(checks.first()).toBeFocused();
  for (const check of await checks.all()) await check.check();
  /* A policy outside the plane's bounds never leaves the page; one within them is approved and said. */
  await site.getByRole('spinbutton', { name: /^Hours between reads/ }).fill('0');
  await site.getByRole('spinbutton', { name: /^Observations in any 24 hours/ }).fill('25');
  await site.getByRole('button', { name: 'Approve policy' }).click();
  await expect(site).toContainText('Enter a whole number from 1 to 168.');
  await expect(site).toContainText('Enter a whole number from 1 to 24.');
  await expect(site.getByRole('spinbutton', { name: /^Hours between reads/ })).toBeFocused();
  expect(sent.filter(one => one === 'POST policy')).toEqual([]);
  await site.getByRole('spinbutton', { name: /^Hours between reads/ }).fill('24');
  await site.getByRole('spinbutton', { name: /^Observations in any 24 hours/ }).fill('3');
  await site.getByRole('button', { name: 'Approve policy' }).click();
  await expect(site.getByRole('button', { name: 'Revoke policy' })).toBeVisible();
  await expect(site.getByRole('heading', { name: 'www.new-fixture.com', level: 2 })).toBeFocused();
  await expect(steps.locator('[aria-current="step"]')).toContainText('3 checks without a current reading. Choose Observe now.');

  /* Observed: what was read is shown and judged; what could not be read says so, and concludes nothing. */
  await site.getByRole('button', { name: 'Observe now: TLS certificate' }).click();
  await expect(site).toContainText('CN=www.new-fixture.com');
  await expect(site.getByRole('listitem').filter({ hasText: 'CN=www.new-fixture.com' })).toContainText('Last read');
  await expect(site).toContainText('The certificate last read ends within 14 days');
  /* Read, it is not offered again until its interval has passed, and the page says from when. */
  const again = site.getByRole('button', { name: 'Observe now: TLS certificate' });
  await expect(again).toHaveAttribute('aria-disabled', 'true');
  await expect(again).toHaveAccessibleDescription(/^It may be read again from /);
  const asked = sent.length;
  await again.click({ force: true });
  expect(sent.length, 'nothing is asked before then').toBe(asked);
  await site.getByRole('button', { name: 'Observe now: DNS email policy' }).click();
  await expect(site.getByRole('region', { name: 'Medium, 2' })).toContainText('No SPF record is published');
  await expect(site.getByRole('region', { name: 'Low, 1' })).toContainText('DMARC only monitors');
  await site.getByRole('button', { name: 'Observe now: Security headers' }).click();
  await expect(site).toContainText('Could not be read');
  await expect(site.getByRole('listitem').filter({ hasText: 'The security headers the site\'s home page sends.' })).toContainText('Last tried');
  /* What was tried is read when it is opened, a page at a time: each try with what came of it. */
  const history = site.locator('details').filter({ has: page.locator('summary[aria-label="History: TLS certificate"]') });
  await history.locator('summary').click();
  await expect(history).toContainText('Found: The certificate last read ends within 14 days.');
  await history.getByRole('button', { name: 'Show older' }).click();
  await expect(history).toContainText('Never finished: no answer was recorded');
  await expect(history).toContainText('Found: The certificate last read ends within 14 days.');
  await expect(history.getByRole('button', { name: 'Show older' })).toHaveCount(0);
  await noGraveViolation(page);
  await shoot(page, info, 'sites-observed');

  /* Removing asks first, and Escape sends nothing. */
  await site.getByRole('button', { name: 'Remove site' }).click();
  const dialog = page.getByRole('dialog', { name: 'Remove www.new-fixture.com?' });
  await expect(dialog.getByRole('button', { name: 'Cancel' })).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(dialog).toHaveCount(0);
  expect(sent.filter(one => one.startsWith('DELETE'))).toEqual([]);
  await site.getByRole('button', { name: 'Remove site' }).click();
  await dialog.getByRole('button', { name: 'Remove', exact: true }).click();
  await expect(site).toHaveCount(0);
  await expect(page.getByRole('heading', { name: 'Your sites' })).toBeFocused();
  await expect(list).not.toContainText('www.new-fixture.com');

  /* A host whose file is not there keeps the value it was shown, to publish and verify again; nothing is monitored before it is proven. */
  await page.getByRole('button', { name: 'Open shop.example-fixture.com' }).click();
  const shop = page.getByRole('region', { name: 'shop.example-fixture.com' });
  await shop.getByRole('combobox', { name: 'Method' }).selectOption('https_well_known');
  await shop.getByRole('button', { name: 'Issue a challenge' }).click();
  await expect(shop.getByRole('heading', { name: 'Serve this file over HTTPS' })).toBeFocused();
  await shop.getByRole('button', { name: 'Verify' }).click();
  await expect(shop.getByRole('alert')).toContainText('Nothing was found where the challenge asks. Publish its value exactly as it was shown');
  await expect(shop.getByText(siteFixtures.TOKEN, { exact: false })).toBeVisible();
  await expect(shop.getByRole('button', { name: 'Issue a new challenge' })).toBeVisible();
  await expect(shop.getByRole('button', { name: 'Approve policy' })).toHaveCount(0);
  /* Left and opened again: the challenge is still open, its value is not shown twice, and the page says both. */
  await shop.getByRole('button', { name: 'Close' }).click();
  await page.getByRole('button', { name: 'Open shop.example-fixture.com' }).click();
  await expect(shop).toContainText('A challenge (File served over HTTPS) is open until');
  /* On a phone the site is a page of its own: the system's Back returns to the list, not out of the page. */
  if (isPhone(info)) {
    await expect(list).toBeHidden();
    await page.goBack();
    await expect(list).toBeVisible();
    await page.getByRole('button', { name: 'Open shop.example-fixture.com' }).click();
  }
  await expect(shop).toContainText('Its value cannot be shown again');
  await expect(shop.getByText(siteFixtures.TOKEN, { exact: false })).toHaveCount(0);
});

/* The site routes answered by a test's own store, over whatever the page was opened with. */
const serveSites = (page, store) => page.route(url => url.pathname.startsWith('/api/assets/v1/sites'), route => {
  const request = route.request();
  const answer = store(request.url(), request.method(), request.postDataJSON());
  return route.fulfill({ status: answer.status, contentType: 'application/json', body: JSON.stringify(answer.body) });
});

test('domains & sites: an ended proof keeps what was last read, and what could not be judged is never a clean result', async ({ page }, info) => {
  await openPopulated(page, '/workspace');
  await serveSites(page, siteFixtures.siteStore({
    change: one => (one.assetId === siteFixtures.DOMAIN ? {
      ...one, state: 'expired', findings: one.findings.filter(found => found.class === 'dns_email_policy'),
      unjudged: [{ class: 'security_headers', reason: 'home_page_status' }],
      checks: one.checks.map(check => ({ ...check, current: false, reason: 'proof_ended', due: false }))
    } : one)
  }));
  await page.goto('/workspace/assets/sites');
  await expect(page.getByRole('region', { name: 'Your sites' })).toContainText('Proof expired. Last read: 1 medium, 1 low; 1 check not judged in full');
  await page.getByRole('button', { name: 'Open example-fixture.com' }).click();
  const site = page.getByRole('region', { name: 'example-fixture.com', exact: true });
  await expect(site.getByRole('list', { name: 'Where example-fixture.com stands' })).toContainText('The proof has ended, so nothing is read. Prove control again.');
  await expect(site).toContainText('Proof ended');
  await expect(site).toContainText('Anything shown below was last read while the proof stood.');
  await expect(site).toContainText('Security headers: Its headers were not judged');
  await expect(site).toContainText('Not all of this is what the site shows now.');
  await expect(site).toContainText('TLS certificate: The proof of control has ended, so what was read is history.');
  await expect(site.getByRole('button', { name: /^Observe now/ })).toHaveCount(0);
  await noGraveViolation(page);
  await shoot(page, info, 'sites-expired');

  await page.goto('/workspace/neural');
  await page.getByRole('group', { name: 'Experience' }).getByRole('button', { name: 'Security Assessments' }).click();
  const card = page.getByRole('region', { name: 'How this workspace\'s sites are assessed' });
  await expect(card).toContainText('2 sites (1 not proven), 3 checks (0 current) and 2 findings.');
  await card.getByRole('group', { name: 'View' }).getByRole('button', { name: 'List' }).click();
  await expect(card.locator('.ws-neural-list')).toContainText('nothing found in what was read, not judged in full, not current');
});

test('domains & sites: reading on its own is the owner\'s to choose, and a suspension leaves only what was read', async ({ page }, info) => {
  await openPopulated(page, '/workspace');
  await serveSites(page, siteFixtures.siteStore());
  await page.goto(`/workspace/assets/sites?site=${siteFixtures.DOMAIN}`);
  const site = page.getByRole('region', { name: 'example-fixture.com', exact: true });
  await expect(site).toContainText('Read only when you choose Observe now.');
  await expect(site).toContainText('Prove it again before it ends');
  /* Off until it is chosen, and it says what stops it. */
  const own = site.getByRole('checkbox', { name: /^Read these checks on their own/ });
  await expect(own).not.toBeChecked();
  await expect(own).toHaveAccessibleDescription(/until the policy ends, you revoke it, you remove the site, or its proof ends/);
  await own.check();
  await site.getByRole('button', { name: 'Approve policy' }).click();
  await expect(site).toContainText('Read on its own as often as that, and when you choose Observe now.');
  await expect(site).toContainText('leave what you published in place');
  await expect(site).toContainText('From Mar 20, 2027');
  /* The form keeps the terms that stand, the choice among them. */
  await expect(own).toBeChecked();
  const history = site.locator('details').filter({ has: page.locator('summary[aria-label="History: TLS certificate"]') });
  await history.locator('summary').click();
  await history.getByRole('button', { name: 'Show older' }).click();
  await expect(history.getByText('on its own', { exact: true })).toHaveCount(1);
  await noGraveViolation(page);
  await shoot(page, info, 'sites-scheduled');

  await serveSites(page, siteFixtures.siteStore({ change: one => ({ ...one, suspended: one.assetId === siteFixtures.DOMAIN }) }));
  await page.reload();
  await expect(site).toContainText('The operator of this deployment has suspended reads of this site.');
  await expect(site.getByText('Suspended', { exact: true })).toBeVisible();
  for (const name of [/^Issue a/, /^Verify/, /^Observe now/]) await expect(site.getByRole('button', { name })).toHaveCount(0);
  await expect(site.getByRole('button', { name: 'Revoke policy' })).toBeVisible();
  await expect(site).toContainText('The certificate last read ends');
  await noGraveViolation(page);
  await shoot(page, info, 'sites-suspended');

  /* A deployment that reads only some sites says so of the others, and asks nobody to publish anything for them. */
  await serveSites(page, siteFixtures.siteStore({ change: one => ({ ...one, reads: one.assetId === siteFixtures.DOMAIN ? [] : ['control_proof', 'tls_certificate'] }) }));
  await page.reload();
  await expect(site).toContainText('This deployment does not read this site');
  for (const name of [/^Issue a/, /^Verify/, /^Observe now/]) await expect(site.getByRole('button', { name })).toHaveCount(0);
  await site.getByRole('button', { name: 'Close' }).click();
  await page.getByRole('button', { name: 'Open shop.example-fixture.com' }).click();
  await expect(page.getByRole('region', { name: 'shop.example-fixture.com' }).getByRole('button', { name: 'Issue a challenge' })).toBeVisible();
});

test('domains & sites: a refusal reads the site again, and a late read never draws over a newer answer', async ({ page }) => {
  await openPopulated(page, '/workspace');
  const store = siteFixtures.siteStore();
  const where = `/api/assets/v1/sites/${siteFixtures.DOMAIN}`;
  await serveSites(page, store);
  await page.goto(`/workspace/assets/sites?site=${siteFixtures.DOMAIN}`);
  const site = page.getByRole('region', { name: 'example-fixture.com', exact: true });
  await expect(site.getByRole('button', { name: 'Revoke policy' })).toBeVisible();

  /* The read asked for after a refusal is held, as it was answered before the revocation that overtakes it. */
  let release = null;
  await page.route(url => url.pathname === where, route => {
    if (route.request().method() !== 'GET' || release) return route.fallback();
    const { status, body } = store(where, 'GET');
    const answered = JSON.stringify(body);
    return new Promise(resolve => { release = () => resolve(route.fulfill({ status, contentType: 'application/json', body: answered })); });
  });
  await page.route(url => url.pathname === `${where}/observe`, route => {
    const { status, body } = siteFixtures.refuse(429, 'SITE_OBSERVATION_TOO_SOON');
    return route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
  });
  await site.getByRole('button', { name: 'Observe now: TLS certificate' }).click();
  await expect(site.getByRole('alert')).toContainText('a try counts whether or not it could be read');
  await expect.poll(() => release !== null).toBe(true);
  await site.getByRole('button', { name: 'Revoke policy' }).click();
  await expect(site).toContainText('No policy is approved');
  const late = page.waitForResponse(answer => new URL(answer.url()).pathname === where && answer.request().method() === 'GET');
  release();
  await late;
  await page.evaluate(() => new Promise(resolve => { requestAnimationFrame(() => requestAnimationFrame(resolve)); }));
  await expect(site).toContainText('No policy is approved');
  await expect(site.getByRole('button', { name: 'Revoke policy' })).toHaveCount(0);

  /* Nor does one asked for while an action is out: the challenge just issued stays shown, whatever an older answer says of it. */
  release = null;
  let issue = null;
  await page.route(url => url.pathname === `${where}/challenge`, route => {
    const { status, body } = store(`${where}/challenge`, 'POST', route.request().postDataJSON());
    return new Promise(resolve => { issue = () => resolve(route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) })); });
  });
  await site.getByRole('button', { name: 'Issue a challenge' }).click();
  await expect.poll(() => issue !== null).toBe(true);
  await comeBack(page);
  await expect.poll(() => release !== null).toBe(true);
  issue();
  await expect(site.getByText(siteFixtures.TOKEN, { exact: false })).toBeVisible();
  const older = page.waitForResponse(answer => new URL(answer.url()).pathname === where && answer.request().method() === 'GET');
  release();
  await older;
  await page.evaluate(() => new Promise(resolve => { requestAnimationFrame(() => requestAnimationFrame(resolve)); }));
  await expect(site.getByText(siteFixtures.TOKEN, { exact: false })).toBeVisible();
});

test('domains & sites: coming back reads the open site with the list, and a name being typed is kept', async ({ page }) => {
  await openPopulated(page, '/workspace');
  /* What the plane answers now: no site yet, then the fixture's, then the same with a proof that ended. */
  let store = () => ({ status: 200, body: { checks: 'on', sites: [] } });
  await serveSites(page, (...asked) => store(...asked));
  await page.goto('/workspace/assets/sites');
  await expect(page.getByText('Register a site', { exact: true })).toBeVisible();
  await page.getByRole('combobox', { name: 'Kind' }).selectOption('host');
  const name = page.getByRole('textbox', { name: 'Name' });
  await name.fill('www.half-');
  store = siteFixtures.siteStore();
  await comeBack(page);
  await expect(page.getByRole('button', { name: 'Open example-fixture.com' })).toBeVisible();
  await expect(page.getByText('Register another site', { exact: true })).toBeVisible();
  await expect(name).toBeFocused();
  await page.keyboard.type('typed');
  await expect(name).toHaveValue('www.half-typed');
  await expect(page.getByRole('combobox', { name: 'Kind' })).toHaveValue('host');
  /* Clearing it closes nothing; one registered with an answer that cannot be read is said, and read again with the rest. */
  await name.fill('');
  await expect(name).toBeVisible();
  await name.fill('www.new-fixture.com');
  const registered = store;
  store = (...asked) => { const answer = registered(...asked); return asked[1] === 'POST' ? { ...answer, body: {} } : answer; };
  await page.getByRole('button', { name: 'Register', exact: true }).click();
  await expect(page.getByRole('status').filter({ hasText: 'The site was registered, and the answer could not be read.' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Open www.new-fixture.com' })).toBeVisible();
  await expect(name).toHaveValue('');

  await page.goto(`/workspace/assets/sites?site=${siteFixtures.DOMAIN}`);
  const site = page.getByRole('region', { name: 'example-fixture.com', exact: true });
  await expect(site).toContainText('As read');
  await expect(site.getByRole('button', { name: /^Observe now/ }).first()).toBeVisible();
  store = siteFixtures.siteStore({ change: one => ({ ...one, state: one.state === 'verified' ? 'expired' : one.state }) });
  await page.clock.setFixedTime(POPULATED_AT);
  await page.reload();
  await expect(site.getByText('Proof expired', { exact: true })).toBeVisible();
  store = siteFixtures.siteStore();
  await comeBack(page);
  await expect(site.getByText('Proof expired', { exact: true })).toHaveCount(0);
  await expect(site.getByRole('button', { name: /^Observe now/ }).first()).toBeVisible();
  /* New terms open the form anew, so the focus goes to the site's name and not to nothing. */
  await site.getByRole('button', { name: 'Approve policy' }).press('Enter');
  await expect(site.getByRole('heading', { name: 'example-fixture.com', level: 2 })).toBeFocused();
});

test('domains & sites: where the deployment reads no site, it says so and asks nobody to publish anything', async ({ page }, info) => {
  await openPopulated(page, '/workspace');
  await serveSites(page, siteFixtures.siteStore({ checks: 'off' }));
  await page.goto('/workspace/assets/sites');
  const off = 'Site checks are off in this deployment.';
  await expect(page.getByText(off, { exact: false }).first()).toBeVisible();
  await page.getByText('Register another site').click();
  await page.getByRole('combobox', { name: 'Kind' }).selectOption('host');
  await page.getByRole('textbox', { name: 'Name' }).fill('www.new-fixture.com');
  await page.getByRole('button', { name: 'Register', exact: true }).click();
  const site = page.getByRole('region', { name: 'www.new-fixture.com' });
  await expect(site).toContainText(off);
  await expect(page.getByText('Prove you control it next.')).toHaveCount(0);
  for (const name of [/^Issue a/, /^Verify/, /^Observe now/]) await expect(site.getByRole('button', { name })).toHaveCount(0);
  await noGraveViolation(page);
  await shoot(page, info, 'sites-checks-off');
});

test('domains & sites: an outage, a lapsed session and an unknown site are each said, and nothing reads as empty', async ({ page }) => {
  await openPopulated(page, '/workspace');
  let failing = true;
  const outage = siteFixtures.refuse(503, 'ASSETS_UNAVAILABLE');
  await page.route(url => url.pathname === '/api/assets/v1/sites', route => (failing
    ? route.fulfill({ status: outage.status, contentType: 'application/json', body: JSON.stringify(outage.body) }) : route.fallback()));
  await page.goto('/workspace/assets/sites');
  const alert = page.getByRole('alert').filter({ has: page.getByRole('button', { name: 'Try again' }) });
  await expect(alert).toContainText('Sites cannot be reached just now, so it is not known whether anything changed.');
  failing = false;
  await alert.getByRole('button', { name: 'Try again' }).click();
  await expect(page.getByRole('region', { name: 'Your sites' })).toContainText('example-fixture.com');
  /* Read again and not answered, the list stays, and is said to be of the read before. */
  failing = true;
  await page.getByRole('button', { name: 'Read this workspace\'s sites again' }).click();
  await expect(page.getByRole('alert')).toContainText('What is shown is from the read before');
  await expect(page.getByRole('region', { name: 'Your sites' })).toContainText('example-fixture.com');
  failing = false;
  await page.getByRole('button', { name: 'Read this workspace\'s sites again' }).click();
  await expect(page.getByRole('alert')).toHaveCount(0);

  await page.route(url => url.pathname.endsWith('/challenge'), route => route.fulfill({
    status: 401, contentType: 'application/json', body: JSON.stringify(siteFixtures.refuse(401, 'ACCOUNT_SIGNED_OUT').body)
  }));
  await page.getByRole('button', { name: 'Open example-fixture.com' }).click();
  const site = page.getByRole('region', { name: 'example-fixture.com', exact: true });
  await expect(site.getByRole('combobox', { name: 'Method' }).locator('option')).toHaveText(['DNS TXT record']);
  await site.getByRole('button', { name: 'Issue a challenge' }).click();
  await expect.poll(() => page.evaluate(() => window.__calls.reauthenticate)).toBe(1);

  await page.goto('/workspace/assets/sites?site=7d1b2c3d-0000-4000-8000-0000000009ff');
  await expect(page.getByRole('alert')).toContainText('This workspace has no such site.');
});

test('neural says when the repository chosen in its filter is being read or could not be, and choosing it again asks again', async ({ page }) => {
  await openPopulated(page, '/workspace/neural');
  const [, , mobileApp] = fixtures.REPOSITORIES;
  let asked = 0;
  await page.route(url => url.pathname === `/api/code-security/v1/assets/${mobileApp.assetId}/relationships`, route => { asked += 1; return route.fallback(); });
  const card = page.getByRole('region', { name: 'How this workspace connects' });
  await openFilters(card);
  const repository = card.getByRole('combobox', { name: 'Repository' });
  await repository.selectOption(mobileApp.assetId);
  await expect(card.getByRole('alert')).toContainText(`${mobileApp.fullName}: Connected assets are unavailable right now.`);
  /* It was asked for and is not among what is shown, so that is said beside the whole too. */
  await repository.selectOption('all');
  await expect(card.getByRole('alert')).toContainText(mobileApp.fullName);
  await repository.selectOption(mobileApp.assetId);
  await expect.poll(() => asked).toBe(2);
  /* Tried again where it stands, so the button pressed keeps the focus; once it is read, the card's title takes it. */
  const retry = card.getByRole('alert').getByRole('button', { name: 'Try again' });
  await retry.press('Enter');
  await expect.poll(() => asked).toBe(3);
  await expect(retry).toBeFocused();
  const readable = fixtures.answer(`http://fixture.test/api/code-security/v1/assets/${fixtures.REPOSITORIES[0].assetId}/relationships`).body;
  await page.route(url => url.pathname === `/api/code-security/v1/assets/${mobileApp.assetId}/relationships`, route => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ...readable, assetId: mobileApp.assetId }) }));
  await retry.press('Enter');
  await expect(card.getByRole('alert')).toHaveCount(0);
  await expect(card.getByRole('heading', { name: 'How this workspace connects' })).toBeFocused();
});

test('neural never takes a read that failed for a missing record or a missing relation, and dates what it shows by its oldest read', async ({ page }, info) => {
  const [payments, , mobileApp] = fixtures.REPOSITORIES;
  const card = page.getByRole('region', { name: 'How this workspace connects' });
  const lost = `finding:${mobileApp.assetId}/f-1`;
  await openPopulated(page, `/workspace/neural?open=${mobileApp.assetId}&view=list&node=${lost}`);
  await expect(card.getByRole('alert')).toContainText(`${mobileApp.fullName}: Connected assets are unavailable right now.`);
  await expect(card).toContainText('It may be of a repository that could not be read, as said above.');

  /* A path asked to a record that could not be read is not one that no relation makes; a phone's detail says why too. */
  await page.goto(`/workspace/neural?open=${payments.assetId},${mobileApp.assetId}&view=list&node=finding:${payments.assetId}/f-sql-1&to=${lost}`);
  const finding = page.getByRole('complementary', { name: 'Title f-sql-1' });
  await expect(finding).toContainText('The record this address asks for is not in what was read, so how the two are joined is not known.');
  await expect(finding).not.toContainText('No recorded relation joins them.');
  await expect(card.getByRole('alert').filter({ hasText: mobileApp.fullName })).toBeVisible();
  await expect(card.getByRole('button', { name: 'Read the repositories and those opened again' })).toBeVisible();
  await noGraveViolation(page);
  await shoot(page, info, 'neural-unread');

  /* A record of the path takes the focus with it, wherever the detail stands; a package that nothing holds is said to be joined by nothing, where the focus goes. */
  const at = `/api/code-security/v1/assets/${payments.assetId}/relationships`;
  const document_ = structuredClone(fixtures.answer(`http://fixture.test${at}`).body);
  const lodash = document_.nodes.find(one => one.kind === 'package' && one.facts.name === 'lodash');
  await page.route(url => url.pathname === at, route => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ...document_, edges: document_.edges.filter(edge => edge.source !== lodash.id && edge.target !== lodash.id) }) }));
  await page.goto(`/workspace/neural?open=${payments.assetId}&view=list&node=finding:${payments.assetId}/f-sql-1`);
  const toward = finding.getByRole('combobox', { name: 'How it is joined to' });
  const joinedTo = async name => toward.selectOption({ label: ((await toward.locator('option').filter({ hasText: name }).first().textContent()) ?? '').trim() });
  await joinedTo('lodash');
  await expect(finding).toContainText('No recorded relation joins them.');
  await finding.getByRole('button', { name: 'Look among inferred relations too' }).press('Enter');
  await expect(finding.getByText('Nothing read joins them, by a record or by a rule.')).toBeFocused();
  await joinedTo('src/db.js');
  await finding.getByRole('list', { name: /^Path in/ }).getByRole('button').last().press('Enter');
  await expect(page.getByRole('complementary').getByRole('heading', { level: 3 })).toBeFocused();
  await expect(page.getByRole('complementary')).toContainText('src/db.js');

  /* Coming back long after reads all of it again; a repository that cannot be is named, and what is shown keeps its own time. */
  await page.goto(`/workspace/neural?open=${payments.assetId}&view=list`);
  await expect(card.getByRole('region', { name: 'Findings, 3' })).toBeVisible();
  const asRead = await card.locator('.ws-fresh time').getAttribute('datetime');
  await page.route(url => url.pathname === at, route => route.fulfill({ status: 500, contentType: 'application/json', body: '{}' }));
  await comeBack(page);
  await expect(card.getByRole('alert')).toContainText(new RegExp(`^${payments.fullName}: .* What is shown is from the read before`));
  await expect(card.locator('.ws-fresh')).toContainText('Shown as read');
  expect(await card.locator('.ws-fresh time').getAttribute('datetime')).toBe(asRead);
  await expect(card.getByRole('region', { name: 'Findings, 3' })).toBeVisible();

  /* A record that a later read no longer holds, as a package of an earlier scan: said aloud, and the focus is not left on nothing. */
  let gone = false;
  await page.route(url => url.pathname === at, route => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(gone
    ? { ...document_, nodes: document_.nodes.filter(one => one.id !== lodash.id), edges: document_.edges.filter(edge => edge.source !== lodash.id && edge.target !== lodash.id) } : document_) }));
  await page.clock.setFixedTime(POPULATED_AT);
  await page.goto(`/workspace/neural?open=${payments.assetId}&view=list&node=${encodeURIComponent(lodash.id)}`);
  const held = page.getByRole('complementary', { name: /^lodash/ });
  await held.getByRole('combobox', { name: 'How it is joined to' }).focus();
  gone = true;
  await comeBack(page);
  await expect(card.getByRole('status').filter({ hasText: /^lodash@4\.17\.20 is not in what was just read, so it is no longer in focus\.$/ })).toHaveCount(1);
  await expect(card).toContainText('It may be of an earlier scan than the one read');
  await expect(card.getByRole('heading', { name: 'How this workspace connects' })).toBeFocused();
});

/*
 * That there is nothing here for the reader any more is an answer and no failed read: nothing of what was shown before
 * is left on the page. A sign-in that is only to be confirmed again has ended nothing, and takes nothing away.
 */
const TO_CONFIRM = { status: 401, body: { code: 'ACCOUNT_REVERIFY', error: 'Confirm your sign-in to continue.' } };
const ENDED = [
  { status: 401, body: { code: 'ACCOUNT_SIGNED_OUT', error: 'You are signed out.' } },
  { status: 403, body: { code: 'ASSET_OWNER_ONLY', error: 'Only the owner can do this.' } },
  { status: 404, body: { code: 'ASSET_NOT_FOUND', error: 'No such asset.' } }
];
/* Answers one address with what `now.answer` holds, or as the fixture does while it holds nothing. */
async function answerWith(page, pathname) {
  const now = { answer: null, asked: 0 };
  await page.route(url => url.pathname === pathname, route => {
    now.asked += 1;
    return now.answer ? route.fulfill({ status: now.answer.status, contentType: 'application/json', body: JSON.stringify(now.answer.body) }) : route.fallback();
  });
  return now;
}

test('neural takes away a repository\'s records once the service answers that it is not the workspace\'s any more', async ({ page }, info) => {
  const [payments] = fixtures.REPOSITORIES;
  await openPopulated(page, '/workspace');
  const read = await answerWith(page, `/api/code-security/v1/assets/${payments.assetId}/relationships`);
  const card = page.getByRole('region', { name: 'How this workspace connects' });
  const again = card.getByRole('button', { name: 'Read the repositories and those opened again' });
  for (const ended of ENDED) {
    read.answer = null;
    await page.goto(`/workspace/neural?open=${payments.assetId}&view=list&node=finding:${payments.assetId}/f-sql-1`);
    const finding = page.getByRole('complementary', { name: 'Title f-sql-1' });
    await expect(finding).toContainText('src/db.js');
    read.answer = TO_CONFIRM;
    await again.click();
    await expect(card.getByRole('alert').filter({ hasText: payments.fullName })).toContainText('What is shown is from the read before, and may no longer be so.');
    await expect(finding, 'a sign-in to be confirmed again takes nothing away').toBeVisible();
    read.answer = ended;
    await again.click();
    await expect(card.getByRole('alert').filter({ hasText: payments.fullName })).toContainText('What was shown before is not kept here.');
    await expect(finding).toHaveCount(0);
    await expect(card, `${ended.status} leaves nothing of what was read`).not.toContainText(/f-sql|src\/db\.js|lodash/);
    await expect(card, 'what the workspace lists stays').toContainText('6 records and 5 relations, with no repository opened.');
    await expect(again).toBeFocused();
  }
  await shoot(page, info, 'neural-repository-gone');
  /* Asked for once more and answered, it is there again. */
  read.answer = null;
  await card.getByRole('alert').getByRole('button', { name: 'Try again' }).click();
  await expect(card.getByRole('alert')).toHaveCount(0);
  await expect(card).toContainText('with 1 repository opened.');
});

test('neural takes the whole of either picture away once the service answers that there is nothing here any more', async ({ page }, info) => {
  const [payments] = fixtures.REPOSITORIES;
  await openPopulated(page, '/workspace');
  const pictures = [
    ['/api/assets/v1/overview', `/workspace/neural?open=${payments.assetId}&view=list`, 'How this workspace connects', 'Read the repositories and those opened again', payments.fullName],
    ['/api/assets/v1/sites', '/workspace/neural?experience=assessments&view=list', 'How this workspace\'s sites are assessed', 'Read this workspace\'s sites again', 'example-fixture.com']
  ];
  for (const [where, address, name, button, shown] of pictures) {
    const read = await answerWith(page, where);
    const card = page.getByRole('region', { name });
    for (const ended of ENDED) {
      read.answer = null;
      await page.goto(address);
      await expect(card).toContainText(shown);
      if (where.endsWith('overview')) await expect(card).toContainText('with 1 repository opened.');
      read.answer = ended;
      await card.getByRole('button', { name: button }).press('Enter');
      const said = page.getByRole('main').getByRole('alert');
      await expect(said).toContainText('What was shown before is not kept here.');
      await expect(card).toHaveCount(0);
      await expect(page.getByRole('main'), `${ended.status} from ${where} leaves nothing of it`).not.toContainText(/octo-owner|f-sql|lodash|example-fixture/);
      await expect(said.getByRole('button', { name: 'Try again' }), 'the button that asked is gone with the picture').toBeFocused();
      await noGraveViolation(page);
    }
    await shoot(page, info, `neural-gone-${where.split('/').at(-1)}`);
    /* Listed again, the workspace's repositories are there, and what was read of them before is not. */
    read.answer = null;
    await page.getByRole('main').getByRole('button', { name: 'Try again' }).click();
    await expect(card).toContainText(shown);
    if (where.endsWith('overview')) await expect(card).toContainText('with no repository opened.');
  }
});

test('the overview, assurance and the sites keep nothing of an answer that has ended', async ({ page }) => {
  await openPopulated(page, '/workspace');
  const pages = [
    ['/api/code-security/v1/posture', '/workspace', 'Open findings by repository', 'Read again: the figures'],
    ['/api/code-security/v1/assurance', '/workspace/security/code/assurance', 'What can be relied on now', 'Read which results still stand again'],
    ['/api/assets/v1/sites', '/workspace/assets/sites', 'Your sites', 'Read this workspace\'s sites again']
  ];
  for (const [where, address, name, button] of pages) {
    const read = await answerWith(page, where);
    await page.goto(address);
    const part = page.getByRole('region', { name });
    const held = where.endsWith('sites') ? part.getByRole('listitem') : part;
    await expect(held.first()).toBeVisible();
    [read.answer] = ENDED.slice(-1);
    await page.getByRole('button', { name: button }).press('Enter');
    await expect(page.getByRole('main').getByRole('alert').filter({ hasText: 'What was shown before is not kept here.' }).first()).toBeVisible();
    await expect(held, `nothing of ${where} is left`).toHaveCount(0);
    expect(await page.evaluate(() => document.activeElement !== document.body), `the focus is not lost at ${address}`).toBe(true);
  }
});

test('the pages that read again by themselves keep nothing of an answer that has ended', async ({ page }) => {
  const [payments] = fixtures.REPOSITORIES;
  await followable(page);
  await openPopulated(page, '/workspace');
  const heard = () => tell(page, 'open');
  const region = name => page.getByRole('region', { name, exact: true });
  /* What is refused, the page, what of it is shown there, and what has the page read again: the reader, the service's own word, or a scan that is still going. */
  const pages = [
    ['/api/assets/v1/activity', '/workspace/activity', region('Recorded activity'), () => page.getByRole('button', { name: 'Read again', exact: true }).press('Enter')],
    [`/api/code-security/v1/assets/${payments.assetId}/dependencies`, '/workspace/security/code/dependencies', region(payments.fullName).getByRole('heading', { name: 'Known advisories' }), heard],
    ['/api/code-security/v1/scans', '/workspace/security/code/scans', page.getByRole('list', { name: 'Scans of octo-owner/infra, newest first' }), () => {}],
    ['/api/code-security/v1/scans', '/workspace/security/code', region(`Scans of ${payments.fullName}`).getByRole('listitem'), heard],
    ['/api/code-security/v1/findings', '/workspace/security/code', region('Repositories'), heard],
    ['/api/assets/v1/overview', '/workspace/security/code', page.getByRole('combobox', { name: 'Selected repository' }), heard]
  ];
  for (const [where, address, held, again] of pages) {
    const read = await answerWith(page, where);
    await page.goto(address);
    await expect(held.first(), `${where} is shown at ${address}`).toBeVisible();
    for (const [answer, isKept] of [[TO_CONFIRM, true], [ENDED.at(-1), false]]) {
      const before = read.asked;
      read.answer = answer;
      await again();
      await expect.poll(() => read.asked, `${where} is asked again at ${address}`).toBeGreaterThan(before);
      if (isKept) await expect(held.first(), 'a sign-in to be confirmed again takes nothing away').toBeVisible();
      else await expect(held, `nothing of ${where} is left at ${address}`).toHaveCount(0);
    }
    await expect(page.getByRole('main').getByRole('alert').filter({ hasText: 'What was shown before is not kept here.' }).first()).toBeVisible();
    read.answer = null;
  }
});

/* The older records are refused: the reader's access may have ended with them, so the page asks once more for what it shows. */
test('activity asks again for what it shows when older records are refused, and keeps nothing once that is refused too', async ({ page }) => {
  let ended = false;
  let whole = 0;
  await openPopulated(page, '/workspace');
  await page.route(url => url.pathname === '/api/assets/v1/activity', route => {
    const isOlder = new URL(route.request().url()).searchParams.has('before');
    if (!isOlder) whole += 1;
    if (isOlder || ended) return route.fulfill({ status: 403, contentType: 'application/json', body: JSON.stringify(ENDED[1].body) });
    return route.fulfill({ contentType: 'application/json', body: JSON.stringify({ ...fixtures.ACTIVITY, ...pagedActivity(route.request().url()) }) });
  });
  await page.goto('/workspace/activity');
  const card = page.getByRole('region', { name: 'Recorded activity' });
  await card.getByRole('button', { name: /older records/ }).click();
  await expect.poll(() => whole).toBe(2);
  await expect(card.getByRole('listitem').first(), 'what is still the reader\'s stays').toBeVisible();
  ended = true;
  await card.getByRole('button', { name: /older records/ }).click();
  await expect(page.getByRole('main').getByRole('alert')).toContainText('What was shown before is not kept here.');
  await expect(card).toHaveCount(0);
});

test('neural switches to security assessments, where only proven sites are linked', async ({ page }, info) => {
  await openPopulated(page, '/workspace/neural');
  const experience = page.getByRole('group', { name: 'Experience' });
  await expect(experience.getByRole('button', { name: 'Code Security' })).toHaveAttribute('aria-pressed', 'true');
  await experience.getByRole('button', { name: 'Security Assessments' }).click();
  await expect(experience.getByRole('button', { name: 'Security Assessments' })).toHaveAttribute('aria-pressed', 'true');
  const card = page.getByRole('region', { name: 'How this workspace\'s sites are assessed' });
  await expect(card).toContainText('2 sites (1 not proven), 3 checks (3 current) and 6 findings.');
  if (!isPhone(info)) {
    await expect(card.locator('.ws-neural-node')).toHaveCount(13);
    await expect(card.locator('.ws-neural-edge')).toHaveCount(14);
    await expect(card.locator('.ws-neural-edge[data-basis="verified"]')).toHaveCount(1);
    await expect(card.locator('.ws-neural-edge[data-basis="observed"]')).toHaveCount(13);
    await shoot(page, info, 'neural-assessments-map');
  }
  /* By keyboard: the list, a finding, and the check that found it. */
  await card.getByRole('group', { name: 'View' }).getByRole('button', { name: 'List' }).focus();
  await page.keyboard.press('Enter');
  const list = card.locator('.ws-neural-list');
  await expect(card.getByRole('region', { name: 'Sites, 2' })).toContainText('Not yet proven: not linked, nothing is read');
  await list.getByRole('button', { name: /^No SPF record is published/ }).focus();
  await page.keyboard.press('Enter');
  const finding = page.getByRole('complementary', { name: 'No SPF record is published' });
  await expect(finding).toContainText('spf_missing');
  await expect(finding).toContainText('Why it matters');
  await expect(finding.getByRole('listitem').filter({ hasText: 'Found by:' })).toContainText('Held by the observation');
  await finding.getByRole('button', { name: /DNS email policy/ }).focus();
  await page.keyboard.press('Enter');
  const check = page.getByRole('complementary', { name: 'DNS email policy' });
  await expect(check.getByRole('heading', { name: 'DNS email policy' })).toBeFocused();
  await expect(check.getByRole('link', { name: /Open in Domains & sites/ })).toHaveAttribute('href', `/workspace/assets/sites?site=${siteFixtures.DOMAIN}`);
  await expect(list).not.toContainText(/[0-9a-f]{8}-[0-9a-f]{4}-/);
  await noGraveViolation(page);
  await shoot(page, info, 'neural-assessments-list');
  /* What proves the site and under what terms it is read are part of what is related. */
  await check.getByRole('button', { name: 'Monitoring policy' }).click();
  const policy = page.getByRole('complementary', { name: 'Monitoring policy' });
  await expect(policy).toContainText('Read only when you choose Observe now.');
  await policy.getByRole('button', { name: 'example-fixture.com' }).click();
  await expect(page.getByRole('complementary', { name: 'example-fixture.com' }).getByRole('listitem').filter({ hasText: 'Proven by:' })).toContainText(/DNS TXT record.*Verified/);
  /* One severity leaves its findings and what each hangs from; the address opens it again. */
  await leaveFocus(card);
  await openFilters(card);
  await card.getByRole('combobox', { name: 'Severity' }).selectOption('medium');
  await expect(card.getByRole('region', { name: 'Findings, 2' })).toBeVisible();
  await expect(card.getByRole('region', { name: 'Checks, 2' })).toBeVisible();
  await page.reload();
  await expect(card.getByRole('region', { name: 'Findings, 2' })).toBeVisible();
  /* The other experience opens as it is with nothing chosen: a site's filter means nothing there. */
  await experience.getByRole('button', { name: 'Code Security' }).click();
  await expect(page.getByRole('region', { name: 'How this workspace connects' })).toContainText('6 records and 5 relations');
  await expect(page).toHaveURL(/\/workspace\/neural(\?view=list)?$/);
});

test('neural\'s assessments say what was never read, what is history and what a deployment does not read', async ({ page }, info) => {
  await openPopulated(page, '/workspace');
  const unread = { observations: [], findings: [], unjudged: [] };
  const never = one => ({ class: one, current: false, reason: 'never_read', due: true, nextDue: null, lastAttempt: null });
  await serveSites(page, siteFixtures.siteStore({ change: one => (one.assetId === siteFixtures.DOMAIN ? { ...one, ...unread, checks: one.policy.classes.map(never) } : one) }));
  await page.goto('/workspace/neural?experience=assessments&view=list');
  const card = page.getByRole('region', { name: 'How this workspace\'s sites are assessed' });
  await expect(card).toContainText('3 checks (0 current, 3 not read yet) and 0 findings.');
  await expect(card.getByRole('region', { name: 'Checks, 3' })).toContainText('not read yet');
  await expect(card.getByRole('region', { name: 'Checks, 3' })).not.toContainText('nothing found');
  await noGraveViolation(page);
  await shoot(page, info, 'neural-assessments-unread');
  /* Read again and not answered: what is shown stays, and is said to be of the read before. */
  await page.route(url => url.pathname === '/api/assets/v1/sites', route => route.fulfill({ status: 503, contentType: 'application/json', body: JSON.stringify(siteFixtures.refuse(503, 'ASSETS_UNAVAILABLE').body) }), { times: 1 });
  await card.getByRole('button', { name: 'Read this workspace\'s sites again' }).click();
  await expect(card.getByRole('alert')).toContainText('What is shown is from the read before');
  await expect(card.getByRole('region', { name: 'Checks, 3' })).toBeVisible();
  await shoot(page, info, 'neural-assessments-stale');
  /* Where the deployment reads no site, that is said above what is drawn, and where there is nothing to draw. */
  await serveSites(page, siteFixtures.siteStore({ checks: 'off' }));
  await page.reload();
  await expect(card).toContainText('Site checks are off in this deployment.');
  await page.route(url => url.pathname === '/api/assets/v1/sites', route => route.fulfill({ status: 200, contentType: 'application/json', body: '{"checks":"off","sites":[]}' }));
  await page.reload();
  const none = page.getByRole('region', { name: 'No site to relate yet' });
  await expect(none).toContainText('Site checks are off in this deployment.');
  await expect(none).not.toContainText('prove you control it to start');
  await shoot(page, info, 'neural-assessments-none');
});

/*
 * A deployment that serves one half of the connected assets: every page of it works, nothing asks for the other half,
 * and the other half's pages are closed and say what they need. Drawn at 390 and 320 pixels too. Each is a test in a line
 * of its own, by which a report is held to have run it (scripts/qualification-record.js).
 */
function worksWithout(served, features, elsewhere, neural, closed) {
  return async ({ page }, info) => {
    const asked = [];
    page.on('request', request => { if (new URL(request.url()).pathname.startsWith('/api/')) asked.push(new URL(request.url()).pathname); });
    await openShell(page, '/workspace', () => ({ status: 200, body: workspaceContract({ ...FACTS, offered: features }) }), { populated: true });
    const steps = page.getByRole('region', { name: 'Next steps' });
    const domains = page.getByRole('region', { name: 'Domains & sites' });
    if (served === 'sites') {
      await expect(steps.locator('.ws-stepper-title')).toHaveText([/^Add a domain or site/, /^Prove you control it/, /^Approve passive checks/]);
      await expect(domains).toContainText('of 2 registered');
      await expect(page.getByRole('region', { name: 'Security posture' })).toHaveCount(0);
    } else {
      await expect(steps.locator('.ws-stepper-title')).toHaveCount(4);
      await expect(domains).toHaveCount(0);
      await expect(page.getByRole('region', { name: 'Security posture' })).toBeVisible();
    }
    await noGraveViolation(page);
    await noSidewaysScroll(page);
    await shoot(page, info, `overview-${served}-only`);
    /* Neural opens on what is served, with no switch to what is not. */
    await page.goto('/workspace/neural');
    await expect(page.getByRole('region', { name: neural })).toBeVisible();
    await expect(page.getByRole('group', { name: 'Experience' })).toHaveCount(0);
    await noGraveViolation(page);
    await shoot(page, info, `neural-${served}-only`);
    await page.goto('/workspace/activity');
    await expect(heading(page)).toHaveText('Activity');
    await page.waitForLoadState('networkidle');
    for (const [address, label] of closed) {
      await page.goto(address);
      await expect(heading(page)).toHaveText(label);
      await expect(page.locator('.ws-closed')).toContainText('Not available');
      await expect(page.locator('.ws-closed')).toContainText(/opens? once this deployment/);
      if (label !== 'Integrations') await expect(page.locator('.ws-closed')).toContainText('That is not the same as a clean result');
    }
    expect(asked.filter(path => elsewhere.test(path)), 'nothing is asked of the half that is not served').toEqual([]);
    expect(asked.length).toBeGreaterThan(3);
    if (isPhone(info)) return;
    for (const width of [390, 320]) {
      await page.setViewportSize({ width, height: 740 });
      for (const [address, name] of [['/workspace', 'overview'], ['/workspace/neural', 'neural']]) {
        await page.goto(address);
        await page.waitForLoadState('networkidle');
        await noSidewaysScroll(page);
        await shoot(page, info, `${name}-${served}-only-${width}`);
      }
    }
  };
}
test('a deployment that serves sites alone works without the other half, and says what is closed', worksWithout('sites', fixtures.SITE_FEATURES,
  /\/api\/(connections|repositories|overview|code-security)|\/api\/assets\/v1\/(?!sites|activity)/, 'How this workspace\'s sites are assessed',
  [['/workspace/assets', 'Assets'], ['/workspace/findings', 'Findings'], ['/workspace/security/code', 'Code review'], ['/workspace/management/integrations', 'Integrations']]));
test('a deployment that serves repositories alone works without the other half, and says what is closed', worksWithout('repositories', fixtures.REPOSITORY_FEATURES,
  /\/api\/assets\/v1\/sites/, 'How this workspace connects', [['/workspace/assets/sites', 'Domains & sites']]));

/* Closing a record goes back over the step that opened it, so one Back after it leaves the page: on a phone at both widths, and on a desktop, where opening adds no step. */
test('a record closed leaves no step behind for Back to cross', async ({ page }, info) => {
  const phone = isPhone(info);
  await openPopulated(page, '/workspace');
  const steps = () => page.evaluate(() => window.history.length);
  for (const width of phone ? [320, 390] : [null]) {
    if (width) await page.setViewportSize({ width, height: 800 });
    /* On a desktop the record stands beside the list: a finding's own row closes it, and Neural shows everything again. */
    const finding = page.locator('[data-finding$="/f-key-website"]');
    const button = name => page.getByRole('button', { name, exact: true });
    for (const [address, row, close, gone] of [
      ['/workspace/findings?severity=serious', finding, phone ? button('Back to the list') : finding, /finding=/],
      ['/workspace/assets/sites', button('Open shop.example-fixture.com'), button('Close'), /site=/],
      ['/workspace/neural?view=list', page.locator('.ws-neural-list button').filter({ hasText: /octo-owner\/payments-api/ }).first(), button(phone ? 'Back to the records' : 'Show everything'), /node=/]
    ]) {
      const what = `${address} at ${width ?? 'desktop'}`;
      const shut = async () => {
        /* Pressed twice in a hurry, it goes back once. */
        if (phone) await close.evaluate(one => { one.click(); one.click(); });
        else await close.click();
        await expect(page).not.toHaveURL(gone);
        await expect(row).toBeVisible();
      };
      await page.goto('/workspace');
      await page.goto(address);
      await expect(row).toBeVisible();
      const before = await steps();
      for (let time = 0; time < 2; time += 1) {
        await row.click();
        await expect(page).toHaveURL(gone);
        await shut();
        if (phone) {
          await expect(address.endsWith('sites') ? page.getByRole('heading', { name: 'Your sites' }) : row).toBeFocused();
          await expect(page.locator(':focus')).toBeInViewport();
        }
      }
      expect(await steps(), `${what}: at most the way forward is kept`).toBe(before + (phone ? 1 : 0));
      /* Forward opens it again, a reload keeps it, and closing it then goes back all the same. */
      if (phone) {
        await page.goForward();
        await expect(page).toHaveURL(gone);
        await page.reload();
        await shut();
      }
      await page.goBack();
      await expect(page, `${what}: one Back`).toHaveURL(/\/workspace$/);
      if (!phone) continue;
      /* From far down a long list: what takes the focus stays in view, for the browser does not scroll back on its own after it. */
      await page.goto(address);
      await page.addStyleTag({ content: 'main li{margin-top:1200px}' });
      await row.click();
      await expect(page).toHaveURL(gone);
      await shut();
      await page.evaluate(() => new Promise(resolve => { requestAnimationFrame(() => requestAnimationFrame(resolve)); }));
      await expect(page.locator(':focus'), `${what}: the way back from far down`).toBeInViewport();
      await page.goto('/workspace');
    }
  }
  /* A record the address named has no list of this visit before it: closing it shows the list in its place, and Back leaves. */
  await page.goto(`/workspace/assets/sites?site=${siteFixtures.DOMAIN}`);
  await page.getByRole('button', { name: 'Close', exact: true }).click();
  await expect(page).toHaveURL(/\/workspace\/assets\/sites$/);
  await page.goBack();
  await expect(page).toHaveURL(/\/workspace$/);
});

test('domains & sites and the assessments neural reflow at 390 and 320 pixels', async ({ page }, info) => {
  test.skip(isPhone(info), 'the sizes are set here; once is enough');
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await openPopulated(page, '/workspace');
  for (const [width, height, size] of [[390, 844, '390'], [320, 640, '320']]) {
    await page.setViewportSize({ width, height });
    await page.goto(`/workspace/assets/sites?site=${siteFixtures.DOMAIN}`);
    await expect(page.getByRole('heading', { name: 'example-fixture.com', level: 2 })).toBeVisible();
    await expect(page.getByRole('banner').getByRole('link', { name: 'Nebulavisory', exact: true }), 'the brand link is named at any width').toBeVisible();
    await noSidewaysScroll(page);
    await shoot(page, info, `sites-${size}`);
    /* The first width's challenge is still open at the second. */
    await page.getByRole('button', { name: /^Issue a (new )?challenge$/ }).click();
    await expect(page.getByRole('heading', { name: 'Publish this DNS TXT record' })).toBeVisible();
    await noSidewaysScroll(page);
    await shoot(page, info, `sites-challenge-${size}`);
    await page.goto('/workspace/neural');
    await page.getByRole('group', { name: 'Experience' }).getByRole('button', { name: 'Security Assessments' }).click();
    await expect(page.getByRole('region', { name: 'How this workspace\'s sites are assessed' })).toBeVisible();
    await noSidewaysScroll(page);
    await shoot(page, info, `neural-assessments-${size}`);
  }
});

test('reports, activity and neural reflow at 320 pixels and on a phone held sideways, and keep still with reduced motion', async ({ page }, info) => {
  test.skip(isPhone(info), 'the sizes are set here; once is enough');
  await page.emulateMedia({ reducedMotion: 'reduce' });
  for (const [width, height, size] of [[320, 640, '320'], [844, 390, 'landscape']]) {
    await page.setViewportSize({ width, height });
    for (const [address, name] of [['/workspace/reports', 'reports'], ['/workspace/activity', 'activity'], ['/workspace/neural', 'neural']]) {
      await openPopulated(page, address);
      await expect(heading(page)).toBeFocused();
      await page.waitForLoadState('networkidle');
      const widths = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, view: window.innerWidth }));
      expect(widths.scroll, `nothing beside ${address} at ${width} to scroll to`).toBeLessThanOrEqual(widths.view);
      if (name === 'neural' && size === 'landscape') {
        /* Held sideways, the list comes first: the map would leave no room to scroll past it. */
        const view = page.getByRole('group', { name: 'View' });
        await expect(view.getByRole('button', { name: 'List' })).toHaveAttribute('aria-pressed', 'true');
        await view.getByRole('button', { name: 'Map' }).click();
        const glide = await page.locator('.ws-neural-camera').evaluate(one => getComputedStyle(one).transitionDuration);
        expect(glide.split(',').every(part => parseFloat(part) === 0), `the map does not glide (${glide})`).toBe(true);
      }
      await shoot(page, info, `${name}-${size}`);
      await page.unrouteAll({ behavior: 'ignoreErrors' });
    }
  }
});

/* ---- One question followed: an advisory or a finding (NX-8, ADR-129) ---------------------------------------------- */

const INVESTIGATION = '/api/code-security/v1/investigation';
const ADVISORY = 'GHSA-synt-hetc-node';
const following = (rest = '') => `/workspace/neural?investigate=advisory%3A${ADVISORY}${rest}`;
const story = page => page.getByRole('region', { name: ADVISORY, exact: true });
/* The answers a test gives in turn, the last one from then on; each is a document, or a status that refuses, with its code where that tells something. */
async function serveInvestigation(page, ...answers) {
  const asked = [];
  await page.route(url => url.pathname === INVESTIGATION, route => {
    asked.push(new URL(route.request().url()).search);
    const next = answers[Math.min(asked.length, answers.length) - 1];
    const [status, code = 'X'] = [next].flat();
    return route.fulfill(typeof status === 'number' ? { status, contentType: 'application/json', body: JSON.stringify({ code, error: 'x' }) } : { status: 200, contentType: 'application/json', body: JSON.stringify(next) });
  });
  return asked;
}
const { named: NAMED, corrected: CORRECTED } = fixtures.INVESTIGATIONS;
const recordOf = (kind, of = () => true, document = CORRECTED) => document.nodes.find(one => one.kind === kind && of(one));
const row = (page, id) => page.locator(`[data-record="${id}"]`);
const lane = (card, name) => card.getByRole('region', { name });

test('an advisory is followed from its address: what it comes to, every record in its lane, and the same after a reload', async ({ page }, info) => {
  const asked = [];
  page.on('request', request => { const where = new URL(request.url()); if (where.pathname.startsWith('/api/')) asked.push(where.pathname); });
  await openPopulated(page, following('&view=list'));
  const card = story(page);
  await expect(card).toContainText('It names node@26.15.0 in octo-owner/payments-api.');
  await expect(card).toContainText('2 earlier results are in doubt because of it.');
  await expect(card).toContainText('It does not say that the fault can be reached in what is built here, and neither does this page.');
  expect(asked.filter(where => where === INVESTIGATION).length, 'one answer holds all of it').toBe(1);
  expect(asked.filter(where => where.endsWith('/relationships')), 'and nothing of the hub is asked for').toEqual([]);
  /* The list says what each lane is and how many it holds, and says each record's state in words. */
  const list = card.locator('.ws-neural-list');
  for (const [name, says] of [['Versions it names, 2', 'Affected'], ['Results it put in doubt, 2', 'To check again'], ['What became of them, 4', 'Because an advisory names a version it rests on'], ['Not named in any of its reasons, 3', 'about all packages at once']]) {
    await expect(lane(list, name)).toContainText(says);
  }
  expect(await list.locator('.ws-neural-row').count(), 'every record of the answer is in the list').toBe(NAMED.nodes.length);
  await noGraveViolation(page);
  await shoot(page, info, 'investigation-list');

  /* A record chosen is in the address, with its facts, each relation and what holds it; a reload opens the same. */
  const doubted = recordOf('claim', one => one.facts.touched === 'now' && !one.facts.stated, NAMED);
  await row(page, doubted.id).click();
  const detail = card.getByRole('complementary', { name: doubted.label });
  await expect(detail.locator('.ws-chip').first()).toHaveText('To check again');
  await expect(detail).toContainText('Observed');
  await expect(detail).toContainText('Held by');
  await expect(page).toHaveURL(new RegExp(`node=${encodeURIComponent(doubted.id)}`));
  const there = page.url();
  await page.reload();
  await expect(detail).toBeVisible();
  expect(page.url()).toBe(there);
  await noGraveViolation(page);
  await noSidewaysScroll(page);
  await shoot(page, info, 'investigation-detail');

  /* Why it is here: from the advisory on, step by step, each with the record that says so. */
  const way = detail.getByRole('list', { name: /^Path in \d+ steps?$/ });
  await expect(way.getByRole('button').first()).toHaveText(`Advisory: ${ADVISORY}`);
  await expect(way.getByRole('button').last()).toHaveText(`Earlier result: ${doubted.label}`);
  await expect(way).toContainText('Held by');
  await expect(way).not.toContainText('Inferred');
});

test('an investigation\'s map marks the way to the record chosen, and holds what the list holds', async ({ page }, info) => {
  test.skip(isPhone(info), 'The map is the wide screen\'s; a phone has the list first.');
  const doubted = recordOf('claim', one => one.facts.touched === 'now' && !one.facts.stated, NAMED);
  await openPopulated(page, following(`&view=map&node=${encodeURIComponent(doubted.id)}`));
  const card = story(page);
  await expect(card.locator('.ws-neural-svg')).toHaveAttribute('aria-hidden', 'true');
  await expect(card.locator('.ws-neural-node')).toHaveCount(NAMED.nodes.length);
  await expect(card.locator('.ws-neural-node[data-selected]')).toHaveCount(1);
  expect(await card.locator('.ws-neural-edge[data-lit="way"]').count()).toBeGreaterThan(0);
  await expect(card.locator('.ws-neural-edge[data-basis="verified"]'), 'nothing here was verified').toHaveCount(0);
  /* An icon on a card is an icon, and not a picture. */
  const sizes = await card.locator('.ws-neural-svg svg').evaluateAll(all => all.map(one => one.getBoundingClientRect()).map(({ width, height }) => Math.max(width, height)));
  expect(Math.max(...sizes)).toBeLessThanOrEqual(20);
  await noGraveViolation(page);
  await shoot(page, info, 'investigation-map');
  /* The record stays chosen from one view to the next. */
  await card.getByRole('button', { name: 'List', exact: true }).click();
  await expect(row(page, doubted.id)).toHaveAttribute('aria-pressed', 'true');
  await card.getByRole('button', { name: 'Timeline', exact: true }).click();
  await expect(row(page, doubted.id).first()).toHaveAttribute('aria-pressed', 'true');
});

test('an investigation shows what was so at a moment, in order, and what cannot be gone back to', async ({ page }, info) => {
  await openPopulated(page, '/workspace');
  await serveInvestigation(page, CORRECTED);
  await page.goto(following('&view=list'));
  const card = story(page);
  const version = recordOf('dependency'), result = recordOf('claim', one => one.facts.touched === 'before' && !one.facts.stated);
  const chip = row(page, result.id).locator('.ws-chip');
  await expect(row(page, version.id)).toContainText('Advisory corrected');
  await expect(chip).toHaveText('Holds');
  /* Back one instant at a time, from now to before the advisory was heard of. */
  const [earlier, later] = [card.getByRole('button', { name: 'Earlier', exact: true }), card.getByRole('button', { name: 'Later', exact: true })];
  await expect(later).toHaveAttribute('aria-disabled', 'true');
  const seen = [];
  const read = async () => seen.push([await row(page, version.id).count(), (await chip.count()) ? await chip.innerText() : 'not there']);
  const instants = [...new Set(CORRECTED.nodes.flatMap(one => [one.at, one.until]).filter(Boolean))].length;
  for (let nth = 0; nth < instants; nth += 1) {
    await earlier.click();
    await read();
  }
  await expect(earlier).toHaveAttribute('aria-disabled', 'true');
  await expect(earlier, 'the button that did it keeps the focus').toBeFocused();
  expect(seen, 'from the correction back to the first scan').toEqual([[0, 'Holds'], [0, 'To check again'], [1, 'To check again'], [1, 'Holds'], [0, 'Holds'], [0, 'Holds'], [0, 'not there']]);
  /* Said beside the moment, and not only among what is folded. */
  const beside = card.locator('.ws-row-meta').filter({ hasText: 'What is deployed is seen by nobody here' });
  await expect(beside).toBeVisible();
  await expect(beside).toContainText('so there may be one that is not told of here.');
  await expect(beside).toContainText('Of findings only those of the latest scan are told.');
  await expect(beside).toContainText('Where a finding is, how grave and how sure it is, and how often it was found are as the latest scan that has it says.');
  /* The advisory itself is told as this workspace was told of it then: not at all yet, then rated and worded otherwise than it is now. */
  const advised = row(page, recordOf('advisory').id), before = recordOf('text');
  await expect(advised).toContainText('Not told yet');
  await expect(advised).not.toContainText(recordOf('advisory').facts.summary);
  /* A moment is in the address, and the select goes to any of them. */
  await expect(page).toHaveURL(/[?&]at=2026-12-18T09%3A41%3A12Z/);
  await card.getByRole('combobox', { name: 'As of' }).selectOption(version.at);
  await expect(row(page, version.id)).toContainText('Affected');
  await page.reload();
  await expect(row(page, version.id)).toContainText('Affected');
  await expect(advised).toContainText('Critical');
  await expect(advised).toContainText(before.facts.summary);
  await expect(row(page, before.id), 'its words of then are said once').toHaveCount(0);
  await shoot(page, info, 'investigation-moment');
  /* A record opened says of which moment it is told, also where its detail takes the place of all the rest. */
  await card.getByRole('combobox', { name: 'As of' }).selectOption(recordOf('standing', one => one.state === 'stale').at);
  await row(page, result.id).click();
  await expect(card.getByRole('complementary', { name: result.label }).locator('.ws-chip').first()).toHaveText('To check again');
  await expect(card.getByText(/^As it was .+: 2 results to check again/)).toBeVisible();
});

test('two moments of an investigation are compared: what changed says from what to what, and what came and went between is not lost', async ({ page }, info) => {
  await openPopulated(page, '/workspace');
  await serveInvestigation(page, CORRECTED);
  const version = recordOf('dependency'), result = recordOf('claim', one => one.facts.touched === 'before' && !one.facts.stated);
  const [first, doubted] = [recordOf('record').at, recordOf('standing', one => one.state === 'stale').at];
  await page.goto(following(`&view=list&at=${encodeURIComponent(doubted)}&with=${encodeURIComponent(first)}`));
  const card = story(page);
  await expect(card.getByRole('region', { name: 'Changed, 3' })).toContainText('Holds → To check again');
  await expect(row(page, recordOf('advisory').id)).toContainText('Not told yet → Critical');
  await expect(card.getByRole('region', { name: /^Began since/ })).toContainText('Began: affected');
  await expect(row(page, result.id)).toBeVisible();
  await expect(card.getByRole('region', { name: /^Ended since/ })).toHaveCount(0);
  await expect(card.getByRole('status').filter({ hasText: 'changed' })).toContainText('Nothing ended.');
  /* What is as it was is in the list as well, for there is no other way to it by keyboard: the results that were never in doubt are. */
  const untouched = CORRECTED.nodes.filter(one => one.kind === 'claim' && one.facts.touched === 'never' && one.at <= first);
  expect(untouched.length).toBeGreaterThan(0);
  for (const { id } of untouched) await expect(card.getByRole('region', { name: /^As it was, / }).locator(`[data-record="${id}"]`)).toBeVisible();
  await shoot(page, info, 'investigation-compared');
  /* Now against before the advisory: both results stand at both moments, and the version named in between is said. */
  await card.getByRole('combobox', { name: 'As of' }).selectOption('');
  await expect(card.getByRole('status').filter({ hasText: 'began' })).toContainText('came and went in between: the timeline has them.');
  await card.getByRole('button', { name: 'Timeline', exact: true }).click();
  await expect(row(page, version.id)).toHaveCount(2);
  await expect(row(page, version.id).last()).toContainText('ended');
  /* An answer that is in force is not said to be at neither moment. */
  await row(page, recordOf('standing', one => one.state === 'current' && one.until === null).id).click();
  const detail = card.getByRole('complementary');
  await expect(detail).toContainText('An answer is not compared for itself: its result says from what to what it went.');
  await expect(detail).not.toContainText('at neither of the two moments');
});

/* What this workspace was told of an advisory before it was told what it says now (NX-9): each text beside the advisory, with its time and the record that holds it. */
test('what an advisory said before stands beside it, and is what it says at a moment of then', async ({ page }, info) => {
  const [text, advisory] = [recordOf('text'), recordOf('advisory')];
  await openPopulated(page, '/workspace');
  await serveInvestigation(page, CORRECTED);
  await page.goto(following('&view=list'));
  const card = story(page), detail = card.getByRole('complementary', { name: text.facts.summary });
  await expect(lane(card.locator('.ws-neural-list'), 'Advisories, 2')).toContainText('Earlier text');
  await row(page, text.id).click();
  await expect(detail).toContainText('Told otherwise since');
  await expect(detail).toContainText('Held by what this workspace was told of it before');
  await noGraveViolation(page);
  await noSidewaysScroll(page);
  await shoot(page, info, 'investigation-text');
  await page.goto(following(`&view=list&node=${encodeURIComponent(text.id)}&at=${encodeURIComponent(text.at)}`));
  await expect(detail, 'a record that is chosen stays, and says what is shown for it').toContainText('An earlier text is not shown for itself here');
  await noGraveViolation(page);
  await page.goto(following(`&view=list&at=${encodeURIComponent(text.at)}`));
  await expect(row(page, advisory.id)).toContainText(text.facts.summary);
  await expect(row(page, text.id)).toHaveCount(0);
});

test('an open investigation reads once more after a burst, keeps each record where it stood, and says what changed', async ({ page }, info) => {
  /* A burst is over after a second and a half, and not at some time within three. */
  await page.addInitScript(() => { Math.random = () => 0; });
  await followable(page);
  await openPopulated(page, '/workspace');
  const asked = await serveInvestigation(page, NAMED, NAMED, CORRECTED);
  await page.goto(following(isPhone(info) ? '&view=list' : '&view=map'));
  const card = story(page);
  await expect(card).toContainText('It names node@26.15.0 in octo-owner/payments-api.');
  await expect.poll(async () => (await streams(page)).at(-1)?.url).toBe(FOLLOWING);
  await tell(page, 'open');
  await expect.poll(() => asked.length, 'what came before the stream opened is read once').toBe(2);
  const places = () => card.locator('.ws-neural-node').evaluateAll(all => Object.fromEntries(all.map(one => [one.dataset.node, one.getAttribute('transform')])));
  const camera = () => card.locator('.ws-neural-camera').first().evaluate(one => one.style.transform);
  const [before, held] = isPhone(info) ? [{}, null] : [await places(), await camera()];
  const [payments, other] = fixtures.REPOSITORIES;
  const event = (stage, assetId, nth, reason = stage === 'advisory' ? 'advisory_changed' : 'claims_changed') => ({ at: '2026-12-20T10:19:58Z', stage, decision: 'record', reason, actor: 'service', assetId, fullName: 'x/y', scanId: null,
    eventId: `e0a1b2c3-0000-4000-8000-0000000000e${nth}`, scanStage: null, findingId: null });
  /* What is of a repository that it does not tell of changes nothing, once a burst would be over. */
  await tell(page, 'activity', { data: { events: [event('triage', other.assetId, 1), event('assurance', other.assetId, 5)] } });
  await page.waitForTimeout(1_800);
  await settled(page);
  expect(asked.length).toBe(2);
  /* Three records at once are one read. */
  await tell(page, 'activity', { data: { events: [event('advisory', payments.assetId, 2), event('assurance', payments.assetId, 3)] } });
  await tell(page, 'activity', { data: { events: [event('assurance', payments.assetId, 4)] } });
  await expect(card).toContainText('It names no version that is listed here now.');
  await settled(page);
  expect(asked.length).toBe(3);
  if (!isPhone(info)) {
    const after = await places();
    for (const [id, place] of Object.entries(before)) expect(after[id], `${id} stands where it stood`).toBe(place);
    expect(Object.keys(after).length).toBe(CORRECTED.nodes.length);
    expect(await camera(), 'and the map is not moved').toBe(held);
  }
  await expect(card).toContainText('Something of it has changed since this page was opened.');
  await card.getByRole('button', { name: 'See what changed' }).click();
  await expect(card.getByRole('combobox', { name: 'Compared with' })).toHaveValue(NAMED.asOf);
  /* Both results, and the advisory itself, which was told otherwise. */
  await expect(card.getByRole('status').filter({ hasText: 'changed' })).toContainText('3 changed');
  await expect(card.getByRole('heading', { name: ADVISORY }), 'the button that did it is gone').toBeFocused();
  /* A record added to a repository that is not told of may bring it in, and so may a scan of it. */
  await tell(page, 'activity', { data: { events: [event('assurance', other.assetId, 6, 'record_taken')] } });
  await expect.poll(() => asked.length).toBe(4);
  await settled(page);
  await tell(page, 'activity', { data: { events: [event('scan', other.assetId, 7, 'published')] } });
  await expect.poll(() => asked.length).toBe(5);
});

test('a read again that fails keeps the last answer and says so; an answer that access has ended takes it away', async ({ page }, info) => {
  await openPopulated(page, '/workspace');
  const asked = await serveInvestigation(page, 503, NAMED, 503, [401, 'ACCOUNT_REVERIFY'], NAMED, 404, 503, NAMED);
  await page.goto(following('&view=list'));
  const card = story(page), title = card.getByRole('heading', { name: ADVISORY });
  const again = card.getByRole('button', { name: 'Read again: this investigation' });
  const read = async times => { await expect.poll(() => asked.length).toBe(times); await expect(again).not.toHaveAttribute('aria-disabled', 'true'); };
  /* The first read may fail too: when it comes, the button that asked for it is gone, and the focus goes on. */
  await card.getByRole('button', { name: 'Try again' }).click();
  await expect(lane(card, 'Versions it names, 2')).toBeVisible();
  await expect(title).toBeFocused();
  await again.click();
  await expect(card.getByRole('alert')).toContainText('What is shown is of the moment above, and may no longer be so.');
  await expect(card).toContainText('could not be read again');
  await expect(lane(card, 'Versions it names, 2'), 'what was read stays').toBeVisible();
  await shoot(page, info, 'investigation-stale');
  /* A sign-in that is only to be confirmed again, as after a night, has ended nothing. */
  await read(3);
  await again.click();
  await read(4);
  await expect(card.getByRole('alert')).toContainText('What is shown is of the moment above, and may no longer be so.');
  await expect(lane(card, 'Versions it names, 2'), 'nor does that take it away').toBeVisible();
  await again.click();
  await expect(card.getByRole('alert')).toHaveCount(0);
  await again.click();
  await expect(card.getByRole('alert')).toContainText(`Nothing in this workspace has to do with ${ADVISORY}`);
  await expect(card.getByRole('alert')).toContainText('what is still to be compared with the feed is not known yet');
  await expect(card.locator('.ws-neural-row'), 'nothing of the old picture is left').toHaveCount(0);
  await expect(card).not.toContainText('node@26.15.0');
  await expect(card).not.toContainText('payments-api');
  await expect(title, 'the button that asked is gone with the records').toBeFocused();
  /* It can be asked once more where it is said, and whether that could be read is said there too. */
  const retry = card.getByRole('button', { name: 'Try again' });
  await retry.click();
  await expect(card.getByRole('alert')).toContainText('is not known yet. x');
  await expect(retry).toBeFocused();
  await retry.click();
  await expect(lane(card, 'Versions it names, 2')).toBeVisible();
  await expect(title).toBeFocused();
});

test('an answer that was cut says what is left out, and follows one repository more when asked', async ({ page }, info) => {
  const cut = structuredClone(NAMED);
  const second = fixtures.REPOSITORIES[1];
  const [repository] = cut.nodes.filter(one => one.kind === 'repository');
  cut.nodes.push({ ...structuredClone(repository), id: `repository:${second.assetId}`, label: second.fullName, assetId: second.assetId, facts: { access: true, followed: false } });
  cut.limits = cut.limits.map(one => (one.part === 'followed' ? { ...one, read: 1, truncated: true } : one));
  const own = structuredClone(NAMED);
  own.nodes = [own.nodes[0], { ...structuredClone(cut.nodes.at(-1)), facts: { access: true, followed: true } }, { ...structuredClone(recordOf('claim', one => one.facts.touched === 'never', NAMED)), id: 'claim:0a1b2c3d-0000-4000-8000-00000000abcd', assetId: second.assetId, label: 'Its packages were read' }];
  own.edges = [];
  /* Asked of the second repository alone, another advisory of the same id may be the one that has to do with it. */
  const others = structuredClone(own);
  Object.assign(others.nodes[0], { id: 'advisory:PYSEC-2026-1', label: 'PYSEC-2026-1' });
  others.root = others.nodes[0].id;
  await openPopulated(page, '/workspace');
  const asked = [];
  /* The answer about the second repository alone: held back until it is let go, refused, or about the other. */
  let held = null, isDown = false, isOther = false;
  await page.route(url => url.pathname === INVESTIGATION, async route => {
    const { searchParams } = new URL(route.request().url());
    const isOwn = searchParams.get('assetId') === second.assetId;
    asked.push(searchParams.get('assetId'));
    if (isOwn && held) await held;
    if (isOwn && isDown) await route.fulfill({ status: 503, contentType: 'application/json', body: JSON.stringify({ code: 'X', error: 'The service is full.' }) });
    else await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(isOwn ? (isOther ? others : own) : cut) });
  });
  await page.goto(following('&view=list'));
  const card = story(page);
  const opened = () => new URL(page.url()).searchParams.get('open');
  await expect(card).toContainText('1 of 2 repositories are followed to their scans, findings and results.');
  await expect(card).toContainText('At least 2 earlier results are in doubt because of it.');
  await card.getByRole('button', { name: `Follow one more: ${second.fullName}` }).click();
  await expect(card.getByText('Its packages were read')).toBeVisible();
  await expect(card.getByRole('heading', { name: ADVISORY })).toBeFocused();
  expect(asked).toEqual([null, second.assetId]);
  await expect.poll(opened).toBe(second.assetId);
  await shoot(page, info, 'investigation-followed');
  await card.getByRole('button', { name: `Stop following ${second.fullName}` }).click();
  await expect(card.getByText('Its packages were read')).toHaveCount(0);

  /* From its own detail, which alone is in sight on a phone: how it is read is said there, it is asked for again there, and it is one of those followed all the while. */
  isDown = true;
  await row(page, `repository:${second.assetId}`).click();
  const detail = card.getByRole('complementary', { name: second.fullName }), told = detail.getByRole('status').first();
  await detail.getByRole('button', { name: 'Follow it to its scans, findings and results' }).click();
  await expect(told).toHaveText('The service is full.');
  const times = () => asked.filter(one => one === second.assetId).length, before = times();
  [isDown, isOther] = [false, true];
  await detail.getByRole('button', { name: 'Try again' }).click();
  await expect.poll(times).toBe(before + 1);
  await expect(told).toHaveText('What is told of it alone is about another advisory that goes by the same id, and is not shown here.');
  await expect(card.getByText('Its packages were read')).toHaveCount(0);
  expect(opened()).toBe(second.assetId);
  isOther = false;
  await detail.getByRole('button', { name: 'Try again' }).click();
  await expect(detail.getByRole('button', { name: /^(Try again|Follow it)/ })).toHaveCount(0);
  await expect(detail.getByRole('heading', { name: second.fullName }), 'the button is gone, and the focus is not').toBeFocused();

  /* A record that the address names may be of a repository whose answer is still to come: until then it is not said to be missing. */
  let release;
  held = new Promise(resolve => { release = resolve; });
  await page.goto(following(`&view=list&open=${second.assetId}&node=claim%3A0a1b2c3d-0000-4000-8000-00000000abcd`));
  await expect(card).toContainText('1 of 2 repositories are followed');
  await expect(card).not.toContainText('The record this address names is not in this answer.');
  release();
  await expect(card.getByRole('complementary', { name: 'Its packages were read' })).toBeVisible();
  held = null;

  /* Neither button makes a narrow page scroll sideways. */
  await page.setViewportSize({ width: 320, height: 640 });
  for (const [rest, name] of [['', /^Follow one more: /], [`&node=repository%3A${second.assetId}`, 'Follow it to its scans, findings and results']]) {
    await page.goto(following(`&view=list${rest}`));
    await expect(card.getByRole('button', { name })).toBeVisible();
    await noSidewaysScroll(page);
  }
});

test('an investigation is gone through by keyboard alone, and leads out and back to the same place', async ({ page }, info) => {
  await openPopulated(page, '/workspace/neural');
  /* Asked for by its id, as a person types one. */
  const field = page.getByRole('textbox', { name: 'The advisory\'s id' });
  await field.fill('not an id');
  await field.press('Enter');
  await expect(page.getByRole('region', { name: 'Follow one advisory' }).getByRole('status')).toContainText('An advisory\'s id begins with a letter');
  await field.fill('ghsa-synt-hetc-node');
  await field.press('Enter');
  const card = story(page);
  await expect(card.getByRole('heading', { name: ADVISORY })).toBeFocused();
  await expect(page).toHaveURL(/investigate=advisory%3AGHSA-synt-hetc-node$/);
  const list = card.getByRole('button', { name: 'List', exact: true });
  await list.focus();
  await page.keyboard.press('Enter');
  const version = recordOf('dependency', () => true, NAMED);
  await row(page, version.id).focus();
  await page.keyboard.press('Enter');
  const detail = card.getByRole('complementary', { name: version.label });
  if (isPhone(info)) await expect(detail.getByRole('heading', { name: version.label })).toBeFocused();
  else {
    await expect(row(page, version.id)).toBeFocused();
    /* Pressed again it leads to the detail, which would else be as many steps away as there are rows after it. */
    await expect(card.getByText(/^Chosen: .+ Press it again to go to its detail\.$/)).toBeAttached();
    await expect(detail.getByText('Its row, pressed again, leads the keyboard here.')).toBeVisible();
    await page.keyboard.press('Enter');
    await expect(detail.getByRole('heading', { name: version.label })).toBeFocused();
  }
  /* From one record to the next by its relation: the detail that takes its place has the focus. */
  const next = detail.locator('.ws-neural-relations .ws-link-button').first();
  await next.focus();
  await page.keyboard.press('Enter');
  await expect(card.getByRole('complementary').getByRole('heading', { level: 3 })).toBeFocused();
  await page.goBack();
  /* Out to the page of its own, and back to the link that led there. */
  await page.goto(following(`&view=list&node=${encodeURIComponent(version.id)}`));
  const out = card.getByRole('link', { name: `Open it in Dependencies: ${version.label}` });
  await expect(out).toHaveAttribute('href', /\/workspace\/security\/code\/dependencies\?repo=5a1b2c3d-0000-4000-8000-000000000001&package=node$/);
  await out.focus();
  await page.keyboard.press('Enter');
  await expect(page).toHaveURL(/\/workspace\/security\/code\/dependencies\?repo=5a1b2c3d-0000-4000-8000-000000000001/);
  await expect(heading(page)).toHaveText('Dependencies');
  await page.goBack();
  await expect(out).toBeFocused();
  /* And out of the record: to the row it was chosen from. */
  await card.getByRole('button', { name: 'Back to the records' }).focus();
  await page.keyboard.press('Enter');
  await expect(row(page, version.id)).toBeFocused();
});

test('an investigation fits a phone and says nothing of an attack', async ({ page }, info) => {
  test.skip(isPhone(info), 'the sizes are set here; once is enough');
  await openPopulated(page, '/workspace');
  await serveInvestigation(page, CORRECTED);
  const DENIED = /attack|exploit|vulnerab|\bsecure\b|\bsafe\b|protected|\bfixed by\b|repaired/i;
  for (const [width, height] of [[390, 844], [320, 640], [1440, 900]]) {
    await page.setViewportSize({ width, height });
    for (const view of ['list', 'timeline', 'map']) {
      await page.goto(following(`&view=${view}`));
      const card = story(page);
      await expect(card).toContainText('It names no version that is listed here now.');
      await card.locator('details').evaluateAll(all => all.forEach(one => { one.open = true; }));
      await noSidewaysScroll(page);
      expect(await card.innerText()).not.toMatch(DENIED);
      expect((await card.innerText()).match(/reached/g)?.length, 'reaching is spoken of once, to say that nothing here speaks of it').toBe(1);
    }
  }
  /* Each record's own words, too. */
  for (const { id } of CORRECTED.nodes) {
    await page.goto(following(`&view=list&node=${encodeURIComponent(id)}`));
    await expect(story(page).getByRole('complementary')).toBeVisible();
    expect(await story(page).getByRole('complementary').innerText(), id).not.toMatch(DENIED);
  }
});

test('an investigation asks again for what is still to be settled, and tells of another advisory that goes by the same id', async ({ page }) => {
  const [root] = NAMED.nodes;
  const waiting = structuredClone(NAMED);
  const other = { ...structuredClone(root), id: 'advisory:PYSEC-2026-1', label: 'PYSEC-2026-1' };
  waiting.nodes.push(other);
  waiting.edges.push({ ...structuredClone(waiting.edges.find(one => one.relation === 'names')), id: `goes_by:${root.id}>${other.id}`, relation: 'goes_by', target: other.id, at: null, until: null,
    evidence: { record: 'nv_advisories', key: other.label, path: `${INVESTIGATION}?advisory=${other.label}` } });
  waiting.unknown.push({ part: 'repositories', reason: 'not_compared', assetId: null }, { part: 'advisory', reason: 'others_go_by_it', assetId: null });
  await followable(page);
  await openPopulated(page, '/workspace');
  const asked = await serveInvestigation(page, waiting, waiting, NAMED);
  await page.clock.install();
  await page.goto(following('&view=list'));
  const card = story(page);
  await expect(card).toContainText('It names node@26.15.0 at least in octo-owner/payments-api.');
  await expect(card.getByText('Dependencies says of which repository.')).toBeVisible();
  await expect(card.getByText('More than one advisory goes by the id that was asked for')).toBeVisible();
  await row(page, other.id).click();
  await expect(card.getByRole('complementary').getByRole('link', { name: `Investigate this advisory: ${other.label}` })).toHaveAttribute('href', `/workspace/neural?investigate=advisory%3A${other.label}`);
  await card.getByRole('button', { name: 'Back to the records' }).click();
  /* A comparison that comes to nothing new is recorded nowhere, so nobody tells of it. */
  expect(asked.length).toBe(1);
  await page.clock.runFor(6000);
  await expect.poll(() => asked.length).toBe(2);
  await settled(page);
  await page.clock.runFor(12_000);
  await expect.poll(() => asked.length).toBe(3);
  await expect(card).toContainText('It names node@26.15.0 in octo-owner/payments-api.');
  await page.clock.runFor(200_000);
  await settled(page);
  expect(asked.length, 'nothing is waited for any more').toBe(3);
});

test('what has to be known before an investigation is believed lies open, and the rest is folded', async ({ page }) => {
  const told = structuredClone(NAMED);
  told.unknown.push(...['id_only', 'to_compare', 'told_before'].map(reason => ({ part: 'advisory', reason, assetId: null })));
  await openPopulated(page, '/workspace');
  await serveInvestigation(page, told);
  await page.goto(following('&view=list'));
  const card = story(page), folded = card.getByText('What is not known here (2)', { exact: true }), rest = card.locator('details').filter({ hasText: 'What is not known here' }).getByRole('listitem');
  for (const words of ['Only the id of it was kept', 'Something here is still to be compared with the feed as it is now', 'That one says nothing of it here']) await expect(card.getByText(words)).toBeVisible();
  await expect(rest.first()).toBeHidden();
  await folded.click();
  await expect(rest).toHaveCount(2);
  await expect(rest.first()).toBeVisible();
});

test('an advisory asked of one repository says so and leads to all of them, and asking of another loses no focus', async ({ page }) => {
  const [payments, other] = fixtures.REPOSITORIES;
  await openPopulated(page, following(`&repo=${payments.assetId}&view=list`));
  const card = story(page), title = card.getByRole('heading', { name: ADVISORY });
  await expect(card).toContainText(`Asked of ${payments.fullName} alone.`);
  await expect(card.getByRole('link', { name: `Ask it of the whole workspace: ${ADVISORY}` })).toHaveAttribute('href', `/workspace/neural?investigate=advisory%3A${ADVISORY}`);
  /* A choice asks at once, and takes the select away with what was told: the focus goes on at the title. */
  const repository = card.getByRole('combobox', { name: 'Repository (asked at once)' });
  for (const [from, to] of [[payments.assetId, 'all'], ['all', payments.assetId]]) {
    await openFilters(card);
    await expect(repository).toHaveValue(from);
    await repository.focus();
    await repository.selectOption(to);
    await expect(title).toBeFocused();
  }
  await expect(card).toContainText('alone.');
  await openFilters(card);
  await card.getByRole('button', { name: 'Clear filters' }).click();
  await expect(title).toBeFocused();
  await expect(card).not.toContainText('alone.');
  /* What nothing of a repository has to do with is said of that repository, and not of the feed; and the way on is to all of them. */
  await page.goto(following(`&repo=${other.assetId}`));
  await expect(card.getByRole('alert')).toContainText(`This workspace does not hold that repository, or nothing of it has to do with ${ADVISORY}`);
  await expect(card.getByRole('button', { name: 'Try again' })).toBeVisible();
  await noGraveViolation(page);
  await card.getByRole('link', { name: /^Ask it of the whole workspace/ }).click();
  await expect(card).toContainText('It names node@26.15.0 in octo-owner/payments-api.');
  /* A finding that no scan of late has is said to be that, and not to be nobody's. */
  await page.goto(`/workspace/neural?investigate=finding%3A${payments.assetId}%2Ff-gone`);
  await expect(page.getByRole('region', { name: 'A finding' }).getByRole('alert')).toContainText('None of the latest scans of its repository has this finding');
  await expect(page.getByRole('region', { name: 'A finding' }).getByRole('alert')).toContainText('What earlier scans found and what was decided of it is kept.');
});

test('an advisory and a finding are followed from where they are told', async ({ page }) => {
  const [payments] = fixtures.REPOSITORIES;
  const of = id => `/workspace/neural?investigate=advisory%3A${id}&repo=${payments.assetId}`;
  await openPopulated(page, `/workspace/security/code/dependencies?repo=${payments.assetId}`);
  const known = page.getByRole('region', { name: payments.fullName, exact: true }).getByRole('list', { name: `Known advisories in ${payments.fullName}` });
  await expect(known.getByRole('link', { name: /^Investigate / }).first()).toHaveAttribute('href', /\/workspace\/neural\?investigate=advisory%3A[A-Za-z0-9-]+&repo=5a1b2c3d-0000-4000-8000-000000000001$/);
  await page.goto(`/workspace/findings?status=all&finding=${payments.assetId}%2Ff-sql-orders`);
  const follow = page.getByRole('link', { name: 'Investigate: SQL query built from request input' });
  await expect(follow).toHaveAttribute('href', `/workspace/neural?investigate=finding%3A${payments.assetId}%2Ff-sql-orders`);
  await follow.click();
  const card = page.getByRole('region', { name: 'SQL query built from request input' });
  await expect(card).toContainText('2 of the latest 3 scans have it. It was reopened');
  await noGraveViolation(page);
  /* A reason of Assurance that names an advisory leads there, in the repository it is of. */
  const store = fixtures.assuranceStore();
  store.affect();
  store.review();
  await page.route(url => url.pathname.includes('/assurance'), (route, request) => { const answer = store(request.url(), request.method()); return answer ? route.fulfill({ status: answer.status, contentType: 'application/json', body: JSON.stringify(answer.body) }) : route.fallback(); });
  await page.goto(`/workspace/security/code/assurance?repo=${payments.assetId}`);
  await expect(page.getByRole('link', { name: `Investigate ${ADVISORY} in ${payments.fullName}` })).toHaveAttribute('href', of(ADVISORY));
});
