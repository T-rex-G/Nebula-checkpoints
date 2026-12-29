// @ts-check
'use strict';

/*
 * The first page of a workspace (NX-9, ADR-131) in a real browser, on a desktop and on a phone:
 *
 *   - each figure opens a list as long as it says, with what the page was narrowed to, and Back is the view that was left;
 *   - each filter works by pointer and by keyboard, is in the address and survives a reload, and what a panel cannot be
 *     narrowed to is said there; on a phone the filters are a sheet;
 *   - a bucket of the chart opens its days, by pointer, by the arrow keys and by touch, which reads it first; the table
 *     under it has the numbers that it draws, and its axis stays when a part of it is put out of sight;
 *   - what is not known, was refused, lapsed or came back late is said as that, beside what is known, and no view's
 *     figures are shown as another's;
 *   - the page moves when something is recorded and asks by itself for what is about to be known, and whoever was at
 *     something that is gone is at its panel's heading;
 *   - it fits from 320 to 1440 pixels, with text at 200 %, without motion and in forced colours, with no grave violation.
 */
const { test, expect } = require('@playwright/test');
const fixtures = require('./workspace-fixtures.js');
const { workspace } = require('./workspace-dense.js');
const { FOLLOWING, WORKSPACE_ID, followable, heading, isPhone, leave, noGraveViolation, noSidewaysScroll, openCounted, openPopulated, settled, shoot, streams, tell } = require('./workspace-page.js');

test.use({ serviceWorkers: 'block' });

const region = (page, name) => page.getByRole('region', { name, exact: typeof name === 'string' });
const figure = (page, name) => page.getByRole('list', { name: 'Key figures' }).getByRole('listitem').filter({ has: page.getByRole('button', { name: `About ${name}` }) });
const refresh = page => page.getByRole('button', { name: 'Refresh', exact: true });
const period = page => page.getByRole('group', { name: 'Period' });
const reposOf = page => region(page, 'Repositories');
/* One repository's line: a row of the table, or two lines of the list on a narrow page. */
const lineOf = (page, fullName) => reposOf(page).locator('tr, .ws-repo-item').filter({ hasText: fullName.split('/')[1] }).filter({ visible: true });
const POSTURE = '/api/code-security/v1/posture';
const TRENDS = '/api/code-security/v1/trends';
const refused = { status: 503, contentType: 'application/json', body: JSON.stringify({ code: 'ASSETS_UNAVAILABLE', error: 'Connected assets are unavailable right now.' }) };
const answerWith = (page, path, make) => page.route(url => url.pathname === path, async route => {
  const body = await make(new URL(route.request().url()));
  return route.fulfill(body.status ? body : { status: 200, contentType: 'application/json', body: JSON.stringify(body) });
});
/* The filters are in the bar, or in the sheet that a button of it opens. */
async function choose(page, name, option, role = 'radio') {
  const sheet = page.getByRole('button', { name: /^Filters/ });
  if (await sheet.isVisible()) {
    if (!await page.getByRole('dialog', { name: 'Filters' }).isVisible()) await sheet.click();
    await page.getByRole('dialog', { name: 'Filters' }).getByRole(role, { name: option, exact: true }).check();
    return;
  }
  await page.getByRole('group', { name: 'Filters' }).getByRole('button', { name: new RegExp(`^${name}`) }).click();
  /* Where one is chosen the list closes with the press, so there is no box left to look at. */
  await page.getByRole(role, { name: option, exact: true }).click();
}
async function closeFilters(page) {
  const sheet = page.getByRole('dialog', { name: 'Filters' });
  if (await sheet.isVisible()) await sheet.getByRole('button', { name: 'Done' }).click();
  else await page.keyboard.press('Escape');
}

test('the overview says what is open, what changed and what to do first, and keeps identifiers and scores out of it', async ({ page }, info) => {
  await openCounted(page, '/workspace');
  await expect(heading(page)).toHaveText('Overview');
  await expect(figure(page, 'Critical & serious open')).toContainText(/32.*4 critical.*28 serious.*of 74 open/s);
  await expect(figure(page, 'New in period')).toContainText(/46.*4 more vs previous 30 days.*7 reappeared/s);
  await expect(figure(page, 'Overdue')).toContainText(/34.*2 due soon/s);
  await expect(figure(page, 'Repositories covered')).toContainText(/8.*12.*4,820 of 4,907 files.*4 not current/s);
  await expect(figure(page, 'Requalification required')).toContainText(/12.*8 recalled in 30 days.*of 45 results/s);
  /* How grave and how sure are told apart, and the parts are the whole. */
  const severity = region(page, 'Open by severity and validation').getByRole('listitem');
  await expect(severity).toContainText([/Critical.*4/s, /Serious.*28/s, /Warning.*42/s, /Confirmed.*36/s, /Needs validation.*38/s, /Overdue.*34/s, /Due soon.*2/s, /Decided, not counted as open.*6/s]);
  const actions = region(page, 'Priority actions');
  await expect(actions.getByRole('listitem').first()).toContainText(/Critical, confirmed/);
  const shown = await actions.getByRole('listitem').count();
  await actions.getByRole('button', { name: /^View all/ }).click();
  const all = page.getByRole('dialog', { name: /^Priority actions/ });
  expect(await all.getByRole('listitem').count()).toBeGreaterThan(shown);
  await page.keyboard.press('Escape');
  await expect(actions.getByRole('button', { name: /^View all/ })).toBeFocused();
  const main = page.locator('#wsMain');
  await expect(main).not.toContainText(WORKSPACE_ID);
  await expect(main).not.toContainText(/\bscore\b|exploitable|\bsafe\b|\bsecure\b|no findings/i);
  /* What each figure is, is said beside it. */
  await page.getByRole('button', { name: 'About New in period' }).click();
  await expect(page.getByText('Does not say').filter({ visible: true }).first()).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(page.getByRole('button', { name: 'About New in period' })).toBeFocused();
  await shoot(page, info, 'overview');
});

test('the overview\'s figures open lists as long as they say, and Back is the view that was left', async ({ page }) => {
  const { answer } = workspace('dense');
  const payments = answer(`${POSTURE}?days=30`).body.assets.find(one => one.fullName === 'octo-owner/payments-api');
  for (const [address, name, count] of [
    ['/workspace', 'Critical & serious open: 32. See these findings', 32], ['/workspace', 'Overdue: 34. See these findings', 34], ['/workspace', '38 open, need validation: see them', 38],
    [`/workspace?days=7&repo=${payments.assetId}`, 'Critical & serious open: 7. See these findings', 7], ['/workspace?validation=confirmed', '4 open, critical: see them', null]
  ]) {
    await openCounted(page, address);
    const link = page.getByRole('link', { name });
    const figures = count === null ? page.getByRole('link', { name: /^\d+ open, critical: see them$/ }) : link;
    const expected = count ?? Number((await figures.innerText()).trim());
    await figures.click();
    await expect(heading(page)).toHaveText('Findings');
    await expect(page.locator('.ws-finding-row')).toHaveCount(expected);
    await page.goBack();
    await expect(page).toHaveURL(url => `${url.pathname}${url.search}` === address);
    await expect(figures).toBeVisible();
    await page.unrouteAll({ behavior: 'ignoreErrors' });
  }
  /* What to do first opens the record it names, and a part of the assurance the results it counts. */
  await openCounted(page, '/workspace');
  const first = region(page, 'Priority actions').getByRole('link').first();
  const title = (await first.innerText()).trim();
  await first.click();
  await expect(page.getByRole('heading', { name: title })).toBeVisible();
  await page.goBack();
  await region(page, 'Assurance').getByRole('link', { name: '15 failed, checked or stated: see them' }).click();
  await expect(page).toHaveURL(/\/assurance\?state=failed$/);
  await expect(page.locator('.ws-claims > li')).toHaveCount(15);
});

test('the overview is narrowed by period, account, repository, severity and validation, in the address, and says what a panel cannot be narrowed to', async ({ page }, info) => {
  await openCounted(page, '/workspace');
  await period(page).getByRole('button', { name: '7 days' }).click();
  await expect(page).toHaveURL(/\/workspace\?days=7$/);
  await expect(page.getByRole('slider', { name: /^New, reappeared and verified resolved findings in 7 days, by day/ })).toBeVisible();
  await choose(page, 'Account', 'octo-platform');
  await expect(page).toHaveURL(/days=7&account=octo-platform$/);
  await closeFilters(page);
  await expect(reposOf(page)).not.toContainText('payments-api');
  /* A repository is of one account, so choosing it takes the account's place. */
  await choose(page, 'Repository', 'octo-owner/payments-api');
  await expect(page).toHaveURL(/days=7&repo=[0-9a-f-]{36}$/);
  await choose(page, 'Severity', 'Critical', 'checkbox');
  await closeFilters(page);
  await choose(page, 'Validation', 'Confirmed');
  await closeFilters(page);
  await expect(page).toHaveURL(/severity=critical&validation=confirmed$/);
  await expect(figure(page, 'Critical open')).toContainText('1');
  const severity = region(page, 'Open by severity and validation');
  await expect(severity).not.toContainText('Serious');
  /* An advisory has no severity of ours and is not validated here: its panel says that it is of all of them. */
  await expect(region(page, 'Advisory impact')).toContainText(/not narrowed by/i);
  const address = page.url();
  await page.reload();
  await expect(figure(page, 'Critical open')).toContainText('1');
  expect(page.url()).toBe(address);
  await shoot(page, info, 'overview-narrowed');
  if (isPhone(info)) await page.getByRole('button', { name: /^Filters/ }).click();
  const reset = page.getByRole('button', { name: 'Reset' });
  await reset.focus();
  await page.keyboard.press('Enter');
  await expect(page).toHaveURL(/\/workspace$/);
  await expect(reset).toBeFocused();
  await expect(reset).toHaveAttribute('aria-disabled', 'true');
  await closeFilters(page);
  await expect(figure(page, 'Critical & serious open')).toContainText('32');
});

test('days chosen by their dates are taken once they can be, and until then it is said why not', async ({ page }, info) => {
  await openCounted(page, '/workspace');
  await page.getByRole('button', { name: isPhone(info) ? /^Filters/ : 'Custom' }).click();
  const [from, to, apply] = [page.getByLabel('From', { exact: true }), page.getByLabel('To', { exact: true }), page.getByRole('button', { name: 'Apply' })];
  await from.fill('2026-12-09');
  await to.fill('2026-12-01');
  await expect(page.getByText('The first day is after the last.')).toBeVisible();
  /* It says why not, and is pressed to no effect. */
  await apply.dispatchEvent('click');
  await expect(page).toHaveURL(/\/workspace$/);
  await to.fill('2026-12-15');
  await expect(page.getByText('7 days, both included')).toBeVisible();
  await apply.click();
  await expect(page).toHaveURL(/\?from=2026-12-09&to=2026-12-15$/);
  await closeFilters(page);
  await expect(page.getByRole('slider', { name: /Dec 9 – Dec 15, by day/ })).toBeVisible();
  /* What the address may not say is not asked for. */
  await page.goto('/workspace?days=31&repo=../../admin&from=2026-12-09');
  await expect(period(page).getByRole('button', { name: '30 days' })).toHaveAttribute('aria-pressed', 'true');
});

test('a bucket of the chart opens its days and leads back, by the keyboard, by the pointer and by touch', async ({ page }, info) => {
  await openCounted(page, '/workspace');
  const lifecycle = region(page, 'Finding lifecycle');
  const chart = lifecycle.getByRole('slider');
  await chart.focus();
  await page.keyboard.press('Home');
  await expect(chart).toHaveAttribute('aria-valuetext', /Nov 21: /);
  await page.keyboard.press('End');
  for (let nth = 0; nth < 11; nth += 1) await page.keyboard.press('ArrowLeft');
  await expect(chart).toHaveAttribute('aria-valuetext', /Dec 9: /);
  await page.keyboard.press('Enter');
  await expect(page).toHaveURL(/\?from=2026-12-09&to=2026-12-09$/);
  const back = page.getByRole('button', { name: 'Back to 30 days' });
  await expect(back).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page).toHaveURL(/\/workspace$/);
  await expect(refresh(page)).toBeFocused();
  /* A pointer reads what it is over, and its press opens it; a finger reads first, and opens what it reads by a second tap. The browser's own Back leaves the days too. */
  await chart.scrollIntoViewIfNeeded();
  const box = await chart.boundingBox();
  const [x, y] = [box.x + box.width - 40, box.y + box.height / 2];
  if (isPhone(info)) {
    await page.touchscreen.tap(x, y);
    await expect(lifecycle.locator('.ws-tip')).toContainText('Tap again to narrow the page');
    await expect(page).toHaveURL(/\/workspace$/);
    await page.touchscreen.tap(x, y);
  } else {
    await page.mouse.move(x, y);
    await expect(lifecycle.locator('.ws-tip')).toContainText('Click to narrow the page');
    await page.mouse.click(x, y);
  }
  await expect(page).toHaveURL(/\?from=2026-12-\d\d&to=2026-12-\d\d$/);
  await page.goBack();
  await expect(page).toHaveURL(/\/workspace$/);
  await expect(chart).toHaveAccessibleName(/in 30 days/);
});

test('the chart and its table have the same numbers, a part put out of sight leaves the rest as tall, and quarters are told by the week', async ({ page }) => {
  await openCounted(page, '/workspace');
  const lifecycle = region(page, 'Finding lifecycle');
  const { changes } = workspace('dense').answer(`${TRENDS}?from=2026-11-21&to=2026-12-20&tz=UTC`).body;
  await lifecycle.getByText('Show as table').click();
  const cells = await lifecycle.getByRole('row').evaluateAll(rows => rows.slice(1).map(one => [...one.querySelectorAll('td')].map(cell => cell.textContent)));
  expect(cells.length).toBe(30);
  const sum = at => cells.reduce((all, one) => all + (Number(one[at]) || 0), 0);
  const moved = how => changes.flatMap(one => one.moved).filter(one => one.how === how).reduce((all, one) => all + one.count, 0);
  expect([sum(0), sum(1), sum(2)]).toEqual([moved('new'), moved('back'), moved('gone')]);
  /* A day of which nothing can be told is no day of nought. */
  expect(cells.filter(one => one[0] === 'Unknown').length).toBe(changes.filter(one => !one.compared).length);
  const tall = () => lifecycle.locator('svg [data-fill="appeared"][d]').first().evaluate(one => one.getBBox().height);
  const before = await tall();
  const gone = lifecycle.getByRole('button', { name: /^Verified resolved/ });
  await gone.focus();
  await page.keyboard.press('Space');
  await expect(gone).toHaveAttribute('aria-pressed', 'false');
  await expect(lifecycle.locator('svg [data-fill="resolved"][d]')).toHaveCount(0);
  expect(await tall()).toBe(before);
  await gone.click();
  await period(page).getByRole('button', { name: '90 days' }).click();
  await expect(lifecycle.getByRole('slider')).toHaveAccessibleName(/by week/);
  await expect(lifecycle.getByRole('row')).toHaveCount(14);
  /* The other two readings of the same period. */
  await lifecycle.getByRole('button', { name: 'Open backlog' }).click();
  await expect(lifecycle).toContainText(/Open at the end\s*74/);
  await lifecycle.getByRole('button', { name: 'Time to resolution' }).click();
  await expect(lifecycle).toContainText(/Critical.*Median.*p90.*resolved.*still found/s);
});

test('without a history the figures of now stand, and it is said what is missing and why', async ({ page }) => {
  let isServed = false;
  await openCounted(page, '/workspace');
  await answerWith(page, TRENDS, url => (isServed ? workspace('dense').answer(url.href).body : refused));
  await page.reload();
  const lifecycle = region(page, 'Finding lifecycle');
  await expect(lifecycle).toContainText('Connected assets are unavailable right now.');
  await expect(lifecycle.getByRole('slider')).toHaveCount(0);
  await expect(figure(page, 'Critical & serious open')).toContainText('32');
  await expect(figure(page, 'New in period')).toContainText('46');
  await expect(figure(page, 'New in period')).not.toContainText('previous');
  isServed = true;
  await lifecycle.getByRole('button', { name: /^Retry/ }).click();
  await expect(lifecycle.getByRole('slider')).toBeVisible();
});

test('the overview never shows one view\'s figures as another\'s, and says when they could not be read', async ({ page }) => {
  await openPopulated(page, '/workspace');
  const alert = page.getByRole('alert');
  const open = figure(page, 'Critical & serious open');
  await expect(open).toContainText(/4.*of 5 open/s);
  let failing = true;
  await page.route(url => url.pathname === POSTURE, route => (failing ? route.fulfill(refused) : route.fallback()));
  /* Read again and refused: what is shown stays, and is said to be of the moment before. */
  await refresh(page).click();
  await expect(alert).toContainText('Refresh failed. Showing data of');
  await expect(open).toContainText('of 5 open');
  /* Other days, and no answer about them: what is open now is of no period, and what is new in the days before is not said of these. */
  await expect(figure(page, 'New in period')).not.toContainText('Unknown');
  await period(page).getByRole('button', { name: '7 days' }).click();
  await expect(figure(page, 'New in period')).toContainText('Unknown');
  await expect(open).toContainText('of 5 open');
  failing = false;
  await refresh(page).click();
  await expect(figure(page, 'New in period')).not.toContainText('Unknown');
  await expect(alert).toHaveCount(0);
  /* Another repository, and no answer about it: nothing of all of them is shown as its own. */
  failing = true;
  await page.goto(`/workspace?repo=${fixtures.REPOSITORIES[0].assetId}`);
  await expect(alert).toContainText('Findings');
  await expect(page.getByRole('list', { name: 'Key figures' })).toHaveCount(0);
  failing = false;
  await alert.getByRole('button', { name: 'Try again' }).click();
  await expect(open).toContainText('of 4 open');
  /* A repository that is not this workspace's, or is no longer: refused as one that is not there, with the way back at hand. */
  await page.goto('/workspace?repo=5a1b2c3d-0000-4000-8000-0000000000ff');
  await expect(alert).toContainText('No such asset.');
  await expect(page.getByRole('list', { name: 'Key figures' })).toHaveCount(0);
});

/* An answer about the first page after which nothing is to come that nobody tells of, so that the page asks for nothing by itself: the packages of each repository are compared with the feed as it is now. */
const atRest = body => ({ ...body, assets: body.assets.map(one => ({ ...one, known: { affected: 0, possible: 0, compared: 'all', packages: 1, ...one.known, current: true, ofLatest: true, all: true } })) });
const postureOf = url => structuredClone(fixtures.answer(url.href).body);

test('the overview moves when a scan is published or an advisory changes, and says of which moment it is', async ({ page }) => {
  await followable(page);
  await openPopulated(page, '/workspace');
  await leave(page);
  const [payments] = fixtures.REPOSITORIES;
  const cursor = '1766226000123450_00000000-0000-0000-0000-000000000000';
  let told = atRest;
  let reads = 0;
  await answerWith(page, '/api/assets/v1/activity', () => ({ ...fixtures.ACTIVITY, liveCursor: cursor }));
  await answerWith(page, POSTURE, url => { reads += 1; return told(postureOf(url)); });
  await page.goto('/workspace');
  const open = figure(page, 'Critical & serious open');
  await expect(open).toContainText('of 5 open');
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
  await expect(open).toContainText('of 4 open');
  await expect(region(page, 'Priority actions')).not.toContainText('SQL query built from request input');
  await expect(page.getByRole('status').locator('time')).toHaveAttribute('datetime', '2026-12-20T10:21:00Z');
  expect(reads).toBe(2);
  /* An advisory that names what is in use changes the figures, and no code was read for it. */
  told = body => ({ ...body, advisories: { ...body.advisories, open: [{ severity: 'critical', affected: 3, possible: 0 }] } });
  await tell(page, 'activity', { data: { events: [{ ...event(2), stage: 'advisory', reason: 'advisory_changed', scanId: null }] } });
  await expect(figure(page, 'Advisory matches')).toContainText('3');
  await expect(region(page, 'Priority actions')).toContainText('3 critical or high advisories match');
});

test('the overview tells what it does not know as that, access that lapsed, and what was cut as a part', async ({ page }) => {
  await openPopulated(page, '/workspace');
  const [payments, website] = fixtures.REPOSITORIES;
  let told = body => body;
  await page.route(url => url.pathname === POSTURE, route => {
    const { status, body } = fixtures.answer(route.request().url());
    return route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(status === 200 ? told(structuredClone(body)) : body) });
  });
  /* No repository was ever compared with the feed, no result names its days, and earlier results of the first repository alone fit in. */
  told = body => ({
    ...body, looks: false, assuranceTruncated: true, assurance: body.assurance.filter(one => one.assetId === payments.assetId), followed: { ...body.followed, active: 2, lookedAt: '2026-12-01T09:00:00Z' },
    advisories: { ...body.advisories, open: [], begun: 0, ended: [] }, assets: body.assets.map(one => ({ ...one, known: null })), open: body.open.map(one => ({ ...one, overdue: 0, soon: 0, undated: one.open }))
  });
  await page.goto('/workspace');
  await expect(figure(page, 'Overdue')).toContainText('Unknown');
  await expect(figure(page, 'Advisory matches')).toContainText('Unknown');
  await expect(region(page, 'Advisory impact')).not.toContainText(/Critical\s*0|Versions named/);
  await expect(lineOf(page, website.fullName)).toContainText(/not known|advisories unknown/i);
  await expect(region(page, 'Assurance')).toContainText('Of 1 repository alone');
  await expect(region(page, 'Continuous monitoring')).toContainText(/None now.*Turned on for 2.*no automatic scans at present/s);
  /* Access that lapsed: what is shown is what was read before, and that comes first of what keeps the figures from being of now. */
  told = body => ({ ...body, assets: body.assets.map(one => (one.assetId === payments.assetId ? { ...one, authorityCurrent: false } : one)), first: [] });
  await page.goto('/workspace');
  await expect(region(page, 'Priority actions').getByRole('listitem').first()).toContainText(/Repository access lapsed.*What is shown of payments-api grows old/s);
  await expect(figure(page, 'Repositories covered')).toContainText('not current');
  /* Every repository with a result was given up: nothing is counted, and it is not said that nothing was ever read. */
  told = body => ({ ...body, assets: body.assets.map(one => ({ ...one, selected: false })), open: [], first: [], assurance: [] });
  await page.goto('/workspace');
  await expect(region(page, 'Findings summary')).toContainText('No repository that is selected and listed now has a result, so there is no figure to show. Earlier results are kept and not counted.');
});

/* What the dense workspace's service answers, changed as a test asks. */
const denseWith = (page, path, change) => answerWith(page, path, url => { const { status, body } = workspace('dense').answer(url.href); return status === 200 ? change(structuredClone(body)) : { status, contentType: 'application/json', body: JSON.stringify(body) }; });

test('where nothing was compared, dated, asked about again or looked at yet, the overview says so and gives no nought', async ({ page }, info) => {
  let followed = { active: 8, paused: 1, ended: [], failing: 0, pending: 0, lookedAt: null };
  await openCounted(page, '/workspace');
  await denseWith(page, TRENDS, body => ({ ...body, changes: body.changes.map(one => ({ ...one, first: one.results, compared: 0, moved: [] })), changesSame: { repositories: 0, then: [], now: [] }, lasting: [] }));
  await denseWith(page, POSTURE, body => ({
    ...body, followed, open: body.open.map(one => ({ ...one, overdue: 0, soon: 0, undated: one.open })), components: { affected: 0, possible: 3, direct: 3, fixable: 0, dev: 0 },
    assurance: body.assurance.map(one => ({ ...one, asked: false, holds: 0, stated: 0, signed: 0, failed: 0, again: 0, unknown: 0, unasked: one.holds + one.failed + one.again + one.unknown }))
  }));
  await page.goto('/workspace');
  await expect(figure(page, 'New in period')).toContainText(/Unknown.*Reappeared: unknown/s);
  const lifecycle = region(page, 'Finding lifecycle');
  await expect(lifecycle.locator('.ws-legend').getByRole('button')).toHaveText(['NewUnknown', 'ReappearedUnknown', 'Verified resolvedUnknown']);
  await lifecycle.getByRole('button', { name: 'Time to resolution' }).click();
  await expect(lifecycle.getByRole('listitem')).toContainText(Array(3).fill('None with a known beginning'));
  await expect(lifecycle).not.toContainText(/0 resolved|0 still found/);
  /* The tile, the panel and each repository say the same of the days to act. */
  await expect(figure(page, 'Overdue')).toContainText(/Unknown.*No days to act are known/s);
  await expect(region(page, 'Open by severity and validation').getByRole('listitem').filter({ hasText: /^(Overdue|Due soon)/ })).toHaveText(['OverdueUnknown', 'Due soonUnknown']);
  await expect(lineOf(page, 'octo-owner/payments-api')).toContainText(isPhone(info) ? 'Overdue unknown' : 'not known');
  /* Three versions may be affected and none is for certain: the direct ones are a part of those named. */
  const advisories = region(page, 'Advisory impact').getByRole('listitem');
  await expect(advisories.filter({ hasText: /^(Versions|Direct|Affected)/ })).toHaveText(['Versions named3', 'Direct dependencies3 of 3']);
  await expect(figure(page, 'Requalification required')).toContainText(/Unknown.*of 45 results, 45 pending reassessment/s);
  await expect(region(page, 'Assurance').getByRole('listitem').filter({ hasText: /^(Requalification|Failed)/ })).toHaveText(['Requalification requiredUnknown', 'Failed, checked or statedUnknown']);
  if (!isPhone(info)) await expect(reposOf(page).locator('tbody')).not.toContainText('0 / 0');
  /* One of those monitored was not looked at yet; and where none is active, nothing is said of when. */
  const monitoring = region(page, 'Continuous monitoring');
  await expect(monitoring).toContainText(/Last observed\s*Not all yet/);
  await noGraveViolation(page);
  await noSidewaysScroll(page);
  await shoot(page, info, 'overview-unknown');
  followed = { ...followed, active: 0, paused: 9 };
  await refresh(page).click();
  await expect(monitoring).toContainText('9 paused');
  await expect(monitoring).not.toContainText('Last observed');
});

test('where some have no day to act and some are pending, the figures say how many beside them', async ({ page }, info) => {
  await openCounted(page, '/workspace');
  await denseWith(page, POSTURE, body => ({
    ...body, open: body.open.map(one => (one.assetId === body.assets[0].assetId ? { ...one, overdue: 0, soon: 0, undated: one.open } : one)),
    assurance: body.assurance.map((one, at) => (at ? one : { ...one, holds: one.holds - 1, stated: 0, signed: 0, unasked: 1 }))
  }));
  await page.goto('/workspace');
  await expect(figure(page, 'Overdue')).toContainText(/of 74 open, \d+ undated/);
  await expect(region(page, 'Open by severity and validation').getByRole('listitem').filter({ hasText: /^Overdue/ })).toHaveText(/^Overdue\d+, \d+ undated$/);
  await expect(figure(page, 'Requalification required')).toContainText('of 45 results, 1 pending reassessment');
  if (!isPhone(info)) await expect(reposOf(page).locator('tbody tr').filter({ hasText: '1 pending' })).toHaveCount(1);
  /* The longest of these words still fit where a tile is narrowest. */
  if (isPhone(info)) await page.setViewportSize({ width: 320, height: 640 });
  await noSidewaysScroll(page);
  await shoot(page, info, 'overview-partly');
});

test('with an account chosen the overview tells its own figures, and says which are of the whole workspace', async ({ page }, info) => {
  const [account, former] = ['octo-platform', '0f5c2a40-1a0b-4c2e-8f3d-0c5b6a7e8f99'];
  const asked = [];
  await openCounted(page, '/workspace');
  /* The account was disconnected once and connected again: what it had then is still listed, under its old connection, and no more in use. */
  await denseWith(page, '/api/assets/v1/overview', body => {
    const own = body.repositories.filter(one => one.fullName.startsWith(`${account}/`));
    const old = own.map((one, at) => ({ ...one, connectionId: former, assetId: one.assetId.replace(/.{3}$/, `9${10 + at}`), selected: false, authorityId: null }));
    return { ...body, connections: [{ ...body.connections[1], connectionId: former, state: 'revoked', reason: 'disconnected' }, ...body.connections], repositories: [...old, ...body.repositories] };
  });
  await denseWith(page, POSTURE, body => ({ ...body, followed: { ...body.followed, failing: 2 } }));
  /* The page of the whole workspace is left first: what it still asks for is not to be counted here. */
  await leave(page);
  page.on('request', request => { const url = new URL(request.url()); if (url.pathname === TRENDS) asked.push(url.searchParams.get('connectionId')); });
  await page.goto(`/workspace?account=${account}`);
  await expect(figure(page, 'New in period')).not.toContainText('Unknown');
  await expect(figure(page, 'Advisory matches').locator('.ws-kpi-figure')).toHaveText(/^\d+$/);
  expect(new Set(asked)).toEqual(new Set(['0f5c2a40-1a0b-4c2e-8f3d-0c5b6a7e8f12']));
  const actions = region(page, 'Priority actions');
  await expect(actions).toContainText('Advisories and monitoring are left out: they are not narrowed by account.');
  await expect(actions.getByRole('list')).not.toContainText(/Monitoring ended|Branch check failed|advisor(y|ies) match/);
  await expect(region(page, 'Continuous monitoring')).toContainText('Monitored, last observed and now are of the whole workspace: they are not narrowed by account.');
  await noSidewaysScroll(page);
  await shoot(page, info, 'overview-account');
  /* What was named at the end of another day is not what is named now. */
  await page.goto(`/workspace?account=${account}&from=2026-12-01&to=2026-12-09`);
  await expect(figure(page, 'Advisory matches').locator('.ws-kpi-figure')).toHaveText('Unknown');
  await expect(region(page, 'Advisory impact')).toContainText('Unknown: the matches of one account are told only where its history can be read and the period ends today.');
  /* And where no repository of it is in use any more, its history is not known, and is not the old connection's. */
  await leave(page);
  asked.length = 0;
  await denseWith(page, '/api/assets/v1/overview', body => ({ ...body, repositories: body.repositories.map(one => (one.fullName.startsWith(`${account}/`) ? { ...one, connectionId: former, selected: false, authorityId: null } : one)) }));
  await page.goto(`/workspace?account=${account}`);
  await expect(region(page, 'Finding lifecycle')).toContainText('The connection of this account is not known here.');
  expect(asked).toEqual([]);
});

test('a figure of a period says in how many repositories and since when it is known, where that is less than the page names', async ({ page }) => {
  await openCounted(page, '/workspace');
  await denseWith(page, TRENDS, body => ({ ...body, learned: { ...body.learned, keptFrom: '2026-12-01T00:00:00Z' }, advisoriesFrom: '2026-12-17T08:00:00Z', openSame: { ...body.openSame, repositories: 1 } }));
  await denseWith(page, POSTURE, body => ({ ...body, coverage: { ...body.coverage, files: { ...body.coverage.files, of: 2 } } }));
  await page.goto('/workspace');
  await expect(figure(page, 'Critical & serious open')).toContainText(/ in 30 days, in 1 repository/);
  await expect(figure(page, 'New in period')).toContainText('vs previous 30 days, in 10 repositories');
  await expect(figure(page, 'Advisory matches')).toContainText(/\+\d+ −\d+ since Dec 17/);
  await expect(region(page, 'Continuous monitoring')).toContainText(/of \d+ moves since Dec 1/);
  await expect(region(page, 'Coverage and freshness')).toContainText(/Results not current\s*4 of 11/);
  await expect(figure(page, 'Repositories covered')).toContainText('files, in 2 repositories');
  await expect(region(page, 'Continuous monitoring')).toContainText('Times of 100 scans with a result.');
  /* Of a period that has ended: 2 repositories had a result by then, and the figure of now is of 11; what is known of a part of it has both its ends. */
  await denseWith(page, TRENDS, body => ({ ...body, advisoriesFrom: '2026-12-05T08:00:00Z', scope: { ...body.scope, withResult: 2 }, openSame: { ...body.openSame, repositories: 2 } }));
  await page.goto('/workspace?from=2026-12-01&to=2026-12-09');
  await expect(figure(page, 'Critical & serious open')).toContainText('Dec 1 – Dec 9, in 2 repositories');
  await expect(figure(page, 'Advisory matches')).toContainText(/\+\d+ −\d+ Dec 5 – Dec 9/);
});

test('advisories are told as far as they are known: not compared, not certain, or more than are kept', async ({ page }, info) => {
  await openCounted(page, '/workspace');
  let known = one => one;
  let open = body => body.advisories.open;
  let feed = {};
  await denseWith(page, POSTURE, body => ({ ...body, advisories: { ...body.advisories, feed: { ...body.advisories.feed, ...feed }, open: open(body) }, assets: body.assets.map(one => (one.known ? { ...one, known: known(one.known) } : one)) }));
  const [tile, line] = [figure(page, 'Advisory matches'), lineOf(page, 'octo-owner/payments-api')];
  /* By an earlier scan's packages alone: no figure, none of what came and went, and no line at nought. */
  open = () => [];
  known = one => ({ ...one, affected: 0, possible: 0, current: false, ofLatest: false });
  await page.goto('/workspace');
  await expect(tile).toContainText(/Unknown.*None known to be compared/s);
  await expect(tile.locator('.ws-spark')).toHaveCount(0);
  await expect(tile).not.toContainText('+');
  await expect(line).toContainText(isPhone(info) ? 'Advisories unknown' : 'not known');
  /* One that lists no package was compared with nothing, and says nothing of the others: no nought in the figure or the panel. */
  const impact = region(page, 'Advisory impact');
  let nth = 0;
  known = one => ({ ...one, affected: 0, possible: 0, current: true, ...((nth += 1) % 11 === 1 ? { compared: 'all', packages: 0 } : { compared: 'none' }) });
  await page.goto('/workspace');
  await expect(tile).toContainText(/Unknown.*None known to be compared/s);
  await expect(impact).not.toContainText(/Critical\s*0|Repositories compared/);
  /* Every one lists none, which is known. */
  known = one => ({ ...one, affected: 0, possible: 0, current: true, compared: 'all', packages: 0 });
  await page.goto('/workspace');
  await expect(tile).toContainText(/^Advisory matches[^]*0/);
  await expect(tile).not.toContainText('Unknown');
  await expect(impact).toContainText(/Repositories compared\s*0 of 11, 11 with no package/);
  await expect(line).toContainText(isPhone(info) ? 'No package listed' : 'no package listed');
  /* Nobody reads the feed any more, and each was scanned again since: by an earlier scan, and not in part. */
  open = body => body.advisories.open;
  feed = { lookedAt: false };
  known = one => ({ ...one, current: false, ofLatest: false });
  await page.goto('/workspace');
  await expect(impact).toContainText(/Repositories compared\s*0 of 11, 11 by an earlier scan/);
  await expect(impact).toContainText('11 of 11 repositories were scanned again since: of what they list now no package is known to have been compared.');
  await expect(impact).not.toContainText(/in part|Not every package/);
  await expect(line).toContainText('by an earlier scan');
  /* A new feed was taken and nobody was judged by it yet: what is shown is by the one before, and the panel says so beside it. */
  feed = {};
  known = one => ({ ...one, current: false });
  await page.goto('/workspace');
  await expect(impact).toContainText(/Repositories compared\s*0 of 11/);
  await expect(impact).toContainText('11 of 11 repositories have yet to be compared with it as of the latest scan.');
  feed = { lookedAt: false };
  known = one => ({ ...one, current: false, ofLatest: false });
  /* Of one account over days that ended what is named is not told together, and its repositories are named all the same. */
  await page.goto('/workspace?account=octo-platform&from=2026-12-01&to=2026-12-09');
  await expect(tile).toContainText(/Unknown.*\+\d+ −\d+/s);
  await expect(tile).not.toContainText('None known to be compared');
  feed = {};
  /* None for certain, and two that may. */
  open = () => [{ severity: 'high', affected: 0, possible: 2 }];
  known = one => ({ ...one, affected: 0, possible: 2 });
  await page.goto('/workspace');
  await expect(line).toContainText(isPhone(info) ? '2 advisories may match' : '+2 may');
  /* More than are kept. */
  open = body => body.advisories.open;
  known = one => ({ ...one, all: false });
  /* As narrow before it is drawn: a chart takes the size of a page that was made narrower a moment later. */
  if (isPhone(info)) await page.setViewportSize({ width: 320, height: 640 });
  await page.goto('/workspace');
  await expect(tile).toContainText('at least');
  await expect(region(page, 'Advisory impact')).toContainText('At least: more was found in a repository than is kept.');
  await expect(line).toContainText('at least 2');
  await noSidewaysScroll(page);
  await shoot(page, info, 'overview-advisories');
});

test('a view of one kind says nothing of the other, a history that was cut gives no nought, and without one the days of now are not told as others', async ({ page }) => {
  await openCounted(page, '/workspace?validation=confirmed');
  const severity = region(page, 'Open by severity and validation');
  await expect(severity).toContainText('Confirmed');
  await expect(severity).not.toContainText('Needs validation');
  /* What came is of what was looked at: none of it is not known, in the figure, in the legend and by day. */
  await denseWith(page, TRENDS, body => ({ ...body, changesCut: true, changes: body.changes.map(one => ({ ...one, moved: one.moved.filter(each => each.how === 'gone') })) }));
  await page.goto('/workspace');
  const lifecycle = region(page, 'Finding lifecycle');
  await expect(figure(page, 'New in period')).toContainText('Unknown');
  await expect(lifecycle.locator('.ws-legend').getByRole('button')).toHaveText(['NewUnknown', 'ReappearedUnknown', /^Verified resolved\d+$/]);
  await lifecycle.getByText('Show as table').click();
  await expect(lifecycle.getByRole('row').filter({ hasText: 'Not all were looked at' }).filter({ hasText: 'Unknown' })).not.toHaveCount(0);
  /* On a day with some change too: in the table, in what is spoken and in the tip. */
  const changed = lifecycle.locator('tbody tr').filter({ has: page.locator('td:nth-of-type(3)', { hasText: /^\d+$/ }) });
  await expect(changed).not.toHaveCount(0);
  await expect(changed.first().locator('td')).toHaveText(['Unknown', 'Unknown', /^[1-9]\d*$/, /Not all were looked at$/]);
  await expect(lifecycle.locator('tbody td.ws-num').filter({ hasText: /^0$/ })).toHaveCount(0);
  const chart = lifecycle.getByRole('slider');
  await chart.focus();
  await page.keyboard.press('End');
  const spoken = () => chart.getAttribute('aria-valuetext');
  for (let nth = 0; nth < 30 && !/verified resolved/.test(await spoken()); nth += 1) await page.keyboard.press('ArrowLeft');
  expect(await spoken()).toMatch(/: new unknown, reappeared unknown, [1-9]\d* verified resolved\. .*Not all were looked at\.$/);
  await expect(lifecycle.locator('.ws-tip')).toContainText(/NewUnknownReappearedUnknownVerified resolved[1-9]/);
  /* Of a repository with more history than is looked through no result is counted: that is no day without one. */
  await denseWith(page, TRENDS, body => ({ ...body, changesCut: true, changes: body.changes.map(() => ({ results: 0, compared: 0, first: 0, moved: [] })), lastingCut: true, lasting: [] }));
  await page.goto('/workspace');
  await lifecycle.getByText('Show as table').click();
  await expect(lifecycle.getByRole('row').filter({ hasText: 'Not all were looked at' })).toHaveCount(30);
  await expect(lifecycle).not.toContainText('No scan finished');
  await page.getByRole('button', { name: 'About Finding lifecycle' }).click();
  await expect(page.getByRole('group', { name: 'About Finding lifecycle' })).toContainText('Not all results were looked at, and none that was is of these days');
  await page.keyboard.press('Escape');
  await lifecycle.getByText('Time to resolution', { exact: true }).click();
  await expect(lifecycle.locator('.ws-lasting').getByRole('listitem')).toHaveText([/^Critical.*Unknown$/, /^Serious.*Unknown$/, /^Warning.*Unknown$/]);
  /* Without a history the answer of now is of its own days and of all repositories. */
  await answerWith(page, TRENDS, () => refused);
  const about = async address => { await page.goto(address); await page.getByRole('button', { name: 'About Finding lifecycle' }).click(); return page.getByRole('group', { name: 'About Finding lifecycle' }); };
  await expect(await about('/workspace')).toContainText('results were compared with the one before');
  for (const address of ['/workspace?account=octo-platform', '/workspace?from=2026-12-01&to=2026-12-09']) await expect(await about(address)).not.toContainText('compared with the one before;');
});

test('results from before waived findings were listed are not of now, and a row says what is known of its earlier results', async ({ page }, info) => {
  await openCounted(page, '/workspace');
  await denseWith(page, POSTURE, body => ({
    ...body, coverage: undefined, assets: body.assets.map(one => (one.latestSucceeded ? { ...one, latestSucceeded: { ...one.latestSucceeded, coverage: { ...one.latestSucceeded.coverage, waived: false } } } : one)),
    assurance: body.assurance.map((one, at) => (at ? one : { ...one, asked: false, reviewedAt: null, unasked: one.holds + one.failed, holds: 0, stated: 0, signed: 0, failed: 0, again: 3 }))
  }));
  await page.goto('/workspace');
  await expect(region(page, 'Coverage and freshness')).toContainText(/Results not current\s*11 of 11/);
  await expect(lineOf(page, 'octo-owner/payments-api')).toContainText('its result was made before findings waived in the code were listed');
  if (!isPhone(info)) await expect(lineOf(page, 'octo-owner/payments-api')).toContainText(/3 \/ 0, \d+ pending/);
  await expect(region(page, 'Assurance')).toContainText('Not all reassessed yet.');
  await noSidewaysScroll(page);
  await shoot(page, info, 'overview-older');
  /* Where nothing asks for action, that what is waived was left out is said: it is open here until somebody decides. */
  await denseWith(page, POSTURE, body => ({
    ...body, open: [], first: [], assurance: [], advisories: { ...body.advisories, open: [] }, followed: { ...body.followed, ended: [], failing: 0 },
    assets: body.assets.filter(one => one.latestSucceeded).map(one => ({ ...one, latestScan: one.latestSucceeded, authorityCurrent: true, latestSucceeded: { ...one.latestSucceeded, coverage: { ...one.latestSucceeded.coverage, waived: false } } }))
  }));
  await page.goto('/workspace');
  await expect(region(page, 'Priority actions')).toContainText('No finding that is listed asks for action. Findings waived in the code were left out in 11 repositories: a new scan lists them.');
  await page.goto('/workspace?severity=critical');
  await expect(region(page, 'Priority actions')).toContainText('Nothing that was read of what is chosen asks for action. Findings waived in the code were left out in 11 repositories');
});

test('what the overview could not read again is said, and the focus goes on when it can', async ({ page }) => {
  await openPopulated(page, '/workspace');
  let failing = false;
  for (const path of ['/api/assets/v1/activity', '/api/assets/v1/overview']) await page.route(url => url.pathname === path, route => (failing ? route.fulfill(refused) : route.fallback()));
  const alert = page.getByRole('alert');
  await expect(region(page, 'Recent activity')).toBeVisible();
  /* The figures are of now, and two of the other parts are not: each is said by its name, and what is shown of them stays. */
  failing = true;
  await refresh(page).click();
  await expect(alert).toContainText(/Connected assets.*Recent activity.*Connected assets are unavailable right now\./s);
  await expect(region(page, 'Recent activity').getByRole('listitem').first()).toBeVisible();
  failing = false;
  await alert.getByRole('button', { name: /again|Refresh/ }).focus();
  await page.keyboard.press('Enter');
  await expect(alert).toHaveCount(0);
  await expect(refresh(page)).toBeFocused();
  /* One that was turned away asks once more by itself, and no more than that. */
  let reads = 0;
  await page.route(url => url.pathname === POSTURE, route => { reads += 1; return route.fulfill(refused); });
  await refresh(page).click();
  await expect(alert).toContainText('Refresh failed.');
  expect(reads).toBe(1);
  await expect.poll(() => reads, { timeout: 12_000 }).toBe(2);
  await page.waitForTimeout(9000);
  expect(reads).toBe(2);
});

test('what is about to be known is asked for again, and what had the focus and is gone leaves it at its panel', async ({ page }) => {
  await openPopulated(page, '/workspace');
  await leave(page);
  const [payments, website] = fixtures.REPOSITORIES;
  /* One repository's results wait to be asked about, and what came of another's is not written down yet. */
  let told = body => ({ ...atRest(body), assurance: body.assurance.map(one => (one.assetId === payments.assetId ? { ...one, asked: false, holds: 0, stated: 0, unasked: 3, unknown: 0 }
    : { ...one, asked: false, reviewedAt: null, holds: 0, stated: 0, failed: 0, again: 0, unasked: 0, unknown: 0 })) });
  let reads = 0;
  await answerWith(page, POSTURE, url => { reads += 1; return told(postureOf(url)); });
  await page.clock.install();
  await page.goto('/workspace');
  await expect(region(page, 'Assurance')).toContainText(/3.*pending reassessment/is);
  expect(reads).toBe(1);
  /* Nothing is recorded where asking changed nothing: the page asks by itself, and no more once there is nothing to come. */
  told = atRest;
  await page.clock.runFor(6000);
  await expect.poll(() => reads).toBe(2);
  await expect(region(page, 'Assurance')).not.toContainText(/pending reassessment/i);
  await page.clock.runFor(60_000);
  await settled(page);
  expect(reads, 'and no more').toBe(2);
  /* A count that is none by the next answer leads nowhere any more: whoever was at it is at the heading of its panel, and not at the top of the page. */
  const again = () => refresh(page).evaluate(button => button.click());
  const severity = region(page, 'Open by severity and validation');
  await severity.getByRole('link', { name: '1 open, critical: see them' }).focus();
  told = body => ({ ...atRest(body), open: body.open.filter(one => one.severity !== 'critical'), first: body.first.filter(one => one.severity !== 'critical') });
  await again();
  await expect(severity.getByRole('listitem').first()).toContainText(/Critical\s*0/);
  await expect(severity.getByRole('heading')).toBeFocused();
  /* So is whoever was at a line of what to do first that was dealt with, also where the panel is out of view; and the page does not move. */
  const actions = region(page, 'Priority actions');
  await actions.getByRole('link').last().focus();
  await page.evaluate(() => { document.activeElement.dispatchEvent(new FocusEvent('focusout', { bubbles: true })); window.scrollTo(0, document.body.scrollHeight); });
  const from = await page.evaluate(() => window.scrollY);
  expect(from, 'the panel is out of view').toBeGreaterThan(200);
  told = body => ({ ...atRest(body), first: [] });
  await again();
  await expect(actions.getByRole('heading')).toBeFocused();
  expect(await page.evaluate(() => window.scrollY)).toBeGreaterThan(200);
  /* And where no panel with figures is left, at the button that reads again. */
  await region(page, 'Advisory impact').getByRole('link').first().focus();
  told = body => ({ ...atRest(body), assets: body.assets.map(one => ({ ...one, selected: false })), open: [], first: [], assurance: [] });
  await again();
  await expect(region(page, 'Advisory impact')).toHaveCount(0);
  await expect(refresh(page)).toBeFocused();
  expect(website.fullName).toBeTruthy();
});

test('repositories are sorted by any figure, and a part of the coverage shows its own', async ({ page }, info) => {
  await openCounted(page, '/workspace');
  const panel = reposOf(page);
  const coverage = region(page, 'Coverage and freshness');
  await coverage.getByRole('button', { name: '1 never scanned: show them below' }).click();
  await expect(panel.getByRole('heading')).toBeFocused();
  await expect(panel.locator('tbody tr, .ws-repo-item').filter({ visible: true })).toHaveCount(1);
  await panel.getByRole('button', { name: /Show all \d+$/ }).click();
  await expect(panel.locator('tbody tr, .ws-repo-item').filter({ visible: true })).not.toHaveCount(1);
  if (isPhone(info)) return;
  const names = () => panel.locator('tbody tr th').allInnerTexts();
  const before = await names();
  await panel.getByRole('button', { name: 'Overdue' }).click();
  await expect(panel.getByRole('columnheader', { name: 'Overdue' })).toHaveAttribute('aria-sort', 'descending');
  const overdue = (await panel.locator('tbody tr td:nth-child(5)').allInnerTexts()).map(Number).filter(Number.isFinite);
  expect(overdue).toEqual([...overdue].sort((a, b) => b - a));
  await panel.getByRole('button', { name: 'Repository' }).click();
  const sorted = await names();
  expect(sorted).toEqual([...sorted].sort((a, b) => a.localeCompare(b)));
  expect(sorted).not.toEqual(before);
});

test('a workspace that has read nothing is told how to begin, one that is refused what was, and neither is called clean', async ({ page }) => {
  await openCounted(page, '/workspace', 'empty');
  const regions = page.locator('#wsMain').getByRole('region');
  await expect(region(page, 'Findings summary')).toContainText('Nothing has been read here yet, so there is no figure to show. That is not a clean result.');
  await expect(regions.first()).toHaveAccessibleName('Setup');
  await expect(regions.first().locator('[aria-current="step"]')).toContainText('Connect GitHub');
  for (const name of ['Finding lifecycle', 'Priority actions', 'Advisory impact', 'Assurance', 'Continuous monitoring', 'Repositories']) await expect(region(page, name)).toHaveCount(0);
  await expect(page.getByRole('group', { name: 'Filters' }), 'there is nothing to narrow').toHaveCount(0);
  await noGraveViolation(page);
  await page.unrouteAll({ behavior: 'ignoreErrors' });
  await openCounted(page, '/workspace', 'failing');
  await expect(page.getByRole('alert')).toContainText('Connected assets are unavailable right now.');
  await expect(page.getByRole('list', { name: 'Key figures' })).toHaveCount(0);
  await expect(page.locator('#wsMain')).not.toContainText(/clean|no findings|0 open/i);
  await page.unrouteAll({ behavior: 'ignoreErrors' });
  /* A week of one repository: what there was before is not known, so nothing is compared with it. */
  await openCounted(page, '/workspace', 'sparse');
  await expect(figure(page, 'New in period')).not.toContainText(/more vs|fewer vs/);
  await expect(region(page, 'Finding lifecycle').getByRole('slider')).toBeVisible();
});

test('the overview fits every width and either theme, without motion and in forced colours, with no grave violation', async ({ page }, info) => {
  test.setTimeout(120_000);
  await page.emulateMedia({ reducedMotion: 'reduce' });
  for (const [width, height] of isPhone(info) ? [[320, 640], [390, 844]] : [[768, 1024], [1024, 768], [1440, 900]]) {
    for (const colorScheme of ['dark', 'light']) {
      await page.setViewportSize({ width, height });
      await page.emulateMedia({ colorScheme });
      await openCounted(page, '/workspace');
      await expect(region(page, 'Recent activity')).toBeVisible();
      await expect(lineOf(page, 'octo-owner/payments-api'), 'the widest part of the page is there').toBeVisible();
      await page.evaluate(() => document.querySelectorAll('main details').forEach(one => { one.open = true; }));
      await noSidewaysScroll(page);
      expect(await page.evaluate(() => document.getAnimations().length), 'and nothing moves').toBe(0);
      await noGraveViolation(page);
      await shoot(page, info, `overview-${width}-${colorScheme}`);
      await page.unrouteAll({ behavior: 'ignoreErrors' });
    }
  }
  /* The text twice as large: nothing runs past the page, and no figure is cut. */
  await openCounted(page, '/workspace');
  await expect(lineOf(page, 'octo-owner/payments-api'), 'the widest part of the page is there').toBeVisible();
  await page.evaluate(() => { document.documentElement.style.fontSize = '200%'; });
  await expect(lineOf(page, 'octo-owner/payments-api')).toBeVisible();
  await noSidewaysScroll(page);
  const cut = await page.evaluate(() => [...document.querySelectorAll('.ws-kpi b, .ws-kpi a, .ws-line-value')].filter(one => one.scrollWidth > one.clientWidth + 1 && getComputedStyle(one).overflow === 'hidden').map(one => one.textContent));
  expect(cut).toEqual([]);
  /* In forced colours the parts of the chart are still told apart: each is painted in a system colour or by its texture. */
  await page.evaluate(() => { document.documentElement.style.fontSize = ''; });
  await page.emulateMedia({ forcedColors: 'active' });
  const lifecycle = region(page, 'Finding lifecycle');
  await expect(lifecycle.locator('svg path').first()).toBeVisible();
  const fills = await lifecycle.getByRole('button', { name: /^(New|Reappeared|Verified resolved)/ }).locator('.ws-swatch-mark').evaluateAll(marks => marks.map(one => { const { backgroundColor, backgroundImage, borderColor } = getComputedStyle(one); return `${backgroundColor} ${backgroundImage} ${borderColor}`; }));
  expect(new Set(fills).size, 'no two parts look alike').toBe(3);
  await shoot(page, info, 'overview-forced');
});
