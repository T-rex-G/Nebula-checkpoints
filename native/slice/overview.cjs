'use strict';

/*
 * The workspace's first page moves when what it is about does (ADR-128): run
 * by vertical-slice.cjs on its own processes. The page is opened once and left
 * open. A signed push brings a scan, an advisory comes and is withdrawn with
 * no scan made, and at the end the access is taken back; each time the page
 * comes to say it by itself, and every figure is counted again here from what
 * the other pages are given.
 */
const assert = require('node:assert/strict');
const { ago, feed, putInPlace, record } = require('./advisory-change.cjs');

const POSTURE = '/api/code-security/v1/posture';
const TRENDS = '/api/code-security/v1/trends';
const DAYS = '/api/assets/v1/activity/days';
const [OK, SIGNED_OUT, NOT_FOUND] = [200, 401, 404];
const SEVERITIES = ['critical', 'serious', 'warning'];
const total = (rows, key) => rows.reduce((sum, one) => sum + one[key], 0);
/* Not decided about, decided to be open again, or decided for a time that has passed. */
const isOpen = ({ disposition }) => !disposition || disposition.state === 'open' || disposition.lapsed;

async function watchOverview({ ask, cookie, stranger, asset, page, eventually, accessible, shoot }) {
  const get = async path => {
    const { status, body } = await ask(path, { cookie });
    assert.equal(status, OK, JSON.stringify(body));
    return body;
  };
  const region = name => page.getByRole('region', { name });
  const says = async (name, text) => { await region(name).getByText(text).first().waitFor(); };

  /* Until a change was asked about, no earlier result is said to stand, and the next answer may say otherwise: two are compared only once that is over. */
  const isAsked = ({ assurance }) => assurance.every(one => one.asked && !one.unasked);
  /* The answer once it holds, held to what the other pages are given, and then to the page left open. */
  const agrees = async (what, holds) => {
    const posture = await eventually(`the first page ${what}`, async () => { const now = await get(POSTURE); return holds(now) && isAsked(now) && now; });
    const [{ tracked }, { assets }, { events }] = [await get('/api/code-security/v1/findings'), await get('/api/code-security/v1/assurance'), await get('/api/assets/v1/activity')];
    const counted = new Set(posture.assets.filter(one => one.selected).map(one => one.assetId));
    const open = tracked.filter(one => counted.has(one.assetId) && isOpen(one));
    assert.equal(total(posture.open, 'open'), open.length, `${what}: as many are open as on the Findings page`);
    for (const severity of SEVERITIES) assert.equal(total(posture.open.filter(one => one.severity === severity), 'open'), open.filter(one => one.severity === severity).length, `${what}: ${severity}`);
    /* What changed is what each result that was published said that it changed. */
    const changed = events.flatMap(one => (one.reason === 'published' && one.change?.alike && counted.has(one.assetId) ? [one.change] : []));
    assert.deepEqual(['added', 'gone'].map(key => total(posture.changes.days, key)), ['added', 'gone'].map(key => total(changed, key)), `${what}: what changed is what the activity says`);
    /* How it was, by day: today is the last of the days, and what is told of it is what the same pages say. Both are asked while nothing moves, and again where something did. */
    const trends = await eventually(`the trends ${what}`, async () => { const now = await get(TRENDS); return now.changes.reduce((sum, one) => sum + one.results, 0) === total(posture.changes.days, 'results') && now; });
    assert.equal(total(trends.open.at(-1).counts, 'count'), open.length, `${what}: as many were open at the end of today`);
    const moved = how => total(trends.changes.flatMap(one => one.moved).filter(one => how.includes(one.how)), 'count');
    assert.deepEqual([moved(['new', 'back']), moved(['gone'])], ['added', 'gone'].map(key => total(changed, key)), `${what}: what changed by day is what the activity says`);
    assert.deepEqual([trends.scope.repositories, trends.openCut, trends.changesCut], [counted.size, false, false], `${what}: of the same repositories, and whole`);
    const [days, { events: recorded, truncated }] = [await get(DAYS), await get('/api/assets/v1/activity?limit=200')];
    const counts = days.counts.reduce((sum, one) => sum + one.allow + one.deny + one.record, 0);
    assert(truncated || counts >= recorded.length, `${what}: every record is of a day`);
    const claims = assets.filter(one => counted.has(one.assetId)).flatMap(one => one.claims.filter(({ state }) => state !== 'replaced'));
    assert.equal(total(posture.assurance, 'holds'), claims.filter(one => one.state === 'current' && one.outcome === 'pass').length, `${what}: as many results stand as on the Assurance page`);
    if (counted.size) await says('Open by severity and validation', new RegExp(`^${open.length} open$`));
    return posture;
  };

  await page.goto('/workspace');
  const before = await agrees('before anything moves', () => true);
  assert.deepEqual([(await ask(POSTURE)).status, (await ask(`${POSTURE}?assetId=${asset}`, { cookie: stranger })).status], [SIGNED_OUT, NOT_FOUND], 'signed out, or of another workspace, nothing is counted');
  assert.deepEqual([(await ask(TRENDS)).status, (await ask(`${TRENDS}?assetId=${asset}`, { cookie: stranger })).status], [SIGNED_OUT, NOT_FOUND], 'nor by day');
  for (const path of [POSTURE, TRENDS, DAYS]) {
    const theirs = await ask(path, { cookie: stranger });
    assert(theirs.status === OK && !JSON.stringify(theirs.body).includes(asset), 'and what they are told holds nothing of it');
  }

  /* After the scan of a push: the finding mended is no longer found, the fault put in is new, and a figure leads to as many findings as it says. */
  const pushed = async () => {
    const now = await agrees('after the push', one => total(one.changes.days, 'gone') > total(before.changes.days, 'gone'));
    assert(total(now.changes.days, 'added') > total(before.changes.days, 'added'), JSON.stringify(now.changes));
    assert(total(now.changes.moved.filter(one => one.how === 'gone'), 'count') > 0 && total(now.changes.moved.filter(one => one.how === 'new'), 'count') > 0, JSON.stringify(now.changes.moved));
    /* In words that only a page which has read again can say: as many are open as before. */
    const [compared, results] = ['compared', 'results'].map(key => total(now.changes.days, key));
    assert(results > total(before.changes.days, 'results'));
    assert(compared > 0);
    await region('Finding lifecycle').getByRole('button', { name: `Verified resolved ${total(now.changes.days, 'gone')}`, exact: true }).waitFor();
    await accessible(page, 'Overview, after a push');
    await shoot(page, 'overview-pushed');
    const figure = region('Open by severity and validation').getByRole('link', { name: /^\d+ open, (critical|serious|warning): see them$/ }).first();
    const count = Number.parseInt(await figure.getAttribute('aria-label'), 10);
    await figure.click();
    await page.locator('.ws-finding-row').first().waitFor();
    assert.equal(await page.locator('.ws-finding-row').count(), count, 'a figure leads to as many findings as it says');
    await page.goBack();
    await says('Open by severity and validation', /^\d+ open$/);
  };

  /* An advisory names what is in use, and is taken back: the figures follow, and no code is read for it. */
  const advised = async ({ file, scans }) => {
    const made = await scans();
    const named = record('GHSA-made-0010', ago(9), 'minimist', '0', '1.2.9');
    const put = putInPlace(file, feed(ago(8), [named]));
    await agrees('after an advisory', one => total(one.advisories.open, 'affected') === 1);
    await says('Priority actions', '1 critical or high advisory matches');
    const seenMs = Date.now() - put;
    await accessible(page, 'Overview, after an advisory');
    await shoot(page, 'overview-advisory');
    putInPlace(file, feed(ago(6), [{ ...named, modified: ago(7), withdrawn: ago(7) }]));
    await agrees('after it was taken back', one => total(one.advisories.open, 'affected') === 0);
    await region('Priority actions').getByText('critical or high advisory matches').waitFor({ state: 'detached' });
    assert.deepEqual(await scans(), made, 'no scan was made for either');
    return { seenMs };
  };

  /* With the access ended nothing of it is counted any more, and that is said: it is not a clean result. */
  const ended = async () => {
    const now = await agrees('after the access ended', one => !one.open.length);
    assert(now.changes.leftOut > 0, 'what it had in these days is said to be left out');
    await says('Findings summary', 'No repository that is selected and listed now has a result, so there is no figure to show. Earlier results are kept and not counted.');
    await accessible(page, 'Overview, after the access ended');
  };
  return { pushed, advised, ended };
}

module.exports = { watchOverview };
