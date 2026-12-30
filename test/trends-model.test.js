'use strict';

/*
 * How the first page was, by time (NX-9): the strict reader of `nv.trends/1` (features/overview/trends-model.ts), the
 * view that its address names (overview-view.ts) and the figures over the period (overview-figures.ts), from the made-up
 * workspace that every figure and list of the page is counted from (test/e2e/workspace-dense.js).
 */
const assert = require('node:assert/strict');
const { workspace } = require('./e2e/workspace-dense.js');
const { readTrends } = require('../apps/web/src/features/overview/trends-model.ts');
const views = require('../apps/web/src/features/overview/overview-view.ts');
const figures = require('../apps/web/src/features/overview/overview-figures.ts');
const { postureRows, readPosture } = require('../apps/web/src/features/overview/posture-model.ts');
const { filterFindings, readStanding } = require('../apps/web/src/features/code-security/standing-model.ts');
const { addressFilters } = require('../apps/web/src/features/code-security/findings-address.ts');
const { activityDaysPath, isDay, queryOf, readActivityDays, viewAddress, viewNamed } = require('../apps/web/src/features/activity/activity-model.ts');

const TODAY = '2026-12-20';
const NOW = new Date('2026-12-20T10:20:00Z');
const { answer } = workspace('dense');
const body = path => answer(path).body;
const sum = list => list.reduce((all, one) => all + one, 0);
const plain = views.PLAIN_VIEW;
const pathOf = (view, connectionId = null) => views.trendsPath(view, TODAY, 'UTC', connectionId);
const trends = readTrends(body(pathOf(plain)));
const history = figures.historyOf(trends, TODAY);
const posture = readPosture(body('/api/code-security/v1/posture?days=30'));

/* ---- The answer, read whole or not at all ------------------------------------------------------------------ */
assert.equal(trends.buckets.length, 30);
for (const kind of ['sparse', 'empty']) assert.ok(readTrends(workspace(kind).answer(pathOf(plain)).body), `the ${kind} workspace's`);
const raw = body(pathOf(plain));
const refused = {
  'another contract': { contract: 'nv.trends/2' }, 'a list shorter than its buckets': { open: raw.open.slice(1) }, 'a count that is no count': { changes: raw.changes.map(one => ({ ...one, results: -1 })) },
  'more compared than there were': { changes: raw.changes.map(one => ({ ...one, compared: one.results + 1 })) }, 'a severity nobody knows': { lasting: [{ severity: 'high', count: 1, p50Hours: 1, p90Hours: 2, open: 0 }] },
  'a median past the 90th percentile': { lasting: [{ severity: 'serious', count: 1, p50Hours: 3, p90Hours: 2, open: 0 }] }, 'no list of scans': { scans: undefined }, 'a cut that is not said': { openCut: undefined }, 'a bucket that ends before it begins': { buckets: raw.buckets.map(({ from, to }) => ({ from: to, to: from })) }
};
for (const [what, over] of Object.entries(refused)) assert.equal(readTrends({ ...raw, ...over }), null, what);
/* What the plane says it does not know is not refused, and is no nought. */
const holes = readTrends({ ...raw, openCut: true, open: raw.open.map(() => null), openSame: null, changesSame: null, learned: null, advisories: raw.advisories.map((one, at) => (at < 5 ? null : one)) });
assert.deepEqual([figures.openDifference(holes, plain), figures.newDifference(holes, plain), figures.matchesOf(holes)[0], figures.backlogOf(holes, plain)[0]], [null, null, null, null]);

/* ---- The figures of the period are its buckets, and what stands now is what the posture says ------------------- */
const life = figures.lifeTotal(figures.lifeOf(trends, plain));
const movedOf = how => sum(raw.changes.flatMap(one => one.moved.filter(each => each.how === how).map(each => each.count)));
assert.deepEqual([life.new, life.back, life.gone], ['new', 'back', 'gone'].map(movedOf));
assert.equal(figures.happenedIn(posture, plain, history).fresh, sum(posture.changes.moved.filter(one => one.how === 'new').map(one => one.count)), 'both answers count what is new alike');
assert.deepEqual(figures.happenedIn(posture, plain, null), { ...figures.happenedIn(posture, plain, history), recalled: null }, 'without a history the answer of now tells of the same days, but for what was recalled');
/* None among those that were looked at, where not all were, is no nought. */
const unlooked = { ...posture, changes: { ...posture.changes, moved: [], movedTruncated: true } };
const cutShort = { ...history, trends: readTrends({ ...raw, changesCut: true, changes: raw.changes.map(one => ({ ...one, moved: one.moved.filter(each => each.how !== 'back') })) }) };
assert.deepEqual([figures.happenedIn(unlooked, plain, null), figures.happenedIn(posture, plain, cutShort)].map(({ fresh, back }) => [fresh, back]), [[null, null], [life.new, null]]);
/* Where no result could be compared, nobody knows what came, and that is no nought: by the history as by the answer of now. */
{
  const uncompared = { ...history, trends: { ...trends, changes: trends.changes.map(one => one && { ...one, compared: 0, moved: [] }) } };
  const unread = { ...posture, changes: { ...posture.changes, moved: [], days: posture.changes.days.map(one => ({ ...one, compared: 0, added: 0, gone: 0 })) } };
  const quiet = { ...posture, changes: { ...posture.changes, moved: [] } };
  assert.deepEqual(figures.lifeKnown(figures.lifeTotal(figures.lifeOf(uncompared.trends, plain)), false), { new: null, back: null, gone: null });
  /* Where not every result was looked at, what was seen is at least that, and none seen is not known. */
  assert.deepEqual(figures.lifeKnown({ new: 2, back: 0, gone: 1, results: 9, compared: 8 }, true), { new: 2, back: null, gone: 1 });
  assert.deepEqual(figures.lifeKnown({ new: 2, back: 0, gone: 1, results: 9, compared: 8 }, false), { new: 2, back: 0, gone: 1 });
  assert.deepEqual([figures.happenedIn(posture, plain, uncompared), figures.happenedIn(unread, plain, null), figures.happenedIn(quiet, plain, null)].map(({ fresh, back }) => [fresh, back]), [[null, null], [null, null], [0, 0]]);
}
for (const severity of ['critical', 'serious', 'warning']) {
  const now = sum(posture.open.filter(one => one.severity === severity).map(one => one.open));
  assert.equal(figures.backlogOf(trends, plain).at(-1)[severity], now, `${severity}: the last bucket is now`);
}
/* Narrowed by how grave and how sure, the parts are the whole. */
const VERDICTS = ['confirmed', 'needs-validation'];
assert.equal(sum(VERDICTS.map(verdict => figures.lifeTotal(figures.lifeOf(trends, { ...plain, verdict })).new)), life.new);
assert.equal(sum(['critical', 'serious', 'warning'].map(one => figures.lifeTotal(figures.lifeOf(trends, { ...plain, severities: [one] })).new)), life.new);
assert.equal(figures.newDifference(trends, { ...plain, verdict: 'confirmed' }), null, 'how sure the findings of before were is not told, so nothing is compared');
assert.equal(figures.openDifference(trends, plain).by, sum(raw.openSame.now.map(one => one.count)) - sum(raw.openSame.then.map(one => one.count)));

/* ---- By the reader's own days --------------------------------------------------------------------------------------- */
assert.deepEqual([history.dates, history.within, history.before], [{ from: '2026-11-21', to: TODAY }, 'in 30 days', 'previous 30 days']);
const quarter = figures.historyOf(readTrends(body(pathOf({ ...plain, days: 90 }))), TODAY);
assert.deepEqual([quarter.trends.bucket, quarter.names.length, quarter.dates.from], ['week', 13, '2026-09-22'], 'ninety days are told by the week, the last of them whole');
assert.ok(quarter.names.slice(1).every((one, at) => new Date(`${one.dates.from}T00:00:00Z`) - new Date(`${quarter.names[at].dates.to}T00:00:00Z`) === 86_400_000), 'each week begins the day after the one before it');
/* Clocks go back in Paris on Oct 25, 2026: that day has 25 hours and is still one day. */
const paris = figures.bucketNames({ zone: 'Europe/Paris', buckets: [{ from: '2026-10-23T22:00:00Z', to: '2026-10-24T22:00:00Z' }, { from: '2026-10-24T22:00:00Z', to: '2026-10-25T23:00:00Z' }, { from: '2026-10-25T23:00:00Z', to: '2026-10-26T23:00:00Z' }] });
assert.deepEqual(paris.map(one => [one.dates.from, one.dates.to]), [['2026-10-24', '2026-10-24'], ['2026-10-25', '2026-10-25'], ['2026-10-26', '2026-10-26']]);
const day = figures.historyOf(readTrends(body(pathOf({ ...plain, dates: { from: '2026-12-09', to: '2026-12-09' } }))), TODAY);
assert.deepEqual([day.names.length, day.within, day.before], [1, 'on Dec 9', 'the day before']);
assert.ok(figures.isHistoryOf(history, { ...views.datesOf(plain, TODAY), assetId: null, connectionId: null }) && !figures.isHistoryOf(history, { ...views.datesOf({ ...plain, days: 7 }, TODAY), assetId: null, connectionId: null }));

/* What is known from later on than the period began says since when, by the calendar of the answer's zone; what is of all of it says nothing. */
assert.deepEqual(['2026-12-17T23:30:00Z', trends.from, '2026-01-01T00:00:00Z', null].map(from => figures.sinceText(history, from)), ['since Dec 17', null, null, null]);
assert.equal(figures.sinceText({ trends: { ...trends, zone: 'Europe/Paris' } }, '2026-12-17T23:30:00Z'), 'since Dec 18');
assert.equal(figures.sinceText(quarter, quarter.trends.advisoriesFrom), 'since Sep 30');
/* Of a period that has ended both ends are named: what came since is not in it. */
const ended = figures.historyOf(readTrends(body(pathOf({ ...plain, dates: { from: '2026-12-01', to: '2026-12-09' } }))), TODAY);
assert.deepEqual([figures.sinceText(ended, '2026-12-05T08:00:00Z'), figures.sinceText(ended, '2026-11-05T08:00:00Z')], ['Dec 5 – Dec 9', null]);
/* What the answer of now tells of its days is told of a view of the same days alone. */
assert.deepEqual([plain, { ...plain, account: 'octo-platform' }, { ...plain, dates: { from: '2026-12-01', to: '2026-12-09' } }, { ...plain, days: 7 }].map(view => figures.isOfDays(posture, view)), [true, false, false, false]);

/* What advisories name now: of all repositories as the answer of now says, and of one account as its history does, where that ends today. */
{
  const own = { ...plain, account: 'octo-platform' };
  const { connectionId } = body('/api/assets/v1/overview').repositories.find(one => one.fullName.startsWith('octo-platform/'));
  const historyIn = view => figures.historyOf(readTrends(body(pathOf(view, connectionId))), TODAY);
  const last = historyIn(own);
  assert.equal(figures.namedNow(posture, plain, null, TODAY), posture.advisories.open);
  assert.equal(figures.namedNow(posture, own, last, TODAY), last.trends.advisories.at(-1).counts);
  assert.notDeepEqual(last.trends.advisories.at(-1).counts, posture.advisories.open, 'which are not those of the workspace');
  assert.deepEqual([historyIn({ ...own, dates: { from: '2026-12-01', to: '2026-12-09' } }), null].map(one => figures.namedNow(posture, own, one, TODAY)), [null, null], 'nor what was so on another day');
  const unjudged = { ...last, trends: { ...last.trends, advisories: last.trends.advisories.map(() => null) } };
  assert.deepEqual(figures.namedNow(posture, own, unjudged, TODAY), [], 'nothing is named of it, and whether anything was compared its repositories say');
}

/* ---- The address ------------------------------------------------------------------------------------------------------- */
const assetId = posture.assets[0].assetId;
for (const view of [
  plain, { ...plain, days: 7 }, { ...plain, dates: { from: '2026-12-01', to: '2026-12-09' } }, { ...plain, assetId, severities: ['critical', 'serious'], verdict: 'confirmed' }, { ...plain, account: 'octo-owner', days: 90 }
]) assert.deepEqual(views.readView(views.searchOf(view), TODAY), view, views.searchOf(view));
assert.equal(views.searchOf(plain), '', 'the plain address is the plain view');
assert.equal(views.searchOf({ ...plain, severities: ['critical', 'serious', 'warning'] }), '', 'all severities are no narrowing');
for (const untrusted of ['?days=8', '?repo=../x', '?account=a%20b', '?severity=grave', '?validation=sure', '?from=2026-12-09', '?from=2026-12-09&to=2026-12-01', '?from=2026-12-01&to=2027-01-01', '?from=2026-01-01&to=2026-12-01', '?from=2026-02-30&to=2026-03-01']) {
  assert.deepEqual(views.readView(untrusted, TODAY), plain, untrusted);
}
assert.equal(views.readView(`?repo=${assetId}&account=octo-owner`, TODAY).account, null, 'a repository is of one account already');
assert.deepEqual([views.zoneOf('Europe/Paris'), views.zoneOf('UTC'), views.zoneOf('CET')], ['Europe/Paris', 'UTC', 'UTC']);
assert.deepEqual(['2026-12-01', '2026-12-21', ''].map(to => views.datesProblem({ from: '2026-12-09', to }, TODAY)), ['The first day is after the last.', 'Nothing is known yet of days to come.', 'Choose both days.']);

/* ---- A figure leads to a list that is as long as it says ------------------------------------------------------------------- */
const standing = readStanding(body('/api/code-security/v1/findings'));
const listed = link => { const { filters } = addressFilters(new URL(link, 'http://a.test').search); return filterFindings(standing, filters, NOW).length; };
for (const view of [plain, { ...plain, verdict: 'confirmed' }, { ...plain, account: 'octo-platform' }, { ...plain, assetId, severities: ['critical', 'serious'] }]) {
  const own = views.ofKind(views.ofAccount(posture, view), view);
  const open = own.open.filter(one => !view.assetId || one.assetId === view.assetId);
  assert.equal(listed(views.openLink(view)), sum(open.map(one => one.open)), views.openLink(view));
  assert.equal(listed(views.openLink(view, { due: 'overdue' })), sum(open.map(one => one.overdue)), 'overdue');
  assert.equal(listed(views.openLink(view, { due: 'due_soon' })), sum(open.map(one => one.soon)), 'due soon');
}

/* ---- Coverage of one account is of its rows, and of all of them as the answer has it -------------------------------------------- */
const rows = postureRows(posture, NOW);
const byRows = figures.coverageOf({ ...posture, coverage: null }, rows, plain);
const { repositories, complete, partial, unsuccessful, running, never, current, notCurrent, files } = posture.coverage;
assert.deepEqual([byRows.repositories, byRows.complete, byRows.partial, byRows.unsuccessful, byRows.running, byRows.never, byRows.current, byRows.notCurrent], [repositories, complete, partial, unsuccessful, running, never, current, notCurrent]);
assert.deepEqual(byRows.files, { eligible: files.eligible, read: files.read, of: files.of });
assert.deepEqual(byRows.ages, posture.coverage.ages);
/* The files are of the results that say how many of each kind there were: in how many repositories is said where that is not all of them, and nothing where it is none. */
{
  const unsaid = count => rows.map((row, at) => (row.result && at < count ? { ...row, result: { ...row.result, coverage: { ...row.result.coverage, unsupported: null } } } : row));
  const said = count => figures.coverageOf({ ...posture, coverage: null }, unsaid(count), plain);
  const one = rows.findLast(row => row.result).result.coverage;
  assert.equal(figures.filesText(posture.coverage, ' files'), '4,820 of 4,907 files');
  assert.deepEqual([said(rows.length).files, figures.filesText(said(rows.length))], [{ eligible: 0, read: 0, of: 0 }, null]);
  const last = rows.findLastIndex(row => row.result);
  assert.equal(figures.filesText(said(last)), `${one.read.toLocaleString('en')} of ${one.eligible.toLocaleString('en')}, in 1 repository`);
}
assert.deepEqual(['2026-12-20T09:39:00Z', '2026-12-20T02:20:00Z', '2026-12-18T10:20:00Z', '2026-10-10T10:20:00Z'].map(at => figures.agoText(at, '2026-12-20T10:20:00Z')), ['41 min', '8 h', '2 d', '71 d']);

/* ---- The activity: its days in the address, and counted by day -------------------------------------------------------------------- */
const narrowed = viewNamed('?stage=scan&from=2026-12-01&to=2026-12-09&source=service&q=payments');
assert.deepEqual(viewNamed(viewAddress(narrowed)), narrowed);
assert.deepEqual(Object.keys(viewNamed('?from=2026-12-09&to=2026-12-01&source=root&q=x')), ['facets', 'scanId', 'everything'], 'what is not one of them narrows nothing');
assert.deepEqual(['2026-12-09', '2026-12-9', '2026-02-30', '', null].map(isDay), [true, false, false, false, false]);
const { from, to } = queryOf(narrowed);
assert.equal(new Date(to) - new Date(from), 9 * 86_400_000, 'both days are of it');
const days = readActivityDays(body(activityDaysPath(viewNamed(''), views.datesOf(plain, TODAY), 'UTC')));
assert.equal(days.counts.length, 30);
const counts = days.counts.map(one => ({ ...one, deny: -1 }));
assert.deepEqual([readActivityDays({ ...days, contract: 'nv.activity-days/1', counts }), readActivityDays({ ...days, contract: 'nv.activity-days/1', counts: null, cut: true }).counts], [null, null]);
console.log('trends-model.test.js passed');
