'use strict';

/*
 * What the first page of a workspace says (apps/web/src/features/overview/posture-model.ts, ADR-128), from the answer
 * the synthetic workspace of the browser tests gives (test/e2e/posture-fixture.js), through the page's own reader:
 *
 *   - an answer is read whole or not at all: any one field gone or of another kind leaves nothing to show;
 *   - its figures are those of the other pages: what is open, by severity, decided and past due as Findings counts it,
 *     each repository where Findings and the coverage put it, earlier results as Assurance tallies them; and every
 *     figure's link opens as many findings as the figure says;
 *   - what changed is told of results that could be compared, and what could not be is counted beside it; a day with no
 *     result is not a day without a change; the changes add up to what stands;
 *   - what is not known is said as that: no feed, an old one, one nobody reads, one not compared yet; no repository
 *     followed, one that could not be asked about; repositories that left;
 *   - what to look at first comes in one order, each with its reason, since when, and its way to the records;
 *   - the view is in the address, and nothing else is taken from there.
 */
const assert = require('node:assert/strict');
const model = require('../apps/web/src/features/overview/posture-model.ts');
const { COVERAGE_PARTS, repositoryRows } = require('../apps/web/src/features/overview/workspace-overview.ts');
const { coverageOf } = require('../apps/web/src/features/overview/overview-figures.ts');
const findings = require('../apps/web/src/features/code-security/standing-model.ts');
const { addressFilters } = require('../apps/web/src/features/code-security/findings-address.ts');
const { readAssurance, tally } = require('../apps/web/src/features/code-security/assurance-model.ts');
const fixtures = require('./e2e/workspace-fixtures.js');
const { HISTORY, NOW, postureOf } = require('./e2e/posture-fixture.js');

const now = new Date(NOW);
const at = value => value.slice(0, 16);
const [payments, website, mobile, infra] = fixtures.REPOSITORIES;
const answerOf = search => fixtures.answer(`/api/code-security/v1/posture${search}`).body;
const body = answerOf('?days=30');
const posture = model.readPosture(body);
assert.ok(posture, 'the fixture is read by the page\'s own reader');
const rows = model.postureRows(posture, now);

/* ---- The answer, whole or not at all ------------------------------------------------------- */
const holderOf = (value, path) => path.reduce((one, key) => one[key], value);
const HOLDERS = [[], ['changes'], ['changes', 'days', 0], ['changes', 'moved', 0], ['changes', 'decided', 0], ['followed'], ['scans'], ['advisories'], ['advisories', 'feed'],
  ['advisories', 'open', 0], ['advisories', 'ended', 0], ['open', 0], ['assurance', 0], ['first', 0]];
let damages = 0;
for (const path of HOLDERS) {
  for (const key of Object.keys(holderOf(body, path))) {
    const without = structuredClone(body);
    delete holderOf(without, path)[key];
    assert.equal(model.readPosture(without), null, `${[...path, key].join('.')} gone`);
    const other = structuredClone(body);
    holderOf(other, path)[key] = { of: 'another kind' };
    assert.equal(model.readPosture(other), null, `${[...path, key].join('.')} of another kind`);
    damages += 1;
  }
}
assert.ok(damages > 90, 'every field was tried');
for (const [key, value] of [['contract', 'nv.posture/2'], ['days', 31]]) assert.equal(model.readPosture({ ...body, [key]: value }), null, key);
assert.equal(model.readPosture({ ...body, open: [{ ...body.open[0], severity: 'high' }] }), null, 'a severity that is none of ours is not made one of them');
/* A moment is one that can be told, a day a day, and no part is more than what it is a part of. */
const [someDay, someClaims] = [body.changes.days[0], body.assurance[0]];
for (const [what, broken] of Object.entries({
  'a day that is none': { ...body, from: '2026-12' }, 'a day of no month': { ...body, from: '2026-13-01' }, 'a moment in words': { ...body, asOf: 'now' },
  'a day with more compared than there were': { ...body, changes: { ...body.changes, days: [{ ...someDay, compared: someDay.results + 1 }] } },
  'a result on no day': { ...body, changes: { ...body.changes, days: [{ ...someDay, day: 'Monday' }] } },
  'more stated than stand': { ...body, assurance: [{ ...someClaims, stated: someClaims.holds + 1 }] },
  'more stated and signed than stand': { ...body, assurance: [{ ...someClaims, signed: 1 }] },
  'nothing said of what is signed': { ...body, assurance: [{ ...someClaims, signed: undefined }] },
  'a finding first seen some time': { ...body, first: [{ ...body.first[0], firstSeen: '2026-12-20' }] },
  'last asked about once': { ...body, followed: { ...body.followed, lookedAt: 'yesterday' } }
})) assert.equal(model.readPosture(broken), null, what);
for (const nothing of [null, undefined, [], 'text', {}]) assert.equal(model.readPosture(nothing), null);

/* ---- The view, in the address ---------------------------------------------------------------- */
assert.deepEqual(model.viewOf(''), { days: 30, assetId: null });
for (const view of [{ days: 7, assetId: null }, { days: 30, assetId: payments.assetId }, { days: 90, assetId: website.assetId }, model.NO_VIEW]) {
  assert.deepEqual(model.viewOf(model.viewSearch(view)), view, 'a reload opens the same view');
}
assert.equal(model.viewSearch(model.NO_VIEW), '', 'the plain address is the plain view');
for (const junk of ['?days=31', '?days=007', '?days=', '?repo=all', '?repo=../x', `?repo=${payments.assetId}/x`, '?repo=']) assert.deepEqual(model.viewOf(junk), model.NO_VIEW, junk);
assert.equal(model.posturePath({ days: 7, assetId: payments.assetId }), `/api/code-security/v1/posture?days=7&assetId=${payments.assetId}`);

/* ---- The same figures as on the other pages --------------------------------------------------- */
const standing = findings.readStanding(fixtures.STANDING);
const summary = findings.summarise(standing);
const due = findings.overdueOf(standing, now);
const open = model.openFigures(posture);
assert.deepEqual([open.open, open.bySeverity, open.decided], [summary.open, summary.openBySeverity, summary.accepted + summary.falsePositive]);
assert.deepEqual([open.overdue, open.soon, open.undated], [due.overdue, due.soon, due.unknown], 'days to act run as Findings runs them');
assert.deepEqual([open.confirmed, open.confirmedBySeverity], [2, { critical: 1, serious: 1, warning: 0 }], 'how sure is apart from how grave');

/* A figure's link opens the findings it counts: as many of them, with the repository kept. */
const listed = (view, narrowed) => findings.filterFindings(standing, addressFilters(new URL(model.findingsLink(view, narrowed), NOW.replace(/.*/, 'http://fixture.test')).search).filters, now).length;
for (const assetId of [null, payments.assetId, website.assetId]) {
  const view = { days: 7, assetId };
  const of = model.openFigures(model.readPosture(answerOf(`?days=7${assetId ? `&assetId=${assetId}` : ''}`)));
  assert.equal(listed(view, {}), of.open);
  assert.equal(listed(view, { verdict: 'confirmed' }), of.confirmed);
  assert.equal(listed(view, { due: 'overdue' }), of.overdue ?? 0);
  for (const severity of ['critical', 'serious', 'warning']) assert.equal(listed(view, { severity }), of.bySeverity[severity], `${severity} of ${assetId ?? 'all'}`);
}
assert.deepEqual([model.dependenciesLink({ days: 7, assetId: null }), model.assuranceLink({ days: 7, assetId: payments.assetId })],
  ['/workspace/security/code/dependencies', `/workspace/security/code/assurance?repo=${payments.assetId}`]);

/* Each repository's row is the other pages' own, the gravest first; one with no result has no counts. */
const theirs = new Map(repositoryRows(standing, now).map(row => [row.assetId, row]));
assert.equal(rows.length, theirs.size);
for (const { overdue, undated, relied, ...row } of rows) assert.deepEqual(row, theirs.get(row.assetId), row.fullName);
assert.deepEqual(rows.map(row => [row.fullName, row.open && row.openTotal, row.overdue]), [
  ['octo-owner/payments-api', 4, 1], ['octo-owner/website', 1, null], ['octo-owner/infra', null, 0], ['octo-owner/mobile-app', null, 0]
]);
/* Where findings are open and no day to act is known of any, none is said to be past due or near it: for the workspace as for a repository. Where that is so of some, the figure is the others', and how many they are is told. */
{
  const undatedOf = count => ({ ...posture, open: posture.open.map((one, at) => (at < count ? { ...one, overdue: 0, soon: 0, undated: one.open } : { ...one, undated: 0 })) });
  const [none, some] = [undatedOf(posture.open.length), undatedOf(1)];
  assert.deepEqual([model.openFigures(none), model.openFigures(some)].map(one => [one.overdue === null, one.soon === null, one.undated]), [[true, true, open.open], [false, false, posture.open[0].open]]);
  assert.ok(model.postureRows(none, now).every(row => (row.openTotal ? row.overdue === null && row.undated === row.openTotal : row.overdue === 0)));
  assert.deepEqual(['overdue', 'soon', 'undated'].map(key => model.openFigures({ ...posture, open: [] })[key]), [0, 0, 0], 'where nothing is open, none is past due');
}
const coverage = coverageOf(posture, rows, { account: null });
assert.equal(COVERAGE_PARTS.reduce((sum, part) => sum + coverage[part], 0), coverage.repositories, 'each repository is in one part');
assert.deepEqual([coverage.repositories, coverage.files.of, coverage.complete, coverage.unsuccessful, coverage.running, coverage.notCurrent], [4, 2, 1, 2, 1, 1]);

/* Earlier results as the Assurance page tallies them: of the repositories that are counted, and it is told of one that was given up. */
const assured = readAssurance(fixtures.assuranceStore()('/api/code-security/v1/assurance').body);
const relied = model.assuranceFigures(posture);
assert.deepEqual(assured.assets.filter(one => !one.counted).map(one => [one.fullName, one.claims.length]), [['octo-owner/docs', 1]]);
const tallies = assured.assets.filter(one => one.counted).map(one => tally(one.claims));
assert.equal(relied.repositories, tallies.length);
const sum = of => tallies.reduce((all, one) => all + one[of], 0);
assert.deepEqual([relied.all, relied.holds, relied.stated, relied.signed, relied.failed, relied.again, relied.open],
  [sum('all'), sum('holds'), sum('stated'), sum('signed'), sum('failed'), sum('again'), sum('unasked') + sum('unknown')]);
{
  /* And what somebody signed apart from both. */
  const signed = model.assuranceFigures({ ...posture, assurance: posture.assurance.map((one, n) => ({ ...one, holds: 4, stated: 1, signed: n ? 0 : 2 })) });
  assert.deepEqual([signed.holds, signed.stated, signed.signed], [4 * posture.assurance.length, posture.assurance.length, 2]);
}
assert.ok(relied.stated > 0 && relied.stated === relied.holds, 'what a record states is counted apart from what was checked here');
{
  /* And what somebody signed apart from both. */
  const signed = model.assuranceFigures({ ...posture, assurance: posture.assurance.map((one, n) => ({ ...one, holds: 4, stated: 1, signed: n ? 0 : 2 })) });
  assert.deepEqual([signed.holds, signed.stated, signed.signed], [4 * posture.assurance.length, posture.assurance.length, 2]);
}
{
  const asking = model.assuranceFigures({ ...posture, assurance: posture.assurance.slice(0, 1).map(one => ({ ...one, holds: 0, stated: 0, failed: 0, again: 0, unasked: 3, unknown: 1 })) });
  assert.deepEqual([asking.all, asking.open, asking.unasked], [4, 4, 3], 'and what is being asked about, from what is not known for another reason');
}

/* ---- What became of it --------------------------------------------------------------------------- */
const changed = model.changeFigures(posture);
assert.deepEqual(changed, {
  new: { critical: 0, serious: 4, warning: 5 }, back: 1, gone: 8, added: 10, accepted: 1, falsePositive: 1, reopened: 0, results: 15, compared: 12, first: 1, notCompared: 2, leftOut: 0, atLeast: false
});
/* Two results are compared as the plane compares them: the latest of each repository had a source that did not answer in full, or read a part. */
for (const { assetId } of [payments, website]) {
  const { complete, limits } = body.assets.find(one => one.assetId === assetId).latestSucceeded.coverage;
  assert.ok(!complete || limits.includes('dependency_advisories_incomplete'));
}
/* From its first result to its last, what was found anew and no longer comes to what stands. */
const stands = findings.readStanding(fixtures.STANDING).tracked.filter(one => one.assetId === payments.assetId);
for (const severity of ['critical', 'serious', 'warning']) {
  const moves = HISTORY.filter(one => one.repo === 0).flatMap(one => one.moved).filter(([, of]) => of === severity);
  const starts = HISTORY.find(one => one.repo === 0 && one.how === 'first').starts[severity] ?? 0;
  assert.equal(moves.reduce((count, [how, , many]) => count + (how === 'gone' ? -many : many), starts), stands.filter(one => one.severity === severity).length, severity);
}
assert.match(model.changeSentence(changed), /^12 of 15 results were compared with the one before; 1 was a first result, .*; 2 could not be compared, .*\. Verified resolved does not say that anybody repaired it\.$/);
for (const why of [/read a part/, /ran other rules/, /asked other sources/, /got no whole answer from one/, /named credentials by another key/, /is from before changes were kept/, /or waived findings were listed\./]) assert.match(model.changeSentence(changed), why, 'every reason for which the plane compares nothing');
assert.match(model.changeSentence({ ...changed, results: 0, leftOut: 2 }), /^No scan finished with a result in these days, so nothing is known .* 2 repositories with results in these days are no longer selected/);
assert.match(model.changeSentence({ ...changed, results: 1, compared: 1, first: 0, notCompared: 0 }), /^1 of 1 result was compared with the one before\. Verified resolved/);
/* Where not every result was looked at, that none of those that were is of these days does not say that no scan finished. */
assert.equal(model.changeSentence({ ...changed, results: 0, leftOut: 0 }, true), 'Not all results were looked at, and none that was is of these days, so nothing is known to have changed or not.');
assert.match(model.changeSentence(changed, true), /^12 of 15 results .* Not all results, or not all that they changed, were looked at, so more may have come and gone than is told here\. Verified resolved/);

/* Of one repository alone, and of fewer days. */
const week = model.readPosture(answerOf(`?days=7&assetId=${website.assetId}`));
assert.deepEqual([week.assets.length, week.changes.days.length, model.changeFigures(week).results, model.openFigures(week).open], [1, 3, 3, 1]);
assert.equal(fixtures.answer(`/api/code-security/v1/posture?days=7&assetId=${payments.assetId.replace('01', '99')}`).status, 404, 'one of another workspace is refused');

/* ---- What is not known is said ---------------------------------------------------------------------- */
const advisories = model.advisoryFigures(posture, rows);
assert.deepEqual(advisories, { affected: 1, possible: 1, grave: 1, begun: 3, ended: 1, of: 2, compared: 1, current: 1, asked: 1, partly: 0, unasked: 0, earlier: 0, empty: 0, isKnown: true, atLeast: false });
/* One that was judged and is not of now is not one that never was; and where the matches of one were cut, the figures are at least what they say. */
const judgedOf = (change, over = {}) => model.advisoryFigures({ ...posture, advisories: { ...posture.advisories, ...over } }, rows.map(one => (one.known ? { ...one, known: change(one.known) } : one)));
const by = more => known => ({ ...known, ...more });
assert.deepEqual([judgedOf(by({ current: false })), judgedOf(() => null), judgedOf(by({ all: false })), ...['some', 'none'].map(compared => judgedOf(by({ compared })))].map(one => [one.compared, one.current, one.atLeast, one.asked, one.partly, one.unasked]),
  [[1, 0, false, 0, 0, 0], [0, 0, false, 0, 0, 0], [1, 1, true, 1, 0, 0], [1, 1, false, 1, 1, 0], [1, 1, false, 0, 0, 1]], 'in part is said of what was compared in part alone');
/* A nought is given where a package was compared, and none where none is known to have been: what is named all the same is counted. */
assert.deepEqual(['all', 'some', 'none', null].map(compared => judgedOf(known => (compared ? { ...known, affected: 0, possible: 0, compared } : null), { open: [] }).isKnown), [true, true, false, false]);
assert.equal(judgedOf(by({ compared: 'none' })).isKnown, true, 'a feed that does not say what it covers names one');
/* One that lists no package was compared with nothing: that is known where every one with a result is so, and says nothing of another that nobody compared. */
{
  const scanned = rows.filter(one => one.result);
  const unnamed = compared => ({ affected: 0, possible: 0, current: compared !== 'earlier', all: true, compared });
  const figured = (...each) => model.advisoryFigures({ ...posture, advisories: { ...posture.advisories, open: [] } }, [...scanned.map((one, at) => ({ ...one, known: each[at] && unnamed(each[at]) })), ...rows.filter(one => !one.result)]);
  const isKnown = (...each) => figured(...each).isKnown;
  assert.equal(scanned.length, 2);
  /* It is not one of those of which a package was compared, and the feed is not said to cover what was: nothing was. */
  assert.deepEqual([figured('empty', 'all'), figured('empty', 'empty')].map(one => [one.asked, one.empty]), [[1, 1], [0, 2]]);
  const sentence = (...each) => model.feedSentence(posture, figured(...each), at);
  assert.match(sentence('empty', null), /1 of 2 repositories has yet to be compared with it as of the latest scan\. 1 of 2 repositories lists no package, so there was nothing of it to compare\.$/);
  /* Another was compared before, and is named by what that found: of all that was judged nothing is said. */
  assert.match(sentence('empty', 'earlier'), / 1 of 2 repositories lists no package, so there was nothing of it to compare\.$/);
  assert.match(sentence('empty', 'all'), / It covers every package that was compared with it\.$/);
  assert.deepEqual([isKnown('empty', 'none'), isKnown('empty', 'earlier'), isKnown('empty', null), isKnown('empty', 'some'), isKnown('empty', 'all'), isKnown('empty', 'empty')], [false, false, false, true, true, true]);
}
/* A repository that something is named of makes it known, also where what is named of an account's together is not. */
assert.equal(judgedOf(by({ compared: 'earlier', current: false }), { open: [] }).isKnown, true);
/* A judgement of an earlier result's packages says nothing of those that the latest lists: 0 of them is no figure. */
{
  const told = ofLatest => model.readPosture({ ...body, advisories: { ...body.advisories, open: [] }, assets: body.assets.map(one => (one.known ? { ...one, known: { ...one.known, affected: 0, possible: 0, current: false, ofLatest } } : one)) });
  assert.deepEqual([true, false, undefined].map(told).map(one => model.advisoryFigures(one, model.postureRows(one, now)).isKnown), [true, false, false]);
}
/* Of one account what is named is given apart, and what names another's packages makes nothing known of its own. */
{
  const uncompared = rows.map(one => ({ ...one, known: null }));
  assert.deepEqual([model.advisoryFigures(posture, uncompared).isKnown, model.advisoryFigures(posture, uncompared, []).isKnown], [true, false]);
  assert.deepEqual([model.advisoryFigures(posture, rows, [{ severity: 'high', affected: 2, possible: 1 }])].map(one => [one.affected, one.possible, one.grave, one.isKnown]), [[2, 1, 2, true]]);
}
/* What the feed before covered is not told of the one that is there, for as long as that one is read; where nobody reads it, the last word stands. */
assert.deepEqual([true, false].map(lookedAt => judgedOf(by({ compared: 'some', current: false }), { feed: { ...posture.advisories.feed, lookedAt } }).partly), [0, 1]);
assert.deepEqual([true, false].map(lookedAt => judgedOf(by({ compared: 'earlier', current: false }), { feed: { ...posture.advisories.feed, lookedAt } })).map(one => [one.asked, one.partly, one.unasked, one.earlier]), [[0, 0, 0, 0], [0, 0, 0, 1]], 'by an earlier scan is not in part');
const saidOf = (feed, figures = advisories) => model.feedSentence({ ...posture, advisories: { ...posture.advisories, feed } }, figures, at);
const { feed } = posture.advisories;
assert.equal(saidOf(feed), 'By the feed, as of 2026-12-20T00:00. 1 of 2 repositories has yet to be compared with it as of the latest scan. It covers every package that was compared with it.');
/* What was left out is said, by the feed or by an inventory that is not whole, and where it does not say what it covers, that it is silent of what it does not hold. */
assert.match(saidOf(feed, { ...advisories, partly: 1 }), / Not every package of 1 of 2 repositories was compared with it: of those nothing is said but what an earlier feed stated\.$/);
/* What an earlier feed stated is counted for as long as it stands, also of a package that this one does not cover: the figure's own words say so. */
for (const said of ['counts', 'outOf']) assert.match(model.METRICS.find(one => one.name === 'Advisory matches')[said], /an earlier feed stated/, said);
assert.match(saidOf(feed, { ...advisories, partly: 1, unasked: 1 }), / Not every package of 1 of 2 repositories was compared with it\. No package of 1 of 2 repositories is known to have been compared with it: of those nothing is said but what an earlier feed stated\.$/);
assert.match(saidOf({ ...feed, source: null }), / A feed says nothing of what it does not hold\.$/);
for (const compared of [0, 1]) assert.match(saidOf(feed, { ...advisories, compared, current: 0 }), / A feed says nothing of what it does not hold\.$/, 'nothing was compared with this one, so nothing is said to be covered by it');
assert.match(saidOf({ ...feed, old: true }), /more than a week old/);
const unread = { ...feed, lookedAt: false };
assert.match(saidOf(unread, { ...advisories, compared: 2, current: 0 }), /Nothing reads the feed any more, .* will not be heard\. It covers every package/, 'each was compared: that nobody reads the feed does not undo it');
/* What an earlier scan listed has words of its own: neither in part, nor an earlier feed's, nor covered. */
assert.match(saidOf(unread, { ...advisories, compared: 2, current: 0, earlier: 2 }), /will not be heard\. 2 of 2 repositories were scanned again since: of what they list now no package is known to have been compared\.$/);
assert.match(saidOf(unread, { ...advisories, compared: 1, current: 0 }), /will not be heard\. 1 of 2 repositories was never compared with one\. It covers/);
for (const none of [null, { ...feed, asOf: null, takenAt: null }]) assert.match(saidOf(none), /has taken no feed .* not a clean result/);
/* One was taken, and has nothing of what these repositories use: then its own date is of what others use, and is not told. */
assert.match(saidOf({ ...feed, asOf: null }), /^By the feed taken here \S+\. /);
assert.match(saidOf(feed, { ...advisories, of: 0, current: 0 }), /No repository has a result yet/);
assert.doesNotMatch(saidOf(feed, { ...advisories, current: 2 }), /yet to be compared/);
/* A file that was not taken is said wherever the feed is, with why: what is said is by the one before, or by none. */
const refused = { ...feed, problem: 'feed_older' };
assert.match(saidOf(refused), /^By the feed, as of .*\. The feed as it is now was not taken: it is older than the one taken last\. What is said here is by the one taken last\. 1 of 2 repositories has yet/);
assert.match(saidOf({ ...refused, lookedAt: false }), /was not taken: .* Nothing reads the feed any more/);
assert.match(saidOf(refused, { ...advisories, of: 0, current: 0 }), /none is compared with it\. The feed as it is now was not taken/);
assert.match(saidOf({ ...refused, asOf: null, takenAt: null, problem: 'feed_missing' }), /not a clean result\. The feed as it is now was not taken: its file is not there, .* Nothing has been judged by it yet\.$/);

/* What is about to be known and nothing tells of is asked for again: results that are to be asked about, and packages to be compared with a feed that is read. */
const settled = { ...posture, advisories: { ...posture.advisories, feed }, assurance: posture.assurance.map(one => ({ ...one, asked: true, unasked: 0, uncompared: false })) };
const [comparedRows, [one]] = [rows.map(row => ({ ...row, known: row.result ? { affected: 0, possible: 0, all: true, current: true } : null })), settled.assurance];
const awaits = (over, of = comparedRows) => model.isAwaiting({ ...settled, ...over }, of);
const withOne = over => ({ assurance: [{ ...one, ...over }] });
assert.equal(awaits({}), false, 'nothing is to come');
assert.deepEqual([withOne({ asked: false }), withOne({ unasked: 1 }), withOne({ uncompared: true })].map(over => awaits(over)), [true, true, true]);
assert.equal(awaits(withOne({ uncompared: true, access: false })), false, 'one that may not be read is compared no more');
assert.deepEqual([null, { ...comparedRows[0].known, current: false }].map(known => awaits({}, [{ ...comparedRows[0], known }])), [true, true]);
assert.equal(awaits({}, [{ ...comparedRows[0], result: null, known: null }]), false, 'one without a result has nothing to compare');
for (const silent of [null, { ...feed, asOf: null, takenAt: null }, { ...feed, lookedAt: false }]) {
  const over = { advisories: { ...posture.advisories, feed: silent } };
  assert.equal(awaits(over, rows) || awaits({ ...over, ...withOne({ uncompared: true }) }, rows), false, 'nor where nobody reads a feed');
}

const followed = (over, of = rows) => {
  const told = { ...posture, followed: { ...posture.followed, ...over } };
  const figures = model.followedFigures(told, of);
  return { figures, said: model.followedSentence(told, figures, at) };
};
assert.match(followed({}).said, /^No repository is followed automatically/);
const some = followed({ active: 2, paused: 1, ended: [{ what: 'expired', count: 1 }, { what: 'owner', count: 1 }], failing: 1, pending: 2, lookedAt: '2026-12-20T09:40:00Z' });
assert.deepEqual(some.figures, { active: 2, paused: 1, lost: 1, off: 0, of: 4, failing: 1, pending: 2 }, 'one its owner turned off was not lost');
assert.equal(some.said, 'Each was last asked about at 2026-12-20T09:40 or later. 1 could not be asked about the last time, so a push to it may not be known here. 2 pushes wait to be looked at.');
assert.match(followed({ active: 1 }).said, /^At least one of them has not been asked about yet\.$/);
const idle = { ...posture, looks: false, followed: { ...posture.followed, active: 3, lookedAt: '2026-12-01T09:40:00Z', pending: 1 } };
assert.match(model.followedSentence(idle, model.followedFigures(idle, rows), at), /^This service makes no automatic scans at present, so what is pushed is not scanned until somebody asks\.$/);

/* ---- What to look at first ----------------------------------------------------------------------------- */
const looks = model.lookFirst(posture, model.NO_VIEW, rows);
assert.deepEqual(looks.map(one => one.id), [
  `${payments.assetId}/f-sql-orders`, 'unsuccessful', 'advisories', `${website.assetId}/f-key-website`, `${payments.assetId}/f-install-script`, `${payments.assetId}/f-path-download`,
  `${payments.assetId}/f-open-route`
], 'what is critical and confirmed, then what keeps the rest from being known, then what is open, the gravest first');
assert.deepEqual([looks[4].why, looks[4].since], ['Serious, needs validation, overdue · payments-api', '2026-12-18T09:06:02Z']);
const opens = addressFilters(new URL(looks[0].to, 'http://fixture.test').search);
assert.deepEqual([opens.finding, opens.filters.assetId], [looks[0].id, payments.assetId], 'each opens the record it names, among its own repository\'s, which are read whole');
assert.deepEqual(looks.filter(one => !one.severity).map(one => one.to), ['/workspace/security/code/scans', `/workspace/security/code/dependencies?repo=${payments.assetId}`],
  'where it is of one repository alone, that one is opened');
assert.deepEqual([looks[2].title, looks[2].why], ['1 critical or high advisory matches', 'By version, not by whether it can be reached']);
const everywhere = { ...posture, advisories: { ...posture.advisories, open: [{ severity: 'critical', affected: 1, possible: 0 }] } };
const inBoth = rows.map(row => (row.result ? { ...row, known: { ...feed, ...rows[0].known, affected: 1 } } : row));
const [spread] = model.lookFirst(everywhere, model.NO_VIEW, inBoth).filter(one => one.id === 'advisories');
assert.deepEqual([spread.title, spread.why, spread.to], ['1 critical or high advisory matches', 'By version, in 2 repositories', '/workspace/security/code/dependencies'],
  'one advisory is one, however many repositories it names');
/* Each repository says how many name it and not how grave those are: in how many the grave ones are is said only where all are grave. */
const mixedOnes = { ...everywhere, advisories: { ...everywhere.advisories, open: [...everywhere.advisories.open, { severity: 'low', affected: 1, possible: 0 }] } };
const [partly] = model.lookFirst(mixedOnes, model.NO_VIEW, inBoth).filter(one => one.id === 'advisories');
assert.deepEqual([partly.why, partly.to], ['By version, not by whether it can be reached', '/workspace/security/code/dependencies']);

/* Access that lapsed, automatic scans that ended, results that no longer stand and repositories never scanned each have their place. */
const strained = postureOf({
  standing: {
    ...fixtures.STANDING, tracked: fixtures.STANDING.tracked.filter(one => one.severity === 'warning'),
    assets: fixtures.STANDING.assets.map(one => ({ ...one, authorityCurrent: one.assetId !== payments.assetId, ...(one.assetId === infra.assetId ? { latestScan: null } : {}) }))
  },
  order: fixtures.REPOSITORIES.map(one => one.assetId), followed: { active: 1, paused: 0, ended: [{ what: 'access_ended', count: 1 }], failing: 1, pending: 0, lookedAt: null },
  assurance: [{ assetId: payments.assetId, fullName: payments.fullName, access: false, asked: true, reviewedAt: null, uncompared: false, truncated: false, claims: [
    { state: 'stale', outcome: 'pass', evidence: { record: null } }, { state: 'current', outcome: 'fail', evidence: { record: null } }, { state: 'replaced', outcome: 'pass', evidence: { record: null } }
  ] }]
});
const bad = model.readPosture(strained);
const order = model.lookFirst(bad, { days: 30, assetId: payments.assetId }, model.postureRows(bad, now));
assert.deepEqual(order.map(one => one.id), ['access', 'unsuccessful', 'followed', 'unanswered', 'again', 'failed', `${payments.assetId}/f-open-route`, 'never']);
assert.deepEqual(order.filter(one => !one.severity).map(one => one.title), ['Repository access lapsed', 'Last scan did not finish', 'Monitoring ended', 'Branch check failed', '1 result requires requalification', '1 assurance check failed', 'Never scanned']);
const ofPayments = `/workspace/security/code?asset=${payments.assetId}`;
assert.deepEqual(order.filter(one => !one.severity).map(one => one.to), ['/workspace/management/integrations', ofPayments, ofPayments, ofPayments, `/workspace/security/code/assurance?repo=${payments.assetId}&state=again`, `/workspace/security/code/assurance?repo=${payments.assetId}&state=failed`,
  ofPayments.replace(payments.assetId, infra.assetId)],
  'the repository the page is of is kept, and one that it is about is named');
assert.equal(order.find(one => one.id === 'failed').why, 'Checked here or stated by a record', 'the answer does not tell the two apart');
const wide = model.lookFirst(bad, model.NO_VIEW, model.postureRows(bad, now));
assert.deepEqual(wide.filter(one => ['unsuccessful', 'followed', 'unanswered', 'never'].includes(one.id)).map(one => one.to),
  ['/workspace/security/code/scans', '/workspace/activity?stage=watch', '/workspace/security/code', `/workspace/security/code?asset=${infra.assetId}`], 'and where it is of none, the one that is meant, or where each is named');
/* Of one account the answer tells neither the monitoring nor how grave the advisories are, so nothing is asked for by them; what each repository says of itself stays. */
{
  const named = { ...bad, advisories: everywhere.advisories };
  const idsOf = view => model.lookFirst(named, view, model.postureRows(named, now)).map(one => one.id);
  const [all, own] = [idsOf(model.NO_VIEW), idsOf({ ...model.NO_VIEW, account: 'octo-owner' })];
  assert.deepEqual(all.filter(id => !own.includes(id)), ['followed', 'unanswered', 'advisories']);
  assert.deepEqual(own, all.filter(id => own.includes(id)), 'in the same order');
}
/* Where the service told of some repositories alone, what it did not tell is not said to be nothing. */
const cut = { ...bad, assuranceTruncated: true };
assert.equal(model.assuranceFigures(cut).atLeast, true);
assert.equal(model.lookFirst(cut, model.NO_VIEW, model.postureRows(cut, now)).find(one => one.id === 'again').title, 'At least 1 result requires requalification');
const told = { ...cut, assurance: [] };
assert.match(model.lookFirst(told, model.NO_VIEW, model.postureRows(told, now)).map(one => one.id).join(' '), /^(?!.*(again|failed))/);
/* Each is told for any one of its causes, and what is critical and not confirmed waits for what keeps the figures from being known. */
const single = model.readPosture({ ...strained, followed: { ...strained.followed, ended: [], failing: 1 }, assurance: strained.assurance.map(one => ({ ...one, holds: 0, stated: 0, signed: 0, failed: 0, again: 1, unasked: 0, unknown: 0 })) });
const alone = model.lookFirst(single, model.NO_VIEW, model.postureRows(single, now));
assert.deepEqual(alone.filter(one => ['followed', 'unanswered', 'again', 'failed'].includes(one.id)).map(one => one.title), ['Branch check failed', '1 result requires requalification'],
  'one that is followed and could not be asked about is not one that is followed no more');
const unsure = model.readPosture({ ...body, first: [{ ...body.first[0], verdict: 'needs-validation' }] });
assert.deepEqual(model.lookFirst(unsure, model.NO_VIEW, rows).map(one => one.severity), [null, null, 'critical']);

/* Nothing connected: no figure, nothing first, and no word that would pass for a clean result. */
const empty = model.readPosture(fixtures.answer('/api/code-security/v1/posture?days=7', { empty: true }).body);
assert.deepEqual([model.postureRows(empty, now), model.openFigures(empty).open, model.lookFirst(empty, model.NO_VIEW, [])], [[], 0, []]);
assert.match(model.changeSentence(model.changeFigures(empty)), /nothing is known/);

/* ---- What each figure is --------------------------------------------------------------------------------- */
/* The page's words are the contract's own, under the figure's name: neither is changed without the other. */
const contracts = require('node:fs').readFileSync(require('node:path').join(__dirname, '..', 'docs', 'reference', 'METRIC_CONTRACTS.md'), 'utf8');
const sections = new Map(contracts.split('\n## ').slice(1).map(text => [text.slice(0, text.indexOf('\n')), text.replaceAll(/\s+/g, ' ')]));
for (const metric of model.METRICS) {
  const said = `**On the page:** ${metric.counts} **Out of:** ${metric.outOf} **When:** ${metric.when} **Does not say:** ${metric.not}`;
  assert.ok(sections.get(metric.name)?.includes(said), `docs/reference/METRIC_CONTRACTS.md, under "${metric.name}", has the page's words: ${said}`);
}
assert.deepEqual([...sections.keys()].slice(1), model.METRICS.map(one => one.name), 'and there is no contract of a figure that the page does not explain');
assert.ok(mobile.fullName);
console.log('posture-model.test.js passed');
