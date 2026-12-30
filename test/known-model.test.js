'use strict';

/*
 * What the deployment's own feed of advisories says of a repository, as the workspace shows it
 * (apps/web/src/features/code-security/known-model.ts, ADR-125):
 *
 *   - the answer is read only as the plane writes it, and anything else refuses all of it;
 *   - a version that is affected and one that may be are never said alike;
 *   - nothing found is never said to be clean, and what the feed does not cover is said to be not compared.
 */
const assert = require('node:assert/strict');
const {
  JUDGED_WHAT, readKnown, readKnownCount, countText, comparedNote, isTold, isAwaited, feedProblem, knownVerdict, knownLimits, versionText, stateText, sinceText, earlierText, sourceText, otherSourceText, unnamedText, idOnlyText,
  matchesOf, sourcesOf, endedText, endedCount, advisorySeverity, wholeText
} = require('../apps/web/src/features/code-security/known-model.ts');

const FEED = Object.freeze({ name: 'Synthetic feed', source: 'osv', asOf: '2026-12-24T00:00:00Z', takenAt: '2026-12-24T00:01:00Z', checkedAt: '2026-12-24T09:00:00Z', problem: null, old: false, lookedAt: true });
const JUDGED = Object.freeze({
  scanId: '9c1b2c3d-0000-4000-8000-000000000011', asOf: '2026-12-24T00:00:00Z', judgedAt: '2026-12-24T00:01:05Z', current: true, ofLatest: true, whole: true, components: 3, found: 1, kept: 1,
  uncovered: Object.freeze([]), sources: Object.freeze([Object.freeze({ source: 'osv', ecosystem: 'npm', sha256: 'a'.repeat(64), asOf: '2026-12-24T00:00:00Z', complete: true, absent: 0 })])
});
const FOUND = Object.freeze({
  judgementId: '0a1b2c3d-0000-4000-8000-000000000001', advisoryId: 'GHSA-35jh-r3h4-6jhm', aliases: ['CVE-2021-23337'], severity: 'high', summary: 'Command injection',
  modified: '2026-12-01T00:00:00Z', ecosystem: 'npm', name: 'lodash', version: '4.17.20', source: 'lock', direct: true, dev: false, path: 'package-lock.json',
  state: 'affected', uncertain: null, fixed: '4.17.21', brought: 'inventory', stated: true, statedBy: 'osv', ofFeed: true, inFindings: false, since: '2026-12-24T00:01:05Z', endedAt: null, endedReason: null
});
const MAYBE = Object.freeze({ ...FOUND, judgementId: '0a1b2c3d-0000-4000-8000-000000000002', state: 'possible', uncertain: 'declared', source: 'range', fixed: null, brought: 'advisory' });
const OVER = Object.freeze({ ...FOUND, judgementId: '0a1b2c3d-0000-4000-8000-000000000003', endedAt: '2026-12-25T00:00:00Z', endedReason: 'withdrawn' });
const known = (over = {}) => ({ feed: FEED, judged: JUDGED, found: [FOUND], ended: [], ...over });
const read = over => readKnown(known(over));

/* ---- Reading ---- */
assert.deepEqual([readKnown(undefined), readKnown(null)], [null, null], 'a plane of before it says none');
assert.deepEqual(read({ found: [FOUND, MAYBE], ended: [OVER] }).found.map(one => one.uncertain), [null, 'declared']);
assert.deepEqual(read({ ended: [OVER] }).ended[0].ended, { at: '2026-12-25T00:00:00Z', why: 'withdrawn' });
assert.deepEqual(readKnown({ feed: null, judged: null, found: [], ended: [] }), { feed: null, judged: null, found: [], ended: [] });
for (const [why, over] of [
  ['a feed that does not say whether it is old', { feed: { ...FEED, old: undefined } }],
  ['a judgement without its figures', { judged: { ...JUDGED, found: -1 } }],
  ['a judgement that does not say of which result', { judged: { ...JUDGED, ofLatest: undefined } }],
  ['a feed that does not say whether it names its source', { feed: { ...FEED, source: undefined } }],
  ['a judgement that does not say what was left out', { judged: { ...JUDGED, uncovered: undefined } }],
  ['more left out than there are', { judged: { ...JUDGED, uncovered: [0, 1, 2, 3] } }],
  ['a place that is none', { judged: { ...JUDGED, uncovered: [-1] } }],
  ['no word on what it was made from', { judged: { ...JUDGED, sources: undefined } }],
  ...Object.entries({ source: 7, ecosystem: '', sha256: 'abc', asOf: null, complete: 'yes', absent: undefined }).map(([field, value]) => [`made from one whose ${field} is none`, { judged: { ...JUDGED, sources: [{ ...JUDGED.sources[0], [field]: value }] } }]),
  ['an ending nobody gives', { ended: [{ ...OVER, endedReason: 'fixed' }] }],
  ['a severity nobody gives', { found: [{ ...FOUND, severity: 'awful' }] }],
  ['one that does not say whether its feed named a source', { found: [{ ...FOUND, statedBy: undefined }] }],
  ['one that does not say whether it is the word of this feed', { found: [{ ...FOUND, ofFeed: undefined }] }],
  ['one that does not say whether its text is known', { found: [{ ...FOUND, modified: undefined }] }],
  ['one that is affected and not known to be', { found: [{ ...FOUND, uncertain: 'declared' }] }],
  ['one that may be, with no word on why', { found: [{ ...MAYBE, uncertain: null }] }],
  ['one that ended among those that stand', { found: [OVER] }],
  ['one that stands among those that ended', { ended: [FOUND] }],
  ['an ending with no reason', { ended: [{ ...OVER, endedReason: null }] }],
  ['no list', { found: null }]
]) assert.equal(read(over), undefined, why);

/* ---- Saying it: affected and may be are apart, and nothing found is not clean ---- */
assert.equal(knownVerdict(read()), '1 advisory names a version this repository uses.');
const [another, third] = ['GHSA-another', 'GHSA-third'].map(advisoryId => ({ ...FOUND, judgementId: advisoryId, advisoryId }));
assert.equal(knownVerdict(read({ found: [FOUND, another, { ...MAYBE, ...third, state: 'possible', uncertain: 'declared' }] })), '2 advisories name a version this repository uses, and 1 more may.');
assert.equal(knownVerdict(read({ found: [FOUND, { ...FOUND, judgementId: 'b', version: '3.10.1' }, MAYBE] })), '1 advisory names a version this repository uses.', 'one that names three of its versions is one');
assert.equal(knownVerdict(read({ found: [MAYBE] })), '1 advisory may name a version this repository uses; none does for certain.');
/* An answer has a bound: what did not fit is not said to be nothing, nor what did to be all. */
assert.equal(knownVerdict(read({ judged: { ...JUDGED, found: 2, kept: 2 } })), 'At least 1 advisory names a version this repository uses.');
assert.equal(knownVerdict(read({ judged: { ...JUDGED, found: 2, kept: 2 }, found: [] })), '2 matches of an advisory and a version were found, and there is no room to list them here.');
assert.deepEqual(knownLimits(read({ judged: { ...JUDGED, found: 2, kept: 2 } })), ['The gravest 1 of 2 matches are listed here: with an inventory of this size there is no room for more.']);
/* Where none is found, of which packages that is known: of those the feed covers, and of none where it does not say. */
const nothing = (uncovered, components = 3, whole = true) => knownVerdict(read({ judged: { ...JUDGED, components, uncovered, whole, found: 0, kept: 0 }, found: [] }));
assert.match(nothing(null), /^No advisory the feed holds names a version of 3 packages listed\. The feed does not say which packages it covers, .* this is not a clean result\.$/);
assert.equal(nothing([1]), 'No advisory of the feed names a version of the 2 packages that it covers. The other 1 of 3 listed was not compared, so this is not a clean result.');
assert.equal(nothing([0, 2]), 'No advisory of the feed names a version of the 1 package that it covers. The other 2 of 3 listed were not compared, so this is not a clean result.');
assert.equal(nothing([0, 1, 2]), 'The feed covers none of the 3 packages listed, so none was compared, and this is not a clean result.');
assert.equal(nothing([]), 'No advisory of the feed names a version of the 3 packages listed, and the feed covers all of them. It says nothing of what its source did not know by then.');
assert.match(nothing([], 1), /1 package listed, and the feed covers it\./);
for (const uncovered of [null, []]) assert.equal(nothing(uncovered, 0), 'The inventory lists no package, so there is none that an advisory could name.');
/* An inventory that is not whole lists less than there is: one of the others may be named, so that all it lists were compared is no clean result. */
assert.equal(nothing([], 3, false), 'No advisory of the feed names a version of the 3 packages listed, and the feed covers all of them. The inventory is not whole, so this is not a clean result.');
for (const uncovered of [null, []]) assert.equal(nothing(uncovered, 0, false), 'The inventory lists no package, and it is not whole, so this is not a clean result.');
for (const said of [nothing(null), nothing([]), nothing([1]), nothing([], 3, false), nothing([], 0, false)]) assert.doesNotMatch(said, /safe|secure|protected|no vulnerabilit/i, said);
/* And beside what is found, what was not compared is said too. */
assert.deepEqual(knownLimits(read({ judged: { ...JUDGED, uncovered: [1, 2] } })), ['The feed does not cover 2 of its 3 packages: those were not compared.']);
assert.deepEqual(knownLimits(read({ judged: { ...JUDGED, uncovered: null } })), ['The feed does not say which packages it covers, so of those that no advisory names none is known to have been compared.']);
assert.match(sourceText('osv'), /^The feed was made from the export of OSV\.dev, .* Creative Commons Attribution 4\.0 .* links and its credits are left out here\.$/, 'whose words they are, and under which terms');
assert.equal(sourceText('own-list'), 'The feed was made from own-list', 'one that this page does not know is named as it names itself');
/* What another feed stated, and this one did not take back, is listed beside this one's own: each is told as whose word it is. */
const [byOwn, byNobody] = ['own-list', null].map((statedBy, n) => ({ ...FOUND, judgementId: `by-${n}`, advisoryId: `NV-${n}`, statedBy }));
const madeFrom = (...sources) => sources.map(source => ({ ...JUDGED.sources[0], source }));
const whose = (sources, found, ended = []) => sourcesOf(read({ judged: { ...JUDGED, sources: madeFrom(...sources) }, found, ended }));
const those = (feed, others = [], unnamed = 0, idOnly = 0) => ({ feed, others, unnamed, idOnly });
assert.deepEqual(whose(['osv'], [FOUND]), those(['osv']));
assert.deepEqual(whose(['osv'], [FOUND, byOwn, { ...byOwn, judgementId: 'again' }]), those(['osv'], ['own-list']));
assert.deepEqual(whose(['osv', 'own-list', 'osv'], [FOUND, byOwn]), those(['osv', 'own-list']), 'a feed of two sources has the words of both');
assert.deepEqual(whose([], [FOUND, byNobody, { ...byNobody, judgementId: 'again' }]), those([], ['osv'], 1), 'a feed that names no source leaves the words of the one before with theirs');
assert.deepEqual(whose(['osv'], [], [{ ...OVER, statedBy: 'own-list' }]), those(['osv'], ['own-list']), 'one that ended is listed too');
assert.deepEqual(sourcesOf(read({ judged: null, found: [] })), those([]));
/* Of one whose id alone was kept nobody knows whose word it was: not that its feed did not say. */
const byId = { ...OVER, advisoryId: 'NV-kept', judgementId: 'kept', statedBy: null, modified: null, severity: null, summary: '', aliases: [] };
assert.deepEqual(whose(['osv'], [FOUND, byNobody], [byId, { ...byId, judgementId: 'again' }]), those(['osv'], [], 1, 1));
assert.deepEqual([1, 2].map(idOnlyText).map(text => text.slice(0, 56)), ['Of 1 advisory listed here only the id was kept: what it ', 'Of 2 advisories listed here only the id was kept: what t']);
/* What may be concluded from what a feed was made from; and the runtime's own list, which does not mark all, is never said to be more than it is. */
assert.match(wholeText({ complete: true, absent: 0 }), /^all that its source had by then, as that source's own list of its records says$/);
assert.match(wholeText({ complete: true, absent: 3 }), /own list of its records says, but for 3 changed since that may be older$/, 'nobody knows whether they are new');
for (const absent of [0, 3]) assert.match(wholeText({ complete: false, absent }), /^not known to be all .*nothing is known$/);
assert.match(sourceText('nodejs'), /does not mark every release that mended something, so what this list does not name is not known\.$/);
assert.match(otherSourceText('osv'), /^Some of those listed here were stated by another feed, made from the export of OSV\.dev, .* Creative Commons Attribution 4\.0 /);
assert.deepEqual([1, 2].map(unnamedText), ['1 advisory listed here was stated by a feed that did not say where it is from.', '2 advisories listed here were stated by a feed that did not say where it is from.']);
assert.match(knownVerdict(read({ judged: null, found: [] })), /have not been judged by the feed yet/);
/* The date is of what was compared here. Where that is nothing there is none, though a feed was taken. */
const nothingHeard = { feed: { ...FEED, asOf: null }, judged: { ...JUDGED, asOf: null, found: 0, kept: 0, uncovered: [0, 1, 2], sources: [] }, found: [] };
assert.match(knownVerdict(read({ ...nothingHeard, judged: null })), /have not been judged by the feed yet/);
assert.equal(knownVerdict(read(nothingHeard)), 'The feed covers none of the 3 packages listed, so none was compared, and this is not a clean result.');
assert.match(knownVerdict(read({ feed: { ...FEED, name: null, asOf: null, takenAt: null, problem: 'feed_missing' }, judged: null, found: [] })), /^No feed has been taken yet/);

/* The same, from how many there are alone. */
const two = { affected: 2, possible: 0, current: true, all: true, compared: 'all' };
const told = { ...two, ofLatest: true, packages: 3 };
const without = key => Object.fromEntries(Object.entries(told).filter(([name]) => name !== key));
assert.deepEqual([undefined, null, told, ...Object.keys(two).map(without), 3, { ...told, compared: true }, { ...told, packages: 1.5 }].map(readKnownCount), [null, null, two, ...Array.from({ length: 8 }, () => undefined)]);
/* A judgement of an earlier result's packages compared none of those that the latest lists, and one that does not say of which, or of how many, says nothing; what it names is named all the same. */
const comparedAs = over => readKnownCount({ ...told, ...over });
assert.deepEqual([{ ofLatest: false }, { ofLatest: undefined }, { packages: undefined }, { packages: null }, { compared: 'some' }, { compared: 'none', packages: 0 }].map(comparedAs), ['earlier', 'none', 'none', 'none', 'some', 'none'].map(compared => ({ ...two, compared })));
/* An inventory that is whole and lists no package has nothing that was compared: it says that of itself, and is told apart. */
assert.deepEqual([{ packages: 0 }, { packages: 0, ofLatest: false }].map(comparedAs).map(one => one.compared), ['empty', 'earlier']);
/* None named is a nought where a package was compared or there is none, and nowhere else. */
assert.deepEqual(['all', 'some', 'empty', 'none', 'earlier'].map(compared => [isTold({ ...two, affected: 0, compared }), isTold({ ...two, compared })]), [[true, true], [true, true], [true, true], [false, true], [false, true]]);
assert.deepEqual(['all', 'some', 'empty', 'none', 'earlier'].map(compared => comparedNote({ ...two, compared })), [null, 'in part', 'no package listed', 'none known to be compared', 'by an earlier scan'], 'in part is said of what was compared in part alone');
for (const current of [true, false]) assert.equal(countText({ ...two, affected: 0, current }), null, 'none is not said to be clean');
assert.equal(countText({ ...two, compared: 'some' }), '2 advisories name a version this repository uses. Not every package of it was compared.');
assert.equal(countText({ ...two, compared: 'none' }), '2 advisories name a version this repository uses. None of its packages is known to have been compared.', 'by a feed that does not say what it covers');
for (const current of [true, false]) {
  assert.equal(countText({ ...two, compared: 'earlier', current }), '2 advisories name a version this repository uses. That is by the packages of an earlier scan: of what the latest lists none is known to have been compared.', 'and does not say of the same that none was compared and that it was judged');
}
assert.equal(countText({ ...two, affected: 1, possible: 2 }), '1 advisory names a version this repository uses, and 2 more may.');
assert.equal(countText({ ...two, all: false }), 'At least 2 advisories name a version this repository uses.', 'more was found than is kept');
assert.match(countText({ ...two, current: false }), /^2 advisories name a version this repository uses\. That is as it was last judged, and not by its latest scan and the feed/);

/* A judgement is awaited where a feed was taken and is still looked at, and the last one is not by it: nobody tells of one that changes nothing. */
const awaited = over => isAwaited(read(over));
assert.deepEqual([awaited(), awaited({ judged: { ...JUDGED, current: false } }), awaited({ judged: null, found: [] })], [false, true, true]);
assert.deepEqual([null, readKnown({ feed: null, judged: null, found: [], ended: [] })].map(isAwaited), [false, false], 'nobody judges where there is no feed');
assert.equal(awaited({ feed: { ...FEED, lookedAt: false }, judged: null, found: [] }), false, 'nor where nobody looks at it any more');
assert.equal(awaited({ feed: { ...FEED, name: null, asOf: null, takenAt: null, problem: 'feed_missing' }, judged: null, found: [] }), false, 'nor before one was taken');

assert.equal(awaited({ ...nothingHeard, judged: null }), true, 'and is so where none of it was compared here yet');

assert.deepEqual(knownLimits(read()), []);
/* What its source lists and the feed has nothing of is said wherever a judgement is, and of a source that is not whole anyway it is no news. */
const listing = (absent, complete = true) => knownLimits(read({ judged: { ...JUDGED, sources: [{ ...JUDGED.sources[0], absent, complete }] } }));
assert.deepEqual(listing(2, false), []);
assert.match(listing(1).join(), /^The feed's source lists 1 advisory changed after that date, of which the feed has nothing: whether it is new, or about a package used here, is not known\.$/);
assert.match(listing(2).join(), /lists 2 advisories .* whether they are new/);
const limits = knownLimits(read({ feed: { ...FEED, old: true }, judged: { ...JUDGED, current: false, whole: false, found: 9, kept: 8 }, found: [{ ...FOUND, stated: false }] }));
assert.deepEqual(limits.map(line => line.split(' ').slice(0, 3).join(' ')), ['A newer scan', 'The inventory is', '9 matches of', 'The gravest 1', 'What the feed', 'One marked “not']);
assert.deepEqual(knownLimits(read({ judged: { ...JUDGED, ofLatest: false } })), ['The latest scan published no list of packages, so what is shown is of the last one that did.']);
/* What an earlier scan listed was judged: the feed is not said to cover what is listed now. */
{
  const earlier = over => read({ judged: { ...JUDGED, current: false, ofLatest: false, uncovered: [], ...over }, ...(over ? { found: [] } : {}) });
  assert.equal(knownVerdict(earlier({ found: 0, kept: 0 })), 'The feed was last compared with the packages of an earlier scan, and named none of them. Nothing of the latest scan is known to have been compared, so this is not a clean result.');
  assert.ok(knownLimits(earlier()).includes('That is by the packages of an earlier scan: of what the latest lists none is known to have been compared.'));
}

const stopped = knownLimits(read({ feed: { ...FEED, lookedAt: false }, judged: { ...JUDGED, current: false } }));
assert.deepEqual(stopped, ['The service does not read the feed any more, so a change in it, or a newer scan, is not judged.'], 'and it is not said to be a matter of seconds');

assert.equal(feedProblem(FEED), null);
assert.match(feedProblem({ ...FEED, problem: 'feed_older' }), /older than the one taken last\. What is said here is by the one taken last\.$/);
assert.match(feedProblem({ ...FEED, problem: 'feed_same_date' }), /something else than the one taken last, and is of the same date\. What is said here/);
assert.match(feedProblem({ ...FEED, asOf: null, takenAt: null, problem: 'feed_unreadable' }), /none of it was taken\. Nothing has been judged by it yet\.$/);
assert.match(feedProblem({ ...FEED, asOf: null, problem: 'feed_unreadable' }), /What is said here is by the one taken last\.$/, 'one was taken, though it has nothing of what is here');
assert.match(feedProblem({ ...FEED, problem: 'feed_source_older' }), /made from is older than what the one taken last was made from\. What is said here/);
assert.match(feedProblem({ ...FEED, problem: 'feed_unknown_list' }), /a list of packages that this deployment does not know, so nobody could be told what is in it\. What is said here/);
assert.match(feedProblem({ ...FEED, problem: 'feed_of_a_later_release' }), /: feed of a later release\./, 'a reason this page does not know is said as it is');

const [one, maybe] = read({ found: [FOUND, MAYBE] }).found;
/* What a lockfile says is what was resolved, and what a manifest says is declared. Nobody saw either installed, and the page says so. */
assert.deepEqual([versionText(one), versionText(maybe)], ['4.17.20, resolved by a lockfile', '4.17.20, where its declared range starts']);
assert.equal(versionText({ ...one, source: 'pin' }), '4.17.20, required exactly');
for (const said of [versionText(one), versionText({ ...one, source: 'pin' }), versionText(maybe), stateText(maybe)]) assert.doesNotMatch(said, /install|deploy/, said);
assert.match(JUDGED_WHAT, /^What is judged is each version that a lockfile resolves or a manifest requires exactly, .* None of them is seen installed or deployed\.$/);
assert.equal(stateText(one), 'Affected. Fixed in 4.17.21.');
assert.equal(stateText({ ...one, fixed: null }), 'Affected. No fixed version is known here.', 'the advisory may name one that cannot be placed');
assert.match(stateText(maybe), /^May be affected: only a range is declared, and it may accept an affected version\. Where it ends is not compared here;/);
assert.match(stateText({ ...maybe, uncertain: 'unread' }), /^May be affected: the version, or the advisory's own range,/);
assert.match(stateText(read({ found: [{ ...MAYBE, uncertain: 'begins', source: 'lock' }] }).found[0]), /^May be affected: its source says which release mended something, and not since which/);
/* It stands under the name and the date of the feed as it is now, so one that an earlier feed stated says so. */
assert.deepEqual([one, { ...one, ofFeed: false }].map(earlierText), ['', ' Stated by an earlier feed, and not by this one.']);
assert.equal(sinceText(one), 'the scan\'s inventory was compared');
assert.equal(sinceText({ ...maybe, inFindings: true }), 'the advisories changed, the code did not; also among the scan\'s findings');
const why = endedReason => endedText(read({ ended: [{ ...OVER, endedReason }] }).ended[0]);
assert.equal(why('withdrawn'), 'the advisory was withdrawn');
assert.match(why('restated'), /^the repository states this version another way now: exactly where only a range was, or the reverse$/, 'which is no word of the advisory, nor of a lockfile');
assert.match(why('corrected'), /says something else of this version now$/, 'one that may name it may come to name it for certain');
assert.match(why('silent'), /^its source says nothing of it any more, and not why/, 'which is not that it was corrected');
assert.equal(new Set(['withdrawn', 'corrected', 'silent', 'restated', 'not_declared', 'not_kept'].map(why)).size, 6);
const over = n => endedCount(read({ ended: Array.from({ length: n }, (_, i) => ({ ...OVER, judgementId: `over-${i}` })) }));
assert.deepEqual([over(3), over(100)], ['3', 'the latest 100'], 'the service tells of no more than a hundred');
assert.deepEqual([advisorySeverity(one).label, advisorySeverity({ ...one, severity: null }).label], ['High', 'No severity given']);

/* ---- Each advisory once, by the severity it was given (NX-8, ADR-128) ---- */
{
  const { RATINGS, byAdvisory, ratingOf, ratings } = require('../apps/web/src/features/code-security/known-model.ts');
  const rows = [
    { advisoryId: 'A', severity: 'critical', version: '1.0.0' }, { advisoryId: 'B', severity: 'low', version: '1.0.0' },
    { advisoryId: 'A', severity: 'critical', version: '2.0.0' }, { advisoryId: 'C', severity: null, version: '1.0.0' }
  ].map((more, n) => ({ ...one, judgementId: `row-${n}`, ...more }));
  const groups = byAdvisory(rows);
  assert.deepEqual(groups.map(({ advisoryId, matches }) => [advisoryId, matches.map(({ version }) => version)]), [['A', ['1.0.0', '2.0.0']], ['B', ['1.0.0']], ['C', ['1.0.0']]], 'in the order listed');
  assert.deepEqual(groups.map(ratingOf), ['critical', 'low', 'unrated']);
  const counted = ratings(groups);
  assert.deepEqual(counted.map(({ key, count }) => [key, count]), [['critical', 1], ['high', 0], ['moderate', 0], ['low', 1], ['unrated', 1]], 'each advisory once, however many versions it names');
  assert.deepEqual(counted.map(({ key }) => key), RATINGS, 'and one that none has keeps its place');
  assert.equal(new Set(counted.map(({ look }) => look.glyph + look.tone)).size, RATINGS.length, 'no two look alike');
  assert.equal(counted.reduce((sum, { count }) => sum + count, 0), groups.length);
  assert.deepEqual(byAdvisory([]), []);
  /* Over several repositories each is there once too, certain where it is of one of them, the gravest first and what is certain before what may be. */
  const of = (assetId, list) => ({ assetId, fullName: `octo/${assetId}`, known: read({ found: list }) });
  const maybe = { ...MAYBE, advisoryId: 'GHSA-b' };
  const matches = matchesOf([of('one', [{ ...FOUND, advisoryId: 'GHSA-c' }, maybe]), of('two', [{ ...FOUND, advisoryId: 'GHSA-b' }, { ...MAYBE, advisoryId: 'GHSA-a' }]), { assetId: 'three', fullName: 'octo/three', known: null }]);
  assert.deepEqual(matches.map(({ advisoryId, isCertain, places }) => [advisoryId, isCertain, places.map(one => one.assetId)]), [['GHSA-b', true, ['one', 'two']], ['GHSA-c', true, ['one']], ['GHSA-a', false, ['two']]]);
  assert.equal(ratings(matches).reduce((sum, { count }) => sum + count, 0), matches.length, 'and is counted once by its severity');
  /* One of which only the id was kept does not take the words of another from it. */
  assert.equal(matchesOf([of('one', [{ ...FOUND, modified: null, summary: '', severity: null }]), of('two', [FOUND])])[0].first.summary, FOUND.summary);
}

console.log('known advisories model tests passed');
