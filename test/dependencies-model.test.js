'use strict';

/*
 * An asset's dependencies as the workspace shows them (apps/web/src/features/code-security/dependencies-model.ts):
 *
 *   - the answer is read only as the plane writes it (ADR-114); anything else refuses the whole answer, except a check
 *     or lookup whose status the page does not know, which is kept as null rather than guessed;
 *   - coverage is said from the plane's own counts, out of every package it counted;
 *   - nothing is called clean unless every package kept was checked with a complete answer, from a scan that read the
 *     whole repository and kept every package it listed;
 *   - a grant names the chosen sources in the plane's order, each once, and nothing chosen is no grant.
 */
const assert = require('node:assert/strict');
const model = require('../apps/web/src/features/code-security/dependencies-model.ts');

const {
  readDependencies, coverageLines, scopeLines, advisoryVerdict, lookupsLine, consentBody, checkLabel, checkLook, advisoryLook, kindLabel, isGranted,
  isCycloneDx, sbomName, dependenciesPath, sbomPath, consentPath
} = model;

const ASSET = '6f1c2d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f';
const check = (status, complete = status === 'checked', lookupId = status === 'not_asked' ? null : '9d0c') => ({ status, lookupId, complete });
const component = (over = {}) => ({
  ordinal: 0, ecosystem: 'npm', name: 'lodash', version: '4.17.20', purl: 'pkg:npm/lodash@4.17.20', source: 'lock', direct: true, dev: false,
  path: 'package-lock.json', advisory: check('checked'), advisories: ['GHSA-35jh-r3h4-6jhm'], licence: check('not_asked'), registry: check('not_asked'), ...over
});
const lookup = (over = {}) => ({
  lookupId: '9d0c', kind: 'osv_query', source: 'osv', status: 'checked', fromCache: false, askedAt: '2026-12-21T03:59:00Z', fetchedAt: '2026-12-21T03:59:01Z',
  httpStatus: 200, answerSha256: 'a'.repeat(64), expiresAt: '2026-12-22T03:59:01Z', fresh: true, subjects: 2, ...over
});
/* The contract's own example. */
const body = (over = {}) => ({
  assetId: ASSET, fullName: 'octo/alpha',
  consent: { sources: ['osv', 'deps_dev', 'epss', 'kev'], registry: false, decidedAt: '2026-12-21T04:00:00Z', byYou: true },
  scan: {
    scanId: '0b8f5e2a-7c1d-4e3f-9a6b-5c4d3e2f1a0b', commitSha: '1'.repeat(40), finishedAt: '2026-12-21T04:00:00Z', coverageComplete: true,
    coverageLimits: [], inventory: true, listed: 4, kept: 4, publishedAt: '2026-12-21T03:59:58Z'
  },
  components: [component()],
  coverage: { checked: 2, incomplete: 1, quota_exhausted: 1, unavailable: 1 },
  lookups: [lookup()], ...over
});

/* ---- Reading ---- */
const read = readDependencies(body());
assert.ok(read, 'the contract example reads');
assert.equal(read.fullName, 'octo/alpha');
assert.deepEqual(read.consent.sources, ['osv', 'deps_dev', 'epss', 'kev']);
assert.equal(read.scan.kept, 4);
assert.deepEqual(read.components[0].advisory, { status: 'checked', lookupId: '9d0c', complete: true });
assert.deepEqual(read.coverage, { counts: { checked: 2, quota_exhausted: 1, unavailable: 1 }, incomplete: 1, unrecognised: 0 });
assert.equal(read.lookups[0].fresh, true);

const never = readDependencies(body({ consent: null, scan: null, components: [], coverage: {}, lookups: [] }));
assert.ok(never, 'no consent and no succeeded scan read');
assert.equal(never.consent, null);
assert.equal(never.scan, null);

/* A status this page does not know is kept as null, never guessed. */
const unknownCheck = readDependencies(body({ components: [component({ advisory: check('vetted') })] }));
assert.equal(unknownCheck.components[0].advisory, null);
assert.equal(checkLabel(unknownCheck.components[0].advisory), 'Status not recognised');
assert.equal(readDependencies(body({ lookups: [lookup({ status: 'pondering' })] })).lookups[0], null);
assert.deepEqual(readDependencies(body({ coverage: { checked: 1, someday: 2 } })).coverage, { counts: { checked: 1 }, incomplete: 0, unrecognised: 2 });

const malformed = [
  null, [], 'x', body({ assetId: '' }), body({ fullName: 7 }), body({ components: {} }), body({ lookups: null }),
  body({ consent: { sources: ['osv', 'osv'], registry: false, decidedAt: 'x', byYou: true } }),
  body({ consent: { sources: ['github'], registry: false, decidedAt: 'x', byYou: true } }),
  body({ consent: { sources: [], registry: 'no', decidedAt: 'x', byYou: true } }),
  body({ consent: { sources: [], registry: false, decidedAt: 'x' } }),
  body({ scan: { ...body().scan, commitSha: 'abc' } }), body({ scan: { ...body().scan, listed: -1 } }), body({ scan: { ...body().scan, inventory: 'yes' } }),
  body({ scan: { ...body().scan, coverageLimits: [3] } }), body({ scan: { ...body().scan, publishedAt: 5 } }),
  body({ scan: null }),
  body({ components: [component({ ordinal: 1.5 })] }), body({ components: [component({ name: '' })] }), body({ components: [component({ direct: 'yes' })] }),
  body({ components: [component({ advisories: 'GHSA-1' })] }), body({ components: [component({ advisory: null })] }),
  body({ components: [component({ licence: { status: 'checked', lookupId: 3, complete: true } })] }),
  body({ components: [component({ registry: { status: 'checked', lookupId: null } })] }),
  body({ coverage: { checked: '2' } }), body({ coverage: [] }),
  body({ lookups: [lookup({ answerSha256: 'short' })] }), body({ lookups: [lookup({ fresh: null })] }), body({ lookups: [lookup({ httpStatus: -1 })] }),
  body({ lookups: [lookup({ lookupId: '' })] })
];
malformed.forEach((one, at) => assert.equal(readDependencies(one), null, `malformed answer ${at} is refused`));

/* ---- Saying it ---- */
assert.deepEqual(coverageLines(read.coverage), [
  '2 of 4 packages checked against OSV.', '1 of those answers was incomplete.',
  '1 package not checked: asked, but no answer was kept (the source failed, or the consent or the scan ended first).',
  '1 package not checked: the scan\'s lookup quota was used up.'
]);
assert.deepEqual(coverageLines({ counts: { not_asked: 3 }, incomplete: 0, unrecognised: 1 }, false),
  ['0 of 4 packages checked against OSV.', '3 packages not asked (no consent).', '1 package with a status this page does not recognise.']);
/*
 * Consent given and still not asked: a deployment with lookups off answers not_asked without reading consent
 * (lookups.rs), a scan before the consent asked no one, and a package the plane did not read in a manifest itself is
 * asked about by no one. Said so, never "no consent".
 */
assert.deepEqual(coverageLines({ counts: { not_asked: 3 }, incomplete: 0, unrecognised: 0 }, true),
  ['0 of 3 packages checked against OSV.',
    '3 packages not looked up: lookups are off on this deployment, the scan predates the consent, or the service did not find the package in a manifest itself.']);
assert.equal(checkLabel(check('not_asked'), true), 'Not looked up (lookups off, scanned before the consent, or not confirmed in a manifest)');
assert.equal(model.allows(read.consent, 'advisory'), true, 'OSV allowed');
assert.equal(model.allows(read.consent, 'licence'), true, 'deps.dev allowed');
assert.equal(model.allows(read.consent, 'registry'), false, 'registries not allowed');
assert.equal(model.allows({ ...read.consent, sources: [], registry: true }, 'registry'), true);
assert.equal(model.allows({ ...read.consent, sources: ['deps_dev'] }, 'advisory'), false, 'OSV not ticked: no consent for advisories');
assert.equal(model.allows(null, 'advisory'), false, 'none given');
assert.deepEqual(scopeLines(read.scan), []);
assert.match(scopeLines({ ...read.scan, coverageLimits: ['dependency_advisories_incomplete'] }).join(), /a manifest or lockfile may not be in this list\.$/, 'though every file was read');
/* A credential set aside is no file left unread, so it is no reason for a package to be missing. */
assert.deepEqual(scopeLines({ ...read.scan, coverageComplete: false, coverageLimits: ['skipped_budget', 'secrets_not_listed'], listed: 5, kept: 4 }), [
  'The scan did not read the whole repository (files past the budget not read), so packages may be missing.',
  'The scan listed 5 packages and kept 4; the rest are not shown or checked.'
]);

const clean = (over = {}) => readDependencies(body({
  components: [component({ advisories: [] }), component({ ordinal: 1, name: 'left-pad', advisories: [] })],
  coverage: { checked: 2 }, ...over
}));
assert.equal(advisoryVerdict(clean()), 'No known advisory in OSV for any of the 2 packages.', 'clean only when every package was checked');
for (const [why, one] of [
  ['an incomplete answer', clean({ coverage: { checked: 2, incomplete: 1 } })],
  ['a package not asked', clean({ components: [component({ advisories: [] }), component({ ordinal: 1, advisory: check('not_asked'), advisories: [] })], coverage: { checked: 1, not_asked: 1 } })],
  ['a check answered incompletely', clean({ components: [component({ advisories: [], advisory: check('checked', false) })], coverage: { checked: 1 } })],
  ['a status not recognised', clean({ components: [component({ advisories: [], advisory: check('vetted') })], coverage: { checked: 1 } })],
  ['a scan that did not read the whole repository', clean({ scan: { ...body().scan, coverageComplete: false, listed: 2, kept: 2 } })],
  ['packages listed and not kept', clean({ scan: { ...body().scan, listed: 3, kept: 2 } })],
  ['a lockfile the scan could not inventory', clean({ scan: { ...body().scan, coverageLimits: ['dependency_advisories_incomplete'] } })]
]) {
  assert.doesNotMatch(advisoryVerdict(one), /^No known advisory/, `not clean with ${why}`);
  assert.match(advisoryVerdict(one), /not a clean result/, `${why} says so`);
}
assert.equal(advisoryVerdict(read), '1 package has advisories in OSV. Not every package was checked, so there may be more.');
assert.equal(advisoryVerdict(never), 'No scan of this repository has succeeded yet, so there is no package inventory and nothing has been checked.');
assert.match(advisoryVerdict(readDependencies(body({ scan: { ...body().scan, inventory: false }, components: [], coverage: {} }))), /published no package inventory/);
assert.match(advisoryVerdict(readDependencies(body({ components: [], coverage: {}, scan: { ...body().scan, listed: 0, kept: 0 } }))), /found no packages/);

assert.equal(checkLabel(check('not_asked')), 'Not asked (no consent)');
assert.equal(checkLabel(check('checked', false)), 'Checked, incomplete');
assert.equal(checkLabel(check('quota_exhausted')), 'Scan\'s lookup quota used up');
assert.equal(checkLabel(check('unsupported')), 'Not offered for this ecosystem', 'a kind the plane never asks for that ecosystem (ADR-114)');
assert.equal(checkLook(check('checked')).tone, 'good');
assert.equal(checkLook(check('checked', false)).tone, 'warning');
assert.equal(checkLook(check('not_asked')).tone, 'neutral');
assert.equal(checkLook(null).tone, 'warning');
assert.equal(advisoryLook(read.components[0]).tone, 'serious', 'a package with an advisory is marked as found');
assert.equal(kindLabel(component({ direct: false, dev: true })), 'Indirect, development only');
assert.equal(lookupsLine([]), null);
assert.equal(lookupsLine([lookup(), lookup({ fresh: false, expiresAt: null }), null]),
  '1 of 2 answered lookups behind these answers is still fresh in the service\'s cache, the rest expired or no longer held; '
  + '1 lookup had a status this page does not recognise.');
/* A lookup that got no answer (unavailable, rate limited, still asking) never had one held: not said to have expired. */
const unanswered = lookup({ status: 'unavailable', httpStatus: 503, fetchedAt: null, answerSha256: null, expiresAt: null, fresh: false });
assert.equal(lookupsLine([unanswered, unanswered, unanswered]), '3 lookups got no answer, so none was held.');
assert.equal(lookupsLine([lookup(), unanswered]),
  '1 of 1 answered lookup behind these answers is still fresh in the service\'s cache; 1 lookup got no answer, so none was held.');

/* ---- Consent ---- */
assert.deepEqual(consentBody(['kev', 'osv'], false), { sources: ['osv', 'kev'], registry: false }, 'in the plane\'s order');
assert.deepEqual(consentBody([], true), { sources: [], registry: true });
assert.equal(consentBody([], false), null, 'nothing chosen is no grant');
assert.equal(isGranted(null), false);
assert.equal(isGranted({ sources: [], registry: false, decidedAt: 'x', byYou: true }), false, 'a withdrawal grants nothing');
assert.equal(isGranted(read.consent), true);

/* ---- Paths and the BOM ---- */
assert.equal(dependenciesPath(ASSET), `/api/code-security/v1/assets/${ASSET}/dependencies`);
assert.equal(sbomPath(ASSET), `/api/code-security/v1/assets/${ASSET}/dependencies/sbom`);
assert.equal(consentPath('a/b'), '/api/code-security/v1/assets/a%2Fb/dependencies/consent');
for (const edition of ['1.7', '1.5']) assert.equal(isCycloneDx(require(`./fixtures/sbom/cyclonedx-${edition}.json`)), true, `what a plane of ${edition} writes is read`);
for (const other of ['1.4', '1.6', '2.0', 1.7, null]) assert.equal(isCycloneDx({ bomFormat: 'CycloneDX', specVersion: other }), false, `${other} is written by no plane of ours`);
assert.equal(isCycloneDx({ code: 'SBOM_UNAVAILABLE' }), false);
assert.equal(sbomName('1'.repeat(40)), 'nebulavisory-sbom-1111111.cdx.json', 'nothing a repository or a person named');

/* ---- Finding a package among them (NX-8, ADR-128) ---- */
{
  const { comparedWith, consentWord, isNamed, judgedOf, matching, namedComponents, namingOf, namings, packagesFirst } = model;
  const made = (ordinal, name, version, more = {}) => component({ ordinal, name, version, advisories: [], ...more });
  const components = [
    made(0, 'left-pad', '1.3.0', { path: 'tools/package.json' }), made(1, 'lodash', '4.17.20'), made(2, 'lodash', '3.0.0'), made(3, 'idna', '3.7', { ecosystem: 'PyPI', path: 'uv.lock' }),
    made(4, 'express', '4.18.0', { advisories: ['GHSA-osv'] })
  ];
  const found = [{ ecosystem: 'npm', name: 'lodash', version: '4.17.20', advisoryId: 'GHSA-feed' }, { ecosystem: 'npm', name: 'idna', version: '3.7', advisoryId: 'GHSA-other-ecosystem' }];
  const all = namedComponents({ components, known: { found } });
  assert.deepEqual(all.map(({ ordinal }) => ordinal), [1, 4, 0, 2, 3], 'those that an advisory names first, whoever said it, and otherwise in the order listed');
  assert.deepEqual(all.map(({ named }) => named.map(({ advisoryId }) => advisoryId)), [['GHSA-feed'], [], [], [], []], 'the version it names, and of the same ecosystem alone');
  assert.deepEqual(namedComponents({ components, known: null }).filter(isNamed).map(({ ordinal }) => ordinal), [4], 'without a feed, what a check said remains');
  const names = text => matching(all, text).map(({ ordinal }) => ordinal);
  assert.deepEqual(names(''), [1, 4, 0, 2, 3]);
  assert.deepEqual(names('  LODASH  4.17 '), [1], 'every word, whatever its case');
  assert.deepEqual([names('pypi'), names('tools/'), names('(.*)')], [[3], [0], []], 'by ecosystem and by file, and as written rather than as a pattern');
  const judged = { found: 1, kept: 1, ofLatest: true, uncovered: [] };
  const [named, unnamed, uncompared] = namings(all, judged);
  assert.deepEqual([named.count, unnamed.count, uncompared.count], [2, 3, 0], 'a feed that covers them all is compared with every package that is listed');
  /* A package that the feed does not cover is not one that none names; one that is named is, whatever is covered; and one that a source was asked about was compared. */
  const alone = namedComponents({ components: components.map(one => ({ ...one, advisory: { status: 'not_asked', lookupId: null, complete: true } })), known: { found } });
  const counts = of => namings(alone, { ...judged, ...of }).map(one => one.count);
  assert.deepEqual([counts({ uncovered: [0, 1, 3] }), counts({ uncovered: null }), counts({ uncovered: [0, 1, 2, 3, 4] })], [[2, 1, 2], [2, 0, 3], [2, 0, 3]]);
  assert.deepEqual(counts({ ofLatest: false }), [2, 0, 3], 'the places are those of the inventory judged, which is not the one listed');
  assert.deepEqual([comparedWith(null), comparedWith({ ...judged, uncovered: null }), comparedWith({ ...judged, ofLatest: false })], [null, null, null]);
  assert.deepEqual(all.map(comparedWith({ ...judged, uncovered: [3] })), [true, true, true, true, false]);
  assert.match(unnamed.label, /known here/, 'and that none names it is not that it is sound');
  assert.notEqual(unnamed.look.tone, 'good');
  /* Without a feed, one that no source was asked about is compared with nothing, and is not one that none names. */
  const unasked = namedComponents({ components: components.map((one, nth) => ({ ...one, advisory: { status: nth === 1 ? 'checked' : 'not_asked', lookupId: null, complete: true } })), known: null });
  assert.deepEqual(namings(unasked, null).map(one => one.count), [1, 1, 3], 'one was asked about and is named by none, one is named, and three nobody asked about');
  assert.deepEqual(unasked.map(one => namingOf(one, null)), ['named', 'uncompared', 'unnamed', 'uncompared', 'uncompared']);
  assert.match(namings(all, { ...judged, found: 2 })[1].label, /listed here/, 'where there was no room for every match, none of those listed is not none');
  /* A judgement of the packages of an earlier scan is none of those that are listed: what came since was compared with nothing. */
  const [now, before] = [true, false].map(ofLatest => ({ known: { judged: { ...judged, ofLatest } } }));
  assert.deepEqual([judgedOf(now), judgedOf(before), judgedOf({ known: null }), judgedOf({ known: { judged: null } })], [now.known.judged, null, null, null]);
  assert.deepEqual(namings(all.map(one => ({ ...one, advisory: null })), judgedOf(before)).map(one => one.count), [2, 0, 3]);
  /* Nor is it known of them that they were not, since a version that both scans list was; where nothing was judged at all, it is. */
  assert.deepEqual([namings(all, judged), namings(all, judgedOf(before), true), namings(all, { ...judged, uncovered: null }), namings(all, null)].map(shares => shares[2].label), ['Not compared', 'Not known to be compared', 'Not known to be compared', 'Not compared']);
  /* What an advisory names comes first of what is shown, after the one that was asked for; otherwise the order stays. */
  const rows = [['a', null], ['b', { affected: 0, possible: 1 }], ['c', { affected: 2, possible: 0 }], ['d', { affected: 0, possible: 0 }], ['e', { affected: 1, possible: 0 }]].map(([assetId, known]) => ({ assetId, known }));
  assert.deepEqual([packagesFirst(rows, null), packagesFirst(rows, 'd'), packagesFirst(rows, 'z')].map(list => list.map(one => one.assetId).join('')), ['cebad', 'dceba', 'cebad']);
  assert.equal(consentWord(null), 'none');
  assert.equal(consentWord({ sources: [], registry: false, decidedAt: '2026-12-21T04:00:00Z', byYou: true }), 'none', 'a withdrawal');
  assert.match(consentWord({ sources: ['osv'], registry: true, decidedAt: '2026-12-21T04:00:00Z', byYou: true }), /^OSV.*, its packages' registries$/);
}

/* ---- The figures of the page, over the repositories that were read ---- */
{
  const { dependencyFigures, conditionWords } = model;
  const feed = { name: 'Synthetic feed', source: 'osv', asOf: '2026-12-20T04:00:00Z', takenAt: '2026-12-20T04:05:00Z', checkedAt: '2026-12-20T09:00:00Z', problem: null, old: false, lookedAt: true };
  const judged = { asOf: feed.asOf, judgedAt: '2026-12-20T05:00:00Z', current: true, ofLatest: true, whole: true, components: 4, found: 1, kept: 1, uncovered: [], sources: [] };
  const found = { advisoryId: 'GHSA-a', aliases: [], severity: 'high', summary: 'x', uncertain: null, idOnly: false };
  const of = (assetId, known, scan = {}) => ({ ...read, assetId, scan: scan && { ...read.scan, ...scan }, known });
  const whole = of('one', { feed, judged, found: [found], ended: [] });
  const all = dependencyFigures([whole, of('two', { feed: { ...feed, asOf: '2026-12-19T04:00:00Z' }, judged: { ...judged, found: 2, kept: 2 }, found: [found, { ...found, advisoryId: 'GHSA-b', uncertain: 'declared' }], ended: [] })], 2);
  assert.deepEqual([all.affected, all.possible, all.affectedIn, all.packages, all.compared, all.isAtLeast, all.limits], [1, 1, 2, 8, 8, false, []], 'an advisory is counted once, however many repositories it names');
  assert.equal(all.asOf, '2026-12-19T04:00:00Z', 'as old as the oldest of what was compared');
  /* Nobody compared anything: there is no figure, and no nought either. */
  const unfed = dependencyFigures([of('one', null)], 1);
  assert.deepEqual([unfed.affected, unfed.possible, unfed.affectedIn, unfed.compared, unfed.feed, unfed.packages], [null, null, null, null, null, 4]);
  /* Nor where one was judged by a feed that covers none of its packages, does not say what it covers, or was asked about an earlier inventory; what is named all the same is counted. */
  const silent = [{ uncovered: [0, 1, 2, 3] }, { uncovered: null }, { ofLatest: false }].map(over => [[], [found]].map(matches => dependencyFigures([of('one', { feed, judged: { ...judged, found: matches.length, kept: matches.length, ...over }, found: matches, ended: [] })], 1)));
  assert.deepEqual(silent.map(both => both.map(one => [one.affected, one.possible, one.affectedIn])), Array(3).fill([[null, null, null], [1, 0, 1]]));
  assert.deepEqual(silent.map(([none]) => none.compared), [0, null, null]);
  /* That it was not compared is said of what the feed is known not to cover, and of the rest that it is not known. */
  assert.deepEqual(silent.map(([none]) => [none.unsaid, none.limits]), [[0, ['4 of 4 packages not compared with the feed']], [4, ['4 of 4 packages not known to have been compared']], [4, ['4 of 4 packages not known to have been compared']]]);
  /* A whole list without a package has none that an advisory could name, which is known; one that is not whole, or that nobody judged, is not. */
  const none = { ...judged, components: 0, found: 0, kept: 0 };
  const emptied = known => dependencyFigures([of('one', known, { listed: 0, kept: 0 })], 1);
  assert.deepEqual([{ feed, judged: none, found: [], ended: [] }, { feed, judged: { ...none, whole: false }, found: [], ended: [] }, { feed, judged: null, found: [], ended: [] }].map(emptied).map(one => [one.affected, one.possible, one.affectedIn]),
    [[0, 0, 0], [null, null, null], [null, null, null]]);
  /* That one repository lists no package says nothing of another: not of one judged by an earlier scan's list, not of one without an inventory, and not of one that was not read. */
  const empty = of('empty', { feed, judged: none, found: [], ended: [] }, { listed: 0, kept: 0 });
  const earlier = of('two', { feed, judged: { ...judged, ofLatest: false, found: 0, kept: 0 }, found: [], ended: [] });
  const beside = [[earlier], [of('two', null, { inventory: false, listed: 0, kept: 0 })], [], [empty], [{ ...never, known: null }]].map((others, at) => dependencyFigures([empty, ...others], at === 2 ? 2 : 1 + others.length));
  assert.deepEqual(beside.map(one => one.affected), [null, null, null, 0, 0]);
  /* Of none that was compared and some of which nobody knows it there is no figure, and each part is told where there are both. */
  assert.deepEqual([beside[0].compared, beside[0].unsaid, beside[0].limits], [null, 4, ['4 of 4 packages not known to have been compared']]);
  const mixed = dependencyFigures([earlier, of('one', { feed, judged: { ...judged, uncovered: [1], found: 0, kept: 0 }, found: [], ended: [] })], 2);
  assert.deepEqual([mixed.compared, mixed.unsaid, mixed.limits], [3, 4, ['1 of 8 packages not compared with the feed', '4 of 8 packages not known to have been compared']]);
  const unscanned = dependencyFigures([{ ...never, known: null }], 1);
  assert.deepEqual([unscanned.packages, unscanned.inventories, unscanned.affected], [null, 0, null]);
  /* What is not read, not covered, not listed or due is told, and the figure is then the least that there is. */
  const short = dependencyFigures([of('one', { feed: { ...feed, old: true }, judged: { ...judged, uncovered: [1, 2], current: false, whole: false, found: 3 }, found: [found], ended: [] })], 3);
  assert.deepEqual([short.affected, short.compared, short.isAtLeast], [1, 2, true]);
  assert.deepEqual(short.limits, ['2 repositories not read here', '2 of 4 packages not compared with the feed', '1 repository pending reassessment', '1 repository with a partial inventory', '1 repository with more matches than are listed', 'feed data over a week old']);
  assert.equal(dependencyFigures([of('one', { feed, judged: { ...judged, uncovered: null }, found: [found], ended: [] })], 1).compared, null, 'a feed that does not say what it covers');
  assert.equal(dependencyFigures([of('one', { feed, judged: { ...judged, ofLatest: false }, found: [found], ended: [] })], 1).compared, null, 'nor is a comparison of an earlier inventory one of the packages that are listed');
  assert.deepEqual([conditionWords(whole), conditionWords({ ...never, known: null }), conditionWords(of('one', { feed, judged: null, found: [], ended: [] })), conditionWords(of('one', null, { kept: 3 }))],
    [[], ['No package inventory'], ['Not compared yet'], ['Partial inventory']]);
}

console.log(`dependencies model tests passed (${malformed.length} malformed answers refused)`);
