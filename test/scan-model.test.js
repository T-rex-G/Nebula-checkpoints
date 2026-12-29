'use strict';

/*
 * Code Security's scans as the workspace shows them (apps/web/src/features/code-security/scan-model.ts):
 *
 *   - scans, a scan's findings and its coverage are read only as the service
 *     writes them; a severity Uranus 3.0.0 does not have is not a finding;
 *   - a scan is asked about again only while it is queued or running, only
 *     while the page is visible, and never while the last question is out;
 *   - findings are grouped critical, serious, warning, each in the service's
 *     order, with path:line where the rule names one;
 *   - coverage is said from its own numbers, and coverage whose numbers
 *     disagree with its "complete" is incomplete;
 *   - no findings over complete coverage says exactly that; no findings over
 *     anything less never reads as a clean result.
 */
const assert = require('node:assert/strict');
const model = require('../apps/web/src/features/code-security/scan-model.ts');
const { SECRET_LIMITS } = require('../apps/api/src/modules/uranus/application/scan-exposure.ts');

const {
  SCAN_STATES, SEVERITIES, POLL_MS, readScans, readScanDetail, readStarted, nextPoll, isActive, groupFindings, locationOf, coverageStatement, isComplete,
  resultSummary, shortCommit, stateLabel, stateSentence, verdictLabel, categoryLabel, severityLabel, scansPath, scanPath, cancelPath
} = model;

const COMMIT = '3f786850e387550fdab836ed7e6dc881de23001b';
const scan = (over = {}) => ({
  scanId: 's1', assetId: 'a1', fullName: 'acme/api', commit: COMMIT, state: 'succeeded', reason: null, trigger: 'person',
  requestedAt: '2026-12-15T09:00:00.000Z', startedAt: '2026-12-15T09:00:05.000Z', listedAt: '2026-12-15T09:00:06.000Z',
  finishedAt: '2026-12-15T09:01:00.000Z', findingCount: 0, attempts: 1, maxAttempts: 3, stage: 'finished', stageAt: '2026-12-15T09:01:00.000Z',
  progress: null, lastProgressAt: '2026-12-15T09:01:00.000Z', failedStage: null, retryAt: null, lapsedAt: null, observedAt: '2026-12-15T09:02:00.000Z', ...over
});
const finding = (over = {}) => ({
  findingId: 'f1', ruleId: 'sql-injection', category: 'code', severity: 'serious', verdict: 'confirmed', title: 'Query built from request input',
  why: 'Input reaches a query.', fix: 'Use parameters.', path: 'src/db.js', line: 12, ...over
});
const coverage = (over = {}) => ({
  filesInTree: 120, eligible: 80, read: 80, unreadable: 0, skipped: { excluded: 40, oversize: 0, budget: 0 }, treeTruncated: false, complete: true, limits: [], waived: 'listed', ...over
});
const detail = (over = {}) => ({ scan: scan(), findings: [], coverage: coverage(), ...over });

/* Read as written. */
assert.deepEqual(readScans({ scans: [scan(), scan({ scanId: 's2', state: 'queued', commit: null, finishedAt: null, findingCount: null })] }).map(one => one.scanId), ['s1', 's2']);
assert.deepEqual(readScans({ scans: [] }), []);
/* Why it was made: as the service says, nothing where it does not say, and refused where it is not one of the ways. */
assert.deepEqual(['push', 'schedule', 'catch_up', undefined].map(trigger => readScans({ scans: [scan({ trigger })] })[0].trigger), ['push', 'schedule', 'catch_up', null]);
assert.equal(readScans({ scans: [scan({ trigger: 'cron' })] }), null);
for (const bad of [null, {}, { scans: {} }, { scans: [scan({ state: 'done' })] }, { scans: [scan({ scanId: '' })] }, { scans: [scan({ findingCount: -1 })] }, { scans: [scan({ commit: 7 })] }]) {
  assert.equal(readScans(bad), null, `${JSON.stringify(bad)} is not a list of scans`);
}
/* As read: coverage published before it was counted by class has no classes, and one of a scan with no key for credentials no count of them. */
const read = (over = {}) => ({ ...coverage(over), classes: null, ineligible: null, secrets: null, waived: true });
assert.deepEqual(readScanDetail(detail()), { ...detail(), coverage: read(), broker: null }, 'a scan published before the broker kept its record has none');
const classed = readScanDetail(detail({ coverage: { ...coverage(), classes: { application_source: { inTree: 2, released: 1 } }, ineligible: { excluded: 3 } } })).coverage;
assert.deepEqual([classed.classes, classed.ineligible], [[{ name: 'application_source', inTree: 2, released: 1 }], { excluded: 3 }], 'coverage by class is read');
assert.equal(readScanDetail(detail({ coverage: { ...coverage(), classes: { application_source: { inTree: -1, released: 0 } } } })), null, 'a class with a count that is not one refuses the scan');
assert.equal(model.ineligibleLine({ excluded: 3, unsupported: 0, not_followed: 2 }), 'Not eligible: 3 vendored or generated and 2 links and submodules not followed.');
assert.equal(model.classLabel('application_source'), 'Application source');
assert.deepEqual(readScanDetail({ scan: scan({ state: 'queued' }) }), { scan: scan({ state: 'queued' }), findings: [], coverage: null, broker: null }, 'a scan not yet finished has no coverage');
/* The broker's own record: read whole or the scan is not read at all. */
const DIGEST = 'ab'.repeat(32);
const broker = (over = {}) => ({
  filesListed: 3, entriesNotFollowed: 1, filesReserved: 2, filesReleased: 2, filesWithheld: 0, filesNotText: 0, filesUnavailable: 0,
  filesUnanswered: 0, bytesReserved: 2048, bytesReleased: 2048, findingsWithoutReleasedText: 0, treeTruncated: false, rulesetDigest: DIGEST, ...over
});
assert.deepEqual(readScanDetail(detail({ coverage: { ...coverage(), broker: broker() } })).broker, broker());
for (const bad of [
  broker({ filesReleased: -1 }), broker({ filesUnanswered: undefined }), broker({ filesReleased: 3 }), broker({ bytesReleased: 4096 }),
  broker({ rulesetDigest: 'AB'.repeat(32) }), broker({ rulesetDigest: 'ab' }), broker({ treeTruncated: 'no' }),
  broker({ filesReleased: undefined }), 'served', null
]) {
  assert.equal(readScanDetail(detail({ coverage: { ...coverage(), broker: bad } })), null, `a broker record ${JSON.stringify(bad)} is not read`);
}
/* A scan published before the broker told reserved from released is still read, with no release record to show. */
const before = { filesListed: 3, entriesNotFollowed: 1, filesServed: 2, bytesServed: 2048, treeTruncated: false, rulesetDigest: DIGEST };
assert.deepEqual(readScanDetail(detail({ coverage: { ...coverage(), broker: before } })), { ...detail({ coverage: { ...coverage(), broker: before } }), coverage: read(), broker: null });
assert.deepEqual(model.brokerLines(broker()), ['The broker released the text of 2 of the 3 files listed at this commit (2.0 KiB), and nothing else.']);
assert.deepEqual(model.brokerLines(broker({ filesListed: 1, filesReserved: 1, filesReleased: 0, bytesReserved: 1, bytesReleased: 0, filesUnavailable: 1 })), [
  'The broker released the text of 0 of the 1 file listed at this commit (0 bytes), and nothing else.',
  'Not released: 1 not available from GitHub.'
], 'a read that failed is not a read');
assert.deepEqual(model.brokerLines(broker({ filesReserved: 3, filesWithheld: 1, filesNotText: 1, filesUnanswered: 1, findingsWithoutReleasedText: 2 })).slice(1), [
  'Not released: 1 too large, 1 not text and 1 asked for and never answered.',
  '2 findings name files whose text was not released: found from the file listing alone.'
]);
assert.equal(model.sizeText(3 * 1024 * 1024), '3.0 MiB');
assert.equal(model.shortDigest(DIGEST), 'abababababab');
assert.equal(readScanDetail(detail({ findings: [finding({ path: null, line: null })] })).findings[0].path, null);
const malformedDetails = [
  detail({ scan: null }), detail({ findings: [finding({ severity: 'high' })] }), detail({ findings: [finding({ severity: 'info' })] }),
  detail({ findings: [finding({ line: 0 })] }), detail({ findings: [finding({ title: '' })] }), detail({ findings: [finding({ why: null })] }),
  detail({ coverage: coverage({ read: '80' }) }), detail({ coverage: coverage({ skipped: { budget: -1 } }) }), detail({ coverage: coverage({ limits: [''] }) }),
  detail({ coverage: coverage({ complete: 'yes' }) }), detail({ coverage: 'complete' })
];
for (const [at, one] of malformedDetails.entries()) assert.equal(readScanDetail(one), null, `malformed scan ${at} is not a scan`);
assert.deepEqual(readStarted({ scanId: 's9', state: 'queued' }), { scanId: 's9', state: 'queued' });
assert.equal(readStarted({ scanId: 's9' }), null);

/* A scan request's key: held for the same repository until an answer settles it, so asking again is the same scan. */
{
  const { requestKey, settles } = model;
  let minted = 0;
  const mint = () => `key-${++minted}-00000000`;
  const first = requestKey(null, 'asset-a', mint);
  assert.deepEqual(first, { assetId: 'asset-a', key: 'key-1-00000000' });
  assert.equal(requestKey(first, 'asset-a', mint), first, 'the same repository, the same key');
  assert.deepEqual(requestKey(first, 'asset-b', mint), { assetId: 'asset-b', key: 'key-2-00000000' }, 'another repository, a new key');
  assert.equal(settles(null), false, 'no answer: ask again with the same key');
  assert.equal(settles(502), false, "the service's own failure: the same key");
  for (const status of [200, 202, 400, 409, 401]) assert.equal(settles(status), true, `${status} settles it`);
}
assert.equal(scansPath('a b'), '/api/code-security/v1/scans?assetId=a%20b');
assert.equal(scanPath('s/1'), '/api/code-security/v1/scans/s%2F1');
assert.equal(cancelPath('s1'), '/api/code-security/v1/scans/s1/cancel');

/* Asked again only while it is going, visible, and not already being asked. */
assert.equal(POLL_MS, 2000);
for (const state of SCAN_STATES) {
  const going = state === 'queued' || state === 'running';
  assert.equal(isActive(state), going);
  assert.equal(nextPoll({ state, visible: true, asking: false }), going ? POLL_MS : null, `${state}, visible`);
  assert.equal(nextPoll({ state, visible: false, asking: false }), null, `${state}, hidden`);
  assert.equal(nextPoll({ state, visible: true, asking: true }), null, `${state}, still asking`);
  assert(stateLabel(state) && stateSentence(state));
}
for (const state of ['failed', 'cancelled', 'fenced']) assert.match(stateSentence(state), /has no result/);
for (const echo of [null, '', 'running', 'published', 'cancelled']) assert.equal(model.scanReasonText(echo), null, `${echo} adds nothing to the state`);
assert.equal(model.scanReasonText('source_unavailable'), 'The repository\'s files could not be read from GitHub.');
assert.equal(model.scanReasonText('new_reason'), 'The service recorded the reason as "new_reason".');

/* Findings by severity, most severe first, each in the service's order. */
const findings = [
  finding({ findingId: 'w1', severity: 'warning' }), finding({ findingId: 's1' }), finding({ findingId: 'c1', severity: 'critical' }),
  finding({ findingId: 's2', path: 'b.js', line: null }), finding({ findingId: 'c2', severity: 'critical', path: null, line: null })
];
assert.deepEqual(SEVERITIES, ['critical', 'serious', 'warning']);
assert.deepEqual(groupFindings(findings).map(group => [group.label, group.findings.map(one => one.findingId)]),
  [['Critical', ['c1', 'c2']], ['Serious', ['s1', 's2']], ['Warning', ['w1']]]);
assert.deepEqual(groupFindings([finding({ severity: 'warning' })]).map(group => group.severity), ['warning'], 'a severity with none is left out');
assert.deepEqual(groupFindings([]), []);
assert.equal(locationOf(findings[1]), 'src/db.js:12');
assert.equal(locationOf(findings[3]), 'b.js');
assert.equal(locationOf(findings[4]), null);
assert.equal(severityLabel('serious'), 'Serious');
assert.equal(verdictLabel('needs-validation'), 'Needs validation');
assert.equal(verdictLabel('confirmed'), 'Confirmed');
assert.equal(categoryLabel('supply-chain'), 'Supply chain');
assert.equal(categoryLabel('new-category'), 'new-category');
assert.equal(categoryLabel('constructor'), 'constructor', 'a category an address names is only ever words');
assert.equal(shortCommit(COMMIT), '3f78685');

/* Coverage from its own numbers, with the worker's limits said in words (apps/api/src/modules/uranus/application/scan-worker.ts). */
const ADVISORIES = 'Dependencies were listed but not checked against any advisory database.';
/* The engine alone, with no credential pass beside it, passes over these without a word: the page has it. */
const SILENT = 'Credentials in test files, and those waived in the source, are not reported by this scan.';
assert.deepEqual(coverageStatement(coverage({ limits: ['skipped_excluded', 'dependency_advisories_not_checked'] })), {
  complete: true, headline: 'Complete: every eligible file was read.',
  details: ['80 of 80 eligible files were read, from 120 files in the repository\'s tree.', '40 files were outside what the scanner reads, by its own file rules.', SILENT, ADVISORIES]
});
const partial = coverage({
  read: 65, unreadable: 1, skipped: { excluded: 40, oversize: 2, budget: 12 }, complete: false,
  limits: ['skipped_budget', 'skipped_excluded', 'skipped_oversize', 'unreadable_files', 'dependency_advisories_not_checked']
});
assert.deepEqual(coverageStatement(partial), {
  complete: false,
  headline: 'Incomplete: 15 files were not analysed because 2 were too large to read, 12 were past the scan\'s file budget and 1 could not be read.',
  details: ['65 of 80 eligible files were read, from 120 files in the repository\'s tree.', '40 files were outside what the scanner reads, by its own file rules.', SILENT, ADVISORIES]
});
/* Credentials found and set aside are said, with their numbers where the scan kept them, and an empty list is not called clean for them. */
{
  const setAside = coverage({ limits: ['secrets_not_listed'], secrets: { scheme: 'xs1:0a1b2c3d:r4:e3:p2', read: 9, truncated: 0, waived: 1, inTestPaths: 2, keyFiles: 0, keyFilesNotRead: 0 } });
  const aside = readScanDetail(detail({ coverage: setAside }));
  assert.deepEqual(aside.coverage.secrets, { waived: 1, inTestPaths: 2 });
  const said = coverageStatement(aside.coverage);
  assert.equal(said.complete, true, 'nothing was left unread');
  assert(!said.details.includes(SILENT), 'the pass says what it set aside itself');
  assert.equal(said.details.at(-1), 'Values that look like credentials were found and are not listed as findings: 1 waived in the source and 2 in test files that may be made up.');
  assert.equal(resultSummary(aside), 'No findings are listed. Every eligible file was read, and values that look like credentials were found and set aside.');
  assert.match(coverageStatement(coverage({ limits: ['secrets_not_listed'] })).details.at(-1), /^Values that look like credentials were found and are not listed as findings\.$/);
  assert.equal(readScanDetail(detail({ coverage: { ...setAside, secrets: { waived: -1 } } })), null, 'counts that are none refuse the scan');
}
/* A scan whose time ran short publishes what it read: the rest said as unread for time, never as not followed. */
assert.equal(coverageStatement(coverage({ read: 70, skipped: { budget: 4, time_budget: 6 }, complete: false, limits: ['skipped_budget', 'skipped_time_budget'] })).headline,
  'Incomplete: 10 files were not analysed because 4 were past the scan\'s file budget and 6 were left unread when the scan\'s time ran short.');
/* And a manifest that the engine would not come back from is held back, and said (application/manifest-trial.ts). */
for (const [count, said] of [[1, '1 file was not analysed because 1 was held back, as reading it did not end in time.'], [2, '2 files were not analysed because 2 were held back, as reading them did not end in time.']]) {
  assert.equal(coverageStatement(coverage({ read: 80 - count, skipped: { slow_to_read: count }, complete: false, limits: ['skipped_slow_to_read'] })).headline, `Incomplete: ${said}`);
}
const unfollowed = coverage({ skipped: { symlink: 2, submodule: 1 }, complete: false, limits: ['skipped_submodule', 'skipped_symlink'] });
assert.equal(coverageStatement(unfollowed).headline, 'Incomplete: 2 symbolic links and 1 submodule in the tree were not followed.', 'entries not followed make it incomplete');
assert.equal(coverageStatement(coverage({ skipped: { unsupported_entry: 1 }, complete: true })).complete, false, 'whatever its flag says');
assert.equal(coverageStatement(coverage({ read: 79, eligible: 80, skipped: { budget: 1 }, complete: true })).complete, false, 'complete, but its numbers say otherwise');
assert.equal(isComplete(coverage({ unreadable: 1 })), false);
assert.match(coverageStatement(coverage({ treeTruncated: true, limits: ['tree_truncated'] })).headline, /^Incomplete: GitHub cut the file listing short/);
assert.match(coverageStatement(coverage({ read: 70, skipped: { budget: 10 }, treeTruncated: true, complete: false })).details[1], /cut the file listing short/);
assert.equal(coverageStatement(coverage({ complete: false, limits: ['findings_truncated'] })).headline,
  'Incomplete: Not every finding could be published: the least severe were held back.');
assert.deepEqual(coverageStatement(coverage({ read: 79, skipped: { sampling: 1 }, complete: false, limits: ['skipped_sampling', 'new_limit'] })), {
  complete: false, headline: 'Incomplete: 1 file was not analysed.',
  details: ['79 of 80 eligible files were read, from 120 files in the repository\'s tree.', '1 skipped as sampling in the tree was not followed.', SILENT, 'Limit recorded: new_limit']
});
assert.equal(coverageStatement(coverage({ complete: false })).headline, 'Incomplete: the scanner reported that it did not analyse the whole repository.');
/* Every file read, but the trace stopped at a limit: incomplete, and the limit said in words. */
for (const [limit, said] of [['analysis_time_limit', /time limit/], ['analysis_memory_limit', /memory limit/]]) {
  const cut = coverageStatement(coverage({ complete: false, limits: [limit, 'dependency_advisories_not_checked'] }));
  assert.equal(cut.complete, false, limit);
  assert.equal(cut.headline, 'Incomplete: the scanner reported that it did not analyse the whole repository.', limit);
  assert(cut.details.some(line => said.test(line) && /checked against the rules only/.test(line)), `${limit}: ${cut.details}`);
}
/* Advisories asked and not all answered: said as incomplete, never as checked. */
assert.deepEqual(coverageStatement(coverage({ limits: ['dependency_advisories_incomplete'] })).details.slice(-1),
  ['Some dependency advisory lookups were not answered, so the advisory check is incomplete.']);
for (const one of [partial, unfollowed]) assert.doesNotMatch(coverageStatement(one).details.join(' '), /skipped_|unreadable_files|tree_truncated/, 'no code is shown as words');

/* The result in one sentence; never clean over less than complete coverage. */
assert.equal(resultSummary(detail()), 'No findings. Every eligible file was read.', 'no findings over complete coverage says exactly that');
/* A scan from before what the repository waives was listed left it out: said beside its coverage, and never that there is nothing. */
{
  const older = coverage({ waived: undefined });
  const said = readScanDetail(detail({ coverage: older })).coverage;
  assert.equal(said.waived, false);
  assert.ok(coverageStatement(said).details.includes('Findings waived in the code were left out of this scan: a new one lists them.') && !coverageStatement({ ...said, waived: true }).details.some(one => /left out/.test(one)));
  assert.equal(resultSummary({ ...detail(), coverage: said }), 'No findings are listed. Every eligible file was read. Findings waived in the code were left out of this scan: a new one lists them.');
  assert.equal(resultSummary({ ...detail(), coverage: { ...said, complete: false } }), 'No findings are listed in the files that were read. Coverage was incomplete, so this is not a clean result. Findings waived in the code were left out of this scan: a new one lists them.');
}
assert.equal(resultSummary(detail({ coverage: partial })), 'No findings in the files that were read. Coverage was incomplete, so this is not a clean result.');
assert.match(resultSummary(detail({ coverage: null })), /not a clean result/);
assert.equal(resultSummary(detail({ findings })), '5 findings: 2 critical, 2 serious, 1 warning.');
assert.equal(resultSummary(detail({ findings: [finding()], coverage: partial })), '1 finding: 1 serious. Coverage was incomplete, so there may be more.');
for (const state of SCAN_STATES.filter(one => one !== 'succeeded')) assert.equal(resultSummary(detail({ scan: scan({ state }) })), null, `${state} has no result to sum up`);
const incomplete = [partial, unfollowed, coverage({ treeTruncated: true }), coverage({ read: 0 }), coverage({ unreadable: 2 }), coverage({ complete: false })];
for (const one of incomplete) {
  const said = [resultSummary(detail({ coverage: one })), coverageStatement(one).headline].join(' ');
  assert.match(said, /not a clean result/);
  assert.doesNotMatch(said, /Every eligible file was read|^Complete/);
}
assert.doesNotMatch([...SCAN_STATES.map(stateSentence), resultSummary(detail())].join(' '), /score|grade|secure|safe/i, 'no score, nothing beyond what was read');

/* How a state is drawn beside its word: every state has a look of its own, and finishing is not a verdict. */
{
  const { scanLook, coverageLook } = model;
  const { TONES, GLYPH_NAMES } = require('../apps/web/src/features/assets/assets-model.ts');
  for (const state of SCAN_STATES) {
    const look = scanLook(state);
    assert.ok(TONES.includes(look.tone) && GLYPH_NAMES.includes(look.glyph), `${state} is drawn in a known tone and glyph: ${JSON.stringify(look)}`);
  }
  assert.equal(new Set(SCAN_STATES.map(state => `${scanLook(state).tone}/${scanLook(state).glyph}`)).size, SCAN_STATES.length, 'no two states look the same');
  assert.notEqual(scanLook('succeeded').tone, 'good', 'a finished scan is not a clean result');
  assert.equal(scanLook('succeeded').tone, 'neutral');
  assert.equal(scanLook('failed').tone, 'critical');
  assert.equal(scanLook('queued').tone, 'pending');
  assert.deepEqual(coverageLook(true), { tone: 'good', glyph: 'check' });
  assert.deepEqual(coverageLook(false), { tone: 'serious', glyph: 'alert' }, 'incomplete coverage needs a look');
}

/* Where a scan stands: one current step; a step the scan never recorded is said so, never done; a meter only over a whole; how long, only once finished. */
{
  const { scanSteps, STEP_STATES, meterOf, elapsedText } = model;
  for (const state of SCAN_STATES) {
    const steps = scanSteps(scan({ state }));
    assert.equal(steps.length, 3, `${state} is three steps`);
    assert.ok(steps.every(one => STEP_STATES.includes(one.state) && one.label), `${state}: ${JSON.stringify(steps)}`);
    assert.equal(steps.filter(one => one.state === 'current').length, 1, `${state} is at exactly one step: ${JSON.stringify(steps)}`);
    if (!isActive(state)) assert.deepEqual(steps.at(-1), { label: stateLabel(state), state: 'current' }, `an ended scan is at its result, said as its state: ${state}`);
  }
  assert.deepEqual(scanSteps(scan({ state: 'queued', startedAt: null })).map(one => one.state), ['current', 'next', 'next']);
  assert.deepEqual(scanSteps(scan({ state: 'running' })).map(one => one.state), ['done', 'current', 'next']);
  assert.deepEqual(scanSteps(scan()).map(one => `${one.label}:${one.state}`), ['Queued:done', 'Running:done', 'Finished:current']);
  for (const state of ['failed', 'cancelled', 'fenced']) {
    assert.deepEqual(scanSteps(scan({ state }))[1], { label: 'Running', state: 'done' }, `a ${state} scan that a worker took ran: its start is recorded`);
    assert.deepEqual(scanSteps(scan({ state, startedAt: null }))[1], { label: 'Running', state: 'skipped' }, `a ${state} scan with no start never ran, and is not said to have`);
  }

  assert.equal(meterOf(0, 0), null, 'no whole, no meter');
  assert.equal(meterOf(3, 0), null);
  assert.equal(meterOf(3, 4), 0.75);
  assert.equal(meterOf(5, 4), 1, 'a meter is never over full');
  assert.equal(meterOf(0, 4), 0);

  const at = '2026-12-15T09:00:00.000Z';
  const later = ms => new Date(Date.parse(at) + ms).toISOString();
  assert.equal(elapsedText(at, null), null, 'a scan not finished has no time to finish');
  assert.equal(elapsedText(at, later(-1000)), null, 'a finish before the request is not a time');
  assert.equal(elapsedText('not a time', later(1000)), null);
  assert.equal(elapsedText(at, 'not a time'), null);
  assert.equal(elapsedText(at, at), 'under a second');
  assert.equal(elapsedText(at, later(999)), 'under a second');
  assert.equal(elapsedText(at, later(45_400)), '45 s');
  assert.equal(elapsedText(at, later(184_000)), '3 min 4 s');
  assert.equal(elapsedText(at, later(180_000)), '3 min');
  assert.equal(elapsedText(at, later(7_500_000)), '2 h 5 min');
  assert.equal(elapsedText(at, later(7_200_000)), '2 h');
  assert.equal(elapsedText(scan().requestedAt, scan().finishedAt), '1 min');
}


/*
 * Where a scan is, attempt n of m, and what to do about one that did not succeed (migration 043): the stage and the
 * worker's own count, never a percentage; a scan that never started is said so; the recovery fits why it ended.
 */
{
  const { stageText, attemptText, retryText, stoppedText, recoveryText, queuedFor, ranFor, stageLabel, SCAN_STAGES } = model;
  const running = over => scan({ state: 'running', finishedAt: null, findingCount: null, stage: 'reading', progress: { done: 120, total: 600 }, ...over });
  assert.equal(stageText(running()), 'Reading files: 120 of 600.');
  assert.equal(stageText(running({ stage: 'analysing', progress: null })), 'Analysing the code.');
  assert.ok(!/%/.test(stageText(running())), 'no percentage');
  assert.equal(stageText(scan()), null, 'a finished scan is at its result, not a stage');
  assert.equal(attemptText(running({ attempts: 2 })), 'Attempt 2 of 3');
  assert.equal(attemptText(scan({ state: 'queued', attempts: 0 })), null, 'no attempt before a worker takes it');
  assert.equal(attemptText(scan({ attempts: null, maxAttempts: null })), null, 'nothing said when the service says nothing');
  assert.equal(retryText(running()), null, 'a running scan answering is not waiting to retry');
  const LAPSED = '2026-12-15T09:01:05.000Z';
  assert.equal(retryText(running({ retryAt: '2026-12-15T09:03:00Z', lapsedAt: LAPSED, failedStage: 'analysing' })),
    'The last attempt stopped answering while analysing the code. It will be tried again.');
  /*
   * A lapsed scan, as the service says (lapsedAt, scans.rs VIEW), that will not be claimed again (no attempt left, or a
   * cancel asked) has no retry time and names the stage it reached: it will end, never "scanning" and never "waiting".
   * A later attempt running after an earlier one stopped keeps that stage as failedStage, but holds its lease: scanning.
   */
  const ending = running({ failedStage: 'reading', attempts: 1, maxAttempts: 1, lapsedAt: LAPSED });
  assert.equal(model.lapseOf(ending), 'ending');
  assert.equal(retryText(ending), 'The last attempt stopped answering while reading files, and it was the last of 1.');
  assert.equal(model.scanSentence(ending, at => at), 'The scan stopped answering and will not be tried again, so it will end with no result.');
  assert.equal(retryText(running({ failedStage: 'reading', attempts: 1, lapsedAt: LAPSED })),
    'The last attempt stopped answering while reading files, and the scan was asked to stop.', 'an attempt left but no time: a cancel was asked');
  /* The findings answer gives no stage, and needs none: attempt 3 of 3 lapsed, or attempt 3 running after attempt 2 stopped. */
  assert.equal(model.lapseOf({ state: 'running', retryAt: null, lapsedAt: LAPSED }), 'ending', 'the last attempt lapsed: it will end');
  const retrying = { state: 'running', retryAt: null, lapsedAt: null, failedStage: 'reading', attempts: 3, maxAttempts: 3 };
  assert.equal(model.lapseOf(retrying), null, 'a later attempt holding its lease, at the stage an earlier one stopped at');
  assert.equal(model.scanSentence(retrying, at => at), 'Scanning the repository at this commit.', 'a healthy retry is said to be scanning');
  assert.equal(retryText(running({ failedStage: 'reading', attempts: 3 })), null);
  assert.equal(model.lapseOf(running({ retryAt: '2026-12-15T09:03:00Z', lapsedAt: LAPSED, attempts: 2 })), 'waiting', 'a time given: waiting');
  assert.equal(model.lapseOf(running({ retryAt: '2026-12-15T09:03:00Z', lapsedAt: LAPSED, attempts: null, maxAttempts: null })), 'waiting', 'the time given, attempts not said');
  assert.equal(model.lapseOf(running()), null, 'no lapse said: not lapsed, whatever the attempts');
  assert.equal(model.lapseOf(running({ attempts: 3 })), null, 'the last attempt still answering is scanning');
  assert.equal(model.lapseOf(scan({ retryAt: '2026-12-15T09:03:00Z', lapsedAt: LAPSED })), null, 'only a running scan waits');
  /* A lapsed scan ran until its lease ran out, not on to the service's clock. */
  assert.equal(ranFor(running({ lapsedAt: LAPSED, observedAt: '2026-12-15T09:30:00.000Z' })), '1 min');
  const failed = over => scan({ state: 'failed', reason: 'attempts_spent', attempts: 3, failedStage: 'analysing', ...over });
  assert.equal(stoppedText(failed()), 'It stopped while analysing the code.');
  assert.equal(stoppedText(scan({ state: 'cancelled', reason: 'cancelled', startedAt: null, attempts: 0, failedStage: 'queued' })), 'It never started running.');
  assert.equal(stoppedText(scan()), null, 'a scan that succeeded did not stop');
  assert.match(recoveryText(failed()), /^Scan again\. If it stops at the same stage again/);
  assert.match(recoveryText(failed({ reason: 'source_unavailable' })), /Integrations/);
  assert.match(recoveryText(scan({ state: 'fenced', reason: 'proof_stale' })), /still selected/);
  assert.equal(recoveryText(failed({ reason: 'something_new' })), 'Scan again to get a result.', 'a reason with no words here still says what to do');
  assert.equal(recoveryText(scan()), null);
  assert.equal(recoveryText(running()), null);
  assert.equal(queuedFor(scan()), '5 s');
  assert.equal(ranFor(scan()), '55 s', 'from the start to the finish');
  assert.equal(ranFor(running({ observedAt: '2026-12-15T09:02:05.000Z' })), '2 min', 'a scan still going, to the service\'s clock');
  assert.equal(queuedFor(scan({ state: 'queued', startedAt: null })), '2 min', 'a scan still queued: waiting so far, to the service\'s clock');
  assert.equal(queuedFor(scan({ state: 'queued', startedAt: null, observedAt: null })), null, 'no clock given: not said');
  assert.equal(queuedFor(scan({ state: 'cancelled', startedAt: null })), null, 'an ended scan that never started did not wait to start');
  for (const stage of SCAN_STAGES) assert.ok(stageLabel(stage), `${stage} has words`);

  /* Read only as the service writes it: an unknown stage, counts out of order or an attempt that is not a count refuse the scan. */
  for (const bad of [{ stage: 'thinking' }, { failedStage: 'Reading' }, { progress: { done: 3, total: 2 } }, { progress: { done: 1 } }, { attempts: -1 }, { startedAt: 5 }]) {
    assert.equal(readScans({ scans: [scan(bad)] }), null, `${JSON.stringify(bad)} is not a scan`);
  }
  const { stage, progress, ...older } = running();
  assert.deepEqual(readScans({ scans: [older] })[0].stage, null, 'a service that does not say the stage: none, not a guess');
}


/* ---- A scan's stages, as a timeline: what was done, where it is or stopped, what it never reached ---- */
{
  const { stageTimeline, stageTitle, timelineWord, earlierAttemptText, limitShort, TIMELINE_STATES } = model;
  const states = one => stageTimeline(one).map(step => `${step.stage}:${step.state}`).join(' ');
  const at = (one, stage) => stageTimeline(one).find(step => step.stage === stage).at;
  const done = scan();
  assert.equal(states(done), 'queued:done claimed:done listing:done reading:done analysing:done scanning:done publishing:done finished:done');
  assert.deepEqual([at(done, 'queued'), at(done, 'claimed'), at(done, 'listing'), at(done, 'finished')],
    [done.requestedAt, done.startedAt, done.listedAt, done.finishedAt], 'each stage keeps the time the store recorded for it');
  assert.equal(at(done, 'reading'), null, 'and none is made up where none was recorded');
  const going = scan({ state: 'running', finishedAt: null, stage: 'analysing', stageAt: '2026-12-15T09:00:40.000Z' });
  assert.equal(states(going), 'queued:done claimed:done listing:done reading:done analysing:current scanning:next publishing:next finished:next');
  assert.equal(at(going, 'analysing'), '2026-12-15T09:00:40.000Z', 'the stage it is at, from when it got there');
  /* Waiting to try again: the last attempt stopped at its stage; nothing is in progress, and the sentence says it waits. */
  const waiting = scan({ state: 'running', finishedAt: null, stage: 'analysing', failedStage: 'analysing', retryAt: '2026-12-15T09:03:00.000Z', lapsedAt: '2026-12-15T09:01:05.000Z' });
  assert.equal(states(waiting), 'queued:done claimed:done listing:done reading:done analysing:stopped scanning:next publishing:next finished:next');
  assert.equal(model.scanSentence(waiting, at => `[${at}]`), 'Waiting to try again, from [2026-12-15T09:03:00.000Z].', 'with when it may, as the page writes times');
  assert.equal(model.scanSentence(going, at => at), 'Scanning the repository at this commit.', 'a running scan is not said to be reading when it analyses');
  assert.equal(model.scanSentence(scan(), at => at), model.stateSentence('succeeded'));
  assert.equal(states(scan({ state: 'queued', startedAt: null, listedAt: null, finishedAt: null, stage: 'queued' })),
    'queued:current claimed:next listing:next reading:next analysing:next scanning:next publishing:next finished:next');
  assert.equal(states(scan({ state: 'running', stage: null, finishedAt: null })).split(' ')[1], 'claimed:current', 'a service that does not say the stage: claimed, from when it started');
  /* Ended without a result: where it stopped, what it never reached; never "done" past the stop. */
  const spent = scan({ state: 'failed', reason: 'attempts_spent', failedStage: 'analysing', findingCount: null });
  assert.equal(states(spent), 'queued:done claimed:done listing:done reading:done analysing:stopped scanning:skipped publishing:skipped finished:stopped');
  assert.equal(states(scan({ state: 'fenced', startedAt: null, listedAt: null, failedStage: null, findingCount: null })),
    'queued:stopped claimed:skipped listing:skipped reading:skipped analysing:skipped scanning:skipped publishing:skipped finished:stopped', 'stopped before it started');
  assert.equal(states(scan({ state: 'cancelled', failedStage: null, findingCount: null })),
    'queued:done claimed:done listing:unrecorded reading:unrecorded analysing:unrecorded scanning:unrecorded publishing:unrecorded finished:stopped',
    'where it stopped was not recorded: said so, not guessed');
  assert.ok(TIMELINE_STATES.every(state => timelineWord(state)) && model.SCAN_STAGES.every(stage => stageTitle(stage)));
  /* An earlier attempt that stopped, said once a later attempt runs; while it waits to retry, retryText says it. */
  assert.equal(earlierAttemptText(scan({ state: 'running', finishedAt: null, attempts: 2, failedStage: 'reading' })),
    'An earlier attempt stopped while reading files; this is attempt 2 of 3.');
  assert.equal(earlierAttemptText(scan({ state: 'running', finishedAt: null, attempts: 2, failedStage: 'reading', retryAt: '2026-12-15T09:03:00.000Z', lapsedAt: '2026-12-15T09:01:05.000Z' })), null);
  assert.equal(earlierAttemptText(scan({ state: 'running', finishedAt: null, attempts: 1, failedStage: 'reading' })), null);
  assert.equal(earlierAttemptText(spent), null, 'an ended scan says where it stopped instead');
  /* Attempt 3 of 3 lapsed while reading: stopped there, and not "an earlier attempt ... this is attempt 3". */
  const lapsedLast = scan({ state: 'running', finishedAt: null, attempts: 3, maxAttempts: 3, stage: 'reading', failedStage: 'reading', lapsedAt: '2026-12-15T09:01:05.000Z' });
  assert.equal(earlierAttemptText(lapsedLast), null, 'retryText says it');
  assert.equal(states(lapsedLast), 'queued:done claimed:done listing:done reading:stopped analysing:next scanning:next publishing:next finished:next',
    'not "in progress" once it stopped answering');
  /* Attempt 3 reading, where attempt 2 stopped: in progress, with the earlier attempt said. */
  const retrying = scan({ state: 'running', finishedAt: null, attempts: 3, maxAttempts: 3, stage: 'reading', failedStage: 'reading' });
  assert.equal(states(retrying).split(' ')[3], 'reading:current');
  assert.equal(earlierAttemptText(retrying), 'An earlier attempt stopped while reading files; this is attempt 3 of 3.');
  assert.deepEqual(['skipped_budget', 'skipped_slow_to_read'].map(limitShort), ['files past the budget not read', 'files too slow to read held back']);
  assert.equal(limitShort('some_new_limit'), 'some new limit', 'a limit with no words here is shown as recorded');
  /* Every limit the credential pass and the dependency lookups can give has words, long and short. */
  const lookups = ['advisories', 'licences', 'registry'].flatMap(source => [`dependency_${source}_not_checked`, `dependency_${source}_incomplete`]);
  for (const limit of [...Object.values(SECRET_LIMITS), ...lookups]) {
    assert.notEqual(limitShort(limit), limit.replaceAll('_', ' '), limit);
    assert(!coverageStatement(coverage({ complete: false, limits: [limit] })).details.some(line => line.startsWith('Limit recorded')), limit);
  }
  assert.equal(limitShort('dependency_advisories_incomplete'), 'advisory check incomplete');
  assert.match(model.scanReasonText('authority_changed'), /^Access to the repository changed/);
}

/* Backpressure: a queued scan says how many of its workspace's scans are ahead of it (ADR-113 §2). */
{
  /* The workspace bound is 10 live scans (LIVE_SCANS_PER_WORKSPACE), so at most 9 can be ahead of a queued one. */
  const MOST_AHEAD = 9;
  const NONE_AHEAD = 0;
  const ONE_AHEAD = 1;
  const detailOf = ahead => readScanDetail({ scan: scan({ state: 'queued', ...(ahead === undefined ? {} : { queuedAhead: ahead }) }) });
  const queued = ahead => detailOf(ahead).scan;
  assert.equal(queued(MOST_AHEAD).queuedAhead, MOST_AHEAD, 'a count is read');
  assert.equal(model.aheadText(queued(MOST_AHEAD)), `${MOST_AHEAD} ahead`);
  assert.equal(model.aheadText(queued(ONE_AHEAD)), `${ONE_AHEAD} ahead`);
  assert.equal(model.aheadText(queued(NONE_AHEAD)), 'first of this workspace\'s queued scans', 'none of its own ahead, and nothing claimed of other workspaces\'');
  assert.equal(model.aheadText(queued(undefined)), null, 'a service that does not say says nothing');
  const NOT_COUNTS = [-1, 1.5, '2'];
  for (const bad of NOT_COUNTS) assert.equal(detailOf(bad), null, `${JSON.stringify(bad)} is not a count: the scan is refused, as any malformed field refuses it`);
  assert.equal(queued(null).queuedAhead, undefined, 'null says nothing');
  assert.equal(model.aheadText({ state: 'running', queuedAhead: ONE_AHEAD }), null, 'only a queued scan has a place in the queue');
  assert.equal(model.aheadText({ state: 'succeeded', queuedAhead: NONE_AHEAD }), null);
}

/* Why a queued scan is not taken up: said from what the service last saw of its scanners, and only then (ADR-113 §2). */
{
  const queue = over => ({ workers: true, workerAskedAt: '2026-12-22T10:00:00Z', full: false, atOnce: 4, ...over });
  const answer = (state, over, observedAt = '2026-12-22T10:00:05Z') => ({ scan: scan({ state, observedAt }), ...(over ? { queue: queue(over) } : {}) });
  const said = (over, observedAt) => model.queueText(readScanDetail(answer('queued', over, observedAt)).scan);
  assert.equal(said({}), null, 'a scan only waiting its turn has nothing more to say');
  assert.equal(said(null), null, 'nor has one from a service that does not say');
  assert.match(said({ workers: false, workerAskedAt: null }), /^No scanner is set up for this service/);
  assert.match(said({ workerAskedAt: null }), /^No scanner has asked for work since the service last started/);
  assert.match(said({ full: true }), /^All 4 places for running scans are taken/);
  assert.equal(said({}, '2026-12-22T10:01:00Z'), null, 'a minute is not a silence');
  assert.match(said({ full: true }, '2026-12-22T10:05:00Z'), /^No scanner has asked for work for 5 min: every scanner is busy with another scan, or has stopped\.$/, 'a silence is said before what was last seen');
  const listed = readScans({ scans: [scan({ state: 'queued' }), scan({ scanId: 's2', state: 'running' })], queue: queue({ workers: false }) });
  assert.match(model.queueText(listed[0]), /^No scanner is set up/, 'a list says it of the scan that waits');
  assert.equal(listed[1].queue, undefined, 'and keeps it from one that does not');
  for (const bad of [{ workers: 'yes' }, { full: null }, { atOnce: -1 }, { workerAskedAt: 5 }]) {
    assert.equal(readScanDetail(answer('queued', bad)), null, `${JSON.stringify(bad)} is not a queue`);
    assert.equal(readScans({ scans: [], queue: queue(bad) }), null);
  }
}

console.log(`scan model tests passed (${malformedDetails.length} malformed scans refused, ${incomplete.length} incomplete coverages never clean)`);
