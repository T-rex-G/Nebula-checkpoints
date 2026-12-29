'use strict';

/*
 * The assessment exports (apps/web/src/features/code-security/assessment-export.ts): JSON nebulavisory.assessment/1,
 * the assessment summary CSV and SARIF 2.1.0, drawn from one scope.
 *
 * For each case -- no data at all; a complete scan with no finding; an incomplete scan with no finding; a failed scan
 * only; a failed scan after an older result; several repositories with findings; accepted and false-positive
 * decisions; an answer cut short -- the three formats are held to each other: the same repositories, the same finding
 * ids, the same counts. Then each says what that case means: incomplete is never clean, a failed scan has no results
 * and says why, a failure does not erase the older result (which is marked not current), a decided finding is a
 * suppression with its justification, a finding not seen by an incomplete scan is not fixed.
 *
 * No copy of the SARIF 2.1.0 JSON schema is in the repository or in node_modules (searched for "*sarif*"), so the log
 * is checked here, property by property, against what the OASIS SARIF 2.1.0 specification requires of each object it
 * uses. That is a structural check, not a validation by the schema.
 */
const assert = require('node:assert/strict');
const standingModel = require('../apps/web/src/features/code-security/standing-model.ts');
const exported = require('../apps/web/src/features/code-security/assessment-export.ts');
const { refusals } = require('./helpers/official-schemas');

const NOW = new Date('2026-12-20T12:00:00Z');
const DIGEST = 'b'.repeat(64);
const uuid = n => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
const record = (over = {}) => ({
  scanId: uuid(1), state: 'succeeded', reason: 'published', commit: 'c'.repeat(40), engine: 'uranus', engineVersion: '3.0.0', ruleset: 'uranus-3.0.0',
  rulesetDigest: DIGEST, attempts: 1, maxAttempts: 3, requestedAt: '2026-12-20T10:00:00Z', startedAt: '2026-12-20T10:00:01Z',
  finishedAt: '2026-12-20T10:01:00Z', findingCount: 0, failedStage: null, retryAt: null, lapsedAt: null, ...over
});
const cover = (over = {}) => ({ complete: true, limits: [], eligible: 20, read: 20, unsupported: 3, oversize: 0, unreadable: 0, sla: null, waived: true, ...over });
const asset = (n, over = {}) => ({
  assetId: uuid(100 + n), fullName: `acme/repo-${n}`, defaultBranch: 'main', presence: 'listed', selected: true, authorityCurrent: true, head: null, latestScan: null, latestSucceeded: null, ...over
});
/* An asset whose latest scan succeeded, with that result's coverage. */
const done = (n, scan, findingCount, coverage = {}) => {
  const one = record({ scanId: uuid(scan), findingCount });
  return asset(n, { latestScan: one, latestSucceeded: { ...one, coverage: cover(coverage) } });
};
const finding = (n, scan, id, over = {}) => ({
  findingId: id, ruleId: 'CMD-001', category: 'code', severity: 'critical', verdict: 'confirmed', title: 'Command built from request',
  why: 'Request input reaches a shell.', fix: 'Pass arguments as an array.', path: 'src/run.js', line: 5,
  evidence: { v: 1, kind: 'traced', trace: [{ path: 'src/run.js', line: 4, role: 'entrypoint', note: 'enters' }, { path: 'src/run.js', line: 5, role: 'sink', note: 'used' }] },
  assetId: uuid(100 + n), fullName: `acme/repo-${n}`, scanId: uuid(scan), commit: 'c'.repeat(40), engineVersion: '3.0.0', ruleset: DIGEST,
  firstSeen: '2026-12-01T10:00:00Z', occurrences: 1, trend: 'first_scan', disposition: null, ...over
});
const answer = ({ tracked = [], resolved = [], assets = [], trackedTruncated = false, resolvedTruncated = false, assetsTruncated = false } = {}) => ({
  tracked, resolved, assetsScanned: assets.filter(one => one.latestSucceeded).length, trackedTruncated, resolvedTruncated, assets, assetsTruncated
});
const decided = (state, reason) => ({ state, reason, expiresAt: state === 'accepted_risk' ? '2027-01-31T00:00:00Z' : null, decidedAt: '2026-12-02T00:00:00Z', lapsed: false });

/* ---- A reader for the CSV: every cell is quoted, a quote inside one is doubled, rows end in CRLF. ---- */
function parseCsv(text) {
  assert(text.endsWith('\r\n'), 'the CSV ends its last row');
  return text.slice(0, -2).split('\r\n').map(line => {
    const cells = [];
    /* One quoted cell and the comma after it: matches "a""b", and "" ; refuses a bare a.
       https://regex101.com/?flavor=javascript&regex=%22((%3F%3A%5B%5E%22%5D%7C%22%22)*)%22(%3F%3A%2C%7C%24)&testString=%22a%22%22b%22%2C%22%22 */
    const cell = /"((?:[^"]|"")*)"(?:,|$)/gy;
    let match;
    while ((match = cell.exec(line)) !== null) {
      cells.push(match[1].replaceAll('""', '"'));
      if (cell.lastIndex >= line.length) break;
    }
    assert.equal(cell.lastIndex, line.length, `every cell of ${line} is quoted`);
    return cells;
  });
}

/* ---- SARIF 2.1.0, checked against what the specification requires of each object used ---------------------------- */
/* An RFC 4122 GUID, as SARIF's guid properties require: matches "00000000-0000-4000-8000-000000000001"; refuses "scan-1".
   https://regex101.com/?flavor=javascript&regex=%5E%5B0-9a-fA-F%5D%7B8%7D-%5B0-9a-fA-F%5D%7B4%7D-%5B1-5%5D%5B0-9a-fA-F%5D%7B3%7D-%5B89abAB%5D%5B0-9a-fA-F%5D%7B3%7D-%5B0-9a-fA-F%5D%7B12%7D%24&testString=00000000-0000-4000-8000-000000000001%0Ascan-1 */
const GUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$/;
/* An RFC 3339 UTC date-time: matches "2026-12-20T10:00:01Z"; refuses "2026-12-20 10:00".
   https://regex101.com/?flavor=javascript&regex=%5E%5Cd%7B4%7D-%5Cd%7B2%7D-%5Cd%7B2%7DT%5Cd%7B2%7D%3A%5Cd%7B2%7D%3A%5Cd%7B2%7D(%5C.%5Cd%2B)%3FZ%24&testString=2026-12-20T10%3A00%3A01Z%0A2026-12-20%2010%3A00 */
const DATE_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;
const LEVELS = ['none', 'note', 'warning', 'error'];
const KINDS = ['notApplicable', 'pass', 'fail', 'review', 'open', 'informational'];
const isText = value => typeof value === 'string' && value.length > 0;
const message = (value, where) => assert(value && (isText(value.text) || isText(value.id)), `${where}: a message has text or an id (3.11)`);

function checkLocation(location, bases, where) {
  const physical = location.physicalLocation;
  assert(physical && physical.artifactLocation, `${where}: a physical location names its artifact (3.29)`);
  assert(isText(physical.artifactLocation.uri), `${where}: an artifact location has a uri (3.4.3)`);
  assert.doesNotThrow(() => new URL(physical.artifactLocation.uri, 'https://base.test/'), `${where}: the uri is a URI reference`);
  if (physical.artifactLocation.uriBaseId) assert(physical.artifactLocation.uriBaseId in bases, `${where}: its base is one the run defines (3.14.14)`);
  if (physical.region) assert(Number.isInteger(physical.region.startLine) && physical.region.startLine >= 1, `${where}: a region starts on a line from 1 (3.30.5)`);
}

function checkSarif(log) {
  assert.deepEqual(refusals('sarif', log), [], 'the schema refuses nothing');
  assert.equal(log.version, '2.1.0', 'sarifLog.version is "2.1.0" (3.13.2)');
  assert(isText(log.$schema));
  assert(Array.isArray(log.runs), 'sarifLog.runs is an array (3.13.4)');
  log.runs.forEach((run, at) => {
    const where = `runs[${at}]`;
    assert(run.tool && run.tool.driver && isText(run.tool.driver.name), `${where}: tool.driver.name is required (3.18.2, 3.19.8)`);
    assert(Array.isArray(run.tool.driver.rules) && run.tool.driver.rules.every(rule => isText(rule.id)), `${where}: every rule has an id (3.49.3)`);
    assert(GUID.test(run.automationDetails.guid), `${where}: automationDetails.guid is a GUID (3.17.4)`);
    assert(isText(run.automationDetails.id) && run.automationDetails.id.endsWith('/'), `${where}: automationDetails.id names a category (3.17.3)`);
    assert(Array.isArray(run.invocations) && run.invocations.length === 1, `${where}: one invocation`);
    const [invocation] = run.invocations;
    assert.equal(typeof invocation.executionSuccessful, 'boolean', `${where}: invocation.executionSuccessful is required (3.20.14)`);
    for (const key of ['startTimeUtc', 'endTimeUtc']) if (key in invocation) assert(DATE_TIME.test(invocation[key]), `${where}: ${key} is a UTC date-time (3.9)`);
    assert(Array.isArray(invocation.toolExecutionNotifications), `${where}: toolExecutionNotifications is an array (3.20.21)`);
    invocation.toolExecutionNotifications.forEach((note, n) => {
      message(note.message, `${where} notification ${n}`);
      assert(LEVELS.includes(note.level), `${where}: a notification's level is one of ${LEVELS} (3.58.6)`);
      if (note.descriptor) assert(isText(note.descriptor.id), `${where}: a descriptor reference has an id (3.53.4)`);
    });
    const bases = run.originalUriBaseIds ?? {};
    Object.values(bases).forEach(base => assert(base.uri === undefined || base.uri.endsWith('/'), `${where}: a base URI ends with a slash (3.14.14)`));
    run.versionControlProvenance.forEach(vcs => {
      assert(isText(vcs.repositoryUri) && new URL(vcs.repositoryUri).protocol === 'https:', `${where}: versionControlDetails.repositoryUri is an absolute URI (3.23.3)`);
    });
    if (invocation.executionSuccessful) {
      assert(Array.isArray(run.results), `${where}: a run that executed has results, [] for none (3.14.23)`);
    } else {
      assert.equal(run.results, undefined, `${where}: a run that did not execute has no results (3.14.23)`);
      assert(invocation.toolExecutionNotifications.some(note => note.level === 'error'), `${where}: and says why, as an error (3.20.21)`);
    }
    (run.results ?? []).forEach((result, n) => {
      const here = `${where} result ${n}`;
      message(result.message, here);
      assert(isText(result.ruleId), `${here}: names its rule`);
      assert(run.tool.driver.rules.some(rule => rule.id === result.ruleId), `${here}: its rule is the driver's`);
      if ('kind' in result) assert(KINDS.includes(result.kind), `${here}: kind is one of ${KINDS} (3.27.9)`);
      assert(LEVELS.includes(result.level), `${here}: level is one of ${LEVELS} (3.27.10)`);
      if (result.kind && result.kind !== 'fail') assert.equal(result.level, 'none', `${here}: a result that is not a failure has level none (3.27.10)`);
      (result.locations ?? []).forEach(location => checkLocation(location, bases, here));
      (result.codeFlows ?? []).forEach(flow => {
        assert(flow.threadFlows.length >= 1, `${here}: a code flow has a thread flow (3.36.3)`);
        flow.threadFlows.forEach(thread => {
          assert(thread.locations.length >= 1, `${here}: a thread flow has a location (3.37.6)`);
          thread.locations.forEach(step => checkLocation(step.location, bases, here));
        });
      });
      Object.values(result.partialFingerprints ?? {}).forEach(value => assert(isText(value), `${here}: a fingerprint is a string (3.27.17)`));
      (result.suppressions ?? []).forEach(suppression => {
        assert(['inSource', 'external'].includes(suppression.kind), `${here}: suppression.kind is required (3.35.2)`);
        assert(['accepted', 'underReview', 'rejected'].includes(suppression.status), `${here}: suppression.status (3.35.3)`);
        assert(isText(suppression.justification), `${here}: a decided finding says why (3.35.5)`);
      });
    });
  });
}

/* ---- The three formats held to each other ------------------------------------------------------------------------ */
const key = one => `${one.assetId}/${one.findingId}`;
function exportsOf(body, workspace = uuid(999)) {
  const standing = standingModel.readStanding(body);
  assert(standing, 'the case is an answer the page reads');
  const scope = exported.assessmentScope(standingModel.currentStanding(standing), NOW, workspace);
  const json = JSON.parse(JSON.stringify(exported.toAssessmentJson(scope)));
  const [header, ...rows] = parseCsv(exported.toAssessmentCsv(scope));
  const csv = rows.map(row => Object.fromEntries(header.map((name, at) => [name, row[at]])));
  const sarif = JSON.parse(JSON.stringify(exported.toAssessmentSarif(scope)));
  assert.deepEqual(header, [...exported.ASSESSMENT_CSV_COLUMNS]);
  checkSarif(sarif);

  /* The same repositories, in the same order; SARIF runs only for those with a scan that ended, one per such scan. */
  assert.equal(json.schema, 'nebulavisory.assessment/1');
  assert.deepEqual(csv.map(row => row.asset_id), json.assets.map(one => one.assetId), 'the CSV has one row per repository the JSON assesses');
  const ended = json.assets.flatMap(one => [one.latestSucceeded, one.failure ? one.latestScan : null].filter(Boolean).map(scan => `${one.assetId} ${scan.scanId}`));
  assert.deepEqual(sarif.runs.map(run => `${run.properties.assetId} ${run.automationDetails.guid}`), ended, 'one SARIF run per scan that ended');
  json.assets.forEach((one, at) => {
    assert.equal(csv[at].status, one.status);
    assert.equal(csv[at].stale, one.stale ? 'yes' : 'no');
    assert.deepEqual(csv[at].stale_reasons ? csv[at].stale_reasons.split(' ') : [], one.staleReasons);
    assert.equal(csv[at].failure, one.failure ? one.failure.reasonText : '');
    assert.deepEqual([csv[at].truncated_assets, csv[at].truncated_findings, csv[at].truncated_not_seen],
      [json.truncated.assets, json.truncated.findings, json.truncated.notSeen].map(cut => (cut ? 'yes' : 'no')), 'each CSV row says what was cut short');
  });
  sarif.runs.forEach(run => {
    assert.deepEqual(run.properties.truncated, json.truncated, 'each SARIF run says what was cut short');
    /* A repository path resolves to the file at the scanned commit, not to a page GitHub does not serve. */
    assert.equal(run.originalUriBaseIds.REPOROOT.uri, `https://github.com/${run.properties.asset}/blob/${run.versionControlProvenance[0].revisionId}/`);
  });

  /* The same counts: by status, the nine add up to what was assessed, in JSON and in the CSV alike. */
  const statuses = { notScanned: 'not_scanned', queued: 'queued', inProgress: 'in_progress', failed: 'failed', cancelled: 'cancelled', fenced: 'fenced', partial: 'partial', zeroFindings: 'zero_findings', withFindings: 'findings' };
  assert.equal(Object.keys(statuses).reduce((sum, name) => sum + json.counts[name], 0), json.counts.assessed, 'the statuses add up to the repositories assessed');
  Object.entries(statuses).forEach(([name, status]) => assert.equal(csv.filter(row => row.status === status).length, json.counts[name], `${name} agrees`));
  assert.equal(json.counts.assessed, json.assets.length);

  /* The same findings: every one in JSON is a SARIF result of its repository's latest result, open or suppressed, and nothing else is. */
  const results = sarif.runs.flatMap(run => (run.results ?? []).map(result => ({ ...result, assetId: run.properties.assetId, scanId: run.automationDetails.guid })));
  const failures = results.filter(result => result.kind !== 'open');
  assert.deepEqual(failures.map(result => `${result.assetId}/${result.partialFingerprints['nebulavisory/findingId']}`).sort(), json.findings.map(key).sort(),
    'the same finding ids in SARIF as in JSON');
  const byKey = new Map(json.findings.map(one => [key(one), one]));
  failures.forEach(result => {
    const one = byKey.get(`${result.assetId}/${result.partialFingerprints['nebulavisory/findingId']}`);
    assert.equal(result.scanId, one.scanId, 'each in the run of the scan that found it');
    /* A log's reader counts a result as suppressed where every suppression of it is accepted. */
    assert.equal((result.suppressions ?? []).some(suppression => suppression.status === 'accepted'), one.status !== 'open', 'suppressed exactly when decided');
    /* Each finding's day, whose days and advisory check are the same words in JSON and in SARIF. */
    for (const fact of ['dueAt', 'dueState', 'daysToAct', 'daysSource', 'advisoryCheck']) assert.equal(result.properties[fact], one[fact], `${fact} agrees`);
  });
  const notFixed = json.notSeenInLatestScan.filter(one => one.status !== 'no_longer_found');
  assert.deepEqual(results.filter(result => result.kind === 'open').map(result => `${result.assetId}/${result.partialFingerprints['nebulavisory/findingId']}`).sort(),
    notFixed.map(key).sort(), 'a finding not seen over incomplete coverage is an open result, not dropped');
  json.assets.forEach((one, at) => {
    const mine = json.findings.filter(row => row.assetId === one.assetId);
    const open = severity => mine.filter(row => row.status === 'open' && row.severity === severity).length;
    assert.deepEqual([one.findings.open.critical, one.findings.open.serious, one.findings.open.warning], [open('critical'), open('serious'), open('warning')]);
    assert.deepEqual([csv[at].open_critical, csv[at].open_serious, csv[at].open_warning].map(Number), [open('critical'), open('serious'), open('warning')]);
    assert.equal(Number(csv[at].accepted_risk), mine.filter(row => row.status === 'accepted_risk').length);
    assert.equal(Number(csv[at].false_positive), mine.filter(row => row.status === 'false_positive').length);
    const gone = status => json.notSeenInLatestScan.filter(row => row.assetId === one.assetId && row.status === status).length;
    assert.deepEqual([csv[at].not_seen, csv[at].rules_changed, csv[at].no_longer_found].map(Number), [gone('not_seen_not_fixed'), gone('rules_changed_not_fixed'), gone('no_longer_found')]);
    const due = state => mine.filter(row => row.status === 'open' && row.dueState === state).length;
    assert.deepEqual([csv[at].overdue, csv[at].due_soon, csv[at].due_unknown].map(Number), [due('overdue'), due('due_soon'), due('none')], 'a day not known is counted as not known');
    assert.equal(Number(csv[at].advisories_not_checked), mine.filter(row => row.advisoryCheck === 'not_checked').length);
    assert.deepEqual([csv[at].head_commit, csv[at].head_state], [one.head?.sha ?? '', one.headState]);
  });
  assert(!JSON.stringify({ json, sarif }).includes('exec('), 'no source text');
  return { scope, json, csv, sarif };
}

/* ---- The cases ------------------------------------------------------------------------------------------------------ */

/* No data at all: nothing assessed, said as such; the CSV is its header, the SARIF log has no run, because nothing ran. */
{
  const { json, csv, sarif } = exportsOf(answer());
  assert.deepEqual([json.assets, json.findings, csv, sarif.runs], [[], [], [], []]);
  assert.equal(json.counts.assessed, 0);
  assert.equal(json.scope.workspace, uuid(999));
  assert.equal(json.scope.filters, null);
  assert.deepEqual(json.engine, { name: null, version: null, rulesetDigests: [] });
}

/* A selected repository never scanned: in JSON and the CSV as not scanned, and no SARIF run. */
{
  const { json, csv, sarif } = exportsOf(answer({ assets: [asset(1)] }));
  assert.deepEqual([json.assets[0].status, csv[0].status, sarif.runs.length], ['not_scanned', 'not_scanned', 0]);
  assert.equal(json.counts.notScanned, 1);
}

/* Scanned in full, nothing found: zero findings, a run that ran with results: [] and nothing that limited it. */
{
  const { json, csv, sarif } = exportsOf(answer({ assets: [done(1, 1, 0)] }));
  assert.equal(json.assets[0].status, 'zero_findings');
  assert.equal(json.assets[0].latestSucceeded.coverage.readInFull, true);
  assert.equal(csv[0].read_in_full, 'yes');
  const [run] = sarif.runs;
  assert.deepEqual(run.results, []);
  assert.deepEqual(run.invocations[0], { executionSuccessful: true, startTimeUtc: '2026-12-20T10:00:01Z', endTimeUtc: '2026-12-20T10:01:00Z', toolExecutionNotifications: [] });
  assert.equal(run.tool.driver.name, 'uranus');
  assert.equal(run.tool.driver.properties.rulesetDigest, DIGEST);
  assert.equal(run.versionControlProvenance[0].revisionId, 'c'.repeat(40));
  assert.deepEqual([json.counts.complete, json.counts.zeroFindings, json.counts.scanned], [1, 1, 1]);
  assert.deepEqual(json.engine, { name: 'uranus', version: '3.0.0', rulesetDigests: [DIGEST] });
}

/* Read in full before scans listed what the repository waives: each of the three says that something may be missing, and why. */
{
  const { json, csv, sarif } = exportsOf(answer({ assets: [done(1, 1, 0, { waived: false })] }));
  assert.deepEqual([json.assets[0].stale, json.assets[0].staleReasons, json.assets[0].latestSucceeded.coverage.waived, json.counts.stale], [true, ['waived_not_listed'], false, 1]);
  assert.deepEqual([csv[0].stale, csv[0].stale_reasons], ['yes', 'waived_not_listed']);
  assert.deepEqual(sarif.runs[0].invocations[0].toolExecutionNotifications.map(one => [one.level, one.descriptor.id, one.message.text]),
    [['warning', 'waived_not_listed', 'Results may be missing: its result was made before findings waived in the code were listed.']]);
}

/* Read in part, nothing found: partial, never clean; the run ran, found nothing in what it read, and warns of each limit. */
{
  const { json, csv, sarif } = exportsOf(answer({ assets: [done(1, 1, 0, { complete: false, read: 19, oversize: 1, limits: ['skipped_oversize', 'dependency_advisories_not_checked'] })] }));
  assert.equal(json.assets[0].status, 'partial');
  assert.equal(json.assets[0].latestSucceeded.coverage.readInFull, false);
  assert.deepEqual([csv[0].status, csv[0].read_in_full, csv[0].read, csv[0].eligible, csv[0].limits], ['partial', 'no', '19', '20', 'skipped_oversize dependency_advisories_not_checked']);
  const [run] = sarif.runs;
  assert.deepEqual(run.results, []);
  assert.equal(run.invocations[0].executionSuccessful, true, 'it ran: execution is not coverage');
  assert.deepEqual(run.invocations[0].toolExecutionNotifications.map(note => [note.level, note.descriptor.id]),
    [['warning', 'skipped_oversize'], ['warning', 'dependency_advisories_not_checked']]);
  assert.match(run.invocations[0].toolExecutionNotifications[0].message.text, /read 19 of 20 eligible files/);
  assert.deepEqual([json.counts.complete, json.counts.partial, json.counts.zeroFindings], [0, 1, 0]);
  /* Incomplete as its own numbers say, though it claims complete and names no limit: still warned of. */
  const lied = exportsOf(answer({ assets: [done(1, 1, 0, { read: 18 })] }));
  assert.deepEqual(lied.sarif.runs[0].invocations[0].toolExecutionNotifications.map(note => note.descriptor.id), ['coverage_incomplete']);
  /* Complete with a recorded limit: said, as a note, not a warning. */
  const advised = exportsOf(answer({ assets: [done(1, 1, 0, { limits: ['dependency_advisories_not_checked'] })] }));
  assert.deepEqual(advised.sarif.runs[0].invocations[0].toolExecutionNotifications.map(note => note.level), ['note']);
}

/* A failed scan and nothing before it: failed, with its reason and where it stopped; the run did not execute, has no results, and says why. */
{
  const failed = record({ state: 'failed', reason: 'attempts_spent', attempts: 3, findingCount: null, failedStage: 'analysing', finishedAt: '2026-12-20T10:30:00Z' });
  const { json, csv, sarif } = exportsOf(answer({ assets: [asset(1, { latestScan: failed })] }));
  assert.equal(json.assets[0].status, 'failed');
  assert.deepEqual(json.assets[0].failure, { state: 'failed', reason: 'attempts_spent', reasonText: 'It was tried as many times as a scan may be, and did not finish.', failedStage: 'analysing' });
  assert.deepEqual([csv[0].latest_scan_state, csv[0].failed_stage, csv[0].result_scan_id], ['failed', 'analysing', '']);
  const [run] = sarif.runs;
  assert.equal(run.results, undefined);
  assert.equal(run.invocations[0].executionSuccessful, false);
  assert.deepEqual(run.invocations[0].toolExecutionNotifications, [{
    level: 'error', descriptor: { id: 'attempts_spent' }, message: { text: 'It was tried as many times as a scan may be, and did not finish.' }, properties: { failedStage: 'analysing' }
  }]);
  assert.deepEqual(run.tool.driver.rules, []);
  /* Cancelled before it started: no start time is invented; stopped (fenced): its reason in words. */
  const cancelled = exportsOf(answer({ assets: [asset(1, { latestScan: record({ state: 'cancelled', reason: 'cancelled', startedAt: null, attempts: 0, findingCount: null }) })] }));
  assert.equal('startTimeUtc' in cancelled.sarif.runs[0].invocations[0], false);
  assert.equal(cancelled.sarif.runs[0].invocations[0].toolExecutionNotifications[0].message.text, 'The scan was cancelled, so it has no result.');
  const fenced = exportsOf(answer({ assets: [asset(1, { latestScan: record({ state: 'fenced', reason: 'authority_changed', findingCount: null }) })] }));
  assert.equal(fenced.json.assets[0].failure.reasonText, 'Access to the repository changed while it waited or ran.');
}

/* Its installation suspended after its result: every export says the result is not current, and why. */
{
  const { json, csv, sarif } = exportsOf(answer({ assets: [{ ...done(1, 1, 1), authorityCurrent: false }], tracked: [finding(1, 1, 'f-1')] }));
  assert.deepEqual([json.assets[0].selected, json.assets[0].authorityCurrent, json.assets[0].staleReasons], [true, false, ['authority_lapsed']]);
  assert.deepEqual([csv[0].stale, csv[0].stale_reasons], ['yes', 'authority_lapsed']);
  assert.deepEqual(sarif.runs[0].properties.staleReasons, ['authority_lapsed']);
}

/* Failed after an older result: the failure is listed, the older result and its findings stand, marked not current; two runs. */
{
  const older = record({ scanId: uuid(1), findingCount: 1 });
  const failed = record({ scanId: uuid(2), state: 'failed', reason: 'engine_error', findingCount: null, failedStage: 'scanning', requestedAt: '2026-12-20T11:00:00Z', finishedAt: '2026-12-20T11:05:00Z' });
  const body = answer({ assets: [asset(1, { latestScan: failed, latestSucceeded: { ...older, coverage: cover() } })], tracked: [finding(1, 1, 'f-1')] });
  const { json, csv, sarif } = exportsOf(body);
  assert.deepEqual([json.assets[0].status, json.assets[0].stale, json.assets[0].staleReasons], ['failed', true, ['newer_scan_unsuccessful']]);
  assert.equal(json.assets[0].failure.reason, 'engine_error');
  assert.equal(json.assets[0].latestSucceeded.scanId, uuid(1), 'the failure does not overwrite the older result');
  assert.deepEqual([csv[0].latest_scan_id, csv[0].result_scan_id, csv[0].open_critical], [uuid(2), uuid(1), '1']);
  assert.deepEqual(sarif.runs.map(run => [run.automationDetails.guid, run.invocations[0].executionSuccessful]), [[uuid(1), true], [uuid(2), false]]);
  assert.deepEqual(sarif.runs[0].properties.staleReasons, ['newer_scan_unsuccessful'], 'the older result\'s run says it is not current');
  assert.equal(json.findings[0].engine, 'uranus', 'a finding names the engine of the scan that found it');
  assert.deepEqual(json.findings[0].cweTop25, [], 'a finding without a weakness has no place in a list');
  const standards = { cwe: 'CWE-352', cweName: 'Cross-Site Request Forgery', owasp: null, owaspName: null, top25: 3 };
  const known = exportsOf({ ...body, tracked: [finding(1, 1, 'f-1', { evidence: { v: 1, kind: 'pattern', trace: [], standards } })] }).json.findings[0];
  assert.deepEqual([known.evidence.standards.top25, known.cweTop25], [3, [{ edition: '2026', rank: null }, { edition: '2025', rank: 3 }]], 'the stored rank is of 2025, and each edition is told by name');
  assert.equal(json.counts.stale, 1);
}

/* Several repositories with findings, one read in part with a finding it no longer saw: not fixed, an open result. */
{
  const body = answer({
    assets: [done(1, 1, 2), done(2, 2, 1, { complete: false, read: 10, limits: ['skipped_budget'] }), asset(3), done(4, 4, 0)],
    tracked: [
      finding(1, 1, 'f-a'), finding(1, 1, 'f-b', { severity: 'warning', path: 'src/a b#c%.js', line: null, evidence: null }),
      finding(2, 2, 'f-c', { severity: 'serious', ruleId: 'SEC-022', title: 'Path from request' })
    ],
    resolved: [
      { findingId: 'f-gone', ruleId: 'SEC-001', severity: 'serious', title: 'Token in config', path: 'config.json', assetId: uuid(102), fullName: 'acme/repo-2', firstSeen: '2026-12-01T00:00:00Z', lastSeen: '2026-12-10T00:00:00Z', state: 'not_seen', notFoundAt: null },
      { findingId: 'f-fixed', ruleId: 'SEC-002', severity: 'warning', title: 'Old issue', path: null, assetId: uuid(101), fullName: 'acme/repo-1', firstSeen: '2026-12-01T00:00:00Z', lastSeen: '2026-12-09T00:00:00Z', state: 'no_longer_found', notFoundAt: '2026-12-20T10:01:00Z' },
      { findingId: 'f-rules', ruleId: 'SEC-003', severity: 'warning', title: 'Old rule', path: 'a.js', assetId: uuid(101), fullName: 'acme/repo-1', firstSeen: '2026-12-01T00:00:00Z', lastSeen: '2026-12-09T00:00:00Z', state: 'rules_changed', notFoundAt: null }
    ]
  });
  const { json, csv, sarif } = exportsOf(body);
  assert.deepEqual(json.assets.map(one => one.status), ['findings', 'partial', 'not_scanned', 'zero_findings']);
  assert.deepEqual(csv.map(row => row.asset), ['acme/repo-1', 'acme/repo-2', 'acme/repo-3', 'acme/repo-4']);
  assert.equal(sarif.runs.length, 3, 'three repositories ran; the one never scanned has no run');
  assert.deepEqual(json.notSeenInLatestScan.map(one => [one.findingId, one.status]), [['f-gone', 'not_seen_not_fixed'], ['f-fixed', 'no_longer_found'], ['f-rules', 'rules_changed_not_fixed']]);
  const open = sarif.runs[1].results.find(result => result.kind === 'open');
  assert.match(open.message.text, /not said to be fixed/);
  assert.match(sarif.runs[0].results.find(result => result.kind === 'open').message.text, /does not say it was fixed/, 'nor is one the rules now do not report');
  assert.deepEqual(json.assets[1].findings, {
    open: { critical: 0, serious: 1, warning: 0 }, acceptedRisk: 0, falsePositive: 0, overdue: 0, dueSoon: 0, dueUnknown: 1, advisoriesNotChecked: 0, notSeen: 1, rulesChanged: 0, noLongerFound: 0
  });
  assert.deepEqual([json.assets[0].findings.noLongerFound, json.assets[0].findings.rulesChanged], [1, 1]);
  assert.deepEqual([csv[0].no_longer_found, csv[0].rules_changed, csv[1].not_seen], ['1', '1', '1']);
  assert.equal(sarif.runs[0].results[1].locations[0].physicalLocation.artifactLocation.uri, 'src/a%20b%23c%25.js');
  assert.equal(sarif.runs[0].results[0].codeFlows[0].threadFlows[0].locations.length, 2, 'the trace is a code flow');
  assert.deepEqual(sarif.runs[2].results, [], 'a complete repository with no finding: results []');
}

/* Decisions: an accepted risk and a false positive are suppressions with their reason, not dropped; a lapsed acceptance is open again. */
{
  const body = answer({
    assets: [done(1, 1, 3)],
    tracked: [
      finding(1, 1, 'f-risk', { disposition: decided('accepted_risk', 'Behind the VPN until the rework') }),
      finding(1, 1, 'f-fp', { severity: 'warning', disposition: decided('false_positive', 'A cache tag, not a secret') }),
      finding(1, 1, 'f-lapsed', { severity: 'serious', disposition: { ...decided('accepted_risk', 'Old'), lapsed: true } })
    ]
  });
  const { json, csv, sarif } = exportsOf(body);
  const [run] = sarif.runs;
  const byId = id => run.results.find(result => result.partialFingerprints['nebulavisory/findingId'] === id);
  assert.deepEqual(byId('f-risk').suppressions, [{ kind: 'external', status: 'accepted', justification: 'Accepted risk: Behind the VPN until the rework' }]);
  assert.deepEqual(byId('f-fp').suppressions, [{ kind: 'external', status: 'accepted', justification: 'False positive: A cache tag, not a secret' }]);
  assert.equal(byId('f-lapsed').suppressions, undefined, 'an acceptance past its day is open again');
  assert.deepEqual(json.findings.map(one => one.status), ['accepted_risk', 'false_positive', 'open']);
  assert.deepEqual([csv[0].accepted_risk, csv[0].false_positive, csv[0].open_serious], ['1', '1', '1']);
}

/* Waived by the scanned repository: a suppression that nobody here accepted yet, so a reader of the log still counts it. Once it is decided, the decision is what is told. */
{
  const waived = { v: 1, kind: 'fact', trace: [], waived: 'source' };
  const { json, csv, sarif } = exportsOf(answer({
    assets: [done(1, 1, 2)],
    tracked: [finding(1, 1, 'f-waived', { evidence: waived }), finding(1, 1, 'f-both', { evidence: waived, disposition: decided('accepted_risk', 'Behind the VPN') })]
  }));
  const [open, both] = sarif.runs[0].results;
  assert.deepEqual(open.suppressions.map(one => [one.kind, one.status]), [['inSource', 'underReview']]);
  assert.match(open.suppressions[0].justification, /decides nothing here/);
  assert.deepEqual(both.suppressions.map(one => [one.kind, one.status]), [['external', 'accepted']]);
  assert.deepEqual(json.findings.map(one => one.status), ['open', 'accepted_risk']);
  assert.equal(csv[0].open_critical, '1');
}

/* Left out: a repository no longer selected, or no longer listed, is named with why, and is in no row, run or count of the assessment. */
{
  const body = answer({ assets: [done(1, 1, 1), { ...done(2, 2, 1), selected: false }, { ...done(3, 3, 0), presence: 'removed' }], tracked: [finding(1, 1, 'f-1'), finding(2, 2, 'f-2')] });
  const { json, sarif } = exportsOf(body);
  assert.deepEqual(json.assets.map(one => one.fullName), ['acme/repo-1']);
  assert.deepEqual(json.scope.excluded.map(one => [one.fullName, one.reasons]), [['acme/repo-2', ['not_selected']], ['acme/repo-3', ['removed']]]);
  assert.deepEqual([json.counts.listed, json.counts.selected, json.counts.assessed, json.counts.excluded], [2, 2, 1, 2]);
  assert.deepEqual(json.findings.map(one => one.findingId), ['f-1']);
  assert.equal(sarif.runs.length, 1);
}

/* Told to a reader, each repository is in one part by its latest scan: a full result under a newer failed scan is not also read in full. */
{
  const retried = { ...done(2, 2, 0), latestScan: record({ scanId: uuid(3), state: 'failed', reason: 'engine_error', findingCount: null }) };
  const { json } = exportsOf(answer({ assets: [done(1, 1, 0), retried] }));
  assert.equal(json.counts.complete, 2, 'the JSON counts results read in full, across the statuses');
  assert.deepEqual(exported.scopeParts(json.counts), ['1 read in full', '1 last scan failed']);
}

/* Cut short: what the service says it cut is carried, and an export holds no more than its caps, saying so. */
{
  const flagged = exportsOf(answer({ assets: [done(1, 1, 1)], tracked: [finding(1, 1, 'f-1')], trackedTruncated: true, assetsTruncated: true }));
  assert.deepEqual(flagged.json.truncated, { assets: true, findings: true, notSeen: false });
  assert.deepEqual([flagged.csv[0].truncated_assets, flagged.csv[0].truncated_findings, flagged.csv[0].truncated_not_seen], ['yes', 'yes', 'no'], 'the CSV says it was cut short');
  const warned = flagged.sarif.runs[0].invocations[0].toolExecutionNotifications.find(note => note.descriptor.id === 'truncated');
  assert.deepEqual([warned.level, warned.message.text], ['warning', 'The assessment holds only part of the workspace (cut short: repositories, findings), so results may be missing from this run.'], 'SARIF warns that it was cut short');
  assert.ok(!exportsOf(answer({ assets: [done(1, 1, 0)] })).sarif.runs[0].invocations[0].toolExecutionNotifications.some(note => note.descriptor.id === 'truncated'), 'nothing cut, no warning');
  const many = Array.from({ length: exported.EXPORT_MAX.findings + 2 }, (_, n) => finding(1, 1, `f-${n}`));
  const capped = exportsOf(answer({ assets: [done(1, 1, many.length)], tracked: many }));
  assert.equal(capped.json.findings.length, exported.EXPORT_MAX.findings);
  assert.equal(capped.sarif.runs[0].results.length, exported.EXPORT_MAX.findings);
  assert.equal(capped.json.truncated.findings, true, 'cut by the export, and said');
}

/*
 * Days, advisory checks and the branch: one repository with days and a branch that moved, one that names no days. An
 * advisory not asked about is "not checked" in every format, never clear.
 */
{
  const sla = { critical: 7, serious: 30, warning: 90, source: 'default' };
  const dep = (id, over) => finding(1, 1, id, { ruleId: 'DEP-003', category: 'dependencies', severity: 'warning', evidence: { v: 1, kind: 'fact', trace: [], subject: { package: 'lodash', version: '4.17.20', ecosystem: 'npm' } }, ...over });
  const { json, csv, sarif } = exportsOf(answer({
    assets: [{ ...done(1, 1, 4, { sla }), head: { branch: 'main', sha: 'd'.repeat(40), checkedAt: '2026-12-20T11:00:00Z' } }, done(2, 2, 1)],
    tracked: [
      finding(1, 1, 'f-late'), finding(1, 1, 'f-near', { severity: 'serious', firstSeen: '2026-11-25T00:00:00Z' }),
      dep('f-unasked', { advisoryBinding: 'unasked' }), dep('f-verified', { advisoryBinding: 'verified', advisories: [{ id: 'GHSA-35jh-r3h4-6jhm', cve: 'CVE-2021-23337' }] }),
      finding(2, 2, 'f-nodays')
    ]
  }));
  assert.deepEqual(json.findings.map(one => [one.findingId, one.dueState, one.advisoryCheck]), [
    ['f-late', 'overdue', 'not_recorded'], ['f-near', 'due_soon', 'not_recorded'], ['f-unasked', 'on_track', 'not_checked'], ['f-verified', 'on_track', 'checked'], ['f-nodays', 'none', 'not_recorded']
  ]);
  assert.deepEqual([csv[0].overdue, csv[0].due_soon, csv[0].due_unknown, csv[0].advisories_not_checked, csv[1].due_unknown], ['1', '1', '0', '1', '1']);
  assert.deepEqual([csv[0].head_commit, csv[0].head_checked_at, csv[0].head_state, csv[0].stale_reasons], ['d'.repeat(40), '2026-12-20T11:00:00Z', 'moved', 'head_moved']);
  assert.deepEqual([csv[1].head_commit, csv[1].head_checked_at, csv[1].head_state], ['', '', 'unknown'], 'a branch not checked is not known, not current');
  assert.deepEqual([sarif.runs[0].properties.headState, sarif.runs[0].properties.head.sha], ['moved', 'd'.repeat(40)]);
  assert.deepEqual(json.findings.find(one => one.findingId === 'f-verified').advisoryIds, ['GHSA-35jh-r3h4-6jhm']);
}

/* The CSV neutralises a formula wherever it comes from; a file's name is fixed words and the day. */
{
  const { csv } = exportsOf(answer({ assets: [{ ...done(1, 1, 0), fullName: '=HYPERLINK("http://x")' }] }));
  assert.equal(csv[0].asset, '\'=HYPERLINK("http://x")', 'a leading = is neutralised and the quotes survive');
  /* A download's name: matches "nebulavisory-assessment-2026-12-20.sarif"; refuses anything with a slash, space or other word.
     https://regex101.com/?flavor=javascript&regex=%5Enebulavisory-(assessment%7Cfindings)-%5Cd%7B4%7D-%5Cd%7B2%7D-%5Cd%7B2%7D%5C.(json%7Ccsv%7Csarif)%24&testString=nebulavisory-assessment-2026-12-20.sarif */
  const SAFE_NAME = /^nebulavisory-(assessment|findings)-\d{4}-\d{2}-\d{2}\.(json|csv|sarif)$/;
  for (const what of ['assessment', 'findings']) for (const extension of ['json', 'csv', 'sarif']) assert.match(exported.exportName(what, '2026-12-20', extension), SAFE_NAME);
}

/* The findings-only JSON says it is findings only, so it is never read as the assessment. */
{
  const standing = standingModel.readStanding(answer({ assets: [done(1, 1, 0)] }));
  assert.match(standingModel.toEvidenceJson(standing, NOW).scope, /^findings only/);
  /* Under filters the latest scans' unseen findings are left out, and so are their counts: no nought stands for "not counted". */
  const filtered = standingModel.toEvidenceJson(standing, NOW, []);
  assert.ok(!('notSeen' in filtered.summary) && !('resolved' in filtered.summary) && !('notSeenInLatestScan' in filtered), 'a filtered export does not count what it left out');
  assert.equal(filtered.summary.open, 0);
  assert.deepEqual(Object.keys(standingModel.toEvidenceJson(standing, NOW).summary).filter(key => key === 'notSeen' || key === 'resolved'), ['notSeen', 'resolved']);
  /* Narrowed is read from the filters, not from which array was passed: the page opens on open findings, which narrows. */
  const every = { ...standingModel.NO_FILTERS, status: 'all' };
  assert.deepEqual([standingModel.narrows(standingModel.NO_FILTERS), standingModel.narrows(every), standingModel.narrows({ ...every, query: ' sql ' }), standingModel.narrows({ ...every, query: '  ' })], [true, false, true, false]);
  assert.equal(standingModel.toCsv(standing, [], 'all', NOW).trim().split('\r\n').length, 1, 'the findings CSV of no finding is its header, machine-readable');
}

console.log('assessment export tests passed');
