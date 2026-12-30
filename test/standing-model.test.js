'use strict';

/*
 * The workspace's findings as they stand (apps/web/src/features/code-security/standing-model.ts):
 *
 *   - the answer is read only as the plane writes it, and one malformed
 *     finding refuses the whole answer rather than showing a part as whole;
 *   - evidence of another version is left out, not guessed at;
 *   - an accepted risk past its day is open again;
 *   - counts are over the assets with a finished scan, and a finding the
 *     latest scan missed over incomplete coverage is not seen, not fixed;
 *   - a decision is checked as the plane checks it before it is sent;
 *   - the findings-only CSV and JSON carry the engine and ruleset, say they
 *     are findings only, and neutralise spreadsheet formulas (SARIF and the
 *     assessment are test/assessment-export.test.js's).
 */
const assert = require('node:assert/strict');
const model = require('../apps/web/src/features/code-security/standing-model.ts');
const scanModel = require('../apps/web/src/features/code-security/scan-model.ts');
/* Kepler's default days, which the page duplicates because it may not import the server. */
const kepler = require('../apps/api/src/modules/kepler/domain/code-audit-policy.ts');

const RULESET = 'a'.repeat(64);
const finding = (overrides = {}) => ({
  findingId: 'f-1', ruleId: 'CMD-001', category: 'code', severity: 'critical', verdict: 'confirmed', title: 'Command built from request',
  why: 'Request input reaches a shell.', fix: 'Pass arguments as an array.', path: 'src/run.js', line: 5,
  evidence: {
    v: 1, kind: 'traced', trace: [
      { path: 'src/run.js', line: 4, role: 'entrypoint', note: 'a route parameter enters here' },
      { path: 'src/run.js', line: 5, role: 'sink', note: 'command' }
    ],
    reach: { method: 'GET', route: '/run', auth: 'open', framework: 'express' },
    standards: { cwe: 'CWE-78', cweName: 'OS Command Injection', owasp: 'A05:2025', owaspName: 'Injection', top25: 7 }
  },
  assetId: '11111111-1111-4111-8111-111111111111', fullName: 'octo/alpha', scanId: '22222222-2222-4222-8222-222222222222',
  commit: 'c'.repeat(40), engineVersion: '3.0.0', ruleset: RULESET, firstSeen: '2026-12-01T10:00:00Z', occurrences: 2, trend: 'persisting',
  disposition: null,
  ...overrides
});
const answer = (tracked, resolved = [], assetsScanned = 1, truncated = false, assets = []) => ({ tracked, resolved, assetsScanned, trackedTruncated: truncated, resolvedTruncated: false, assets, assetsTruncated: false });

/* ---- Where a committed credential stands (ADR-120) ----------------------------------- */
{
  const marked = secret => model.readEvidence({ v: 1, kind: 'fact', trace: [], secret }).secret;
  const places = secret => model.secretPlaces(marked(secret));
  assert.equal(places({ rule: 'stripe-live-key', count: 1, lines: [2] }), '1 place, on line 2');
  assert.equal(places({ rule: 'stripe-live-key', count: 3, lines: [2, 7] }), '3 places, on lines 2, 7');
  assert.equal(places({ rule: 'stripe-live-key', count: 30, lines: [1, 2], truncated: true }), '30 places, the first on lines 1, 2');
  assert.equal(places({ rule: 'keystore-file', count: 1, lines: [] }), 'The file itself, known by its name and not opened');
  assert.deepEqual(marked({ rule: 'private-key', count: 1, lines: [3], encoding: 'base64', value: 'not read' }),
    { rule: 'private-key', count: 1, lines: [3], truncated: false, encoding: 'base64' }, 'only what the page shows is read');
  for (const bad of [undefined, null, 'x', {}, { rule: 'a', count: 1 }, { rule: 'a', count: 1, lines: ['2'] }, { rule: '', count: 1, lines: [] }]) assert.equal(marked(bad), null, JSON.stringify(bad));
}

/* ---- What the scanned repository waives is open here, and says so ----------------------- */
{
  const read = waived => model.readEvidence({ v: 1, kind: 'fact', trace: [], waived });
  assert.deepEqual(['source', 'policy', 'elsewhere', undefined].map(by => read(by).waived), ['source', 'policy', null, null]);
  assert.match(model.waivedSentence('source'), /nv-audit-ignore.* decides nothing here: .* open until you decide/);
  assert.match(model.waivedSentence('policy'), /policy file.* decides nothing here/);
  const [one] = model.readStanding(answer([finding({ evidence: { v: 1, kind: 'fact', trace: [], waived: 'source' } })])).tracked;
  assert.equal(model.statusOf(one), 'open');
}

/* ---- Reading ------------------------------------------------------------------------- */
{
  const standing = model.readStanding(answer([finding()]));
  assert(standing, 'a well-formed answer is read');
  const [one] = standing.tracked;
  assert.equal(one.evidence.kind, 'traced');
  assert.deepEqual(one.evidence.trace.map(step => step.role), ['entrypoint', 'sink']);
  assert.equal(one.evidence.standards.top25, 7);
  assert.deepEqual(model.toEvidenceJson(standing, new Date('2026-12-17T00:00:00Z')).findings[0].cweTop25, [{ edition: '2026', rank: 2 }, { edition: '2025', rank: 9 }], 'each edition by name');
  assert.equal(model.readStanding(answer([finding(), finding({ severity: 'info' })])), null, 'one finding Uranus could not write refuses the answer');
  assert.equal(model.readStanding(answer([finding({ trend: 'maybe' })])), null);
  assert.equal(model.readStanding({ tracked: [] }), null, 'no denominator, no answer');
  assert.equal(model.readStanding(answer([finding({ evidence: { v: 2, kind: 'traced' } })])).tracked[0].evidence, null, 'another evidence version is left out');
  assert.equal(model.readStanding(answer([finding({ evidence: undefined })])).tracked[0].evidence, null, 'a finding from before 041 has none');
  assert.equal(model.readStanding(answer([finding({ disposition: { state: 'ignored', reason: '', decidedAt: 'x', lapsed: false } })])), null);
}

/* ---- Status, filters, counts --------------------------------------------------------- */
{
  const decided = (state, lapsed = false) => ({ state, reason: 'Reviewed', expiresAt: state === 'accepted_risk' ? '2027-01-31T00:00:00Z' : null, decidedAt: '2026-12-02T00:00:00Z', lapsed });
  const standing = model.readStanding(answer([
    finding({ findingId: 'a', trend: 'new' }),
    finding({ findingId: 'b', severity: 'serious', disposition: decided('accepted_risk') }),
    finding({ findingId: 'c', severity: 'warning', disposition: decided('accepted_risk', true), category: 'secrets', title: 'Token in config' }),
    finding({ findingId: 'd', severity: 'warning', disposition: decided('false_positive'), assetId: '33333333-3333-4333-8333-333333333333', fullName: 'octo/beta' })
  ], [
    { findingId: 'gone', ruleId: 'X', severity: 'serious', title: 'Gone', path: 'a.js', assetId: 'x', fullName: 'octo/alpha', firstSeen: '2026-11-20T00:00:00Z', lastSeen: '2026-12-01T00:00:00Z', state: 'no_longer_found', notFoundAt: '2026-12-02T12:00:00Z' },
    { findingId: 'unseen', ruleId: 'Y', severity: 'serious', title: 'Unseen', path: 'b.js', assetId: 'x', fullName: 'octo/alpha', firstSeen: '2026-12-01T00:00:00Z', lastSeen: '2026-12-01T00:00:00Z', state: 'not_seen', notFoundAt: null },
    { findingId: 'ruled', ruleId: 'Z', severity: 'warning', title: 'Ruled', path: null, assetId: 'x', fullName: 'octo/alpha', firstSeen: '2026-12-01T00:00:00Z', lastSeen: '2026-12-01T00:00:00Z', state: 'rules_changed', notFoundAt: null }
  ], 2));
  assert.ok(standing, 'each way a finding can be gone is read');
  /* How long one stood is said only when a whole scan under the same rules ended it. */
  assert.deepEqual(standing.resolved.map(one => model.stoodDays(one)), [12, null, null]);
  for (const bad of [{ state: 'fixed' }, { state: undefined }, { notFoundAt: null }, { firstSeen: undefined }, { state: 'not_seen' }]) {
    assert.equal(model.readStanding(answer([], [{ ...standing.resolved[0], ...bad }])), null, `not what the plane writes: ${JSON.stringify(bad)}`);
  }
  for (const state of model.RESOLVED_STATES) assert.ok(model.resolvedLabel(state) && /\.$/.test(model.resolvedSentence(state)));
  assert.equal(model.resolvedLabel('no_longer_found'), 'No longer found', 'by its own name: verified resolved is the lifecycle\'s, which compares each result with the next one alone');
  assert.match(model.resolvedSentence('not_seen'), /not said to be fixed/);
  assert.match(model.resolvedSentence('rules_changed'), /does not say it was fixed/);
  /* A credential gone from the commit is not a credential made safe. */
  assert.deepEqual([{ ruleId: 'SCR-001' }, { ruleId: 'SEC-001' }].map(model.isSecret), [true, false]);
  assert.match(model.SECRET_GONE, /earlier commits may still hold it, so it is safe once it is revoked/);
  const status = id => model.statusOf(standing.tracked.find(one => one.findingId === id));
  assert.deepEqual(['a', 'b', 'c', 'd'].map(status), ['open', 'accepted_risk', 'open', 'false_positive'], 'a lapsed acceptance is open again');
  const summary = model.summarise(standing);
  assert.deepEqual({ ...summary, openBySeverity: { ...summary.openBySeverity } }, {
    assetsScanned: 2, open: 2, openBySeverity: { critical: 1, serious: 0, warning: 1 }, newOpen: 1, accepted: 1, falsePositive: 1, lapsed: 1, notSeen: 1, rulesChanged: 1, resolved: 1
  });
  /* New is said only of what a scan before could have seen: a first sighting is compared with nothing, and a decided finding is not open. */
  assert.equal(model.comparableOpen(standing), 2, 'both open findings have a scan before');
  const firsts = model.readStanding(answer([finding({ findingId: 'f1', trend: 'first_scan' }), finding({ findingId: 'f2', trend: 'first_scan' }),
    finding({ findingId: 'p', trend: 'persisting' }), finding({ findingId: 'x', trend: 'new', disposition: decided('false_positive') })]));
  assert.equal(model.comparableOpen(firsts), 1, 'first sightings and decided findings are not compared');
  /* Nor is one first reported after a scan that read less or ran other rules; one back again was compared, and is not new. */
  const mixed = model.readStanding(answer([finding({ findingId: 'r', trend: 'first_reported' }), finding({ findingId: 'b', trend: 'returned' })]));
  assert.deepEqual([model.comparableOpen(mixed), model.summarise(mixed).newOpen], [1, 0]);
  /* What is new in one repository: none is a figure only where something was compared, and one decided about since is not open. */
  const here = finding({}).assetId;
  const counted = list => [here, 'elsewhere'].map(id => model.newOpenOf(model.readStanding(answer(list)), id));
  assert.deepEqual(counted([finding({ findingId: 'n', trend: 'new' }), finding({ findingId: 'm', trend: 'new', disposition: decided('false_positive') }), finding({ findingId: 'k', trend: 'persisting' })]), [1, null]);
  assert.deepEqual(counted([finding({ findingId: 'k', trend: 'persisting' }), finding({ findingId: 'e', trend: 'first_scan', assetId: 'elsewhere' })]), [0, null]);
  /* One that came back is not in the result before, and of one first reported by other rules that is not known: neither is told as nothing. */
  for (const trend of ['returned', 'first_reported']) {
    const kept = finding({ findingId: 'k', trend: 'persisting' });
    assert.deepEqual(counted([kept, finding({ findingId: 'r', trend })]), [null, null], trend);
    assert.deepEqual(counted([kept, finding({ findingId: 'r', trend, disposition: decided('false_positive') })]), [0, null], `${trend}, and decided about`);
    assert.deepEqual(counted([kept, finding({ findingId: 'r', trend }), finding({ findingId: 'n', trend: 'new' })]), [1, null], `${trend}, beside one that is new`);
  }
  for (const trend of model.TRENDS) assert.ok(model.trendLabel(trend));
  assert.equal(model.summarise(firsts).open, 3);
  /* The split of what is open: most severe first, no part for a severity with none, and the parts make up the whole. */
  const split = model.severitySplit(summary);
  assert.deepEqual(split, [{ severity: 'critical', count: 1 }, { severity: 'warning', count: 1 }]);
  assert.equal(split.reduce((sum, part) => sum + part.count, 0), summary.open, 'the parts sum to what is open');
  assert.equal(model.severitySplit(model.summarise(model.readStanding(answer([])))), null, 'nothing open, no split');
  const closed = model.summarise(model.readStanding(answer([finding({ disposition: decided('false_positive') })])));
  assert.equal(closed.open, 0);
  assert.equal(model.severitySplit(closed), null, 'nothing open is not a split of nothing, even with findings decided');
  const many = model.summarise(model.readStanding(answer(['critical', 'serious', 'serious', 'warning', 'warning', 'warning']
    .map((severity, at) => finding({ findingId: `m-${at}`, severity })))));
  assert.deepEqual(model.severitySplit(many).map(part => [part.severity, part.count]), [['critical', 1], ['serious', 2], ['warning', 3]]);
  assert.equal(model.severitySplit(many).reduce((sum, part) => sum + part.count, 0), many.open);
  const ids = filters => model.filterFindings(standing, { ...model.NO_FILTERS, ...filters }, new Date('2026-12-20T12:00:00Z')).map(one => one.findingId);
  assert.deepEqual(ids({}), ['a', 'c'], 'open by default');
  assert.deepEqual(ids({ status: 'all' }), ['a', 'b', 'c', 'd']);
  assert.deepEqual(ids({ status: 'all', severity: 'warning' }), ['c', 'd']);
  assert.deepEqual(ids({ status: 'all', query: 'token config' }), ['c'], 'every word must match');
  assert.deepEqual(ids({ status: 'all', query: 'cwe-78' }), ['a', 'b', 'c', 'd'], 'the standards are searched');
  assert.deepEqual(ids({ status: 'all', assetId: '33333333-3333-4333-8333-333333333333' }), ['d']);
  assert.deepEqual(ids({ status: 'all', trend: 'new' }), ['a']);
  assert.deepEqual(model.assetChoices(standing.tracked).map(one => one.fullName), ['octo/alpha', 'octo/beta']);
  assert.deepEqual(model.categoryChoices(standing.tracked).map(one => one.label), ['Code security', 'Secrets']);
  assert.equal(model.cweUrl('CWE-78'), 'https://cwe.mitre.org/data/definitions/78.html');
  assert.equal(model.cweUrl('CWE78'), null);
}

/* ---- Decisions ----------------------------------------------------------------------- */
{
  const today = new Date('2026-12-17T12:00:00Z');
  const problem = request => model.decisionProblem({ disposition: 'accepted_risk', reason: 'Behind the gateway.', expiresOn: '2027-01-17', ...request }, today);
  assert.equal(problem({}), null);
  assert.match(problem({ reason: '   ' }), /reason/);
  assert.match(problem({ reason: 'x'.repeat(1001) }), /1000/);
  assert.match(problem({ reason: 'é'.repeat(501) }), /1000 bytes/, 'the bound is in UTF-8 bytes, as the plane counts it');
  assert.equal(problem({ reason: 'é'.repeat(500) }), null);
  assert.match(problem({ reason: 'bell\u0007here' }), /control/, 'a control character is refused before the plane refuses it');
  assert.equal(problem({ reason: 'two\nlines' }), null, 'a line break is sent as a space');
  assert.match(problem({ expiresOn: '2026-12-17' }), /after today/);
  assert.match(problem({ expiresOn: '2027-12-19' }), /a year/);
  assert.match(problem({ expiresOn: '2027-1-17' }), /last day/);
  assert.equal(problem({ disposition: 'false_positive', expiresOn: '' }), null, 'only an accepted risk needs a day');
  assert.deepEqual(model.decisionBody({ disposition: 'false_positive', reason: ' Test fixture. ', expiresOn: '2027-01-01' }, 'key-00000001'),
    { disposition: 'false_positive', reason: 'Test fixture.', idempotencyKey: 'key-00000001' }, 'no day sent for anything but an accepted risk');
  assert.equal(model.decisionBody({ disposition: 'open', reason: 'Line one\n\n  line two ', expiresOn: '' }, 'key-00000002').reason, 'Line one line two',
    'a reason is sent as one paragraph');
  const decisions = model.readDecisions({ decisions: [{ decisionId: 'd1', assetId: 'a', findingId: 'f', disposition: 'open', reason: 'r', expiresAt: null, decidedAt: '2026-12-17T00:00:00Z', byYou: true }] });
  assert.equal(decisions[0].byYou, true);
  assert.equal(model.readDecisions({ decisions: [{ decisionId: 'd1' }] }), null);
  assert.equal(model.decisionsPath('a b', 'f/1'), '/api/code-security/v1/assets/a%20b/findings/f%2F1/decisions');
}

/* ---- Exports --------------------------------------------------------------------------- */
{
  const standing = model.readStanding(answer([
    finding(),
    finding({ findingId: 'fp', title: '=HYPERLINK("x")', disposition: { state: 'false_positive', reason: 'Fixture "only"', expiresAt: null, decidedAt: '2026-12-02T00:00:00Z', lapsed: false } })
  ]));
  const TAKEN = new Date('2026-12-17T00:00:00Z');
  const csv = model.toCsv(standing, standing.tracked, 'shown', TAKEN);
  const lines = csv.trim().split('\r\n');
  assert.equal(lines.length, 3);
  assert(lines[0].startsWith('"severity","status","title"'));
  assert(lines[2].includes('"\'=HYPERLINK(""x"")"'), `a formula is neutralised and quotes doubled: ${lines[2]}`);
  assert(lines[1].includes('"Uranus 3.0.0"'));
  assert(lines.slice(1).every(line => line.includes('"findings only: those shown under the page\'s filters"')), 'each row says what the file holds');
  assert(model.toCsv(standing, standing.tracked, 'all', TAKEN).trim().split('\r\n')[1].includes('"findings only: every finding the service returned"'));
  assert.match(model.toCsv({ ...standing, trackedTruncated: true }, standing.tracked, 'all', TAKEN), /its list was cut short, most severe first, so some are missing/);
  /* The columns a reader may count on by place stay where they were; what is new goes after them. */
  assert.deepEqual(model.CSV_COLUMNS.slice(0, 20), ['severity', 'status', 'title', 'rule', 'category', 'cwe', 'owasp', 'asset', 'location', 'commit', 'trend', 'first_seen',
    'occurrences', 'verdict', 'evidence', 'engine', 'finding_id', 'decision_reason', 'accepted_until', 'scope']);
  assert.deepEqual(model.CSV_COLUMNS.slice(20), ['scan_id', 'due_at', 'due_state', 'days_to_act', 'days_source', 'advisory_check', 'advisory_binding', 'advisories']);
  assert(lines[1].endsWith(`"${finding().scanId}","","none","","","not_recorded","",""`), `no day and no binding are said as such: ${lines[1]}`);
  const json = model.toEvidenceJson(standing, new Date('2026-12-17T00:00:00Z'));
  assert.equal(json.schema, 'nebulavisory.findings/1');
  assert.equal(json.summary.open, 1);
  assert(!JSON.stringify(json).includes('exec('), 'no source text');
  assert.deepEqual(json.truncated, { findings: false, notSeenInLatestScan: false });
  assert.ok('notSeenInLatestScan' in json && /^findings only: every finding/.test(json.scope));
  const shownOnly = model.toEvidenceJson(standing, new Date('2026-12-17T00:00:00Z'), [standing.tracked[0]]);
  assert.equal(shownOnly.findings.length, 1);
  assert.equal(shownOnly.summary.open + shownOnly.summary.falsePositive, 1, 'the summary covers the findings shown alone');
  assert.ok(!('notSeenInLatestScan' in shownOnly) && /shown/.test(shownOnly.scope), 'a filtered export says so and leaves out what it cannot filter');

  /* Truncation: the service says when it stopped at its cap, and an answer without the flags is not read. */
  assert.equal(model.readStanding(answer([finding()], [], 1, true)).trackedTruncated, true);
  const { trackedTruncated, ...flagless } = answer([finding()]);
  assert.equal(model.readStanding(flagless), null, 'an answer that does not say whether it was cut is refused');
}

/*
 * ---- Each asset's standing, and what the posture may say (the assessment in the findings answer) ----------------
 * Failed, cancelled, stopped, partial, zero findings and findings are told apart from the latest scan and the latest
 * result; a repository no longer selected or listed is reported, not counted; "Nothing is open" is said only when every
 * counted repository's latest result read it in full, and incomplete coverage is never called clean.
 */
{
  const NOW = new Date('2026-12-20T12:00:00Z');
  const record = (over = {}) => ({
    scanId: 'scan-1', state: 'succeeded', reason: 'published', commit: 'c'.repeat(40), engine: 'uranus', engineVersion: '3.0.0', ruleset: 'uranus-3.0.0',
    rulesetDigest: RULESET, attempts: 1, maxAttempts: 3, requestedAt: '2026-12-20T10:00:00Z', startedAt: '2026-12-20T10:00:01Z',
    finishedAt: '2026-12-20T10:01:00Z', findingCount: 0, failedStage: null, retryAt: null, lapsedAt: null, ...over
  });
  const cover = (over = {}) => ({ complete: true, limits: [], eligible: 20, read: 20, unsupported: 26, oversize: 0, unreadable: 0, sla: null, waived: true, ...over });
  const succeeded = (over = {}, coverage = {}) => ({ ...record(over), coverage: cover(coverage) });
  const asset = (name, over = {}) => ({
    assetId: `asset-${name}`, fullName: `acme/${name}`, defaultBranch: 'main', presence: 'listed', selected: true, authorityCurrent: true, head: null, latestScan: null, latestSucceeded: null, ...over
  });
  const done = (findingCount, coverage = {}) => ({ latestScan: record({ findingCount }), latestSucceeded: succeeded({ findingCount }, coverage) });
  const assets = [
    asset('never'),
    asset('running', { latestScan: record({ state: 'running', reason: 'running', finishedAt: null, findingCount: null }) }),
    asset('failed', { latestScan: record({ state: 'failed', reason: 'attempts_spent', attempts: 3, findingCount: null, failedStage: 'analysing' }) }),
    asset('cancelled', { latestScan: record({ state: 'cancelled', reason: 'cancelled', startedAt: null, attempts: 0, findingCount: null, failedStage: 'queued' }) }),
    asset('fenced', { latestScan: record({ state: 'fenced', reason: 'proof_stale', findingCount: null, failedStage: 'reading' }) }),
    asset('partial', done(0, { complete: false, read: 19, oversize: 1, limits: ['skipped_oversize', 'dependency_advisories_not_checked'] })),
    asset('clean', done(0)),
    asset('found', done(2)),
    asset('gone', { ...done(0), selected: false })
  ];
  const standing = model.readStanding(answer([], [], 4, false, assets));
  assert.ok(standing, 'an answer with its assessment is read');
  const statusOf = name => model.assetStanding(standing.assets.find(one => one.fullName === `acme/${name}`), NOW);
  assert.deepEqual(['never', 'running', 'failed', 'cancelled', 'fenced', 'partial', 'clean', 'found', 'gone'].map(name => statusOf(name).status),
    ['not_scanned', 'in_progress', 'failed', 'cancelled', 'fenced', 'partial', 'zero_findings', 'findings', 'zero_findings']);
  const queued = model.assetStanding(asset('queued', { ...done(0), latestScan: record({ state: 'queued', reason: 'queued', startedAt: null, finishedAt: null, findingCount: null }) }), NOW);
  assert.equal(queued.status, 'queued');
  assert.equal(model.assetCoverageWord(queued.status), 'Queued', 'a queued scan is said queued, not scanning');
  assert.equal(model.assetStatusLabel(queued.status), 'Scan queued');
  assert.deepEqual(queued.staleReasons, ['scan_queued']);
  assert.match(model.staleLine(queued.staleReasons, 'Counted from an earlier scan'), /^Counted from an earlier scan: a newer scan is queued$/);
  assert.equal(statusOf('partial').status, 'partial', 'no findings over incomplete coverage is partial, not clean');
  assert.equal(model.assetStanding(asset('lied', done(0, { complete: true, read: 19 })), NOW).status, 'partial', 'complete is held to its own numbers');
  assert.equal(model.assetStanding(asset('partly-found', done(3, { complete: false, read: 10 })), NOW).status, 'partial', 'findings over partial coverage: still partial');
  assert.deepEqual(statusOf('gone'), { asset: standing.assets.at(-1), status: 'zero_findings', counted: false, stale: true, staleReasons: ['not_selected'] });
  const olderResult = asset('retried', { latestScan: record({ scanId: 'scan-2', state: 'failed', reason: 'engine_error', findingCount: null }), latestSucceeded: succeeded({ findingCount: 1 }) });
  assert.deepEqual(model.assetStanding(olderResult, NOW).staleReasons, ['newer_scan_unsuccessful'], 'a failed newer scan leaves the older result, marked stale');
  assert.equal(model.assetStanding(olderResult, NOW).status, 'failed', 'and the status is the latest scan\'s');
  const aged = asset('aged', done(0));
  assert.deepEqual(model.assetStanding(aged, new Date('2027-02-20T00:00:00Z')).staleReasons, ['aged']);
  assert.equal(model.assetStanding(aged, NOW).stale, false);
  assert.deepEqual(model.assetStanding(asset('removed', { ...done(0), presence: 'removed' }), NOW).staleReasons, ['removed']);
  /* Selected and listed, its installation suspended: still counted, and said not to be current. */
  const suspended = model.assetStanding(asset('suspended', { ...done(0), authorityCurrent: false }), NOW);
  assert.deepEqual([suspended.counted, suspended.stale, suspended.staleReasons], [true, true, ['authority_lapsed']]);
  assert.match(model.staleLine(suspended.staleReasons, 'Counted from an earlier scan'), /^Not current: its GitHub connection is suspended/);
  assert.deepEqual(model.assetStanding(asset('left', { ...done(0), selected: false, authorityCurrent: false }), NOW).staleReasons, ['not_selected'], 'one deselected has no authority to lapse');

  /*
   * The default branch as last asked about: moved only when it was asked after the result's scan was requested, of the
   * branch that is still the default, and was at another commit. Anything else is not known, and never said as current.
   */
  const at = (over, more = {}) => asset('head', { ...done(0), head: { branch: 'main', sha: 'd'.repeat(40), checkedAt: '2026-12-20T11:00:00Z', ...over }, ...more });
  const said = one => model.headText(one, time => time);
  assert.equal(model.headState(at({})), 'moved');
  assert.deepEqual(model.assetStanding(at({}), NOW).staleReasons, ['head_moved']);
  assert.match(said(at({})), /^main was at ddddddd\S* when checked 2026-12-20T11:00:00Z\. The result shown is of ccccccc.*start a scan to read it\.$/);
  assert.equal(model.headState(at({ sha: 'c'.repeat(40) })), 'current');
  assert.match(said(at({ sha: 'c'.repeat(40) })), /when checked 2026-12-20T11:00:00Z: the commit of the result shown\.$/, 'current when checked, not now');
  assert.deepEqual(model.assetStanding(at({ sha: 'c'.repeat(40) }), NOW).staleReasons, []);
  assert.equal(model.headState(at({ checkedAt: '2026-12-20T09:59:59Z' })), 'unknown', 'asked before the scan was: that scan read a later commit');
  assert.match(said(at({ checkedAt: '2026-12-20T09:59:59Z' })), /Check again to compare them\.$/);
  assert.equal(model.headState(at({}, { defaultBranch: 'trunk' })), 'unknown', 'another branch is the default now');
  assert.match(said(at({}, { defaultBranch: 'trunk' })), /^Whether trunk has newer commits .* is not known: it has not been checked\.$/);
  assert.equal(model.headState(asset('never')), 'unknown');
  assert.match(said(at({}, { latestScan: null, latestSucceeded: null })), /There is no result to compare it with yet\.$/);
  assert.match(model.staleLine(['head_moved'], 'Counted from an earlier scan'), /^Not current: its default branch was at a newer commit when last checked$/);
  assert.equal(model.headPath('a b'), '/api/code-security/v1/assets/a%20b/head');
  assert.equal(model.readChecked({ assetId: 'x', head: { branch: 'main', sha: 'd'.repeat(40), checkedAt: '2026-12-20T11:00:00Z' } }).branch, 'main');
  for (const bad of [undefined, 'main', { branch: 'main', sha: 'd'.repeat(40) }, { branch: '', sha: 'd'.repeat(40), checkedAt: '2026-12-20T11:00:00Z' }, { branch: 'main', sha: 'd'.repeat(40), checkedAt: 'today' }]) {
    assert.equal(model.readStanding(answer([], [], 1, false, [asset('x', { head: bad })])), null, `a head the plane does not write is refused: ${JSON.stringify(bad)}`);
    assert.equal(model.readChecked({ head: bad }), null);
  }

  /* An answer cut short: the repositories whose own count says more, each asked for alone, and whole only when all of it came. */
  const of = (name, count) => Array.from({ length: count }, (_, n) => finding({ findingId: `${name}-${n}`, assetId: `asset-${name}`, fullName: `acme/${name}` }));
  const short = model.readStanding(answer([...of('one', 1), ...of('two', 2)], [], 2, true, [asset('one', done(3)), asset('two', done(2)), asset('three', { ...done(9), selected: false })]));
  assert.deepEqual(model.shortAssets(short), ['asset-one'], 'one that is all there, or not counted, is not asked for');
  assert.deepEqual(model.shortAssets({ ...short, trackedTruncated: false }), []);
  const part = model.readStanding(answer(of('one', 3), [], 1, false, [asset('one', done(3))]));
  const filled = model.withAnswers(short, new Map([['asset-one', part]]));
  assert.deepEqual([filled.tracked.length, filled.trackedTruncated], [5, false]);
  assert.equal(model.withAnswers(short, new Map()).trackedTruncated, true, 'nothing came: still cut short');
  assert.equal(model.withAnswers(short, new Map([['asset-one', { ...part, trackedTruncated: true }]])).trackedTruncated, true, 'what came was cut itself');

  const assessment = model.assess(standing, NOW);
  assert.deepEqual(assessment, {
    counted: 8, withResult: 3, complete: 2, setAside: 0, waivedOut: 0, notCounted: 1, truncated: false,
    byStatus: { not_scanned: 1, queued: 0, in_progress: 1, failed: 1, cancelled: 1, fenced: 1, partial: 1, zero_findings: 1, findings: 1 },
    shortByStatus: { not_scanned: 1, queued: 0, in_progress: 1, failed: 1, cancelled: 1, fenced: 1, partial: 1, zero_findings: 0, findings: 0 }
  });
  assert.match(model.nothingOpenText(assessment), /^No open findings in what was read, but 6 of 8 repositories have no scan that read it in full, so this is not a clean result\.$/);
  assert.ok(!/Nothing is open/.test(model.nothingOpenText(assessment)), 'incomplete coverage is never called clean');
  assert.match(model.coverageCaveat(assessment), /^6 of 8 repositories not read in full \(1 not scanned, 1 scan in progress, 1 last scan failed, 1 last scan cancelled, 1 last scan stopped, 1 partial\)/);

  /* A last scan that failed after one read in full: read in full by its result, so the caveat neither counts nor names it. */
  const retried = model.assess(model.readStanding(answer([], [], 2, false, [olderResult, asset('partly', done(0, { complete: false, read: 10 }))])), NOW);
  assert.deepEqual([retried.complete, retried.byStatus.failed, retried.shortByStatus.failed], [1, 1, 0]);
  assert.equal(model.coverageCaveat(retried), '1 of 2 repositories not read in full (1 partial): findings there may be missing.');

  /* The owner's website case: one repository, a result that skipped one oversize file. Not clean. */
  const website = model.assess(model.readStanding(answer([], [], 1, false, [asset('website', done(0, { complete: false, read: 19, oversize: 1 }))])), NOW);
  assert.equal(model.nothingOpenText(website), 'No open findings in what was read, but 1 of 1 repository has no scan that read it in full, so this is not a clean result.');
  /* Every counted repository read in full: then, and only then, nothing is open. A repository not counted does not spoil it. */
  const whole = model.assess(model.readStanding(answer([], [], 2, false, [asset('clean', done(0)), asset('gone', { ...done(0), selected: false })])), NOW);
  assert.equal(model.nothingOpenText(whole), 'Nothing is open in 1 repository scanned, each read in full.');
  assert.equal(model.coverageCaveat(whole), null);
  /* A credential that a scan found and did not list is said beside it, whatever else is open: nobody decided about one that was only counted. */
  const aside = over => model.nothingOpenText(model.assess(model.readStanding(answer([], [], 2, false, [asset('clean', done(0)), asset('aside', done(0, { limits: ['secrets_not_listed'], ...over }))])), NOW));
  assert.equal(aside(), 'Nothing is open in 2 repositories scanned, each read in full. In 1 of them, values that look like credentials were found and set aside.');
  assert.match(aside({ complete: false, read: 10 }), /not a clean result\. In 1 of them, values that look like credentials were found and set aside\.$/);
  /* A result from before scans listed what the repository itself waives left it out without a word: it is not of now, and each page and export says why, or the page beside one that cannot. One that does not say whether it is so is taken for one. */
  for (const waived of [false, undefined]) {
    const older = model.readStanding(answer([], [], 2, false, [asset('clean', done(0)), asset('older', done(0, { waived }))]));
    assert.deepEqual(older.assets.map(one => model.assetStanding(one, NOW).staleReasons), [[], ['waived_not_listed']]);
    assert.equal(model.nothingOpenText(model.assess(older, NOW)), 'No open finding is listed in 2 repositories scanned, each read in full. In 1 of them, findings waived in the code were left out: a new scan lists them.', 'one that was waived is open here until somebody decides');
    assert.equal(model.coverageCaveat(model.assess(older, NOW)), 'In 1 of 2 repositories, findings waived in the code were left out: a new scan lists them.');
    assert.match(model.toEvidenceJson(older, NOW).scope, /^findings only: every finding the service returned \(in 1 repository, findings waived in the code were left out: a new scan lists them\)\./);
    /* A CSV says it in the row of each finding, so of one without a row it is said beside the button. */
    assert.equal(model.toCsv(older, [], 'all', NOW).trim().split('\r\n').length, 1);
    assert.equal(model.emptyCsvText(older, []), 'With no finding listed the CSV has no row. The JSON says that in 1 repository, findings waived in the code were left out: a new scan lists them.');
    assert.deepEqual([model.emptyCsvText(older, [{}]), model.emptyCsvText(model.readStanding(answer([], [], 1, false, [asset('clean', done(0))])), [])], [null, null]);
  }
  assert.ok(model.STALE_REASONS.every(reason => model.staleLabel(reason) && /^Not current: \S/.test(model.staleShort([reason]))), 'each reason has its words');
  const cut = model.assess({ ...model.readStanding(answer([], [], 1, false, [asset('clean', done(0))])), assetsTruncated: true }, NOW);
  assert.ok(!/Nothing is open/.test(model.nothingOpenText(cut)), 'an assessment cut short is not all of them');
  /* No result anywhere: what happened instead. */
  const tried = model.assess(model.readStanding(answer([], [], 0, false, [assets[2], assets[1]])), NOW);
  assert.equal(model.noResultText(tried), 'No scan has finished with a result yet: 1 scan in progress, 1 last scan failed. That is not a clean result.');
  assert.equal(model.noResultText(model.assess(model.readStanding(answer([], [], 0)), NOW)),
    'No repository has been scanned yet, so there is no posture to show. That is not a clean result.');

  /* Counted now: a deselected repository's findings leave the numbers, and the scanned count with them. */
  const mixed = model.readStanding(answer([finding(), finding({ assetId: 'asset-gone', fullName: 'acme/gone', findingId: 'f2' })], [], 2, false,
    [asset('one', { ...done(1), assetId: 'asset-1', fullName: 'acme/api' }), asset('gone', { ...done(1), selected: false })]));
  const current = model.currentStanding(mixed);
  assert.deepEqual(current.tracked.map(one => one.assetId), [finding().assetId]);
  assert.equal(current.assetsScanned, 1);
  assert.equal(model.currentStanding(model.readStanding(answer([finding()]))).tracked.length, 1, 'nothing to leave out, nothing left out');
  /* The reader the Overview, Findings and Neural share counts the same way, so no page counts a deselected repository. */
  const shared = model.readCurrentStanding(answer([finding(), finding({ assetId: 'asset-gone', fullName: 'acme/gone', findingId: 'f2' })], [], 2, false,
    [asset('one', { ...done(1), assetId: 'asset-1', fullName: 'acme/api' }), asset('gone', { ...done(1), selected: false })]));
  assert.deepEqual([shared.tracked.map(one => one.assetId), shared.assetsScanned], [[finding().assetId], 1]);
  assert.equal(model.readCurrentStanding({ tracked: 'no' }), null, 'an unreadable answer stays unread');

  /* Read only as the service writes it. */
  for (const bad of [
    { ...answer([]), assets: undefined }, { ...answer([]), assetsTruncated: 'no' }, answer([], [], 1, false, [asset('x', { selected: 'yes' })]),
    answer([], [], 1, false, [asset('x', { latestScan: record({ state: 'maybe' }) })]),
    answer([], [], 1, false, [asset('x', { latestScan: record(), latestSucceeded: record() })]),
    answer([], [], 1, false, [asset('x', { latestScan: record({ failedStage: 'thinking' }) })]),
    answer([], [], 1, false, [asset('x', done(0, { eligible: -1 }))]),
    /* When a lapsed scan may be tried again: the plane's UTC instant or null, and always said. */
    answer([], [], 1, false, [asset('x', { latestScan: { ...record(), retryAt: undefined } })]),
    answer([], [], 1, false, [asset('x', { latestScan: record({ state: 'running', retryAt: 'soon' }) })]),
    answer([], [], 1, false, [asset('x', { latestScan: record({ state: 'running', retryAt: '2026-12-20 10:05' }) })]),
    /* When a running scan's lease ran out: the plane's UTC instant or null, and always said. */
    answer([], [], 1, false, [asset('x', { latestScan: { ...record(), lapsedAt: undefined } })]),
    answer([], [], 1, false, [asset('x', { latestScan: record({ state: 'running', lapsedAt: 'a while ago' }) })]),
    /* A result's days: three whole numbers from 1 to 365 and whose they are, or null, and always said. */
    answer([], [], 1, false, [asset('x', done(0, { sla: undefined }))]),
    answer([], [], 1, false, [asset('x', done(0, { sla: { critical: 7, serious: 30, warning: 90 } }))]),
    answer([], [], 1, false, [asset('x', done(0, { sla: { critical: 7, serious: 30, warning: 90, source: 'base' } }))]),
    answer([], [], 1, false, [asset('x', done(0, { sla: { critical: 0, serious: 30, warning: 90 } }))]),
    answer([], [], 1, false, [asset('x', done(0, { sla: { critical: 7, serious: 366, warning: 90 } }))]),
    answer([], [], 1, false, [asset('x', done(0, { sla: { critical: 7, serious: 30 } }))]),
    answer([], [], 1, false, [asset('x', done(0, { sla: { critical: 7.5, serious: 30, warning: 90 } }))]),
    answer([], [], 1, false, [asset('x', done(0, { sla: [7, 30, 90] }))])
  ]) assert.equal(model.readStanding(bad), null, `${JSON.stringify(bad).slice(0, 120)} is refused`);
  const lapsed = model.readStanding(answer([], [], 1, false, [asset('x', { latestScan: record({ state: 'running', retryAt: '2026-12-20T10:05:30Z', lapsedAt: '2026-12-20T10:05:00Z' }) })]));
  assert.equal(lapsed.assets[0].latestScan.retryAt, '2026-12-20T10:05:30Z', 'when a lapsed scan may be tried again is kept');
  assert.equal(scanModel.scanSentence(lapsed.assets[0].latestScan, at => at), 'Waiting to try again, from 2026-12-20T10:05:30Z.');
  /* The findings answer gives no time once the attempts are spent: the scan is not said to wait. */
  assert.equal(scanModel.lapseOf(record({ state: 'running', attempts: 3, retryAt: null })), null);
  /* A retry holding its lease after an earlier attempt stopped: the findings answer says it has not lapsed, so it is scanning. */
  const retrying = record({ state: 'running', attempts: 2, retryAt: null, lapsedAt: null, failedStage: 'analysing' });
  assert.equal(scanModel.scanSentence(retrying, at => at), 'Scanning the repository at this commit.');
  assert.equal(scanModel.lapseOf(record({ state: 'running', attempts: 3, retryAt: null, lapsedAt: '2026-12-20T10:05:00Z', failedStage: 'analysing' })), 'ending');

  /*
   * ---- Days to act: from first seen, on the days the result names and whose, never a day not known ----
   * A result names the days its run applied: the repository's own, or the defaults (scan-worker.ts repositorySla). One
   * that names none was published before days were kept, or did not read the policy file: its days are not known.
   */
  assert.deepEqual(model.DEFAULT_SLA, kepler.DEFAULT_SLA, "the page's default days are Kepler's");
  const own = { critical: 2, serious: 10, warning: 40, source: 'repository' };
  const defaults = { critical: 7, serious: 30, warning: 90, source: 'default' };
  const seen = '2026-12-10T00:00:00Z';
  const slaStanding = model.readStanding(answer([
    finding({ findingId: 'f-own', assetId: 'asset-own', severity: 'critical', firstSeen: seen }),
    finding({ findingId: 'f-own-late', assetId: 'asset-own', severity: 'warning', firstSeen: seen }),
    finding({ findingId: 'f-default', assetId: 'asset-default', severity: 'serious', firstSeen: seen }),
    finding({ findingId: 'f-defaults', assetId: 'asset-defaults', severity: 'critical', firstSeen: seen }),
    finding({ findingId: 'f-unknown', assetId: 'asset-elsewhere', severity: 'critical', firstSeen: seen }),
    finding({ findingId: 'f-accepted', assetId: 'asset-own', severity: 'critical', firstSeen: seen,
      disposition: { state: 'accepted_risk', reason: 'Tracked elsewhere.', expiresAt: null, decidedAt: seen, lapsed: false } })
  ], [], 3, false, [asset('own', done(5, { sla: own })), asset('default', done(1)), asset('defaults', done(1, { sla: defaults }))]));
  assert.ok(slaStanding, 'an answer with a repository\'s days and one with none is read');
  const byId = id => slaStanding.tracked.find(one => one.findingId === id);
  assert.deepEqual(model.clockOf(slaStanding, 'asset-own'), { sla: own });
  assert.deepEqual(model.clockOf(slaStanding, 'asset-default'), { sla: null }, 'no days named: which apply is not known');
  assert.equal(model.clockOf(slaStanding, 'asset-elsewhere'), null, 'no result of the repository here: its days are not known');
  assert.deepEqual(model.dueOf(slaStanding, byId('f-own'), NOW), { dueAt: '2026-12-12T00:00:00.000Z', overdue: true, state: 'overdue', days: 2, source: 'repository' });
  assert.deepEqual(model.dueOf(slaStanding, byId('f-own-late'), NOW), { dueAt: '2027-01-19T00:00:00.000Z', overdue: false, state: 'on_track', days: 40, source: 'repository' });
  assert.deepEqual(model.dueOf(slaStanding, byId('f-defaults'), NOW), { dueAt: '2026-12-17T00:00:00.000Z', overdue: true, state: 'overdue', days: 7, source: 'default' },
    'a result that names the defaults is due on them');
  assert.equal(model.dueOf(slaStanding, byId('f-default'), NOW), null, 'no days named: not due on the defaults, which may not be its days');
  assert.equal(model.dueOf(slaStanding, byId('f-unknown'), NOW), null, 'a day not known is not made up');
  assert.equal(model.dueOf(slaStanding, byId('f-accepted'), NOW), null, 'only an open finding is due');
  assert.equal(model.dueOf(slaStanding, byId('f-own-late'), new Date('2027-01-19T00:00:00Z')).overdue, false, 'due on the day is not yet overdue');
  assert.deepEqual(model.overdueOf(slaStanding, NOW), { overdue: 2, soon: 0, unknown: 2, sources: ['repository', 'default'] }, 'a day not known is not counted on time');
  assert.deepEqual(model.overdueOf(slaStanding, new Date('2027-01-12T00:00:00Z')), { overdue: 2, soon: 1, unknown: 2, sources: ['repository', 'default'] }, 'a week before its day, one is due soon');
  const dueIds = due => model.filterFindings(slaStanding, { ...model.NO_FILTERS, status: 'all', due }, NOW).map(one => one.findingId);
  assert.deepEqual(model.DUE_STATES.map(dueIds), [['f-own', 'f-defaults'], [], ['f-own-late'], ['f-default', 'f-unknown', 'f-accepted']], 'each finding is in one due state');
  for (const state of model.DUE_STATES) assert.ok(model.dueLabel(state));
  /* When one is due soon is Kepler's own rule, for every length of window a policy may set, on both sides of each edge. */
  const HOUR = 60 * 60 * 1000;
  const windowOf = days => model.readStanding(answer([finding({ findingId: 'w', assetId: 'asset-w', severity: 'serious', firstSeen: seen })], [], 1, false,
    [asset('w', done(1, { sla: { critical: 1, serious: days, warning: 365, source: 'repository' } }))]));
  for (const days of [1, 2, 3, 4, 5, 8, 9, 27, 28, 29, 30, 365]) {
    const one = windowOf(days);
    const soon = Math.min(7, Math.max(1, Math.ceil(days / 4)));
    for (const hours of [-1, 0, 1, soon * 24 - 1, soon * 24, soon * 24 + 1]) {
      const now = new Date(Date.parse(seen) + days * 24 * HOUR - hours * HOUR);
      const theirs = kepler.clockOf({ severity: 'serious' }, { firstSeenAt: seen, sla: { critical: 1, serious: days, warning: 365 }, now: now.getTime() }).state;
      assert.equal(model.dueOf(one, one.tracked[0], now).state, theirs.replace('-', '_'), `${days} days, ${hours} hours left`);
    }
  }
  /* What every export says beside a finding: its day and whose, and whether its advisories were checked, never a missing check as clear. */
  assert.deepEqual(model.findingFacts(slaStanding, byId('f-defaults'), NOW),
    { dueAt: '2026-12-17T00:00:00.000Z', dueState: 'overdue', daysToAct: 7, daysSource: 'default', advisoryCheck: 'not_recorded', advisoryIds: [] });
  assert.deepEqual(model.findingFacts(slaStanding, byId('f-unknown'), NOW),
    { dueAt: null, dueState: 'none', daysToAct: null, daysSource: null, advisoryCheck: 'not_recorded', advisoryIds: [] });
  assert.equal(model.clockText(own), "the repository's audit policy file: critical 2, serious 10, warning 40 days");
  assert.equal(model.clockText(defaults), 'the default days: critical 7, serious 30, warning 90');
  assert.equal(model.clockText({ ...defaults, source: 'invalid' }), 'the default days, as its audit policy file could not be read: critical 7, serious 30, warning 90');
  assert.equal(model.clocksText(['repository']), "on the repositories' audit policy files");
  assert.equal(model.clocksText(['default']), 'on the default days');
  assert.equal(model.clocksText(['invalid']), 'on the default days');
  assert.equal(model.clocksText(['repository', 'default']), "on each repository's audit policy file, or the default days where it sets none");
  assert.equal(model.UNNAMED_DAYS, "Its latest result names no days: it was published before days were kept, or did not read the repository's audit "
    + 'policy file. Where a repository sets none, the default days apply (critical 7, serious 30, warning 90).');
}


/* ---- Confidence apart from severity, and the engine's guard wording made honest ---- */
{
  const lead = finding({ findingId: 'lead', verdict: 'needs-validation' });
  const proved = finding({ findingId: 'proved', verdict: 'confirmed' });
  const both = model.readStanding(answer([lead, proved]));
  const only = verdict => model.filterFindings(both, { ...model.NO_FILTERS, verdict }, new Date('2026-12-20T12:00:00Z')).map(one => one.findingId);
  assert.deepEqual([only('all'), only('confirmed'), only('needs-validation')], [['lead', 'proved'], ['proved'], ['lead']]);
  assert.deepEqual(model.VERDICTS, ['confirmed', 'needs-validation']);
  const guard = 'A test on the value runs first (src/files/download.ts:21); whether it rejects every unsafe value decides this.';
  assert.match(model.blockerText(guard), /^A check on line 21 \(src\/files\/download\.ts\) may guard this — validate it\./);
  assert.doesNotMatch(model.blockerText(guard), /runs first/);
  const other = 'The receiver could not be identified as an object that interprets HTML.';
  assert.equal(model.blockerText(other), other, 'any other reason is the engine\'s own words');
  assert.equal(model.blockerText('A test on the value runs first (x); whether it rejects every unsafe value decides this.'), 'A test on the value runs first (x); whether it rejects every unsafe value decides this.', 'no line, no rewording');
  /* An asset's state for a coverage list: a full read is said as such, never good for less. */
  for (const status of model.ASSET_STATUSES) assert.ok(model.assetCoverageWord(status) && model.assetStatusLook(status).tone);
  assert.ok(model.ASSET_STATUSES.filter(status => model.assetStatusLook(status).tone === 'good').every(status => status === 'findings' || status === 'zero_findings'));
  /* 'From an earlier scan' only when a later scan has not given a result; a result that is only old is the latest, not current. */
  assert.match(model.staleLine(['aged'], 'Counted from an earlier scan'), /^Not current: its result is more than \d+ days old$/);
  assert.match(model.staleLine(['not_selected', 'aged'], 'Counted from an earlier scan'), /^Not current: /);
  assert.match(model.staleLine(['scan_in_progress', 'aged'], 'Counted from an earlier scan'), /^Counted from an earlier scan: a newer scan/);
  assert.match(model.staleLine(['newer_scan_unsuccessful'], 'Result from an earlier scan'), /^Result from an earlier scan: /);
  /* In a row the same reasons stand in a few words: each has its own, and none is left out. */
  const short = model.STALE_REASONS.map(one => model.staleShort([one]));
  assert.equal(new Set(short).size, model.STALE_REASONS.length);
  for (const said of short) assert.match(said, /^Not current: \S/);
  assert.equal(model.staleShort(['scan_in_progress', 'aged']), 'Not current: newer scan in progress, result over 30 days old');
  assert.match(model.staleShort(['head_moved']), /when last checked$/, 'what is known of the branch is of that moment');
}

/* ---- A finding the address names that is not listed: said, with only a reason the plane gave ---- */
{
  const ASSET = '11111111-1111-4111-8111-111111111111';
  const gone = { findingId: 'f-gone', assetId: ASSET, state: 'not_seen' };
  assert.equal(model.unlistedText({ resolved: [gone], trackedTruncated: true }, `${ASSET}/f-gone`),
    'The finding this address names is not in its repository\'s latest result, so it is not opened here. The latest scan did not read the repository in full, or is from before findings waived in the code were listed, or the source it comes from was not asked or did not answer, so it is not said to be fixed.');
  assert.equal(model.unlistedText({ resolved: [gone], trackedTruncated: false }, `${ASSET}/f-other`),
    'The finding this address names is not among the findings listed here, so nothing is opened.', 'no reason the plane did not give');
  assert.match(model.unlistedText({ resolved: [], trackedTruncated: true }, `${ASSET}/f-other`), /may be past them\.$/, 'past the first 5,000: may be, not is');
}

/* ---- Advisory binding (ADR-114 §5) ---- */
{
  /* lodash 4.17.20's OSV advisory, its CVE alias, and a malicious-package id: the shapes 044 keeps. */
  const GHSA = 'GHSA-35jh-r3h4-6jhm';
  const CVE = 'CVE-2021-23337';
  const MAL = 'MAL-2024-1';
  const LODASH = { package: 'lodash', version: '4.17.20', ecosystem: 'npm' };
  const dep = (overrides = {}) => finding({ ruleId: 'DEP-003', category: 'dependencies', severity: 'serious', path: 'package-lock.json', line: 3,
    evidence: { v: 1, kind: 'fact', trace: [], subject: LODASH }, ...overrides });
  const read = overrides => model.readStanding(answer([dep(overrides)]));
  const viewOf = (binding, advisories) => model.advisoryBindingView(read({ advisoryBinding: binding, ...(advisories ? { advisories } : {}) }).tracked[0]);

  for (const absent of [{}, { advisoryBinding: null, advisories: null }]) {
    const one = read(absent).tracked[0];
    assert.equal(one.advisoryBinding, null, 'a finding published before 047 has no binding');
    assert.deepEqual(one.advisories, []);
    assert.equal(model.advisoryBindingView(one), null, 'and says nothing about one');
  }

  assert.deepEqual([...model.ADVISORY_BINDINGS], ['not_applicable', 'unasked', 'stale', 'unavailable', 'checked', 'verified'], "047's CHECK, in order");
  for (const binding of model.ADVISORY_BINDINGS) assert.equal(read({ advisoryBinding: binding }).tracked[0].advisoryBinding, binding, `${binding} is read as written`);

  for (const bad of [{ advisoryBinding: 'maybe' }, { advisoryBinding: 'VERIFIED' }, { advisoryBinding: 1 }, { advisories: 'GHSA' }, { advisories: [GHSA] },
    { advisories: [{ id: '', cve: null }] }, { advisories: [{ id: GHSA }] }, { advisories: [{ id: GHSA, cve: 7 }] }, { advisories: [{ id: GHSA, cve: '' }] }]) {
    assert.equal(model.readStanding(answer([dep(bad)])), null, `a binding the plane does not write refuses the answer: ${JSON.stringify(bad)}`);
    assert.equal(model.readStanding(answer([dep(), dep({ ...bad, findingId: 'f-2' })])), null, 'and no part of it is shown as whole');
  }

  const QUERY = '00000000-0000-4000-8000-0000000000a1';
  const RECORD = '00000000-0000-4000-8000-0000000000a2';
  const BOUND = { id: GHSA, cve: CVE, queryLookupId: QUERY, recordLookupId: RECORD };
  const kept = [BOUND, { id: MAL, cve: null, queryLookupId: QUERY }];
  assert.deepEqual(read({ advisoryBinding: 'verified', advisories: kept }).tracked[0].advisories, [BOUND, { ...kept[1], recordLookupId: null }], "kept advisories in the plane's order, with the lookups that named them");
  const EARLIER = { id: GHSA, cve: CVE, queryLookupId: null, recordLookupId: null };
  assert.deepEqual(read({ advisoryBinding: 'verified', advisories: [{ id: GHSA, cve: CVE }] }).tracked[0].advisories, [EARLIER], 'one kept before 051 names no lookup');

  const looks = {
    not_applicable: ['Not applicable', 'neutral', 'dash'], unasked: ['Not asked', 'neutral', 'dash'], stale: ['Earlier attempt only', 'neutral', 'dash'],
    unavailable: ['Unavailable', 'warning', 'alert'], checked: ['Checked, not confirmed', 'warning', 'alert'], verified: ["Verified by this scan's lookups", 'good', 'check']
  };
  for (const [binding, [label, tone, glyph]] of Object.entries(looks)) {
    const view = viewOf(binding);
    assert.deepEqual([view.label, view.look.tone, view.look.glyph], [label, tone, glyph], `${binding} in plain words and its look`);
    assert.match(view.sentence, /\S\.$/, `${binding} says a sentence`);
    if (binding !== 'verified') assert.doesNotMatch(view.sentence, /verified/i, `${binding} never reads as verified`);
  }
  assert.match(viewOf('checked').sentence, /did not confirm/);

  for (const binding of model.ADVISORY_BINDINGS) {
    const listed = viewOf(binding, [BOUND]).advisories;
    assert.deepEqual(listed, ['checked', 'verified'].includes(binding) ? [BOUND] : [], `${binding}: only a checked or verified binding lists advisories`);
  }

  assert.equal(model.advisoryText({ id: GHSA, cve: CVE }), `${GHSA} (${CVE})`, 'an advisory with the CVE the plane kept');
  assert.equal(model.advisoryText({ id: MAL, cve: null }), MAL, 'and without one');

  const standing = model.readStanding(answer([dep({ advisoryBinding: 'verified', advisories: [BOUND] }), finding({ findingId: 'f-2' })]));
  const json = model.toEvidenceJson(standing, new Date('2026-12-21T00:00:00Z'));
  const exported = Object.fromEntries(json.findings.map(one => [one.findingId, [one.advisoryBinding, one.advisories]]));
  assert.deepEqual(exported['f-1'], ['verified', [BOUND]], 'the findings JSON carries the binding as read, with its receipts');
  assert.deepEqual(exported['f-2'], [null, []], 'and none where none was made');
}

console.log('standing model tests passed');
