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
 *   - SARIF, CSV and JSON carry the engine and ruleset, a decision as a
 *     suppression, the trace as a code flow, and neutralise spreadsheet
 *     formulas.
 */
const assert = require('node:assert/strict');
const model = require('../apps/web/src/features/code-security/standing-model.ts');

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
const answer = (tracked, resolved = [], assetsScanned = 1, truncated = false) => ({ tracked, resolved, assetsScanned, trackedTruncated: truncated, resolvedTruncated: false });

/* ---- Reading ------------------------------------------------------------------------- */
{
  const standing = model.readStanding(answer([finding()]));
  assert(standing, 'a well-formed answer is read');
  const [one] = standing.tracked;
  assert.equal(one.evidence.kind, 'traced');
  assert.deepEqual(one.evidence.trace.map(step => step.role), ['entrypoint', 'sink']);
  assert.equal(one.evidence.standards.top25, 7);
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
    { findingId: 'gone', ruleId: 'X', severity: 'serious', title: 'Gone', path: 'a.js', assetId: 'x', fullName: 'octo/alpha', lastSeen: '2026-12-01T00:00:00Z', latestComplete: true },
    { findingId: 'unseen', ruleId: 'Y', severity: 'serious', title: 'Unseen', path: 'b.js', assetId: 'x', fullName: 'octo/alpha', lastSeen: '2026-12-01T00:00:00Z', latestComplete: false }
  ], 2));
  const status = id => model.statusOf(standing.tracked.find(one => one.findingId === id));
  assert.deepEqual(['a', 'b', 'c', 'd'].map(status), ['open', 'accepted_risk', 'open', 'false_positive'], 'a lapsed acceptance is open again');
  const summary = model.summarise(standing);
  assert.deepEqual({ ...summary, openBySeverity: { ...summary.openBySeverity } }, {
    assetsScanned: 2, open: 2, openBySeverity: { critical: 1, serious: 0, warning: 1 }, newOpen: 1, accepted: 1, falsePositive: 1, lapsed: 1, notSeen: 1, resolved: 1
  });
  /* New is said only of what a scan before could have seen: a first sighting is compared with nothing, and a decided finding is not open. */
  assert.equal(model.comparableOpen(standing), 2, 'both open findings have a scan before');
  const firsts = model.readStanding(answer([finding({ findingId: 'f1', trend: 'first_scan' }), finding({ findingId: 'f2', trend: 'first_scan' }),
    finding({ findingId: 'p', trend: 'persisting' }), finding({ findingId: 'x', trend: 'new', disposition: decided('false_positive') })]));
  assert.equal(model.comparableOpen(firsts), 1, 'first sightings and decided findings are not compared');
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
  const ids = filters => model.filterFindings(standing.tracked, { ...model.NO_FILTERS, ...filters }).map(one => one.findingId);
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
  const sarif = model.toSarif(standing.tracked);
  assert.equal(sarif.version, '2.1.0');
  const [run] = sarif.runs;
  assert.deepEqual([run.tool.driver.name, run.tool.driver.version, run.tool.driver.properties.ruleset], ['Uranus', '3.0.0', RULESET]);
  assert.deepEqual(run.tool.driver.rules[0].properties.tags, ['CWE-78', 'A05:2025']);
  const [first, second] = run.results;
  assert.equal(first.level, 'error');
  assert.equal(first.locations[0].physicalLocation.region.startLine, 5);
  assert.equal(first.codeFlows[0].threadFlows[0].locations.length, 2, 'the trace is a code flow');
  assert.equal(first.suppressions, undefined, 'an open finding is not suppressed');
  assert.equal(second.suppressions[0].justification, 'False positive: Fixture "only"');
  const csv = model.toCsv(standing.tracked);
  const lines = csv.trim().split('\r\n');
  assert.equal(lines.length, 3);
  assert(lines[0].startsWith('"severity","status","title"'));
  assert(lines[2].includes('"\'=HYPERLINK(""x"")"'), `a formula is neutralised and quotes doubled: ${lines[2]}`);
  assert(lines[1].includes('"Uranus 3.0.0"'));
  const json = model.toEvidenceJson(standing, new Date('2026-12-17T00:00:00Z'));
  assert.equal(json.schema, 'nebulavisory.findings/1');
  assert.equal(json.summary.open, 1);
  assert(!JSON.stringify(json).includes('exec('), 'no source text');
  assert.deepEqual(json.truncated, { findings: false, notSeenInLatestScan: false });
  assert.ok('notSeenInLatestScan' in json && /every finding/.test(json.scope));
  const shownOnly = model.toEvidenceJson(standing, new Date('2026-12-17T00:00:00Z'), [standing.tracked[0]]);
  assert.equal(shownOnly.findings.length, 1);
  assert.equal(shownOnly.summary.open + shownOnly.summary.falsePositive, 1, 'the summary covers the findings shown alone');
  assert.ok(!('notSeenInLatestScan' in shownOnly) && /shown/.test(shownOnly.scope), 'a filtered export says so and leaves out what it cannot filter');

  /* SARIF: a path is a URI reference; each repository and commit is its own run, with its own base and revision. */
  const odd = model.readStanding(answer([finding({ path: 'src/a b#c%.js' })]));
  const [oddRun] = model.toSarif(odd.tracked).runs;
  assert.equal(oddRun.results[0].locations[0].physicalLocation.artifactLocation.uri, 'src/a%20b%23c%25.js');
  assert.equal(oddRun.results[0].locations[0].physicalLocation.artifactLocation.uriBaseId, 'REPOROOT');
  assert.match(oddRun.originalUriBaseIds.REPOROOT.uri, /^https:\/\/github\.com\/.+\/$/);
  assert.equal(oddRun.versionControlProvenance[0].revisionId, odd.tracked[0].commit);
  const twoRepos = model.readStanding(answer([finding(), finding({ assetId: 'asset-2', fullName: 'acme/other', findingId: 'f2' })]));
  assert.equal(model.toSarif(twoRepos.tracked).runs.length, 2, 'two repositories are two runs');

  /* Truncation: the service says when it stopped at its cap, and an answer without the flags is not read. */
  assert.equal(model.readStanding(answer([finding()], [], 1, true)).trackedTruncated, true);
  const { trackedTruncated, ...flagless } = answer([finding()]);
  assert.equal(model.readStanding(flagless), null, 'an answer that does not say whether it was cut is refused');
}

console.log('standing model tests passed');
