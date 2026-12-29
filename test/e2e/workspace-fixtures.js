// @ts-check
'use strict';

/*
 * A populated workspace, synthetic from end to end, for the workspace shell's browser tests and its screenshots:
 * one verified GitHub connection, five repositories of which four are selected, a finished scan with complete
 * coverage, a finished scan that read only part of its repository followed by one that ran out of attempts, a scan
 * GitHub could not serve after one that was cancelled, a scan waiting to retry after its worker stopped answering after
 * one stopped before it started, findings in every severity, verdict and status, and the plane's activity. Every answer is in the form the native control plane writes it, so the
 * page's own readers (assets-model, scan-model, standing-model, activity-model) accept it. No name, id or
 * installation here is a real one.
 */

const { postureOf } = require('./posture-fixture.js');

const OWNER = 'octo-owner';
const CONNECTION ='0f5c2a40-1a0b-4c2e-8f3d-0c5b6a7e8f01';
const id = n => `5a1b2c3d-0000-4000-8000-0000000000${String(n).padStart(2, '0')}`;
const scan = n => `9c1b2c3d-0000-4000-8000-0000000000${String(n).padStart(2, '0')}`;
const COMMIT = {
  payments: '3f9a1c27e0b84d6a9c1e5b7d2f4a8c6e1b3d5f70', website: 'b71e04d9a2c6f8e135a7c9d0e2f4b6a8c1d3e5f7', mobile: '0c4d6e8fa1b3c5d7e9f0a2b4c6d8e0f1a3b5c7d9',
  infra: 'd2e4f6a8b0c1d3e5f7a9b1c3d5e7f9a0b2c4d6e8'
};
const RULESET = 'fe8424185bbd58c6ce6a2f390823911941eb9e15d88cf551da3c297d32de48c4';

const REPOSITORIES = [
  { assetId: id(1), fullName: `${OWNER}/payments-api`, defaultBranch: 'main', private: true, selected: true },
  { assetId: id(2), fullName: `${OWNER}/website`, defaultBranch: 'main', private: false, selected: true },
  { assetId: id(3), fullName: `${OWNER}/mobile-app`, defaultBranch: 'develop', private: true, selected: true },
  { assetId: id(4), fullName: `${OWNER}/infra`, defaultBranch: 'main', private: true, selected: true },
  { assetId: id(5), fullName: `${OWNER}/docs`, defaultBranch: 'main', private: false, selected: false }
].map(one => ({ ...one, connectionId: CONNECTION, presence: 'listed', authorityId: null }));

const OVERVIEW = {
  provider: { name: 'github', app: 'nebulavisory-fixture-app' },
  connections: [{
    connectionId: CONNECTION, provider: 'github', installationId: 4100001, accountLogin: OWNER, accountKind: 'User', repositorySelection: 'selected',
    state: 'verified', reason: 'verified', verifiedAt: '2026-12-20T08:12:00Z', proofFresh: true
  }],
  repositories: REPOSITORIES
};

const EMPTY_OVERVIEW = { provider: { name: 'github', app: 'nebulavisory-fixture-app' }, connections: [], repositories: [] };

/* The plane's time when it answered: what a running scan's times are measured against. */
const OBSERVED = '2026-12-20T09:45:00Z';
/* A scan as the plane lists it (ScanView): attempts, the stage it is at and when, and where an attempt that did not succeed stopped. */
const view = (n, repo, commit, over) => ({
  scanId: scan(n), assetId: repo.assetId, fullName: repo.fullName, commit, findingCount: null, finishedAt: null, startedAt: null, listedAt: null,
  attempts: 1, maxAttempts: 3, stage: 'finished', progress: null, lastProgressAt: null, failedStage: null, retryAt: null, lapsedAt: null, observedAt: OBSERVED, ...over,
  stageAt: over.stageAt ?? over.finishedAt ?? null
});
const SCANS = {
  [id(1)]: [
    view(11, { assetId: id(1), fullName: `${OWNER}/payments-api` }, COMMIT.payments, { state: 'succeeded', reason: 'published', requestedAt: '2026-12-20T09:40:00Z',
      startedAt: '2026-12-20T09:40:04Z', listedAt: '2026-12-20T09:40:06Z', finishedAt: '2026-12-20T09:41:12Z', findingCount: 6 }),
    view(10, { assetId: id(1), fullName: `${OWNER}/payments-api` }, '7e1d3c5b9a0f2e4d6c8b0a1f3e5d7c9b1a3f5e70', { state: 'succeeded', reason: 'published',
      requestedAt: '2026-12-18T16:05:00Z', startedAt: '2026-12-18T16:05:03Z', listedAt: '2026-12-18T16:05:05Z', finishedAt: '2026-12-18T16:06:02Z', findingCount: 4 })
  ],
  [id(2)]: [
    /* Out of attempts: each of three stopped answering while the code was analysed. The partial result before it still stands. */
    view(22, { assetId: id(2), fullName: `${OWNER}/website` }, COMMIT.website, { state: 'failed', reason: 'attempts_spent', requestedAt: '2026-12-20T09:28:00Z',
      startedAt: '2026-12-20T09:28:05Z', listedAt: '2026-12-20T09:28:09Z', finishedAt: '2026-12-20T09:44:02Z', attempts: 3, failedStage: 'analysing' }),
    view(21, { assetId: id(2), fullName: `${OWNER}/website` }, COMMIT.website, { state: 'succeeded', reason: 'published', requestedAt: '2026-12-20T09:20:00Z',
      startedAt: '2026-12-20T09:20:02Z', listedAt: '2026-12-20T09:20:07Z', finishedAt: '2026-12-20T09:24:31Z', findingCount: 1 })
  ],
  [id(3)]: [
    view(31, { assetId: id(3), fullName: `${OWNER}/mobile-app` }, COMMIT.mobile, { state: 'failed', reason: 'source_unavailable', requestedAt: '2026-12-20T09:05:00Z',
      startedAt: '2026-12-20T09:05:02Z', listedAt: '2026-12-20T09:05:06Z', finishedAt: '2026-12-20T09:07:40Z', failedStage: 'reading' }),
    view(30, { assetId: id(3), fullName: `${OWNER}/mobile-app` }, COMMIT.mobile, { state: 'cancelled', reason: 'cancelled', requestedAt: '2026-12-19T15:12:00Z',
      startedAt: '2026-12-19T15:12:03Z', listedAt: '2026-12-19T15:12:08Z', finishedAt: '2026-12-19T15:13:30Z', failedStage: 'reading' })
  ],
  [id(4)]: [
    /* Its first attempt stopped answering while analysing; it may be claimed again once its backoff is over. */
    view(41, { assetId: id(4), fullName: `${OWNER}/infra` }, COMMIT.infra, { state: 'running', reason: 'running', requestedAt: '2026-12-20T09:31:00Z',
      startedAt: '2026-12-20T09:31:04Z', listedAt: '2026-12-20T09:31:09Z', stage: 'analysing', stageAt: '2026-12-20T09:33:40Z', failedStage: 'analysing',
      retryAt: '2026-12-20T09:45:30Z', lapsedAt: '2026-12-20T09:35:10Z', lastProgressAt: '2026-12-20T09:34:10Z' }),
    /* Stopped before it started: the repository's access changed while it waited. */
    view(40, { assetId: id(4), fullName: `${OWNER}/infra` }, COMMIT.infra, { state: 'fenced', reason: 'authority_changed', requestedAt: '2026-12-19T10:00:00Z',
      finishedAt: '2026-12-19T10:00:41Z' })
  ]
};

const coverage = ({ inTree, eligible, read, skipped = {}, complete, limits = [], classes, ineligible }) => ({
  filesInTree: inTree, eligible, read, unreadable: 0, skipped, treeTruncated: false, complete, limits, waived: 'listed', ...(classes ? { classes, ineligible } : {}),
  broker: {
    filesListed: inTree, entriesNotFollowed: 0, filesReserved: read, filesReleased: read, filesWithheld: 0, filesNotText: 0, filesUnavailable: 0,
    filesUnanswered: 0, bytesReserved: read * 4096, bytesReleased: read * 4096, findingsWithoutReleasedText: 0, treeTruncated: false, rulesetDigest: RULESET
  }
});

const FINDINGS = [
  {
    findingId: 'f-sql-orders', ruleId: 'uranus.code.sql-injection', category: 'code', severity: 'critical', verdict: 'confirmed',
    title: 'SQL query built from request input', why: 'The order id from the query string is joined into the SQL text, so a caller can change the query.',
    fix: 'Pass the id as a bound parameter of the query instead of joining it into the text.', path: 'src/orders/query.ts', line: 42,
    assetId: id(1), fullName: `${OWNER}/payments-api`, scanId: scan(11), commit: COMMIT.payments, trend: 'new', occurrences: 1, firstSeen: '2026-12-20T09:41:12Z',
    evidence: {
      v: 1, kind: 'traced', origin: 'query string', traceTruncated: false,
      trace: [
        { path: 'src/routes/orders.ts', line: 18, role: 'entrypoint', note: 'req.query.id is read' },
        { path: 'src/orders/service.ts', line: 7, role: 'propagation', note: 'passed on unchanged' },
        { path: 'src/orders/query.ts', line: 42, role: 'sink', note: 'joined into the SQL text' }
      ],
      reach: { method: 'GET', route: '/orders/:id', auth: 'guarded', framework: 'express' },
      standards: { cwe: 'CWE-89', cweName: 'SQL Injection', owasp: 'A03:2021', owaspName: 'Injection', top25: 3 }
    },
    disposition: null
  },
  {
    findingId: 'f-key-website', ruleId: 'uranus.secrets.private-key', category: 'secrets', severity: 'serious', verdict: 'confirmed',
    title: 'Private key committed to the repository', why: 'A PEM private key is in the tree at this commit. Anyone who can read the repository can read it.',
    fix: 'Revoke the key, issue a new one, and keep it in the deployment\'s secret store rather than the repository.', path: 'deploy/tls/site.pem', line: 1,
    assetId: id(2), fullName: `${OWNER}/website`, scanId: scan(21), commit: COMMIT.website, trend: 'first_scan', occurrences: 1, firstSeen: '2026-12-20T09:24:31Z',
    evidence: { v: 1, kind: 'fact', trace: [], subject: { credential: 'PEM private key' }, secret: { rule: 'private-key', count: 1, lines: [1] }, standards: { cwe: 'CWE-798', cweName: 'Use of Hard-coded Credentials', owasp: 'A07:2021', owaspName: 'Identification and Authentication Failures', top25: 18 } },
    disposition: null
  },
  {
    findingId: 'f-path-download', ruleId: 'SEC-022', category: 'code', severity: 'serious', verdict: 'needs-validation',
    title: 'A file path is taken from the request', why: 'The file name from the query string is joined into the path that is read and sent back.',
    fix: 'Resolve the path against the download folder and refuse any result outside it.', path: 'src/files/download.ts', line: 27,
    assetId: id(1), fullName: `${OWNER}/payments-api`, scanId: scan(11), commit: COMMIT.payments, trend: 'new', occurrences: 1, firstSeen: '2026-12-20T09:41:12Z',
    evidence: {
      v: 1, kind: 'traced', origin: 'query string', traceTruncated: false,
      trace: [
        { path: 'src/routes/files.ts', line: 11, role: 'entrypoint', note: 'req.query.name is read' },
        { path: 'src/files/download.ts', line: 21, role: 'propagation', note: 'compared with an empty string' },
        { path: 'src/files/download.ts', line: 27, role: 'sink', note: 'used in a file path' }
      ],
      reach: { method: 'GET', route: '/files/:name', auth: 'guarded', framework: 'express' },
      blocker: 'A test on the value runs first (src/files/download.ts:21); whether it rejects every unsafe value decides this.',
      check: 'Read the test at src/files/download.ts:21. It should accept only a fixed set of values, or refuse anything outside one.',
      standards: { cwe: 'CWE-22', cweName: 'Path Traversal', owasp: 'A01:2021', owaspName: 'Broken Access Control', top25: 5 }
    },
    disposition: null
  },
  {
    findingId: 'f-install-script', ruleId: 'uranus.supply-chain.remote-install', category: 'supply-chain', severity: 'serious', verdict: 'needs-validation',
    title: 'Install step runs a script fetched over the network', why: 'The CI pipeline pipes a downloaded script into a shell without checking what it is.',
    fix: 'Pin the script by its digest, or vendor it and review changes to it.', path: '.github/workflows/release.yml', line: 31,
    /* Seen by a scan before the earliest one listed here, so that its two days are over at this workspace's own moment, and not at a later clock's. */
    assetId: id(1), fullName: `${OWNER}/payments-api`, scanId: scan(11), commit: COMMIT.payments, trend: 'persisting', occurrences: 3, firstSeen: '2026-12-18T09:06:02Z',
    evidence: { v: 1, kind: 'pattern', trace: [], check: 'Confirm the URL is not one the project controls and versions.', standards: { cwe: 'CWE-494', cweName: 'Download of Code Without Integrity Check', owasp: 'A08:2021', owaspName: 'Software and Data Integrity Failures', top25: null } },
    disposition: null
  },
  {
    findingId: 'f-open-route', ruleId: 'uranus.access.unguarded-route', category: 'access', severity: 'warning', verdict: 'needs-validation',
    title: 'Route with no authentication guard', why: 'The refunds export route answers without any guard the surface map could find.',
    fix: 'Put the route behind the same guard as the other refund routes, or record why it is public.', path: 'src/routes/refunds.ts', line: 64,
    assetId: id(1), fullName: `${OWNER}/payments-api`, scanId: scan(11), commit: COMMIT.payments, trend: 'persisting', occurrences: 2, firstSeen: '2026-12-18T16:06:02Z',
    evidence: { v: 1, kind: 'surface', trace: [], reach: { method: 'GET', route: '/refunds/export', auth: 'open', framework: 'express' }, blocker: 'A guard applied by the platform in front of the service would not be visible here.' },
    disposition: null
  },
  {
    findingId: 'f-debug-log', ruleId: 'uranus.hygiene.debug-body-log', category: 'hygiene', severity: 'warning', verdict: 'confirmed',
    title: 'Request bodies written to the debug log', why: 'Every request body is logged at debug level, card numbers included.',
    fix: 'Log the fields that are needed, with card numbers masked.', path: 'src/middleware/log.ts', line: 12,
    assetId: id(1), fullName: `${OWNER}/payments-api`, scanId: scan(11), commit: COMMIT.payments, trend: 'persisting', occurrences: 2, firstSeen: '2026-12-18T16:06:02Z',
    evidence: null,
    disposition: { state: 'accepted_risk', reason: 'Debug level is off in production; tracked in the logging rework.', expiresAt: '2027-01-31T23:59:59Z', decidedAt: '2026-12-19T11:02:00Z', lapsed: false }
  },
  {
    findingId: 'f-md5-token', ruleId: 'uranus.code.weak-hash', category: 'code', severity: 'warning', verdict: 'needs-validation',
    title: 'Weak hash used for a token', why: 'MD5 is used where a token is derived.',
    fix: 'Use SHA-256 or an HMAC.', path: 'src/util/etag.ts', line: 9,
    assetId: id(1), fullName: `${OWNER}/payments-api`, scanId: scan(11), commit: COMMIT.payments, trend: 'persisting', occurrences: 2, firstSeen: '2026-12-18T16:06:02Z',
    evidence: null,
    /* Decided at the moment the activity's triage record says (event(2) below), so the two can be matched. */
    disposition: { state: 'false_positive', reason: 'An HTTP cache tag, not a secret.', expiresAt: null, decidedAt: '2026-12-20T09:43:00Z', lapsed: false }
  }
].map(one => ({ ...one, engineVersion: '3.0.0', ruleset: RULESET }));

const EMPTY_STANDING = { tracked: [], resolved: [], assetsScanned: 0, trackedTruncated: false, resolvedTruncated: false, assets: [], assetsTruncated: false };

const strip = finding => ({ findingId: finding.findingId, ruleId: finding.ruleId, category: finding.category, severity: finding.severity, verdict: finding.verdict,
  title: finding.title, why: finding.why, fix: finding.fix, path: finding.path, line: finding.line, evidence: finding.evidence ?? undefined });

const DETAILS = {
  [scan(11)]: { scan: SCANS[id(1)][0], findings: FINDINGS.filter(one => one.scanId === scan(11)).map(strip),
    coverage: coverage({ inTree: 412, eligible: 236, read: 236, skipped: { excluded: 176 }, complete: true, limits: ['dependency_advisories_incomplete'],
      classes: { manifests: { inTree: 6, released: 6 }, locks_and_pipelines: { inTree: 9, released: 9 }, application_source: { inTree: 168, released: 168 },
        supporting_source: { inTree: 41, released: 41 }, scripts_and_config: { inTree: 12, released: 12 } },
      ineligible: { excluded: 151, unsupported: 25 } }) },
  [scan(10)]: { scan: SCANS[id(1)][1], findings: FINDINGS.filter(one => one.firstSeen.startsWith('2026-12-18')).map(strip),
    coverage: coverage({ inTree: 405, eligible: 230, read: 230, skipped: { excluded: 175 }, complete: true, limits: ['dependency_advisories_not_checked'] }) },
  [scan(21)]: { scan: SCANS[id(2)][0], findings: FINDINGS.filter(one => one.scanId === scan(21)).map(strip),
    coverage: coverage({ inTree: 2840, eligible: 1904, read: 1200, skipped: { budget: 704, excluded: 936 }, complete: false, limits: ['skipped_budget', 'dependency_advisories_not_checked'],
      classes: { manifests: { inTree: 4, released: 4 }, locks_and_pipelines: { inTree: 7, released: 7 }, application_source: { inTree: 1611, released: 907 },
        supporting_source: { inTree: 230, released: 230 }, scripts_and_config: { inTree: 52, released: 52 } },
      ineligible: { excluded: 880, unsupported: 56 } }) },
  [scan(22)]: { scan: SCANS[id(2)][0], findings: [], coverage: null },
  [scan(31)]: { scan: SCANS[id(3)][0], findings: [], coverage: null },
  [scan(30)]: { scan: SCANS[id(3)][1], findings: [], coverage: null },
  [scan(41)]: { scan: SCANS[id(4)][0], findings: [], coverage: null },
  [scan(40)]: { scan: SCANS[id(4)][1], findings: [], coverage: null }
};

/* A scan as the assessment names it (findings.rs ScanRecord), and an asset's latest scan and latest that succeeded with its coverage in brief. */
const record = one => ({
  scanId: one.scanId, state: one.state, reason: one.reason, commit: one.commit, engine: 'uranus', engineVersion: '3.0.0', ruleset: 'uranus-3.0.0',
  rulesetDigest: RULESET, attempts: one.attempts ?? 1, maxAttempts: one.maxAttempts ?? 3, requestedAt: one.requestedAt,
  startedAt: one.startedAt, finishedAt: one.finishedAt, findingCount: one.findingCount, failedStage: one.failedStage, retryAt: one.retryAt, lapsedAt: one.lapsedAt
});
/* The days payments-api's audit policy file sets; every other repository sets none, so the defaults apply to it. */
const SLA = { [id(1)]: { critical: 3, serious: 2, warning: 60, source: 'repository' } };
const brief = (c, assetId) => ({
  complete: c.complete, limits: c.limits, eligible: c.eligible, read: c.read, unsupported: c.ineligible ? c.ineligible.unsupported : null, oversize: c.skipped.oversize ?? 0,
  unreadable: c.unreadable, sla: SLA[assetId] ?? null, waived: c.waived === 'listed'
});
/* Where each default branch was when it was last checked: payments-api's at the commit of its result, the rest not checked. */
const HEADS = { [id(1)]: { branch: 'main', sha: COMMIT.payments, checkedAt: '2026-12-20T10:15:00Z' } };
function assessed(repo) {
  const scans = SCANS[repo.assetId] ?? [];
  const succeeded = scans.find(one => one.state === 'succeeded');
  return {
    assetId: repo.assetId, fullName: repo.fullName, defaultBranch: repo.defaultBranch, presence: repo.presence, selected: repo.selected, authorityCurrent: repo.selected,
    known: repo.assetId === id(1) ? { affected: 1, possible: 1, current: true, ofLatest: true, all: true, compared: 'all', packages: 3 } : null, head: HEADS[repo.assetId] ?? null, latestScan: scans[0] ? record(scans[0]) : null,
    latestSucceeded: succeeded ? { ...record(succeeded), coverage: brief(DETAILS[succeeded.scanId].coverage, repo.assetId) } : null
  };
}

const STANDING = {
  tracked: FINDINGS,
  resolved: [
    { findingId: 'f-cors', ruleId: 'uranus.access.cors-any', severity: 'serious', title: 'Any origin may read responses', path: 'src/app.ts',
      assetId: id(1), fullName: `${OWNER}/payments-api`, firstSeen: '2026-12-11T09:00:00Z', lastSeen: '2026-12-18T16:06:02Z',
      state: 'no_longer_found', notFoundAt: '2026-12-20T09:41:12Z' },
    { findingId: 'f-token-site', ruleId: 'uranus.secrets.api-token', severity: 'serious', title: 'API token in a config file', path: 'config/site.json',
      assetId: id(2), fullName: `${OWNER}/website`, firstSeen: '2026-12-15T10:00:00Z', lastSeen: '2026-12-17T10:00:00Z',
      state: 'not_seen', notFoundAt: null }
  ],
  assetsScanned: 2, trackedTruncated: false, resolvedTruncated: false,
  assets: REPOSITORIES.filter(repo => repo.selected || SCANS[repo.assetId]).map(assessed), assetsTruncated: false
};

const at = minutes => new Date(Date.UTC(2026, 11, 20, 9, 45) - minutes * 60000).toISOString().replace('.000Z', 'Z');
/* An audit record; its id from its minute, so each is its own and the same on every read. A scan's own step says where the scan was. */
const SCAN_STAGE_OF = { tree_listed: 'listing', published: 'publishing', source_unavailable: 'reading', attempt_started: 'claimed', lease_lapsed: 'analysing',
  attempts_spent: 'analysing', cancelled: 'reading' };
const event = (minutes, stage, decision, reason, actor, repo = null, scanId = null, findingId = null) => ({
  at: at(minutes), stage, decision, reason, actor, assetId: repo ? repo.assetId : null, fullName: repo ? repo.fullName : null, scanId,
  eventId: `e0a1b2c3-0000-4000-8000-${String(minutes).padStart(12, '0')}`, scanStage: stage === 'scan' ? SCAN_STAGE_OF[reason] ?? null : null, findingId
});
const [payments, website, mobile, infra] = REPOSITORIES;
const ACTIVITY = {
  events: [
    event(1, 'scan', 'record', 'attempts_spent', 'service', website, scan(22)),
    event(2, 'triage', 'record', 'false_positive', 'you', payments, null, 'f-md5-token'),
    event(3, 'scan', 'record', 'lease_lapsed', 'service', infra, scan(41)),
    event(4, 'scan', 'record', 'published', 'service', payments, scan(11)),
    event(5, 'scan', 'record', 'tree_listed', 'service', payments, scan(11)),
    event(6, 'admission', 'allow', 'admitted', 'you', payments, scan(11)),
    event(9, 'scan', 'record', 'lease_lapsed', 'service', website, scan(22)),
    event(14, 'scan', 'record', 'attempt_started', 'service', infra, scan(41)),
    event(15, 'admission', 'allow', 'admitted', 'you', infra, scan(41)),
    event(17, 'scan', 'record', 'attempt_started', 'service', website, scan(22)),
    event(20, 'scan', 'record', 'published', 'service', website, scan(21)),
    event(25, 'admission', 'allow', 'admitted', 'you', website, scan(21)),
    event(38, 'scan', 'deny', 'source_unavailable', 'service', mobile, scan(31)),
    event(40, 'admission', 'allow', 'admitted', 'you', mobile, scan(31)),
    event(51, 'select', 'allow', 'granted', 'you', infra),
    event(52, 'select', 'allow', 'granted', 'you', mobile),
    event(53, 'select', 'allow', 'granted', 'you', website),
    event(54, 'select', 'allow', 'granted', 'you', payments),
    event(61, 'webhook', 'deny', 'unmatched', 'service'),
    event(90, 'verify', 'allow', 'verified', 'you'),
    event(95, 'connect', 'allow', 'verified', 'you')
  ],
  truncated: false,
  nextCursor: null
};

/* The features the hosted deployment serves in account mode (apps/api/src/composition/session-routes.ts). */
/*
 * Each selected repository's dependencies as the plane answers (ADR-114): payments-api allowed OSV and deps.dev, and one
 * of its packages has an advisory while another was past the scan's lookup quota; website gave no consent, so nothing
 * was asked; the others never had a succeeded scan. The BOM is served only where an inventory was published.
 */
const check = (status, complete = status === 'checked') => ({ status, lookupId: status === 'not_asked' ? null : 'lookup-osv-1', complete });
const pkg = (ordinal, name, version, advisory, advisories = [], over = {}) => ({
  ordinal, ecosystem: 'npm', name, version, purl: `pkg:npm/${name}@${version}`, source: 'lock', direct: true, dev: false, path: 'package-lock.json',
  advisory, advisories, licence: check(advisory.status === 'not_asked' ? 'not_asked' : 'checked'), registry: check('not_asked'), ...over
});
const inventory = (scanId, commitSha, kept, coverageComplete, coverageLimits = []) => ({
  scanId, commitSha, finishedAt: '2026-12-20T09:30:00Z', coverageComplete, coverageLimits, inventory: true, listed: kept, kept, publishedAt: '2026-12-20T09:29:58Z'
});
/* What the deployment's own feed of advisories says of payments-api (ADR-125): one it uses, one it may, and one withdrawn since. */
const known = (advisoryId, name, version, over = {}) => ({
  judgementId: `judged-${advisoryId}`, advisoryId, aliases: [], severity: 'high', summary: '', modified: '2026-12-18T00:00:00Z', ecosystem: 'npm', name, version, source: 'lock',
  direct: true, dev: false, path: 'package-lock.json', state: 'affected', uncertain: null, fixed: null, brought: 'inventory', stated: true, statedBy: 'osv', ofFeed: true, inFindings: false,
  since: '2026-12-20T09:30:03Z', endedAt: null, endedReason: null, ...over
});
const KNOWN = {
  feed: { name: 'OSV.dev', source: 'osv', asOf: '2026-12-20T00:00:00Z', takenAt: '2026-12-20T00:05:00Z', checkedAt: '2026-12-20T10:19:45Z', problem: null, old: false, lookedAt: true },
  judged: { scanId: scan(11), asOf: '2026-12-20T00:00:00Z', judgedAt: '2026-12-20T09:30:03Z', current: true, ofLatest: true, whole: true, components: 3, found: 2, kept: 2,
    uncovered: [], sources: [{ source: 'osv', ecosystem: 'npm', sha256: 'a'.repeat(64), asOf: '2026-12-20T00:00:00Z', complete: true, absent: 0 }] },
  found: [
    known('GHSA-35jh-r3h4-6jhm', 'lodash', '4.17.20', { aliases: ['CVE-2021-23337'], summary: 'Command injection in lodash', fixed: '4.17.21', inFindings: true }),
    known('GHSA-synt-hetc-0002', 'left-pad', '1.3.0', { severity: null, source: 'range', state: 'possible', uncertain: 'declared', direct: false, dev: true, path: 'tools/package.json' })
  ],
  ended: [known('GHSA-synt-hetc-0003', 'express', '4.21.2', { endedAt: '2026-12-20T09:30:03Z', endedReason: 'withdrawn' })]
};
const DEPENDENCIES = {
  [payments.assetId]: {
    known: KNOWN,
    consent: { sources: ['osv', 'deps_dev'], registry: false, decidedAt: '2026-12-19T12:00:00Z', byYou: true },
    scan: inventory(scan(11), COMMIT.payments, 3, true),
    components: [
      pkg(0, 'lodash', '4.17.20', check('checked'), ['GHSA-35jh-r3h4-6jhm']), pkg(1, 'express', '4.21.2', check('checked')),
      pkg(2, 'left-pad', '1.3.0', check('quota_exhausted'), [], { direct: false, dev: true })
    ],
    coverage: { checked: 2, quota_exhausted: 1 },
    lookups: [{ lookupId: 'lookup-osv-1', kind: 'osv_query', source: 'osv', status: 'checked', fromCache: false, askedAt: '2026-12-20T09:29:00Z',
      fetchedAt: '2026-12-20T09:29:01Z', httpStatus: 200, answerSha256: RULESET, expiresAt: '2026-12-21T09:29:01Z', fresh: true, subjects: 2 }]
  },
  [website.assetId]: {
    /* As the plane answers of a succeeded scan where the deployment was given no feed. */
    known: { feed: null, judged: null, found: [], ended: [] },
    consent: null,
    scan: inventory(scan(21), COMMIT.website, 1, false, ['skipped_budget']),
    components: [pkg(0, 'react', '18.3.1', check('not_asked'))], coverage: { not_asked: 1 }, lookups: []
  }
};
const dependencies = repo => ({ assetId: repo.assetId, fullName: repo.fullName, consent: null, scan: null, components: [], coverage: {}, lookups: [], known: null, ...DEPENDENCIES[repo.assetId] });
const sbom = one => ({
  bomFormat: 'CycloneDX', specVersion: '1.5', serialNumber: `urn:uuid:${one.scan.scanId}`, version: 1,
  metadata: { component: { type: 'application', 'bom-ref': 'asset', name: one.fullName, version: one.scan.commitSha } },
  components: one.components.map(c => ({ type: 'library', 'bom-ref': `component-${c.ordinal}`, name: c.name, version: c.version, purl: c.purl }))
});

/*
 * What changed between each repository's two latest succeeded scans (nv_authority_pg::changes): payments-api's two are
 * compared, with more modified paths than the plane names; website has one succeeded scan, the others none.
 */
const side = one => ({ scanId: one.scanId, commitSha: one.commit, finishedAt: one.finishedAt, listedAt: one.listedAt, treeTruncated: one.listedAt ? false : null });
const named = (count, name, notable = {}) => ({ count, workflows: 0, credentialNames: 0, ...notable, paths: Array.from({ length: Math.min(count, 100) }, (_, i) => name(i)) });
function changes(repo) {
  const [to, from] = (SCANS[repo.assetId] ?? []).filter(one => one.state === 'succeeded').map(side);
  const base = { assetId: repo.assetId, fullName: repo.fullName, from: from ?? null, to: to ?? null };
  if (!from) return { ...base, status: 'unknown', reason: 'fewer_than_two_scans', changes: null };
  return { ...base, status: 'compared', reason: null, changes: {
    added: named(2, i => ['src/routes/refunds.ts', 'src/routes/refunds.test.ts'][i]), removed: named(1, () => 'src/legacy/charge.js'),
    modified: named(103, i => `src/handlers/h${String(i).padStart(3, '0')}.ts`, { workflows: 2, credentialNames: 1 }), uncompared: named(1, () => 'vendor/sdk')
  } };
}

const REPOSITORY_FEATURES = ['assets', 'integrations', 'code-security', 'findings', 'reports', 'activity', 'neural'];
const SITE_FEATURES = ['sites', 'activity', 'neural'];
const HOSTED_FEATURES = [...REPOSITORY_FEATURES, 'sites'];

/*
 * Each repository's relationship document (ADR-116), as the plane writes it (test/fixtures/neural): payments-api a whole
 * one; website disconnected, its access unknown; infra holding only its newest 20 scans; docs never scanned;
 * mobile-app's read fails, so the page says so and asks again on request.
 */
const NEURAL = require('node:path').join(__dirname, '..', 'fixtures', 'neural');
const relationshipsOf = (file, assetId) => {
  const document = JSON.parse(require('node:fs').readFileSync(require('node:path').join(NEURAL, file), 'utf8')
    .replaceAll(id(1), assetId).replaceAll(id(2), assetId));
  /* The documents were recorded for another repository's name: each names its own here, as the plane would. */
  const named = REPOSITORIES.find(one => one.assetId === assetId);
  document.nodes = document.nodes.map(node => node.kind === 'repository' && named ? { ...node, label: named.fullName }
    : node.kind === 'connection' ? { ...node, label: OWNER } : node);
  return document;
};
const RELATIONSHIPS = {
  [id(1)]: relationshipsOf('relationships.json', id(1)),
  [id(2)]: relationshipsOf('relationships-disconnected.json', id(2)),
  [id(4)]: (() => {
    const document = relationshipsOf('relationships.json', id(4));
    document.limits = document.limits.map(bound => bound.part === 'scans' ? { ...bound, read: bound.cap, truncated: true } : bound);
    return document;
  })(),
  [id(5)]: (() => {
    const document = relationshipsOf('relationships.json', id(5));
    const kept = new Set(document.nodes.filter(node => node.kind === 'repository' || node.kind === 'connection').map(node => node.id));
    document.nodes = document.nodes.filter(node => kept.has(node.id));
    document.edges = document.edges.filter(edge => kept.has(edge.source) && kept.has(edge.target));
    document.limits = document.limits.map(bound => ({ ...bound, read: 0, truncated: false }));
    document.unknown = [{ part: 'findings', reason: 'no_succeeded_scan' }, { part: 'packages', reason: 'no_succeeded_scan' }];
    return document;
  })()
};

/*
 * Automatic scans as the plane keeps them (nv-control-plane's repo_watch.rs): none until an owner turns them on, and
 * each change answered with how all of them now stand. `push` is a push GitHub has told of since: its event, and the
 * scan it brought, queued or, with `state`, already ended; `end` ends the one under way. Null for an address that is
 * not one of these, or a scan no push brought.
 */
const PUSHED = ['e5a7c9b1d3f5e7a9c1b3d5f7e9a1c3b5d7f9e1a3', 'a1c3e5f7b9d1a3c5e7f9b1d3a5c7e9f1b3d5a7c9', 'b2d4f6a8c0e2b4d6f8a0c2e4b6d8f0a2c4e6b8d0', 'c4e6a8b0d2f4c6e8a0b2d4f6c8e0a2b4d6f8c0e2'];
function watchStore() {
  const held = new Map();
  /* The scans pushes brought to each repository, the latest first. */
  const brought = new Map();
  const queue = { workers: true, workerAskedAt: '2026-12-20T10:19:58Z', full: false, atOnce: 4 };
  const ok = body => ({ status: 200, body });
  const refused = (status, code, error) => ({ status, body: { code, error } });
  const store = (url, method = 'GET', body = null) => {
    const where = new URL(url, 'http://fixture.test');
    const standing = () => ok({ watches: [...held.values()].map(({ events, ...one }) => one), most: 50, looks: true, queue });
    if (where.pathname === '/api/code-security/v1/watches') return standing();
    const of = where.searchParams.get('assetId') ?? '';
    if (where.pathname === '/api/code-security/v1/scans' && method === 'GET' && brought.has(of)) return ok({ scans: [...brought.get(of), ...SCANS[of]], queue });
    const opened = [...brought.values()].flat().find(one => where.pathname === `/api/code-security/v1/scans/${one.scanId}`);
    if (opened && method === 'GET') return ok({ scan: opened, findings: [], coverage: null, queue });
    const one = /^\/api\/code-security\/v1\/assets\/([0-9a-f-]+)\/watch$/.exec(where.pathname);
    const repo = one && REPOSITORIES.find(each => each.assetId === one[1]);
    if (!one) return null;
    if (!repo) return refused(404, 'ASSET_NOT_FOUND', 'No such asset.');
    const was = held.get(repo.assetId);
    if (method === 'GET') return ok({ assetId: repo.assetId, events: was ? was.events : [] });
    const live = was && was.state !== 'ended' ? was : null;
    const put = one => { held.set(repo.assetId, one); return standing(); };
    if (method === 'DELETE') return live ? put({ ...live, state: 'ended', endedReason: 'owner', endedAt: '2026-12-20T10:20:00Z', nextLookAt: null }) : standing();
    if ('paused' in body) {
      if (!live) return refused(409, 'WATCH_NOT_ON', 'This repository\'s automatic scans are off or have ended. Turn them on first.');
      return put({ ...live, state: body.paused ? 'paused' : 'active', nextLookAt: body.paused ? null : '2026-12-20T10:20:00Z' });
    }
    if (!repo.selected) return refused(409, 'WATCH_NOT_SELECTED', 'Only the owner who selected this repository can turn on its automatic scans, while it is selected.');
    /* Approved again or changed, one that stands goes on as it is; otherwise it is a new one. */
    const base = live ?? {
      assetId: repo.assetId, fullName: repo.fullName, branch: repo.defaultBranch, state: 'active', lastLookAt: null, lastOutcome: null, failures: 0, nextLookAt: '2026-12-20T10:20:00Z',
      lastDeliveryAt: null, pending: 0, liveScanId: null, events: was ? was.events : [], endedReason: null, endedAt: null
    };
    return put({ ...base, onPush: body.onPush, every: body.every, approvedAt: '2026-12-20T10:20:00Z', expiresAt: '2027-03-20T10:20:00Z' });
  };
  const scansOf = assetId => brought.get(assetId) ?? [];
  const ended = { state: 'succeeded', reason: 'published', attempts: 1, stage: 'finished', finishedAt: '2026-12-20T10:20:30Z', findingCount: 0 };
  store.push = (assetId, state = 'queued') => {
    const was = held.get(assetId);
    const nth = scansOf(assetId).length;
    const at = seconds => `2026-12-20T10:2${nth}:${seconds}Z`;
    const live = state === 'queued';
    const scanned = view(12 + nth, { assetId, fullName: was.fullName }, PUSHED[nth], { state: 'queued', reason: 'admitted', trigger: 'push', attempts: 0, stage: 'queued',
      requestedAt: at(10), stageAt: at(10), observedAt: at(15), ...(live ? {} : ended) });
    brought.set(assetId, [scanned, ...scansOf(assetId)]);
    held.set(assetId, { ...was, lastLookAt: at(10), lastOutcome: 'scan_queued', lastDeliveryAt: at('08'), nextLookAt: live ? null : '2026-12-20T11:20:00Z', liveScanId: live ? scanned.scanId : null,
      events: [{ eventId: `d1b2c3d4-0000-4000-8000-00000000000${nth + 1}`, source: 'delivery', branch: was.branch, before: nth ? PUSHED[nth - 1] : COMMIT.payments, after: PUSHED[nth],
        occurredAt: at('07'), receivedAt: at('08'), state: 'settled', outcome: 'scan_queued', settledAt: at(10), scanId: scanned.scanId }, ...was.events] });
  };
  store.end = assetId => {
    const [latest, ...rest] = scansOf(assetId);
    brought.set(assetId, [{ ...latest, ...ended }, ...rest]);
    held.set(assetId, { ...held.get(assetId), liveScanId: null, nextLookAt: '2026-12-20T11:20:00Z' });
  };
  return store;
}

/*
 * Earlier results as the plane keeps them (nv-authority-pg's assurance_view.rs): a build of payments-api was qualified
 * on a runtime, with its core, which rests on something else, and with what is deployed not looked at; a scan claimed
 * for itself. `affect` is an advisory that names the runtime. As the plane does, it asks about the results a while after
 * a change and not at once: until `review`, or two reads later, what stood is told as not asked about. A record handed in
 * takes the place of the older result of the same check; a policy taken back recalls what was made under it. A record may
 * come in the envelope of its builder's signature, which is taken here as one that counts: the service itself verifies it.
 * `takeBack` is that builder's key taken back, and what passed by that signature is not known any more. What each
 * result rests on, what became of it and what the build is made of are told of one repository alone. Null for an address
 * that is not one of these.
 */
function assuranceStore() {
  const [payments, website, , , docs] = REPOSITORIES;
  const at = minute => `2026-12-20T10:${String(minute).padStart(2, '0')}:00Z`;
  const part = (layer, kind, name, version, foundIn, observedAt, signed = false) => ({ layer, kind, name, part: name, version, foundIn, watched: ['npm', 'pypi'].includes(kind), observedAt, signed });
  const records = [];
  let claims = [];
  let advisories = [];
  let minute = 1;
  /* How many reads until the plane has asked again; none while it has. */
  let due = 0;
  const change = (claim, state, because, replacedBy = null) => {
    minute += 1;
    const next = { seq: claim.changes.length + 1, at: at(minute), state, because, replacedBy };
    Object.assign(claim, { state, because, replacedBy, since: next.at, changes: [next, ...claim.changes] });
  };
  const counts = signature => signature?.standing === 'trusted';
  const runtime = claim => claim.restsOn.find(one => one.kind === 'npm' && one.name === 'node' && one.layer === 'installed');
  const reasons = claim => [
    ...(runtime(claim)?.version === '26.15.0' && advisories.length
      ? [{ why: 'advisory_affects', layer: 'installed', kind: 'npm', name: 'node', then: '26.15.0', advisory: 'GHSA-synt-hetc-node', fixed: '26.15.1' }] : []),
    ...(claim.revoked ? [{ why: 'policy_revoked', then: `release-gate ${claim.evidence.record.policyVersion}` }] : []),
    ...(claim.outcome === 'pass' && claim.evidence.record.signature && !counts(claim.evidence.record.signature)
      ? [{ why: 'signature_uncounted', then: claim.evidence.record.signature.signer, now: claim.evidence.record.signature.standing }] : []),
    ...claim.restsOn.filter(one => one.version === null).map(({ layer, kind, name, foundIn }) => ({ why: 'not_observed', layer, kind, name, foundIn }))
  ];
  /* Asks about every result again, as the plane does within seconds of a change. */
  const review = () => {
    due = 0;
    for (const claim of claims.filter(one => one.state !== 'replaced')) {
      const newer = claims.find(one => one !== claim && one.key === claim.key && one.observedAt > claim.observedAt);
      const because = reasons(claim);
      const changed = because.some(one => !['not_observed', 'signature_uncounted'].includes(one.why)) ? 'stale' : because.length ? 'unknown' : 'current';
      if (newer) change(claim, 'replaced', claim.because, newer.claimId);
      else if (claim.state !== changed || JSON.stringify(claim.because) !== JSON.stringify(because)) change(claim, changed, because);
    }
  };
  const take = (document, signer = null) => {
    const digest = String(records.length + 1).repeat(64);
    const record = {
      recordId: `4e1b2c3d-0000-4000-8000-00000000000${records.length + 1}`, name: document.name, digest, artifact: document.artifact ?? null, policyId: document.policy.id,
      policyVersion: document.policy.version, submittedAt: at(minute), byYou: true, revisionScanned: document.revision === COMMIT.payments,
      signature: signer && { signer, keyId: '5e'.repeat(32), receivedAt: at(minute), standing: 'trusted', since: at(minute), revokedSince: null, revokedWhy: null }
    };
    records.push({ record, document });
    const named = ({ layer, kind, name }) => document.components.find(one => one.layer === layer && one.kind === kind && one.name === name);
    claims = [...document.claims.map((one, n) => ({
      claimId: `3d1b2c3d-0000-4000-8000-0000000000${records.length}${n}`, key: one.key, title: one.title, scope: one.scope, outcome: one.outcome, revision: document.revision,
      engine: one.engine.name, engineVersion: one.engine.version, engineDigest: one.engine.digest, observedAt: document.observedAt, freshUntil: '2027-01-19T10:00:00Z',
      evidence: { scanId: null, record },
      restsOn: one.restsOn.map(named).map(({ layer, kind, name, version, foundIn }) => part(layer, kind, name, version, foundIn, document.observedAt, signer !== null)),
      state: null, since: null, because: [], replacedBy: null, changes: []
    })), ...claims];
    due = 2;
    return { status: 201, body: { recordId: record.recordId, again: false, ...(signer ? { signed: { by: [{ signer, keyId: record.signature.keyId }], others: [] } } : {}) } };
  };
  const parts = () => {
    const all = [...records].reverse().flatMap(({ record, document }) => document.components.map(one => part(one.layer, one.kind, one.name, one.version, one.foundIn, document.observedAt, counts(record.signature))));
    return [...new Map([...all].reverse().map(one => [`${one.layer} ${one.kind} ${one.name}`, one])).values()];
  };
  const told = (assetId, all) => {
    const known = one => (due && one.state === 'current' ? { ...one, state: null, since: null } : one);
    const shown = claims.filter(one => all || one.state !== 'replaced').map(({ revoked, ...one }) => known(all ? one : { ...one, restsOn: [], changes: [] }));
    return {
      assetId, fullName: payments.fullName, access: true, counted: true, asked: !due, reviewedAt: at(minute), recorded: true, uncompared: false, claims: shown, parts: all ? parts() : [], truncated: false, partsTruncated: false
    };
  };
  const feed = { name: 'OSV.dev', source: 'osv', asOf: '2026-12-20T06:00:00Z', takenAt: '2026-12-20T06:05:00Z', checkedAt: '2026-12-20T10:19:50Z', problem: null, old: false, lookedAt: true };
  const other = {
    assetId: website.assetId, fullName: website.fullName, access: true, counted: true, asked: true, reviewedAt: at(1), recorded: false, uncompared: false, parts: [], truncated: false, partsTruncated: false,
    claims: [{
      claimId: '3d1b2c3d-0000-4000-8000-000000000099', key: 'scan.code', title: 'No critical or serious finding in the code', scope: 'Part of the commit: its scan says what was left out.',
      outcome: 'unknown', revision: COMMIT.website, engine: 'uranus', engineVersion: '3.0.0', engineDigest: RULESET, observedAt: '2026-12-19T16:00:00Z', freshUntil: '2027-01-18T16:00:00Z',
      evidence: { scanId: scan(20), record: null }, restsOn: [], state: 'current', since: at(1), because: [], replacedBy: null, changes: []
    }]
  };
  /* A repository that was scanned and given up since: what was checked of it is kept, and no page counts it. */
  const [passed] = other.claims;
  const given = {
    ...other, assetId: docs.assetId, fullName: docs.fullName, access: false, counted: false,
    claims: [{ ...passed, claimId: '3d1b2c3d-0000-4000-8000-000000000098', outcome: 'pass', evidence: { scanId: scan(50), record: null }, state: 'unknown', because: [{ why: 'access_ended' }] }]
  };
  const store = (url, method = 'GET', body = null) => {
    const where = new URL(url, 'http://fixture.test').pathname;
    const said = assets => ({ status: 200, body: { feed, assets, advisories, truncated: false } });
    if (where === '/api/code-security/v1/assurance') {
      const answer = said([told(payments.assetId, false), other, given]);
      if (due === 1) review();
      else if (due) due -= 1;
      return answer;
    }
    if (where === `/api/code-security/v1/assets/${payments.assetId}/assurance`) return said([told(payments.assetId, true)]);
    if (where === `/api/code-security/v1/assets/${website.assetId}/assurance`) return said([other]);
    if (where === `/api/code-security/v1/assets/${docs.assetId}/assurance`) return said([given]);
    if (where === `/api/code-security/v1/assets/${payments.assetId}/assurance/records` && method === 'POST') {
      if (body.payloadType) return take(JSON.parse(Buffer.from(body.payload, 'base64').toString()).predicate.record, store.signer);
      if (body.schema !== 'nebulavisory.qualification/1') {
        return { status: 400, body: { code: 'ASSURANCE_RECORD_INVALID', error: 'This is not a qualification record in the form that is read here.' } };
      }
      const before = records.find(one => JSON.stringify(one.document) === JSON.stringify(body));
      return before ? { status: 200, body: { recordId: before.record.recordId, again: true } } : take(body);
    }
    if (where === '/api/code-security/v1/assurance/policies/revoke' && method === 'POST') {
      claims.filter(one => one.evidence.record?.policyVersion === body.policyVersion).forEach(one => { one.revoked = true; });
      due = 2;
      return { status: 200, body: { revoked: true, again: false } };
    }
    return null;
  };
  store.affect = () => {
    advisories = [{ id: 'GHSA-synt-hetc-node', aliases: ['CVE-2026-0000001'], severity: 'high', summary: 'Synthetic: a request can end the process', withdrawn: false }];
    due = 9;
  };
  store.review = review;
  store.signer = 'Release builder';
  store.takeBack = (revokedSince, revokedWhy) => {
    for (const { record } of records.filter(one => one.record.signature)) Object.assign(record.signature, { standing: 'revoked', since: at(minute), revokedSince, revokedWhy });
    due = 2;
  };
  take(qualification('2026-12-18T09:00:00Z', '26.15.0'));
  review();
  return store;
}

/* A qualification record: one build of a server and its core, on that runtime, and what was checked of it. */
function qualification(observedAt, node, version = 1) {
  const installed = { layer: 'installed', kind: 'npm', name: 'node', version: node, foundIn: 'node --version in the image' };
  const rust = { layer: 'installed', kind: 'toolchain', name: 'rust', version: '1.95.0', foundIn: 'native/rust-toolchain.toml' };
  const core = { layer: 'resolved', kind: 'source', name: 'native', version: '9f8e7d6c5b4a', foundIn: 'the tree of native/ at the commit' };
  const deployed = { layer: 'deployed', kind: 'npm', name: 'node', version: null, foundIn: 'nobody looked at what is deployed' };
  const check = (key, title, scope, outcome, on) => ({
    key, title, scope, outcome, engine: { name: 'release gate', version: '24', digest: null }, freshDays: 30, restsOn: on.map(({ layer, kind, name }) => ({ layer, kind, name }))
  });
  return {
    schema: 'nebulavisory.qualification/1', name: 'Release gate', revision: COMMIT.payments, artifact: `sha256:${'b'.repeat(64)}`, observedAt, policy: { id: 'release-gate', version },
    components: [
      { layer: 'declared', kind: 'npm', name: 'node', version: node, foundIn: '.nvmrc' }, installed, deployed, rust, core
    ],
    claims: [
      check('server.tests', 'The server\'s tests pass', '464 programs.', 'pass', [installed]),
      check('native.tests', 'The native core\'s tests pass', 'Both PostgreSQL versions.', 'pass', [rust, core]),
      check('deployed.runtime', 'What is deployed is what was checked', 'The runtime alone.', 'unknown', [deployed])
    ]
  };
}

/* What the first page is told, counted from what the other pages are (posture-fixture.js); a repository that is not this workspace's is refused, as the plane refuses it. */
const KNOWNS = Object.fromEntries(Object.entries(DEPENDENCIES).map(([assetId, one]) => [assetId, one.known]));
function posture(where, empty) {
  const [assetId, days] = [where.searchParams.get('assetId'), Number(where.searchParams.get('days') ?? 30)];
  if (assetId && (empty || !REPOSITORIES.some(one => one.assetId === assetId))) return { status: 404, body: { code: 'ASSET_NOT_FOUND', error: 'No such asset.' } };
  const told = empty ? { standing: EMPTY_STANDING, order: [] } : {
    standing: STANDING, order: REPOSITORIES.map(one => one.assetId), scans: Object.values(SCANS).flat(), knowns: KNOWNS, assurance: assuranceStore()('/api/code-security/v1/assurance').body.assets
  };
  return { status: 200, body: postureOf(told, { days, assetId }) };
}

/*
 * One question followed (ADR-129), as the plane writes it (test/fixtures/neural/investigation-*.json), of payments-api
 * alone: the advisory that names node@26.15.0 there, and the finding that was accepted as a risk and opened again.
 * Anything else asked about is nothing that this workspace holds, and is refused as the plane refuses it.
 */
const investigationOf = name => JSON.parse(require('node:fs').readFileSync(require('node:path').join(NEURAL, `investigation-${name}.json`), 'utf8'));
const INVESTIGATIONS = { named: investigationOf('named'), corrected: investigationOf('corrected'), finding: investigationOf('finding') };
function investigation(where, empty) {
  const [advisory, assetId, findingId] = ['advisory', 'assetId', 'findingId'].map(name => where.searchParams.get(name));
  const isHere = !empty && (!assetId || assetId === id(1));
  if (isHere && ['GHSA-synt-hetc-node', 'CVE-2026-0000001'].includes(advisory)) return { status: 200, body: INVESTIGATIONS.named };
  if (isHere && findingId === 'f-sql-orders') return { status: 200, body: INVESTIGATIONS.finding };
  return { status: 404, body: { code: 'ASSET_NOT_FOUND', error: 'Not found in this workspace.' } };
}

/*
 * The answer for an API address, or null when the address is not one of these. `empty` answers as a workspace that
 * has connected nothing yet.
 */
function answer(url, { empty = false } = {}) {
  const where = new URL(url, 'http://fixture.test');
  const ok = body => ({ status: 200, body });
  if (where.pathname === '/api/assets/v1/overview') return ok(empty ? EMPTY_OVERVIEW : OVERVIEW);
  if (where.pathname === '/api/code-security/v1/findings') return ok(empty ? EMPTY_STANDING : STANDING);
  if (where.pathname === '/api/code-security/v1/posture') return posture(where, empty);
  if (where.pathname === '/api/code-security/v1/investigation') return investigation(where, empty);
  if (where.pathname === '/api/assets/v1/activity') return ok(empty ? { events: [], truncated: false } : ACTIVITY);
  if (where.pathname === '/api/code-security/v1/scans') return ok({ scans: empty ? [] : SCANS[where.searchParams.get('assetId') ?? ''] ?? [] });
  const one = /^\/api\/code-security\/v1\/scans\/([0-9a-f-]+)$/.exec(where.pathname);
  if (one) return DETAILS[one[1]] ? ok(DETAILS[one[1]]) : { status: 404, body: {} };
  if (/\/decisions$/.test(where.pathname)) return ok({ decisions: [] });
  if (/\/assurance$/.test(where.pathname)) return empty ? ok({ feed: null, assets: [], advisories: [], truncated: false }) : assuranceStore()(url);
  const deps = /^\/api\/code-security\/v1\/assets\/([0-9a-f-]+)\/dependencies(\/sbom)?$/.exec(where.pathname);
  const repo = deps && REPOSITORIES.find(one => one.assetId === deps[1]);
  if (deps && !repo) return { status: 404, body: { code: 'ASSET_NOT_FOUND', error: 'No such asset.' } };
  if (repo && !deps[2]) return ok(dependencies(repo));
  if (repo) return DEPENDENCIES[repo.assetId] ? ok(sbom(dependencies(repo))) : { status: 404, body: { code: 'SBOM_UNAVAILABLE', error: 'No bill of materials.' } };
  const changed = /^\/api\/code-security\/v1\/assets\/([0-9a-f-]+)\/changes$/.exec(where.pathname);
  const asset = changed && REPOSITORIES.find(one => one.assetId === changed[1]);
  if (changed) return asset ? ok(changes(asset)) : { status: 404, body: { code: 'ASSET_NOT_FOUND', error: 'No such asset.' } };
  const related = /^\/api\/code-security\/v1\/assets\/([0-9a-f-]+)\/relationships$/.exec(where.pathname);
  if (related && !empty && related[1] === id(3)) {
    return { status: 503, body: { code: 'ASSETS_UNAVAILABLE', error: 'Connected assets are unavailable right now.' } };
  }
  if (related) {
    const document = empty ? null : RELATIONSHIPS[related[1]];
    return document ? ok(document) : { status: 404, body: { code: 'ASSET_NOT_FOUND', error: 'No such asset.' } };
  }
  return null;
}

module.exports = { answer, watchStore, assuranceStore, qualification, DEPENDENCIES, HOSTED_FEATURES, REPOSITORY_FEATURES, SITE_FEATURES, OVERVIEW, STANDING, ACTIVITY, SCANS, DETAILS, REPOSITORIES, RELATIONSHIPS, INVESTIGATIONS, OWNER };
