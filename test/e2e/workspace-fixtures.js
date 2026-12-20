// @ts-check
'use strict';

/*
 * A populated workspace, synthetic from end to end, for the workspace shell's browser tests and its screenshots:
 * one verified GitHub connection, five repositories of which three are selected, a finished scan with complete
 * coverage, a finished scan that read only part of its repository, a scan that failed, findings in every severity
 * and status, and the plane's activity. Every answer is in the form the native control plane writes it, so the
 * page's own readers (assets-model, scan-model, standing-model, activity-model) accept it. No name, id or
 * installation here is a real one.
 */

const OWNER = 'octo-owner';
const CONNECTION = '0f5c2a40-1a0b-4c2e-8f3d-0c5b6a7e8f01';
const id = n => `5a1b2c3d-0000-4000-8000-0000000000${String(n).padStart(2, '0')}`;
const scan = n => `9c1b2c3d-0000-4000-8000-0000000000${String(n).padStart(2, '0')}`;
const COMMIT = { payments: '3f9a1c27e0b84d6a9c1e5b7d2f4a8c6e1b3d5f70', website: 'b71e04d9a2c6f8e135a7c9d0e2f4b6a8c1d3e5f7', mobile: '0c4d6e8fa1b3c5d7e9f0a2b4c6d8e0f1a3b5c7d9' };
const RULESET = '5d8fdeabfc802efca7a5dff4f33aa5ffceef1dfe446e21f0f123ed913d1fcf7a';

const REPOSITORIES = [
  { assetId: id(1), fullName: `${OWNER}/payments-api`, defaultBranch: 'main', private: true, selected: true },
  { assetId: id(2), fullName: `${OWNER}/website`, defaultBranch: 'main', private: false, selected: true },
  { assetId: id(3), fullName: `${OWNER}/mobile-app`, defaultBranch: 'develop', private: true, selected: true },
  { assetId: id(4), fullName: `${OWNER}/infra`, defaultBranch: 'main', private: true, selected: false },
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

const SCANS = {
  [id(1)]: [
    { scanId: scan(11), assetId: id(1), fullName: `${OWNER}/payments-api`, commit: COMMIT.payments, state: 'succeeded', reason: 'published',
      requestedAt: '2026-12-20T09:40:00Z', finishedAt: '2026-12-20T09:41:12Z', findingCount: 5 },
    { scanId: scan(10), assetId: id(1), fullName: `${OWNER}/payments-api`, commit: '7e1d3c5b9a0f2e4d6c8b0a1f3e5d7c9b1a3f5e70', state: 'succeeded', reason: 'published',
      requestedAt: '2026-12-18T16:05:00Z', finishedAt: '2026-12-18T16:06:02Z', findingCount: 4 }
  ],
  [id(2)]: [
    { scanId: scan(21), assetId: id(2), fullName: `${OWNER}/website`, commit: COMMIT.website, state: 'succeeded', reason: 'published',
      requestedAt: '2026-12-20T09:20:00Z', finishedAt: '2026-12-20T09:24:31Z', findingCount: 1 }
  ],
  [id(3)]: [
    { scanId: scan(31), assetId: id(3), fullName: `${OWNER}/mobile-app`, commit: COMMIT.mobile, state: 'failed', reason: 'source_unavailable',
      requestedAt: '2026-12-20T09:05:00Z', finishedAt: '2026-12-20T09:07:40Z', findingCount: null }
  ]
};

const coverage = ({ inTree, eligible, read, skipped = {}, complete, limits = [] }) => ({
  filesInTree: inTree, eligible, read, unreadable: 0, skipped, treeTruncated: false, complete, limits,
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
    evidence: { v: 1, kind: 'fact', trace: [], standards: { cwe: 'CWE-798', cweName: 'Use of Hard-coded Credentials', owasp: 'A07:2021', owaspName: 'Identification and Authentication Failures', top25: 18 } },
    disposition: null
  },
  {
    findingId: 'f-install-script', ruleId: 'uranus.supply-chain.remote-install', category: 'supply-chain', severity: 'serious', verdict: 'needs-validation',
    title: 'Install step runs a script fetched over the network', why: 'The CI pipeline pipes a downloaded script into a shell without checking what it is.',
    fix: 'Pin the script by its digest, or vendor it and review changes to it.', path: '.github/workflows/release.yml', line: 31,
    assetId: id(1), fullName: `${OWNER}/payments-api`, scanId: scan(11), commit: COMMIT.payments, trend: 'persisting', occurrences: 2, firstSeen: '2026-12-18T16:06:02Z',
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
    disposition: { state: 'false_positive', reason: 'An HTTP cache tag, not a secret.', expiresAt: null, decidedAt: '2026-12-19T11:05:00Z', lapsed: false }
  }
].map(one => ({ ...one, engineVersion: '3.0.0', ruleset: RULESET }));

const EMPTY_STANDING = { tracked: [], resolved: [], assetsScanned: 0, trackedTruncated: false, resolvedTruncated: false, assets: [], assetsTruncated: false };

const strip = finding => ({ findingId: finding.findingId, ruleId: finding.ruleId, category: finding.category, severity: finding.severity, verdict: finding.verdict,
  title: finding.title, why: finding.why, fix: finding.fix, path: finding.path, line: finding.line, evidence: finding.evidence ?? undefined });

const DETAILS = {
  [scan(11)]: { scan: SCANS[id(1)][0], findings: FINDINGS.filter(one => one.scanId === scan(11)).map(strip),
    coverage: coverage({ inTree: 412, eligible: 236, read: 236, skipped: { excluded: 176 }, complete: true, limits: ['dependency_advisories_not_checked'] }) },
  [scan(10)]: { scan: SCANS[id(1)][1], findings: FINDINGS.filter(one => one.firstSeen.startsWith('2026-12-18')).map(strip),
    coverage: coverage({ inTree: 405, eligible: 230, read: 230, skipped: { excluded: 175 }, complete: true, limits: ['dependency_advisories_not_checked'] }) },
  [scan(21)]: { scan: SCANS[id(2)][0], findings: FINDINGS.filter(one => one.scanId === scan(21)).map(strip),
    coverage: coverage({ inTree: 2840, eligible: 1904, read: 1200, skipped: { budget: 704, excluded: 936 }, complete: false, limits: ['skipped_budget'] }) },
  [scan(31)]: { scan: SCANS[id(3)][0], findings: [], coverage: null }
};

/* A scan as the assessment names it (findings.rs ScanRecord), and an asset's latest scan and latest that succeeded with its coverage in brief. */
const record = one => ({
  scanId: one.scanId, state: one.state, reason: one.reason, commit: one.commit, engine: 'uranus', engineVersion: '3.0.0', ruleset: 'uranus-3.0.0',
  rulesetDigest: RULESET, attempts: one.attempts ?? 1, maxAttempts: one.maxAttempts ?? 3, requestedAt: one.requestedAt,
  startedAt: one.startedAt ?? one.requestedAt, finishedAt: one.finishedAt, findingCount: one.findingCount, failedStage: one.failedStage ?? null
});
const brief = c => ({ complete: c.complete, limits: c.limits, eligible: c.eligible, read: c.read, unsupported: null, oversize: c.skipped.oversize ?? 0, unreadable: c.unreadable });
function assessed(repo) {
  const scans = SCANS[repo.assetId] ?? [];
  const succeeded = scans.find(one => one.state === 'succeeded');
  return {
    assetId: repo.assetId, fullName: repo.fullName, defaultBranch: repo.defaultBranch, presence: repo.presence, selected: repo.selected,
    latestScan: scans[0] ? record(scans[0]) : null,
    latestSucceeded: succeeded ? { ...record(succeeded), coverage: brief(DETAILS[succeeded.scanId].coverage) } : null
  };
}

const STANDING = {
  tracked: FINDINGS,
  resolved: [
    { findingId: 'f-cors', ruleId: 'uranus.access.cors-any', severity: 'serious', title: 'Any origin may read responses', path: 'src/app.ts',
      assetId: id(1), fullName: `${OWNER}/payments-api`, lastSeen: '2026-12-18T16:06:02Z', latestComplete: true },
    { findingId: 'f-token-site', ruleId: 'uranus.secrets.api-token', severity: 'serious', title: 'API token in a config file', path: 'config/site.json',
      assetId: id(2), fullName: `${OWNER}/website`, lastSeen: '2026-12-17T10:00:00Z', latestComplete: false }
  ],
  assetsScanned: 2, trackedTruncated: false, resolvedTruncated: false,
  assets: REPOSITORIES.filter(repo => repo.selected || SCANS[repo.assetId]).map(assessed), assetsTruncated: false
};

const at = minutes => new Date(Date.UTC(2026, 11, 20, 9, 45) - minutes * 60000).toISOString().replace('.000Z', 'Z');
/* An audit record; its id from its minute, so each is its own and the same on every read. A scan's own step says where the scan was. */
const SCAN_STAGE_OF = { tree_listed: 'listing', published: 'publishing', source_unavailable: 'reading' };
const event = (minutes, stage, decision, reason, actor, repo = null, scanId = null) => ({
  at: at(minutes), stage, decision, reason, actor, assetId: repo ? repo.assetId : null, fullName: repo ? repo.fullName : null, scanId,
  eventId: `e0a1b2c3-0000-4000-8000-${String(minutes).padStart(12, '0')}`, scanStage: stage === 'scan' ? SCAN_STAGE_OF[reason] ?? null : null
});
const [payments, website, mobile] = REPOSITORIES;
const ACTIVITY = {
  events: [
    event(2, 'triage', 'record', 'false_positive', 'you', payments),
    event(4, 'scan', 'record', 'published', 'service', payments, scan(11)),
    event(5, 'scan', 'record', 'tree_listed', 'service', payments, scan(11)),
    event(6, 'admission', 'allow', 'admitted', 'you', payments, scan(11)),
    event(20, 'scan', 'record', 'published', 'service', website, scan(21)),
    event(25, 'admission', 'allow', 'admitted', 'you', website, scan(21)),
    event(38, 'scan', 'deny', 'source_unavailable', 'service', mobile, scan(31)),
    event(40, 'admission', 'allow', 'admitted', 'you', mobile, scan(31)),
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
const HOSTED_FEATURES = ['assets', 'integrations', 'code-security', 'findings', 'activity', 'reports'];

/*
 * The answer for an API address, or null when the address is not one of these. `empty` answers as a workspace that
 * has connected nothing yet.
 */
function answer(url, { empty = false } = {}) {
  const where = new URL(url, 'http://fixture.test');
  const ok = body => ({ status: 200, body });
  if (where.pathname === '/api/assets/v1/overview') return ok(empty ? EMPTY_OVERVIEW : OVERVIEW);
  if (where.pathname === '/api/code-security/v1/findings') return ok(empty ? EMPTY_STANDING : STANDING);
  if (where.pathname === '/api/assets/v1/activity') return ok(empty ? { events: [], truncated: false } : ACTIVITY);
  if (where.pathname === '/api/code-security/v1/scans') return ok({ scans: empty ? [] : SCANS[where.searchParams.get('assetId') ?? ''] ?? [] });
  const one = /^\/api\/code-security\/v1\/scans\/([0-9a-f-]+)$/.exec(where.pathname);
  if (one) return DETAILS[one[1]] ? ok(DETAILS[one[1]]) : { status: 404, body: {} };
  if (/\/decisions$/.test(where.pathname)) return ok({ decisions: [] });
  return null;
}

module.exports = { answer, HOSTED_FEATURES, OVERVIEW, STANDING, ACTIVITY, SCANS, DETAILS, REPOSITORIES, OWNER };
