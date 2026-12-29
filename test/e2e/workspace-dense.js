// @ts-check
'use strict';

/*
 * A workspace with much in it, made up from end to end, for the browser tests of the first page and for its pictures:
 * twelve repositories of two accounts that were scanned for months, with some seventy findings open. And three others:
 * a sparse one, one with nothing connected, and one whose service answers nothing.
 *
 * It is one history and not a set of answers. Scans, findings, decisions, advisories and earlier results are played
 * forward from a fixed seed; posture, trends, findings, dependencies, assurance, activity and sites are then counted
 * from it, by docs/reference/METRIC_CONTRACTS.md and in the form the native plane writes them. So a figure and the
 * list it leads to can be compared, and one that differs shows a fault in a page. Every name, id and advisory here is
 * made up, and so are the packages: no real one is said to have a fault.
 */
const { NOW, postureOf } = require('./posture-fixture.js');
const SITES = require('../fixtures/sites/sites.json');

const [MINUTE, HOUR, DAY] = [60_000, 3_600_000, 86_400_000];
const now = Date.parse(NOW);
const iso = at => `${new Date(at).toISOString().slice(0, 19)}Z`;
const sum = numbers => numbers.reduce((all, one) => all + one, 0);
const SEVERITIES = ['critical', 'serious', 'warning'];
const RULESET = 'fe8424185bbd58c6ce6a2f390823911941eb9e15d88cf551da3c297d32de48c4';
const RULES_CHANGED = now - 118 * DAY;

/* The same numbers at each run (mulberry32). */
function chance(seed) {
  let state = seed;
  return () => {
    state = (state + 0x6D2B79F5) | 0;
    let mixed = Math.imul(state ^ (state >>> 15), 1 | state);
    mixed = (mixed + Math.imul(mixed ^ (mixed >>> 7), 61 | mixed)) ^ mixed;
    return ((mixed ^ (mixed >>> 14)) >>> 0) / 4_294_967_296;
  };
}
const pick = (random, list) => list[Math.floor(random() * list.length)];
const hex = (random, length) => Array.from({ length }, () => Math.floor(random() * 16).toString(16)).join('');
/* Each value of a key once, in the order in which it is first met. */
function grouped(list, keyOf) {
  const groups = new Map();
  for (const one of list) groups.set(keyOf(one), [...(groups.get(keyOf(one)) ?? []), one]);
  return [...groups.values()];
}
const within = (sorted, share) => (sorted.length ? sorted[Math.max(Math.ceil(sorted.length * share) - 1, 0)] : null);

/* ---- What is made up --------------------------------------------------------------------------------- */

const CONNECTIONS = [
  { connectionId: '0f5c2a40-1a0b-4c2e-8f3d-0c5b6a7e8f11', accountLogin: 'octo-owner', accountKind: 'User', installationId: 4100011 },
  { connectionId: '0f5c2a40-1a0b-4c2e-8f3d-0c5b6a7e8f12', accountLogin: 'octo-platform', accountKind: 'Organization', installationId: 4100012 }
];
/*
 * Each repository: how many days ago it was first scanned, how often since, how many findings it began with and how
 * many come a day; how it stands now; and how its owner has it scanned on its own. `scale` is how much is found of it.
 */
const DENSE = [
  { name: 'payments-api', of: 0, code: 'ts', since: 190, every: 1.4, first: 16, daily: 0.32, now: 'whole', ago: 0.7, watch: 'push', files: 236, packages: 61 },
  { name: 'storefront-web', of: 0, code: 'ts', since: 190, every: 1.9, first: 13, daily: 0.26, now: 'whole', ago: 3, watch: 'push', files: 1904, packages: 118 },
  { name: 'identity-service', of: 0, code: 'go', since: 176, every: 2.2, first: 9, daily: 0.18, now: 'moved', ago: 19, watch: 'push', files: 318, packages: 44 },
  { name: 'mobile-app', of: 0, code: 'ts', since: 150, every: 3.4, first: 8, daily: 0.12, now: 'failed', ago: 1.5, watch: 'day', files: 742, packages: 87 },
  { name: 'ledger', of: 0, code: 'go', since: 190, every: 2.6, first: 5, daily: 0.05, now: 'whole', ago: 26, watch: 'day', files: 164, packages: 22 },
  { name: 'notifications', of: 0, code: 'py', since: 120, every: 5.2, first: 6, daily: 0.06, now: 'aged', ago: 37 * 24, watch: null, files: 91, packages: 31 },
  { name: 'infra', of: 1, code: 'tf', since: 184, every: 2, first: 10, daily: 0.19, now: 'running', ago: 8, watch: 'push', files: 412, packages: 9 },
  { name: 'data-pipeline', of: 1, code: 'py', since: 132, every: 2.8, first: 9, daily: 0.17, now: 'part', ago: 5, watch: 'push', files: 300, packages: 74 },
  { name: 'edge-gateway', of: 1, code: 'go', since: 96, every: 1.7, first: 7, daily: 0.16, now: 'whole', ago: 2, watch: 'push', files: 147, packages: 28 },
  { name: 'search-index', of: 1, code: 'go', since: 47, every: 2.3, first: 8, daily: 0.14, now: 'whole', ago: 12, watch: 'lost', files: 205, packages: 36 },
  { name: 'design-system', of: 1, code: 'ts', since: 72, every: 4.5, first: 3, daily: 0.04, now: 'whole', ago: 50, watch: null, files: 388, packages: 95 },
  { name: 'internal-tools', of: 1, code: 'py', since: null, watch: null },
  { name: 'docs', of: 0, code: 'ts', since: null, watch: null, isLeft: true },
  { name: 'sandbox', of: 1, code: 'ts', since: null, watch: null, isLeft: true }
];
const SPARSE = [
  { name: 'storefront', of: 0, code: 'ts', since: 9, every: 4, first: 3, daily: 0.2, now: 'whole', ago: 20, watch: null, files: 96, packages: 12 },
  { name: 'website', of: 0, code: 'ts', since: null, watch: null }
];

const rule = (ruleId, category, severity, verdict, title, why, fix, cwe, cweName) => ({ ruleId, category, severity, verdict, title, why, fix, standards: { cwe, cweName, owasp: null, owaspName: null, top25: null } });
const RULES = [
  rule('uranus.code.sql-injection', 'code', 'critical', 'confirmed', 'SQL query built from request input', 'A value from the request is joined into the text of a query, so a caller can change it.', 'Pass the value as a bound parameter.', 'CWE-89', 'SQL Injection'),
  rule('uranus.code.command', 'code', 'critical', 'confirmed', 'A shell command is built by string interpolation', 'The text of a command holds a value that a caller sends.', 'Call the program with a list of arguments and no shell.', 'CWE-78', 'OS Command Injection'),
  rule('uranus.secrets.cloud-key', 'secrets', 'critical', 'confirmed', 'Cloud access key committed to the repository', 'A key in the form of a cloud provider is in the tree at this commit.', 'Revoke the key and keep the next one in the deployment\'s secret store.', 'CWE-798', 'Use of Hard-coded Credentials'),
  rule('SEC-010', 'code', 'critical', 'needs-validation', 'Request input is executed as code', 'A value from the request reaches a function that runs text as code.', 'Read the value as data and act on what it says.', 'CWE-95', 'Eval Injection'),
  rule('uranus.access.admin-route', 'access', 'serious', 'needs-validation', 'Administrative route has no authorization check', 'The route changes settings and no guard on it was found.', 'Put it behind the guard of the other administrative routes.', 'CWE-862', 'Missing Authorization'),
  rule('SEC-022', 'code', 'serious', 'needs-validation', 'A file path is taken from the request', 'A name from the request is joined into the path that is read.', 'Resolve the path against its folder and refuse any other.', 'CWE-22', 'Path Traversal'),
  rule('uranus.code.ssrf', 'code', 'serious', 'needs-validation', 'A request is sent to an address taken from input', 'The address of an outgoing request comes from a caller.', 'Choose the address from a fixed list.', 'CWE-918', 'Server-Side Request Forgery'),
  rule('uranus.secrets.private-key', 'secrets', 'serious', 'confirmed', 'Private key committed to the repository', 'A PEM private key is in the tree at this commit.', 'Revoke it, issue another and keep that out of the repository.', 'CWE-798', 'Use of Hard-coded Credentials'),
  rule('uranus.supply-chain.remote-install', 'supply-chain', 'serious', 'needs-validation', 'Install step runs a script fetched over the network', 'A pipeline pipes a downloaded script into a shell.', 'Pin the script by its digest.', 'CWE-494', 'Download of Code Without Integrity Check'),
  rule('uranus.supply-chain.unpinned-action', 'supply-chain', 'serious', 'confirmed', 'Workflow action is not pinned to a commit', 'The action is named by a tag, which its owner can move.', 'Name it by its commit.', 'CWE-829', 'Inclusion of Functionality from Untrusted Control Sphere'),
  rule('uranus.code.mass-assignment', 'code', 'serious', 'confirmed', 'Every field of a request body is stored', 'The body is copied into a record without a list of fields.', 'Name the fields that a caller may set.', 'CWE-915', 'Improperly Controlled Modification of Object Attributes'),
  rule('uranus.access.cors-any', 'access', 'warning', 'confirmed', 'Any origin may read responses', 'The header that names who may read a response names everybody.', 'Name the origins that need it.', 'CWE-942', 'Permissive Cross-domain Policy'),
  rule('uranus.code.weak-hash', 'code', 'warning', 'needs-validation', 'Weak hash used for a token', 'MD5 is used where a token is derived.', 'Use SHA-256 or an HMAC.', 'CWE-328', 'Use of Weak Hash'),
  rule('uranus.hygiene.debug-body-log', 'hygiene', 'warning', 'confirmed', 'Request bodies written to the debug log', 'Every body is logged at debug level.', 'Log the fields that are needed.', 'CWE-532', 'Insertion of Sensitive Information into Log File'),
  rule('uranus.access.cookie-secure', 'access', 'warning', 'confirmed', 'Cookie is set without the Secure attribute', 'The cookie is sent over a connection that is not encrypted, too.', 'Set Secure on it.', 'CWE-614', 'Sensitive Cookie Without Secure Attribute'),
  rule('uranus.supply-chain.root-image', 'supply-chain', 'warning', 'confirmed', 'Container image runs as root', 'The image names no user, so its program runs as root.', 'Name a user without rights in the image.', 'CWE-250', 'Execution with Unnecessary Privileges'),
  rule('uranus.code.random', 'code', 'warning', 'needs-validation', 'Random value is not made for secrets', 'A value that looks like a secret comes from a plain random function.', 'Take it from the platform\'s source for secrets.', 'CWE-338', 'Use of Weak PRNG'),
  rule('uranus.access.open-redirect', 'access', 'warning', 'needs-validation', 'Redirect goes where the request says', 'The target of a redirect comes from a caller.', 'Allow only paths of this site.', 'CWE-601', 'Open Redirect')
];
/* How often a rule of each severity is met, and how much of what is found of it goes in a day. */
const SHARES = { critical: 0.11, serious: 0.37, warning: 0.52 };
const LEAVES = { critical: 0.075, serious: 0.03, warning: 0.016 };
const FILES = {
  ts: ['src/routes/orders.ts', 'src/routes/admin.ts', 'src/files/download.ts', 'src/http/session.ts', 'src/jobs/export.ts', 'src/db/query.ts', 'deploy/release.yml', 'src/lib/token.ts'],
  py: ['app/handlers/ingest.py', 'app/jobs/export.py', 'app/storage/files.py', 'app/auth/session.py', 'tools/release.py', 'app/db/query.py', 'Dockerfile'],
  go: ['internal/http/admin.go', 'internal/store/query.go', 'internal/files/serve.go', 'cmd/server/main.go', 'internal/auth/token.go', '.github/workflows/release.yml', 'Dockerfile'],
  tf: ['modules/network/main.tf', 'modules/storage/main.tf', 'scripts/bootstrap.sh', '.github/workflows/apply.yml', 'images/base/Dockerfile', 'modules/identity/main.tf']
};
const PACKAGES = ['northwind-http', 'leaf-yaml', 'quillparse', 'plume-session', 'tidepool', 'harbor-csv', 'copperline', 'mossdb-client', 'fernlog', 'paperkite', 'stonemill', 'inkwell-jwt'];
const ECOSYSTEM = { ts: 'npm', py: 'pypi', go: 'golang', tf: 'golang' };
const MANIFEST = { ts: 'package-lock.json', py: 'requirements.txt', go: 'go.sum', tf: 'go.sum' };
/* Advisories: whose package, how grave its own database calls it, since how many days it names one in use, and what became of that. */
const ADVISORIES = [
  { n: 1, package: 0, severity: 'critical', summary: 'Requests with two lengths are read as two requests', in: ['payments-api', 'storefront-web'], since: 11, fixed: '1.0.11' },
  { n: 2, package: 3, severity: 'high', summary: 'A session outlives its sign-out', in: ['storefront-web'], since: 24, fixed: '4.10.0' },
  { n: 3, package: 1, severity: 'high', summary: 'Nested aliases use memory without a bound', in: ['data-pipeline', 'infra'], since: 41, fixed: '2.4.1' },
  { n: 4, package: 11, severity: 'high', summary: 'A token without a signature is accepted', in: ['identity-service'], since: 5, fixed: '6.0.9', direct: true },
  { n: 5, package: 5, severity: 'moderate', summary: 'A quoted field can end the file early', in: ['data-pipeline', 'mobile-app'], since: 63, fixed: null },
  { n: 6, package: 8, severity: 'moderate', summary: 'Control characters are written to the log', in: ['payments-api', 'edge-gateway', 'search-index'], since: 19, fixed: '3.3.0' },
  { n: 7, package: 9, severity: 'low', summary: 'The version is told in a header', in: ['design-system'], since: 52, fixed: '4.6.0', dev: true },
  { n: 8, package: 6, severity: null, summary: 'Reading a truncated frame may not end', in: ['mobile-app'], since: 30, fixed: null, isPossible: true },
  { n: 9, package: 2, severity: 'high', summary: 'A long number takes quadratic time', in: ['payments-api'], since: 58, fixed: '7.0.2', ended: 9, why: 'not_declared' },
  { n: 10, package: 7, severity: 'moderate', summary: 'An error answer holds the query', in: ['ledger', 'identity-service'], since: 77, fixed: '6.6.0', ended: 27, why: 'not_declared' },
  { n: 11, package: 4, severity: 'low', summary: 'A pool can be emptied by one caller', in: ['search-index'], since: 36, fixed: null, ended: 15, why: 'withdrawn' },
  { n: 12, package: 10, severity: 'moderate', summary: 'A time zone name is used as a path', in: ['data-pipeline'], since: 14, fixed: '5.9.0' }
];
const FIRST_FEED = now - 81 * DAY;

/* ---- One repository, played forward ---------------------------------------------------------------- */

const FAILURES = [['failed', 'source_unavailable', 'reading'], ['failed', 'attempts_spent', 'analysing'], ['failed', 'source_unavailable', 'listing'], ['cancelled', 'cancelled', 'reading'], ['fenced', 'authority_changed', null]];
/* At this step a scan that is made up of so many does not come to a result; the first and the last ones are told apart. */
const SPOILT = 0.065;
const TRIGGERS = { push: ['push', 'push', 'push', 'catch_up', 'person'], day: ['schedule', 'schedule', 'schedule', 'person'], lost: ['push', 'push', 'person'] };

function play(spec, at) {
  const random = chance(20_262_181 + at * 7919);
  const assetId = `5a1b2c3d-0000-4000-8000-0000000002${String(at + 1).padStart(2, '0')}`;
  const { connectionId, accountLogin } = CONNECTIONS[spec.of];
  const repository = { assetId, fullName: `${accountLogin}/${spec.name}`, connectionId, spec, isSelected: !spec.isLeft, scans: [], results: [], decisions: [] };
  if (!spec.since) return repository;
  const [held, gone] = [new Map(), new Map()];
  let minted = 0;
  const mint = () => {
    const draw = random();
    const severity = draw < SHARES.critical ? 'critical' : draw < SHARES.critical + SHARES.serious ? 'serious' : 'warning';
    const of = pick(random, RULES.filter(one => one.severity === severity));
    minted += 1;
    return { ...of, findingId: `f-${spec.name}-${minted}`, path: pick(random, FILES[spec.code]), line: 8 + Math.floor(random() * 240) };
  };
  for (let n = 0; n < spec.first; n += 1) { const one = mint(); held.set(one.findingId, one); }

  const last = now - spec.ago * HOUR;
  const times = [];
  for (let next = now - spec.since * DAY + random() * 6 * HOUR; next < last - 6 * HOUR; next += spec.every * DAY * (0.4 + 1.2 * random())) if (![0, 6].includes(new Date(next).getUTCDay()) || random() < 0.25) times.push(next);
  times.push(last);
  /* A scan, taken after a wait and read for some minutes. */
  const scan = (requested, over) => {
    const [wait, run] = [2 + Math.floor(random() ** 3 * 90), Math.round(18 + spec.files / 22 + random() ** 2 * 80)];
    const started = requested + wait * 1000;
    const one = {
      scanId: `9c1b2c3d-0000-4000-8000-${String(at + 1).padStart(4, '0')}${String(repository.scans.length + 1).padStart(8, '0')}`, assetId, fullName: repository.fullName, commit: hex(random, 40),
      trigger: pick(random, TRIGGERS[spec.watch] ?? ['person']), requested, started, finished: started + run * 1000, state: 'succeeded', reason: 'published', failedStage: null, attempts: 1, ...over
    };
    repository.scans.push(one);
    return one;
  };
  let before = null;
  times.forEach((requested, nth) => {
    const isLast = nth === times.length - 1;
    const [state, reason, failedStage] = !isLast && nth > 1 && random() < SPOILT ? pick(random, FAILURES) : ['succeeded', 'published', null];
    if (state !== 'succeeded') { scan(requested, { state, reason, failedStage, attempts: reason === 'attempts_spent' ? 3 : 1, ...(failedStage ? {} : { started: null }) }); return; }
    const isWhole = isLast ? spec.now !== 'part' : random() > 0.05;
    const days = before ? (requested - before.requested) / DAY : 0;
    if (before && isWhole) {
      for (const one of [...held.values()]) if (random() < 1 - Math.exp(-LEAVES[one.severity] * days)) { held.delete(one.findingId); gone.set(one.findingId, one); }
      if (gone.size && random() < 0.07) { const one = pick(random, [...gone.values()]); gone.delete(one.findingId); held.set(one.findingId, one); }
      let came = spec.daily * days;
      while (came > 0) { if (random() < Math.min(1, came)) { const one = mint(); held.set(one.findingId, one); } came -= 1; }
    }
    const made = scan(requested, {});
    /* What reads a part of the repository does not see all that is there. */
    const findings = new Map([...held].filter(() => isWhole || random() > 0.12));
    const rules = made.finished < RULES_CHANGED ? 'b'.repeat(64) : RULESET;
    const isCompared = Boolean(before) && isWhole && before.isWhole && before.rules === rules;
    const earlier = new Set(repository.results.flatMap(one => [...one.findings.keys()]));
    const moved = isCompared ? [
      ...[...findings.values()].filter(one => !before.findings.has(one.findingId)).map(one => ({ how: earlier.has(one.findingId) ? 'back' : 'new', one })),
      ...[...before.findings.values()].filter(one => !findings.has(one.findingId)).map(one => ({ how: 'gone', one }))
    ] : [];
    before = { ...made, isWhole, rules, findings, moved, how: isCompared ? 'compared' : before ? 'not compared' : 'first', read: isWhole ? spec.files : Math.round(spec.files * 0.71) };
    repository.results.push(before);
  });
  if (spec.now === 'failed') scan(now - 0.9 * HOUR, { state: 'failed', reason: 'source_unavailable', failedStage: 'reading' });
  if (spec.now === 'running') scan(now - 4 * MINUTE, { state: 'running', reason: 'running', finished: null, trigger: 'push' });
  return repository;
}

/* What owners decided of some findings: those that stand, taken in order, each by a day on which it was known. */
const DECIDED = [['accepted_risk', 'Behind the internal gateway until it is rebuilt.', 60], ['false_positive', 'The value is a constant of this module.', null], ['accepted_risk', 'Replaced with the next release.', 25],
  ['false_positive', 'A cache tag, and no secret.', null], ['accepted_risk', 'Debug level is off where it runs.', 45], ['accepted_risk', 'Was to be gone by now.', -6], ['false_positive', 'The guard is applied by the platform.', null], ['open', 'Opened again: the gateway is gone.', null]];
function decide(repositories) {
  const known = repositories.flatMap(repository => {
    const latest = repository.results.at(-1);
    return latest ? [...latest.findings.values()].filter(one => one.severity !== 'critical').map(one => ({ repository, one, since: firstOf(repository, one.findingId) })) : [];
  }).filter(({ since }) => now - since > 12 * DAY);
  const step = Math.max(1, Math.floor(known.length / DECIDED.length));
  DECIDED.slice(0, known.length).forEach(([state, reason, left], nth) => {
    const { repository, one, since } = known[nth * step];
    const at = Math.max(since + 2 * DAY, now - (4 + nth * 7) * DAY - 3 * HOUR);
    repository.decisions.push({ findingId: one.findingId, state, reason, at, until: left === null ? null : now + left * DAY, one });
  });
}
const firstOf = (repository, findingId) => repository.results.find(one => one.findings.has(findingId)).finished;
/* Whether a decision holds a finding aside at a moment. */
const isAside = (repository, findingId, at) => repository.decisions.some(one => one.findingId === findingId && one.at <= at && one.state !== 'open' && (one.until === null || one.until > at));
const inForce = (repository, at) => repository.results.findLast(one => one.finished <= at) ?? null;

/* ---- In the plane's own forms ------------------------------------------------------------------------ */

const record = one => ({
  scanId: one.scanId, state: one.state, reason: one.reason, commit: one.commit, engine: 'uranus', engineVersion: '3.0.0', ruleset: 'uranus-3.0.0', rulesetDigest: one.rules ?? RULESET,
  attempts: one.attempts, maxAttempts: 3, requestedAt: iso(one.requested), startedAt: one.started ? iso(one.started) : null, finishedAt: one.finished ? iso(one.finished) : null,
  findingCount: one.findings ? one.findings.size : null, failedStage: one.failedStage, retryAt: null, lapsedAt: null
});
const viewOf = (repository, one) => {
  const result = repository.results.find(each => each.scanId === one.scanId);
  return {
    ...record(result ?? one), assetId: repository.assetId, fullName: repository.fullName, trigger: one.trigger, listedAt: one.started ? iso(one.started + 3000) : null, observedAt: NOW,
    stage: one.finished ? 'finished' : 'analysing', stageAt: iso(one.finished ?? one.started + 40_000), progress: null, lastProgressAt: one.finished ? null : iso(now - 20_000)
  };
};
const SLA = { critical: 7, serious: 30, warning: 90, source: 'default' };
const OWN_SLA = { critical: 3, serious: 14, warning: 60, source: 'repository' };
const slaOf = ({ spec }) => (spec.name === 'payments-api' ? OWN_SLA : SLA);
const briefOf = (repository, one) => ({
  complete: one.isWhole, limits: one.isWhole ? [] : ['skipped_budget'], eligible: repository.spec.files, read: one.read, unsupported: Math.round(repository.spec.files / 24),
  oversize: repository.spec.files > 1000 ? 2 : 0, unreadable: 0, sla: slaOf(repository), waived: true
});
const coverageOf = (repository, one) => {
  const { eligible, read, limits, unsupported, oversize } = briefOf(repository, one);
  const inTree = Math.round(eligible * 1.6);
  return {
    filesInTree: inTree, eligible, read, unreadable: 0, skipped: { excluded: inTree - eligible - unsupported, ...(read < eligible ? { budget: eligible - read } : {}), oversize }, treeTruncated: false, complete: one.isWhole, limits, waived: 'listed',
    classes: { manifests: { inTree: 4, released: 4 }, application_source: { inTree: eligible - 4, released: read - 4 } }, ineligible: { excluded: inTree - eligible - unsupported, unsupported },
    broker: {
      filesListed: inTree, entriesNotFollowed: 0, filesReserved: read, filesReleased: read, filesWithheld: 0, filesNotText: 0, filesUnavailable: 0, filesUnanswered: 0, bytesReserved: read * 4096, bytesReleased: read * 4096,
      findingsWithoutReleasedText: 0, treeTruncated: false, rulesetDigest: RULESET
    }
  };
};
const plain = ({ findingId, ruleId, category, severity, verdict, title, why, fix, path, line, standards }) =>
  ({ findingId, ruleId, category, severity, verdict, title, why, fix, path, line, evidence: { v: 1, kind: category === 'secrets' ? 'fact' : 'pattern', trace: [], standards } });

function trackedOf(repository) {
  const latest = repository.results.at(-1);
  const earlier = repository.results.at(-2);
  return latest ? [...latest.findings.values()].map(one => {
    const decision = repository.decisions.find(each => each.findingId === one.findingId);
    const [seen, wasThere] = [repository.results.filter(each => each.findings.has(one.findingId)), earlier?.findings.has(one.findingId)];
    const since = seen.length > 1 ? 'returned' : latest.how === 'compared' ? 'new' : 'first_reported';
    return {
      ...plain(one), assetId: repository.assetId, fullName: repository.fullName, scanId: latest.scanId, commit: latest.commit, engineVersion: '3.0.0', ruleset: RULESET, firstSeen: iso(seen[0].finished),
      occurrences: seen.length, trend: !earlier ? 'first_scan' : wasThere ? 'persisting' : since,
      disposition: decision ? { state: decision.state, reason: decision.reason, expiresAt: decision.until ? iso(decision.until) : null, decidedAt: iso(decision.at), lapsed: decision.until !== null && decision.until <= now } : null
    };
  }) : [];
}
function resolvedOf(repository) {
  const latest = repository.results.at(-1);
  const recent = repository.results.slice(-20);
  const seen = new Map(recent.flatMap(result => [...result.findings.values()].map(one => [one.findingId, { one, last: result }])));
  return [...seen.values()].filter(({ one }) => !latest.findings.has(one.findingId)).map(({ one, last }) => {
    const without = repository.results.find(each => each.finished > last.finished && each.isWhole);
    return {
      findingId: one.findingId, ruleId: one.ruleId, severity: one.severity, title: one.title, path: one.path, assetId: repository.assetId, fullName: repository.fullName, firstSeen: iso(firstOf(repository, one.findingId)),
      lastSeen: iso(last.finished), state: without ? 'no_longer_found' : 'not_seen', notFoundAt: without ? iso(without.finished) : null
    };
  });
}

/* ---- Packages and the advisories that name them ------------------------------------------------------ */

const FEED = { name: 'OSV.dev', source: 'osv', asOf: '2026-12-20T04:00:00Z', takenAt: '2026-12-20T04:05:00Z', checkedAt: '2026-12-20T10:19:45Z', problem: null, old: false, lookedAt: true };
const purl = (ecosystem, name, version) => `pkg:${ecosystem}/${name}@${version}`;
const versionIn = (repository, nth) => `${1 + (nth % 6)}.${(nth * 3) % 11}.${(repository.spec.packages + nth) % 9}`;
function matchesOf(repository) {
  return ADVISORIES.filter(one => one.in.includes(repository.spec.name)).map(one => {
    const ecosystem = ECOSYSTEM[repository.spec.code];
    return {
      judgementId: `judged-${one.n}-${repository.spec.name}`, advisoryId: `GHSA-synt-hetc-${String(one.n).padStart(4, '0')}`, aliases: [`CVE-2026-90${String(one.n).padStart(3, '0')}`], severity: one.severity, summary: one.summary,
      modified: iso(now - one.since * DAY), ecosystem, name: PACKAGES[one.package], version: versionIn(repository, one.package), source: one.isPossible ? 'range' : 'lock', direct: one.direct ?? one.n % 2 === 0, dev: Boolean(one.dev),
      path: MANIFEST[repository.spec.code], state: one.isPossible ? 'possible' : 'affected', uncertain: one.isPossible ? 'declared' : null, fixed: one.fixed, brought: 'advisory', stated: true, statedBy: 'osv', ofFeed: true, inFindings: false,
      since: iso(now - one.since * DAY + 2 * HOUR), endedAt: one.ended ? iso(now - one.ended * DAY + 5 * HOUR) : null, endedReason: one.why ?? null
    };
  });
}
function knownOf(repository) {
  const latest = repository.results.at(-1);
  if (!latest) return null;
  const all = matchesOf(repository);
  const found = all.filter(one => !one.endedAt);
  const isCurrent = repository.spec.now !== 'aged';
  return {
    feed: FEED, found, ended: all.filter(one => one.endedAt),
    judged: {
      scanId: latest.scanId, asOf: FEED.asOf, judgedAt: iso(now - 5 * HOUR), current: isCurrent, ofLatest: true, whole: latest.isWhole, components: repository.spec.packages, found: found.length, kept: found.length,
      uncovered: latest.isWhole ? [] : [0, 1], sources: [{ source: 'osv', ecosystem: ECOSYSTEM[repository.spec.code], sha256: 'a'.repeat(64), asOf: FEED.asOf, complete: true, absent: 0 }]
    }
  };
}
const ids = list => new Set(list.map(one => one.advisoryId)).size;
function countOf(known) {
  const affected = known.found.filter(one => one.state === 'affected');
  return { affected: ids(affected), possible: ids(known.found) - ids(affected), current: known.judged.current, ofLatest: known.judged.ofLatest, all: true, compared: known.judged.uncovered.length ? 'some' : 'all', packages: known.judged.components };
}
function dependenciesOf(repository) {
  const [latest, known, ecosystem] = [repository.results.at(-1), knownOf(repository), ECOSYSTEM[repository.spec.code]];
  const base = { assetId: repository.assetId, fullName: repository.fullName, consent: null, scan: null, components: [], coverage: {}, lookups: [], known };
  if (!latest) return base;
  const isAsked = repository.spec.watch === 'push';
  const check = { status: isAsked ? 'checked' : 'not_asked', lookupId: isAsked ? 'lookup-osv-1' : null, complete: isAsked };
  const components = Array.from({ length: repository.spec.packages }, (_, n) => {
    const name = PACKAGES[n] ?? `${PACKAGES[n % PACKAGES.length]}-${pick(chance(n + 1), ['core', 'types', 'utils', 'plugin', 'cli'])}-${n}`;
    const version = versionIn(repository, n);
    return { ordinal: n, ecosystem, name, version, purl: purl(ecosystem, name, version), source: 'lock', direct: n % 4 === 0, dev: n % 7 === 6, path: MANIFEST[repository.spec.code], advisory: check, advisories: [], licence: check, registry: { status: 'not_asked', lookupId: null, complete: false } };
  });
  return {
    ...base, components, coverage: { [check.status]: components.length },
    consent: isAsked ? { sources: ['osv', 'deps_dev'], registry: false, decidedAt: iso(now - 60 * DAY), byYou: true } : null,
    scan: { scanId: latest.scanId, commitSha: latest.commit, finishedAt: iso(latest.finished), coverageComplete: latest.isWhole, coverageLimits: latest.isWhole ? [] : ['skipped_budget'], inventory: true, listed: components.length, kept: components.length, publishedAt: iso(latest.finished) },
    lookups: isAsked ? [{ lookupId: 'lookup-osv-1', kind: 'osv_query', source: 'osv', status: 'checked', fromCache: false, askedAt: iso(latest.finished - 9000), fetchedAt: iso(latest.finished - 8000), httpStatus: 200, answerSha256: RULESET, expiresAt: iso(latest.finished + DAY), fresh: true, subjects: components.length }] : []
  };
}

/* ---- Earlier results ----------------------------------------------------------------------------------- */

/* A record of a build and what it says of it: how many checks stand as it states them, and what became of the others. */
const RECORDS = {
  'payments-api': { name: 'Release gate', at: 9, checks: [['server.tests', 'The server\'s tests pass'], ['native.tests', 'The native core\'s tests pass'], ['image.build', 'The image is built from the commit'], ['load', 'The service answers under load'], ['restore', 'A backup comes back']], stale: { load: 'component_changed' } },
  'identity-service': { name: 'Release gate', at: 16, checks: [['server.tests', 'The server\'s tests pass'], ['sign-in', 'Signing in and out holds'], ['migrations', 'Every migration runs'], ['deployed.runtime', 'What is deployed is what was checked']], stale: { 'server.tests': 'advisory_affects', 'sign-in': 'advisory_affects' }, unseen: 'deployed.runtime' },
  ledger: { name: 'Quarterly review', at: 22, checks: [['balances', 'The books balance after a replay'], ['server.tests', 'The server\'s tests pass'], ['access', 'Roles were gone through']], stale: {} }
};
/* Whose record came with a signature that counts, and by whom. */
const SIGNED_BY = { 'payments-api': 'release-pipeline' };
function claimsOf(repository) {
  const latest = repository.results.at(-1);
  if (!latest) return [];
  const [grave, matches, index] = [[...latest.findings.values()].filter(one => one.severity !== 'warning'), matchesOf(repository).filter(one => !one.endedAt), Number(repository.assetId.slice(-2))];
  const of = (n, over) => ({
    claimId: `3d1b2c3d-0000-4000-8000-00000002${String(index).padStart(2, '0')}${String(n).padStart(2, '0')}`, scope: 'The commit that was scanned.', revision: latest.commit, engine: 'uranus', engineVersion: '3.0.0', engineDigest: RULESET,
    observedAt: iso(latest.finished), freshUntil: iso(latest.finished + 30 * DAY), evidence: { scanId: latest.scanId, record: null }, restsOn: [], state: 'current', since: iso(latest.finished), because: [], replacedBy: null, changes: [], ...over
  });
  const outcome = bad => (!latest.isWhole ? 'unknown' : bad ? 'fail' : 'pass');
  const aged = repository.spec.now === 'aged' ? { state: 'stale', because: [{ why: 'aged' }] } : {};
  const moved = repository.spec.now === 'moved' ? { state: 'stale', because: [{ why: 'revision_moved', then: latest.commit, now: 'd'.repeat(40) }] } : {};
  const fresh = matches.find(one => one.severity === 'critical' || one.severity === 'high');
  const own = [
    of(1, { key: 'scan.code', title: 'No critical or serious finding in the code', outcome: outcome(grave.some(one => one.category !== 'supply-chain')), ...aged, ...moved }),
    of(2, { key: 'scan.supply', title: 'No critical or serious finding in the pipelines', outcome: outcome(grave.some(one => one.category === 'supply-chain')), ...aged }),
    of(3, { key: 'scan.dependencies', title: 'No critical or serious finding about its packages', outcome: outcome(false),
      ...(fresh ? { state: 'stale', because: [{ why: 'advisory_affects', layer: 'resolved', kind: fresh.ecosystem, name: fresh.name, then: fresh.version, advisory: fresh.advisoryId, fixed: fresh.fixed }] } : aged) })
  ];
  const paper = RECORDS[repository.spec.name];
  if (!paper) return own;
  const record = { recordId: `4e1b2c3d-0000-4000-8000-0000000002${String(index).padStart(2, '0')}`, name: paper.name, digest: String(index % 10).repeat(64), artifact: `sha256:${'c'.repeat(64)}`, policyId: 'release-gate', policyVersion: 4, submittedAt: iso(now - paper.at * DAY), byYou: true, revisionScanned: true,
    signature: SIGNED_BY[repository.spec.name] ? { signer: SIGNED_BY[repository.spec.name], keyId: 'e'.repeat(64), receivedAt: iso(now - paper.at * DAY), standing: 'trusted', since: iso(now - paper.at * DAY), revokedSince: null, revokedWhy: null } : null };
  return [...own, ...paper.checks.map(([key, title], nth) => {
    const why = paper.stale[key];
    const unseen = paper.unseen === key ? { outcome: 'unknown', state: 'unknown', because: [{ why: 'not_observed', layer: 'deployed', kind: 'image', name: 'server', foundIn: 'nobody looked at what is deployed' }] } : {};
    return of(10 + nth, {
      key, title, scope: 'As the record says.', outcome: 'pass', engine: 'release gate', engineVersion: '24', engineDigest: null, observedAt: record.submittedAt, freshUntil: iso(now + (90 - paper.at) * DAY), evidence: { scanId: null, record },
      since: record.submittedAt, ...(why ? { state: 'stale', since: iso(now - 5 * DAY), because: [why === 'advisory_affects' ? { why, layer: 'installed', kind: 'golang', name: 'inkwell-jwt', then: '6.0.1', advisory: 'GHSA-synt-hetc-0004', fixed: '3.1.2' } : { why, layer: 'installed', kind: 'npm', name: 'fernlog', then: '0.13.2', now: '0.13.9' }] } : {}), ...unseen
    });
  })];
}
const assuredOf = repository => ({
  assetId: repository.assetId, fullName: repository.fullName, access: true, counted: repository.isSelected, asked: true, reviewedAt: iso(now - 11 * MINUTE), recorded: Boolean(RECORDS[repository.spec.name]), uncompared: false,
  claims: claimsOf(repository), parts: [], truncated: false, partsTruncated: false
});
/* What became of earlier results over the days, as the audit has it: how many were recalled, stood again or were taken back, and what was written down. */
const RECALLS = [[74, 'payments-api', 2, 0], [71, 'payments-api', 0, 2], [58, 'data-pipeline', 1, 0], [41, 'infra', 1, 0], [41, 'data-pipeline', 1, 0], [27, 'ledger', 0, 1], [24, 'storefront-web', 1, 0], [19, 'edge-gateway', 1, 0], [18, 'edge-gateway', 0, 1],
  [11, 'payments-api', 1, 0], [11, 'storefront-web', 1, 0], [9, 'payments-api', 0, 1], [5, 'identity-service', 3, 0], [3, 'payments-api', 1, 0]];

/* ---- How they are followed ------------------------------------------------------------------------------ */

const isFollowed = ({ isSelected, spec: { watch } }) => isSelected && (watch === 'push' || watch === 'day');
function watchOf(repository) {
  const { spec: { watch }, assetId, fullName } = repository;
  if (!watch) return null;
  const isLost = watch === 'lost';
  const running = repository.scans.find(one => one.state === 'running');
  return {
    assetId, fullName, branch: 'main', state: isLost ? 'ended' : 'active', onPush: watch !== 'day', every: watch === 'day' ? 'day' : null, approvedAt: iso(now - 61 * DAY), expiresAt: iso(now + (isLost ? -2 : 29) * DAY),
    endedReason: isLost ? 'expired' : null, endedAt: isLost ? iso(now - 2 * DAY) : null, lastLookAt: iso(now - (isLost ? 49 * HOUR : 6 * MINUTE)), lastOutcome: 'unchanged', failures: 0, nextLookAt: isLost || running ? null : iso(now + 54 * MINUTE),
    lastDeliveryAt: watch === 'day' ? null : iso(now - 3 * HOUR), pending: 0, liveScanId: running?.scanId ?? null
  };
}

/* ---- The answers ------------------------------------------------------------------------------------------ */

/* When a day begins in a zone. */
function dayStart(day, zone) {
  const utc = Date.parse(`${day}T00:00:00Z`);
  const ahead = at => {
    const parts = Object.fromEntries(new Intl.DateTimeFormat('en-GB', { timeZone: zone, hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' }).formatToParts(at).map(one => [one.type, Number(one.value)]));
    return Date.UTC(parts.year, parts.month - 1, parts.day, parts.hour, parts.minute, parts.second) - at;
  };
  return utc - ahead(utc - ahead(utc));
}
const dayIn = (at, zone) => new Intl.DateTimeFormat('en-CA', { timeZone: zone }).format(at);
const later = (day, days) => new Date(Date.parse(`${day}T00:00:00Z`) + days * DAY).toISOString().slice(0, 10);

/* The buckets of a period: its days, or weeks counted back from its end; null for one that may not be asked for. */
function periodOf(query) {
  const zone = query.get('zone') ?? 'UTC';
  try { Intl.DateTimeFormat('en', { timeZone: zone }); } catch { return null; }
  const today = dayIn(now, zone);
  const [from, to] = [query.get('from') ?? later(today, -29), query.get('to') ?? today];
  const days = (Date.parse(to) - Date.parse(from)) / DAY + 1;
  if (Boolean(query.get('from')) !== Boolean(query.get('to')) || !(days >= 1 && days <= 92) || to > today) return null;
  const size = days > 31 ? 7 : 1;
  const ends = Array.from({ length: Math.ceil(days / size) }, (_, n) => later(to, 1 - n * size)).reverse();
  const buckets = ends.map(end => ({ from: dayStart(later(end, -size) < from ? from : later(end, -size), zone), to: dayStart(end, zone) }));
  return { zone, from: dayStart(from, zone), to: dayStart(later(to, 1), zone), size, buckets };
}

function worldOf(specs) {
  const repositories = specs.map(play);
  decide(repositories);
  const counted = repositories.filter(one => one.isSelected);
  const isDense = specs === DENSE;
  const assets = counted.map(repository => {
    const [latest, last, known] = [repository.results.at(-1), repository.scans.at(-1), knownOf(repository)];
    return {
      assetId: repository.assetId, fullName: repository.fullName, defaultBranch: 'main', presence: 'listed', selected: true, authorityCurrent: true, known: known && countOf(known),
      head: latest && isFollowed(repository) ? { branch: 'main', sha: repository.spec.now === 'moved' ? 'd'.repeat(40) : latest.commit, checkedAt: iso(now - 6 * MINUTE) } : null,
      latestScan: last ? record(repository.results.find(one => one.scanId === last.scanId) ?? last) : null, latestSucceeded: latest ? { ...record(latest), coverage: briefOf(repository, latest) } : null
    };
  });
  const graver = (a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || a.fullName.localeCompare(b.fullName) || a.firstSeen.localeCompare(b.firstSeen);
  const standing = {
    tracked: counted.flatMap(trackedOf).sort(graver), resolved: counted.filter(one => one.results.length).flatMap(resolvedOf), assetsScanned: counted.filter(one => one.results.length).length, trackedTruncated: false, resolvedTruncated: false, assets, assetsTruncated: false
  };
  return { repositories, counted, isDense, standing, assurance: counted.filter(one => one.results.length).map(assuredOf), sites: isDense ? sitesOf() : [], events: eventsOf(repositories, isDense) };
}

function sitesOf() {
  const [domain, host] = SITES.sites;
  const checks = domain.checks.map(one => (one.class === 'security_headers' ? { ...one, current: false, reason: 'last_read_failed', lastAttempt: { ...one.lastAttempt, state: 'unavailable' } } : one));
  const shop = {
    ...domain, assetId: '7d1b2c3d-0000-4000-8000-000000000112', kind: 'host', target: 'shop.example-fixture.com', checks: checks.filter(one => one.class !== 'dns_email_policy'), policy: { ...domain.policy, classes: ['tls_certificate', 'security_headers'], scheduled: true },
    observations: domain.observations.filter(one => one.class === 'tls_certificate'), findings: []
  };
  return [domain, shop, { ...host, assetId: '7d1b2c3d-0000-4000-8000-000000000113', target: 'status.example-fixture.com' }];
}
function siteTotals(sites) {
  const proven = sites.filter(one => one.state === 'verified');
  const allowed = proven.flatMap(site => (site.policy?.classes ?? []).map(name => site.checks.find(one => one.class === name) ?? { current: false, lastAttempt: null }));
  const standing = proven.flatMap(site => site.findings.filter(one => site.checks.some(check => check.class === one.class && check.current)));
  return {
    sites: sites.length, proven: proven.length, pending: sites.filter(one => one.state === 'pending').length, ended: sites.filter(one => one.state === 'expired').length, checksAllowed: allowed.length,
    checksCurrent: allowed.filter(one => one.current).length, checksOld: allowed.filter(one => !one.current && one.lastAttempt).length, checksNever: allowed.filter(one => !one.lastAttempt).length,
    findings: ['high', 'medium', 'low'].map(severity => ({ severity, count: standing.filter(one => one.severity === severity).length })).filter(one => one.count)
  };
}

const ADMITTED = { person: 'admitted', push: 'admitted_push', schedule: 'admitted_schedule', catch_up: 'admitted_catch_up' };
/* The audit, the latest first: what each part of the history above wrote down. */
function eventsOf(repositories, isDense) {
  const events = [];
  const tell = (at, stage, decision, reason, actor, repository = null, over = {}) => events.push({
    at: iso(at), stage, decision, reason, actor, assetId: repository?.assetId ?? null, fullName: repository?.fullName ?? null, scanId: null, scanStage: null, findingId: null, commit: null, change: null, advisories: null, claims: null, ...over
  });
  for (const repository of repositories.filter(one => one.isSelected)) {
    const first = repository.scans[0]?.requested ?? now - 20 * DAY;
    tell(first - 9 * MINUTE, 'select', 'allow', 'granted', 'you', repository);
    for (const scan of repository.scans) {
      const about = { scanId: scan.scanId, commit: scan.commit };
      tell(scan.requested, 'admission', 'allow', ADMITTED[scan.trigger], scan.trigger === 'person' ? 'you' : 'service', repository, about);
      const result = repository.results.find(one => one.scanId === scan.scanId);
      const before = repository.results[repository.results.indexOf(result) - 1];
      if (result) {
        tell(scan.finished, 'scan', 'record', 'published', 'service', repository, { ...about, scanStage: 'publishing', change: {
          findings: result.findings.size, complete: result.isWhole, since: before?.commit ?? null, alike: result.how === 'compared',
          added: before ? [...result.findings.keys()].filter(id => !before.findings.has(id)).length : 0, gone: before ? [...before.findings.keys()].filter(id => !result.findings.has(id)).length : 0
        } });
      } else if (scan.finished) tell(scan.finished, 'scan', scan.reason === 'source_unavailable' ? 'deny' : 'record', scan.reason, 'service', repository, { ...about, scanStage: scan.failedStage });
    }
    for (const decision of repository.decisions) tell(decision.at, 'triage', 'record', decision.state, 'you', repository, { findingId: decision.findingId });
    for (const matches of grouped(matchesOf(repository), one => one.since)) tell(Date.parse(matches[0].since), 'advisory', 'record', 'advisory_changed', 'service', repository, { advisories: { begun: matches.length, ended: 0 } });
    for (const matches of grouped(matchesOf(repository).filter(one => one.endedAt), one => one.endedAt)) tell(Date.parse(matches[0].endedAt), 'advisory', 'record', 'advisory_changed', 'service', repository, { advisories: { begun: 0, ended: matches.length } });
    if (isDense) for (const [days, , recalled, restored] of RECALLS.filter(one => one[1] === repository.spec.name)) tell(now - days * DAY + 3 * HOUR, 'assurance', 'record', 'claims_changed', 'service', repository, { claims: { recalled, restored, changed: recalled + restored } });
    if (repository.spec.watch) tell(now - 61 * DAY, 'watch', 'allow', 'watch_set', 'you', repository);
    if (repository.spec.watch === 'lost') tell(now - 2 * DAY, 'watch', 'record', 'watch_expired', 'service', repository);
  }
  if (isDense) {
    tell(now - 9 * HOUR, 'webhook', 'deny', 'unmatched', 'service');
    tell(now - 26 * HOUR, 'verify', 'allow', 'verified', 'you');
  }
  return events.sort((a, b) => b.at.localeCompare(a.at) || a.stage.localeCompare(b.stage)).map((one, nth, all) => ({ ...one, eventId: `e0a1b2c3-0000-4000-8000-${String(all.length - nth).padStart(12, '0')}` }));
}

/* `nv.trends/1`: how it was, by day or by week, counted from the same history as everything else. */
function trendsOf(world, query) {
  const period = periodOf(query);
  const [assetId, connectionId] = [query.get('assetId'), query.get('connectionId')];
  if (!period || (assetId && connectionId)) return { status: 400, body: { code: 'TRENDS_REQUEST_INVALID', error: 'The request is not one that is read here.' } };
  const asked = world.counted.filter(one => (!assetId || one.assetId === assetId) && (!connectionId || one.connectionId === connectionId));
  if (assetId && !asked.length) return { status: 404, body: { code: 'ASSET_NOT_FOUND', error: 'No such asset.' } };
  const { from, to, buckets } = period;
  const each = of => buckets.map(bucket => of(at => at >= bucket.from && at < bucket.to, bucket));
  const tally = (list, keyOf, as) => grouped(list, keyOf).map(same => ({ ...as(same[0]), count: same.length }));
  const kind = one => ({ severity: one.severity, verdict: one.verdict });
  const openAt = (repositories, at) => repositories.flatMap(repository => [...(inForce(repository, at)?.findings.values() ?? [])].filter(one => !isAside(repository, one.findingId, at)));
  const counts = (repositories, at) => tally(openAt(repositories, at), one => `${one.severity} ${one.verdict}`, kind);
  const results = asked.flatMap(one => one.results);
  const movedIn = (list, is) => list.filter(one => one.how === 'compared' && is(one.finished)).flatMap(one => one.moved);
  const both = asked.filter(one => inForce(one, from) && inForce(one, now));
  const before = at => at >= from - (to - from) && at < from;
  const during = at => at >= from && at < to;
  const steady = asked.filter(one => [before, during].every(is => one.results.some(result => result.how === 'compared' && is(result.finished))));
  const steadily = is => tally(movedIn(steady.flatMap(one => one.results), is), ({ how, one }) => `${one.severity} ${how}`, ({ how, one }) => ({ severity: one.severity, how }));
  const ended = asked.flatMap(one => one.scans).filter(one => one.finished && during(one.finished));
  const done = ended.filter(one => one.state === 'succeeded');
  const seconds = of => done.map(one => Math.round(of(one) / 1000)).sort((a, b) => a - b);
  const [waits, runs] = [seconds(one => one.started - one.requested), seconds(one => one.finished - one.started)];
  const matches = asked.flatMap(matchesOf);
  const standing = (at, list = matches) => list.filter(one => Date.parse(one.since) <= at && (!one.endedAt || Date.parse(one.endedAt) > at));
  /* How long what was gone in these days had been there, where both its ends could be compared. */
  const lasting = asked.flatMap(repository => repository.results.flatMap((result, nth) => (result.how === 'compared' && during(result.finished) ? result.moved.filter(one => one.how === 'gone') : []).flatMap(({ one }) => {
    const came = repository.results.slice(0, nth).findLast(each => each.moved.some(each_ => each_.how !== 'gone' && each_.one.findingId === one.findingId));
    return came ? [{ severity: one.severity, hours: (result.finished - came.finished) / HOUR }] : [];
  })));
  const stillThere = asked.flatMap(repository => [...(inForce(repository, now)?.findings.values() ?? [])].filter(one => repository.results.some(result => result.moved.some(each => each.how !== 'gone' && each.one.findingId === one.findingId))));
  const pushed = ended.filter(one => one.trigger === 'push');
  const recalls = world.isDense ? RECALLS.filter(([, name]) => asked.some(one => one.spec.name === name)).map(([days, , recalled, restored]) => ({ at: now - days * DAY + 3 * HOUR, recalled, restored })) : [];
  const written = asked.flatMap(one => (RECORDS[one.spec.name] && world.isDense ? [now - RECORDS[one.spec.name].at * DAY] : []));
  const lags = pushed.map((_, nth) => 2 + ((nth * 7) % 29)).sort((a, b) => a - b);
  return { status: 200, body: {
    contract: 'nv.trends/1', asOf: NOW, from: iso(from), to: iso(to), zone: period.zone, bucket: period.size === 7 ? 'week' : 'day', assetId, connectionId,
    scope: { repositories: asked.length, withResult: asked.filter(one => one.results.length).length, leftOut: 0 },
    buckets: buckets.map(one => ({ from: iso(one.from), to: iso(one.to) })),
    open: each((_, bucket) => { const at = Math.min(bucket.to - 1, now); return { withResult: asked.filter(one => inForce(one, at)).length, counts: counts(asked, at) }; }), openCut: false,
    openSame: { repositories: both.length, then: counts(both, from), now: counts(both, now) },
    changes: each(is => {
      const own = results.filter(one => is(one.finished));
      return {
        results: own.length, compared: own.filter(one => one.how === 'compared').length, first: own.filter(one => one.how === 'first').length,
        moved: tally(movedIn(own, () => true), ({ how, one }) => `${one.severity} ${one.verdict} ${how}`, ({ how, one }) => ({ ...kind(one), how }))
      };
    }), changesCut: false,
    changesSame: { repositories: steady.length, then: steadily(before), now: steadily(during) },
    lasting: SEVERITIES.flatMap(severity => {
      const hours = lasting.filter(one => one.severity === severity).map(one => Math.round(one.hours)).sort((a, b) => a - b);
      return hours.length ? [{ severity, count: hours.length, p50Hours: within(hours, 0.5), p90Hours: within(hours, 0.9), open: stillThere.filter(one => one.severity === severity).length }] : [];
    }), lastingCut: false,
    scans: each(is => Object.fromEntries(['succeeded', 'failed', 'cancelled', 'fenced'].map(state => [state, ended.filter(one => one.state === state && is(one.finished)).length]))),
    scanReasons: tally(ended.filter(one => one.state !== 'succeeded'), one => `${one.state} ${one.failedStage} ${one.reason}`, one => ({ state: one.state, stage: one.failedStage, reason: one.reason })).sort((a, b) => b.count - a.count).slice(0, 20),
    scanTimes: done.length ? { count: done.length, waitP50: within(waits, 0.5), waitP95: within(waits, 0.95), runP50: within(runs, 0.5), runP95: within(runs, 0.95) } : { count: 0, waitP50: null, waitP95: null, runP50: null, runP95: null },
    triggers: tally(ended, one => one.trigger, one => ({ what: one.trigger })).sort((a, b) => b.count - a.count),
    learned: { keptFrom: from < now - 90 * DAY ? iso(now - 90 * DAY) : null, pushes: Math.round(pushed.length * 1.4), found: ended.filter(one => one.trigger === 'catch_up').length, superseded: Math.round(pushed.length * 0.2), lagP50: within(lags, 0.5), lagP95: within(lags, 0.95) },
    advisories: each((is, bucket) => {
      const at = Math.min(bucket.to - 1, now);
      if (!matches.length || at < FIRST_FEED) return null;
      const stand = grouped(standing(at), one => one.advisoryId);
      return {
        counts: grouped(stand, list => String(list[0].severity)).map(same => { const affected = same.filter(list => list.some(one => one.state === 'affected')).length; return { severity: same[0][0].severity, affected, possible: same.length - affected }; }),
        began: grouped(matches, one => one.advisoryId).filter(list => is(Math.min(...list.map(one => Date.parse(one.since))))).length,
        ended: grouped(matches, one => one.advisoryId).filter(list => list.every(one => one.endedAt) && is(Math.max(...list.map(one => Date.parse(one.endedAt))))).length
      };
    }),
    advisoriesFrom: matches.length ? iso(FIRST_FEED) : null,
    assurance: each(is => ({ recalled: sum(recalls.filter(one => is(one.at)).map(one => one.recalled)), restored: sum(recalls.filter(one => is(one.at)).map(one => one.restored)), revoked: 0, written: written.filter(is).length }))
  } };
}

/* What `nv.posture/1` says beside what it said before: how much was read, and of which age. */
function readingOf(world, assetId) {
  const asked = world.standing.assets.filter(one => !assetId || one.assetId === assetId);
  const repositories = world.counted.filter(one => asked.some(asset => asset.assetId === one.assetId));
  const results = asked.flatMap(one => (one.latestSucceeded ? [one.latestSucceeded] : []));
  const partOf = ({ latestScan: last, latestSucceeded: result }) => {
    if (!last) return 'never';
    if (last.state === 'queued' || last.state === 'running') return 'running';
    return last.state === 'succeeded' ? result.coverage.complete ? 'complete' : 'partial' : 'unsuccessful';
  };
  const isCurrent = ({ head, latestScan, latestSucceeded: result }) => latestScan.scanId === result.scanId && (!head || head.sha === result.commit) && now - Date.parse(result.finishedAt) <= 30 * DAY;
  const parts = asked.map(partOf);
  const files = name => sum(results.map(one => one.coverage[name]));
  const ages = results.map(one => (now - Date.parse(one.finishedAt)) / DAY);
  const bands = [1, 7, 30, null];
  const [knowns, inventories] = [repositories.flatMap(one => matchesOf(one).filter(match => !match.endedAt)), repositories.map(one => dependenciesOf(one).scan).filter(Boolean)];
  const versions = grouped(knowns, one => `${one.judgementId.split('-').slice(2).join('-')} ${one.name} ${one.version}`);
  const count = is => versions.filter(list => list.some(is)).length;
  return {
    coverage: {
      repositories: asked.length, ...Object.fromEntries(['complete', 'partial', 'unsuccessful', 'running', 'never'].map(part => [part, parts.filter(one => one === part).length])),
      current: asked.filter(one => one.latestSucceeded && isCurrent(one)).length, notCurrent: asked.filter(one => one.latestSucceeded && !isCurrent(one)).length,
      files: { eligible: files('eligible'), read: files('read'), unsupported: files('unsupported'), oversize: files('oversize'), unreadable: 0, of: results.length },
      ages: bands.map((upToDays, nth) => ({ upToDays, count: ages.filter(age => (upToDays === null || age <= upToDays) && (nth === 0 || age > bands[nth - 1])).length }))
    },
    inventory: { of: results.length, whole: inventories.filter(one => one.coverageComplete).length, packages: sum(inventories.map(one => one.listed)), kept: sum(inventories.map(one => one.kept)) },
    components: { affected: count(one => one.state === 'affected'), possible: versions.length - count(one => one.state === 'affected'), direct: count(one => one.direct), fixable: count(one => one.fixed !== null), dev: count(one => one.dev) }
  };
}

function postureFor(world, query) {
  const [days, assetId] = [Number(query.get('days') ?? 30), query.get('assetId')];
  if (assetId && !world.counted.some(one => one.assetId === assetId)) return { status: 404, body: { code: 'ASSET_NOT_FOUND', error: 'No such asset.' } };
  const asked = world.counted.filter(one => !assetId || one.assetId === assetId);
  const history = world.counted.flatMap((repository, repo) => repository.results.map(one => ({ day: iso(one.finished).slice(0, 10), repo, how: one.how, moved: SEVERITIES.flatMap(severity => ['new', 'back', 'gone'].map(how => [how, severity, one.moved.filter(each => each.how === how && each.one.severity === severity).length])).filter(([, , count]) => count) })));
  const body = postureOf({
    standing: world.standing, order: world.counted.map(one => one.assetId), scans: world.counted.flatMap(one => one.scans.map(scan => viewOf(one, scan))), history,
    knowns: Object.fromEntries(world.counted.map(one => [one.assetId, knownOf(one)]).filter(([, known]) => known)), assurance: world.assurance,
    followed: { active: asked.filter(isFollowed).length, paused: 0, ended: asked.some(one => one.spec.watch === 'lost') ? [{ what: 'expired', count: 1 }] : [], failing: 0, pending: 0, lookedAt: asked.some(isFollowed) ? iso(now - 6 * MINUTE) : null }
  }, { days, assetId });
  return { status: 200, body: { ...body, ...readingOf(world, assetId) } };
}

const PAGE = 100;
function activityFor(world, query, isByDay) {
  const is = (name, of) => !query.get(name) || query.get(name) === of;
  const period = isByDay ? periodOf(query) : null;
  const [from, to, words] = [period ? period.from : Date.parse(query.get('from') ?? iso(0)), period ? period.to : Date.parse(query.get('to') ?? iso(now + DAY)), (query.get('q') ?? '').toLowerCase()];
  const asked = world.events.filter(one => is('stage', one.stage) && is('decision', one.decision) && is('assetId', one.assetId) && is('scanId', one.scanId) && is('source', one.actor) && Date.parse(one.at) >= from && Date.parse(one.at) < to
    && (!words || (one.fullName ?? '').toLowerCase().includes(words) || [one.commit, one.scanId, one.findingId].some(id => id?.startsWith(words))));
  if (period) {
    const counts = period.buckets.map(bucket => Object.fromEntries(['allow', 'deny', 'record'].map(decision => [decision, asked.filter(one => one.decision === decision && Date.parse(one.at) >= bucket.from && Date.parse(one.at) < bucket.to).length])));
    return { contract: 'nv.activity-days/1', asOf: NOW, from: iso(from), to: iso(to), zone: period.zone, bucket: period.size === 7 ? 'week' : 'day', buckets: period.buckets.map(one => ({ from: iso(one.from), to: iso(one.to) })), counts, cut: false };
  }
  const cursorOf = one => `${Date.parse(one.at) * 1000}_${one.eventId}`;
  const start = query.get('before') ? asked.findIndex(one => cursorOf(one) === query.get('before')) + 1 : 0;
  const limit = Number(query.get('limit') ?? PAGE);
  const events = asked.slice(start, start + limit);
  const isMore = asked.length > start + limit;
  return { events, truncated: isMore, nextCursor: isMore ? cursorOf(events.at(-1)) : null };
}

const worlds = new Map();
/*
 * What the service answers of one of these workspaces: `answer(url)` gives a status and a body, or null for an address
 * that is none of these. `failing` answers every read as one that cannot be served now; the page's contract is not its.
 */
function workspace(kind = 'dense') {
  if (!worlds.has(kind)) worlds.set(kind, worldOf({ dense: DENSE, failing: DENSE, sparse: SPARSE, empty: [] }[kind]));
  const world = worlds.get(kind);
  const ok = body => ({ status: 200, body });
  const missing = { status: 404, body: { code: 'ASSET_NOT_FOUND', error: 'No such asset.' } };
  const queue = { workers: true, workerAskedAt: iso(now - 2000), full: false, atOnce: 4 };
  const answer = url => {
    const { pathname, searchParams: query } = new URL(url, 'http://fixture.test');
    if (kind === 'failing') return { status: 503, body: { code: 'ASSETS_UNAVAILABLE', error: 'Connected assets are unavailable right now.', correlationId: 'nvx-00000000000000ab' } };
    const [, assetId, rest = ''] = /^\/api\/code-security\/v1\/assets\/([0-9a-f-]+)\/?(.*)$/.exec(pathname) ?? [];
    const repository = world.repositories.find(one => one.assetId === (assetId ?? query.get('assetId')));
    if (pathname === '/api/assets/v1/overview') {
      const used = CONNECTIONS.filter(one => world.repositories.some(each => each.connectionId === one.connectionId));
      return ok({
        provider: { name: 'github', app: 'nebulavisory-fixture-app' },
        connections: used.map(one => ({ ...one, provider: 'github', repositorySelection: 'selected', state: 'verified', reason: 'verified', verifiedAt: iso(now - 26 * HOUR + 24 * HOUR), proofFresh: true })),
        repositories: world.repositories.map(one => ({ assetId: one.assetId, connectionId: one.connectionId, fullName: one.fullName, defaultBranch: 'main', private: one.spec.name !== 'design-system', presence: 'listed', selected: one.isSelected, authorityId: null }))
      });
    }
    if (pathname === '/api/assets/v1/activity') return ok(activityFor(world, query, false));
    if (pathname === '/api/assets/v1/activity/days') return ok(activityFor(world, query, true));
    if (pathname === '/api/assets/v1/sites') return ok({ checks: 'on', sites: world.sites, totals: siteTotals(world.sites) });
    if (pathname === '/api/code-security/v1/posture') return postureFor(world, query);
    if (pathname === '/api/code-security/v1/trends') return trendsOf(world, query);
    if (pathname === '/api/code-security/v1/findings') {
      const own = list => list.filter(one => !query.get('assetId') || one.assetId === query.get('assetId'));
      return ok({ ...world.standing, tracked: own(world.standing.tracked), resolved: own(world.standing.resolved), assets: own(world.standing.assets) });
    }
    if (pathname === '/api/code-security/v1/watches') return ok({ watches: world.counted.map(watchOf).filter(Boolean), most: 50, looks: true, queue });
    if (pathname === '/api/code-security/v1/assurance') return ok({ feed: FEED, assets: world.assurance, advisories: ADVISORIES.map(one => ({ id: `GHSA-synt-hetc-${String(one.n).padStart(4, '0')}`, aliases: [], severity: one.severity, summary: one.summary, withdrawn: one.why === 'withdrawn' })), truncated: false });
    if (pathname === '/api/code-security/v1/scans') return ok({ scans: repository ? [...repository.scans].reverse().slice(0, 50).map(one => viewOf(repository, one)) : [], queue });
    const [, scanId] = /^\/api\/code-security\/v1\/scans\/([0-9a-f-]+)$/.exec(pathname) ?? [];
    if (scanId) {
      const own = world.repositories.find(one => one.scans.some(scan => scan.scanId === scanId));
      const result = own?.results.find(one => one.scanId === scanId);
      return own ? ok({ scan: viewOf(own, own.scans.find(one => one.scanId === scanId)), findings: result ? [...result.findings.values()].map(plain) : [], coverage: result ? coverageOf(own, result) : null, queue }) : missing;
    }
    if (!assetId) return null;
    if (!repository) return missing;
    if (rest === 'dependencies') return ok(dependenciesOf(repository));
    if (rest === 'watch') return ok({ assetId, events: [] });
    if (rest === 'assurance') return ok({ feed: FEED, assets: world.assurance.filter(one => one.assetId === assetId), advisories: [], truncated: false });
    if (rest === 'changes') return ok({ assetId, fullName: repository.fullName, status: 'unknown', reason: 'fewer_than_two_scans', from: null, to: null, changes: null });
    return rest.endsWith('/decisions') ? ok({ decisions: [] }) : missing;
  };
  return { answer, world };
}

module.exports = { workspace, CONNECTIONS, DAY };
