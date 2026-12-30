'use strict';
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const root = path.resolve(__dirname, '..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const phaseOneGovernanceHistory = [
  'docs/history/phase-1/reports/PHASE_1_TASK_12_13_REPORT.md',
  'docs/history/phase-1/specifications/TASK_12_13_GATEWAY_POLICY_ENFORCEMENT_SPEC.md',
  'docs/history/phase-1/reports/PHASE_1_TASK_14_REPORT.md',
  'docs/history/phase-1/specifications/TASK_14_EXCEPTION_WAIVER_EXPIRY_SPEC.md',
  'docs/history/phase-1/reports/PHASE_1_TASK_15_16_REPORT.md',
  'docs/history/phase-1/specifications/TASK_15_16_POLICY_TEMPLATES_DIGITAL_TWIN_SPEC.md',
  'docs/history/phase-1/reports/PHASE_1_TASK_17_REPORT.md',
  'docs/history/phase-1/specifications/TASK_17_POLICY_DIGITAL_TWIN_INTERFACE_SPEC.md',
  'docs/history/phase-1/reports/PHASE_1_TASK_18_REPORT.md',
  'docs/history/phase-1/specifications/TASK_18_FULL_MUTATION_COVERAGE_BULK_GOVERNANCE_SPEC.md',
  'docs/history/phase-1/reports/PHASE_1_TASK_19_REPORT.md',
  'docs/history/phase-1/specifications/TASK_19_GOVERNANCE_DELIVERY_SIGNED_EXPORTS_SPEC.md'
];

const required = [
  'config/historical-document-integrity.json',
  'apps/api/src/modules/identity-access/domain/alpha-access.ts', 'apps/api/src/modules/identity-access/persistence/alpha-access-store.ts', 'scripts/alpha-invites.js',
  'db/migrations/014_alpha_access.sql', 'test/alpha-access.test.js',
  'test/alpha-access-persistence-contract.test.js', 'test/alpha-access-store.test.js',
  'test/alpha-access-server-contract.test.js', 'test/alpha-repository-boundary.test.js',
  'test/alpha-invite-cli.test.js',
  '.gitignore', '.nvmrc', '.env.example', 'CHANGELOG.md',
  'docs/operations/DEPLOY_RENDER_NEON.md', 'docs/release/QUALIFICATION_BASELINE.md',
  'docs/history/upgrades/UPGRADE_FROM_V5_2_1.md', 'docs/history/phase-0/PHASE_0_COVERAGE.md',
  'docs/history/phase-1/reports/PHASE_1_TASK_1_REPORT.md',
  'docs/history/phase-1/reports/PHASE_1_TASK_2_REPORT.md',
  'docs/history/phase-1/reports/PHASE_1_TASK_3_REPORT.md',
  'docs/history/phase-1/reports/PHASE_1_TASK_4_REPORT.md',
  'docs/history/phase-1/reports/PHASE_1_TASK_5_REPORT.md',
  'docs/history/phase-1/reports/PHASE_1_TASK_6_7_REPORT.md',
  'docs/history/phase-1/specifications/TASK_6_7_GOVERNANCE_API_DRAFT_WORKFLOW_SPEC.md',
  'docs/history/phase-1/reports/PHASE_1_TASK_8_REPORT.md',
  'docs/history/phase-1/specifications/TASK_8_REVIEWER_ASSIGNMENT_APPROVAL_SPEC.md',
  'docs/history/phase-1/reports/PHASE_1_TASK_9_10_REPORT.md',
  'docs/history/phase-1/specifications/TASK_9_10_POLICY_SIMULATION_SPEC.md',
  'docs/history/phase-1/reports/PHASE_1_TASK_11_REPORT.md',
  'docs/history/phase-1/specifications/TASK_11_POLICY_ACTIVATION_ROLLBACK_SPEC.md',
  ...phaseOneGovernanceHistory,
  'docs/history/phase-1/reports/PHASE_1_TASK_20_REPORT.md',
  'docs/history/phase-1/specifications/TASK_20_STAGING_VALIDATION_SPEC.md',
  'docs/history/phase-1/reports/PHASE_1_TASK_21_REPORT.md',
  'PUBLIC_ALPHA_PROVENANCE.json', 'config/public-alpha-capabilities.json', 'src/capability-registry.js',
  'docs/current/ROADMAP.md', 'docs/vision/PRODUCT_VISION.md',
  'docs/current/PROVIDER_CAPABILITIES.md', 'docs/architecture/ARCHITECTURE.md',
  'docs/release/RELEASE_SECURITY_GATES.md', 'docs/release/PUBLIC_ALPHA.md',
  'docs/vision/UX_VISION.md', 'docs/release/EVIDENCE_INDEX.md',
  'test/public-alpha-provenance.test.js', 'test/capability-registry.test.js',
  'test/capability-registry-server-contract.test.js', 'test/public-alpha-documentation.test.js',
  'apps/api/src/http/errors.ts', 'apps/web/src/features/access/alpha-ui.ts', 'apps/web/src/features/capabilities/capability-ui.ts', 'apps/web/src/features/trust/trust-ui.ts',
  'test/public-errors.test.js', 'test/public-errors-server-contract.test.js',
  'test/alpha-ui-contract.test.js', 'test/capability-ui-contract.test.js', 'test/trust-ui-contract.test.js',
  'test/e2e/public-alpha-fixtures.js', 'test/e2e/public-alpha-golden-path.spec.js',
  'test/e2e/public-alpha-states.spec.js', 'test/e2e/public-alpha-accessibility.spec.js',
  'docs/qualification/accessibility/PUBLIC_ALPHA_MANUAL_AUDIT.md',
  'src/staging-validation.js', 'src/test-matrix.js', 'scripts/staging-gate.js', 'scripts/test-matrix.js',
  'staging/TASK_20_EVIDENCE_TEMPLATE.json', 'playwright.config.js',
  'apps/api/src/modules/kepler/domain/governance-templates.ts', 'apps/api/src/modules/kepler/domain/governance-digital-twin.ts', 'apps/api/src/modules/kepler/domain/governance-interface.ts', 'apps/api/src/platform/mutation-gateway/mutation-coverage.ts', 'apps/api/src/modules/kepler/delivery/governance-delivery.ts', 'apps/api/src/modules/kepler/delivery/governance-webhook-worker.ts', 'apps/web/src/features/governance/governance.ts', 'apps/web/src/features/governance/GovernanceView.tsx',
  'docs/current/PROJECT_STATE.md', 'docs/history/phase-1/ROADMAP.md',
  'docs/architecture/ARCHITECTURE_DECISIONS.md', 'docs/current/CONTINUATION_PROMPT.md',
  'apps/api/src/platform/authorization/authorization-resolver.ts', 'apps/api/src/platform/mutation-gateway/mutation-gateway.ts', 'apps/api/src/modules/kepler/domain/governance-model.ts',
  'apps/api/src/modules/kepler/persistence/governance-store.ts', 'apps/api/src/modules/kepler/application/governance-api.ts', 'apps/api/src/modules/kepler/domain/governance-simulation.ts',
  'apps/api/src/modules/kepler/domain/control-catalog.ts', 'apps/api/src/modules/kepler/domain/governance-enforcement.ts', 'apps/api/src/modules/kepler/domain/governance-exceptions.ts',
  'apps/api/src/modules/kepler/domain/governance-templates.ts', 'apps/api/src/modules/kepler/domain/governance-digital-twin.ts', 'db/migrations/007_governance.sql',
  'db/migrations/008_governance_drafts.sql', 'db/migrations/009_governance_reviews.sql',
  'db/migrations/010_governance_activation_evidence.sql', 'db/migrations/011_governance_policy_decisions.sql',
  'db/migrations/012_governance_exceptions.sql', 'db/migrations/013_governance_notifications_exports.sql', 'scripts/package-release.js', 'scripts/foundation-gate.js'
];
for (const file of required) assert(fs.existsSync(path.join(root, file)), `missing ${file}`);

const ignore = read('.gitignore').split('\n');
for (const value of ['node_modules', '.env', '*.log', '.DS_Store', '__MACOSX/', 'coverage/', 'tmp/', 'staging/evidence/']) {
  assert(ignore.includes(value), `.gitignore missing ${value}`);
}

const render = read('render.yaml');
assert.match(render, /name:\s*nebulaverse-x-public-alpha/);
assert.match(render, /plan:\s*free/);
assert.match(render, /buildCommand:\s*npm ci --include=dev && npm run build && npm prune --omit=dev\s*$/m,
  'the service builds the browser application, then drops the build tools from what it runs');
assert(!/^databases:/m.test(render));
assert(!render.includes('fromDatabase:'));
assert(render.includes('NV_GOVERNANCE_AUDIT_SECRET'));

const pkg = JSON.parse(read('package.json'));
/* The unit gate's programs, as its runner finds them on disk (scripts/run-unit-tests.js). */
const { RUN_ELSEWHERE, unitPrograms } = require('../scripts/run-unit-tests');
const unitGate = new Set(unitPrograms(root));
const syntaxGate = [
  pkg.scripts['precheck:syntax'],
  pkg.scripts['check:syntax'],
  pkg.scripts['postcheck:syntax']
].filter(Boolean).join(' && ');
/*
 * `node --check` reads JavaScript only. TypeScript is parsed by the strict
 * checker of the project that holds it, so a .ts source counts as checked when
 * the typecheck gate runs that project.
 */
/* The first prefix that holds a source names its project: the service worker is checked apart from the page. */
const TYPED_PROJECTS = Object.freeze([['apps/api/src/', 'apps/api'], ['apps/web/src/offline/', 'apps/web/src/offline'], ['apps/web/src/', 'apps/web'], ['packages/contracts/src/', 'packages/contracts']]);
const syntaxChecks = source => {
  if (/\.tsx?$/.test(source)) {
    const project = TYPED_PROJECTS.find(([prefix]) => source.startsWith(prefix));
    return Boolean(project) && String(pkg.scripts.typecheck || '').split(/\s*&&\s*/).includes(`tsc --project ${project[1]}`);
  }
  return syntaxGate.split(/\s*&&\s*/).includes(`node --check ${source}`);
};
const dependencyLock = JSON.parse(read('package-lock.json'));
/*
 * 3.5.1: GHSA-qm7q-q8h9-jg8q and GHSA-hrxw-jjj6-2g2j (November 2026), after
 * 3.4.17's GHSA-cg2g-xh64-v4q7, GHSA-mrv2-3pqr-j5jr and GHSA-c6gr-qvv4-5v3f
 * and the alpha.17 XSS fix in 3.4.16.
 */
assert.strictEqual(pkg.dependencies.dompurify, '3.5.1', 'DOMPurify must include the November 2026 sanitizer fixes');
assert.strictEqual(dependencyLock.packages['node_modules/dompurify'].version, '3.5.1');
assert.strictEqual(dependencyLock.packages['node_modules/brace-expansion'].version, '5.0.12',
  'the release packager dependency chain must include the brace-expansion DoS fixes');

/*
 * Every dependency is pinned to one exact version, and the lockfile must agree.
 *
 * A range is not made safe by the presence of a lockfile. `npm ci` honours the
 * lock, but `npm install` resolves the range again and silently rewrites it:
 * `express ^4.19.2` had already drifted to 4.22.2 and `pg ^8.11.5` to 8.22.0
 * without any deliberate upgrade. This project re-qualifies an exact archive
 * and compares byte-identical builds, so the declared tree must name the exact
 * versions rather than a set of versions that happen to resolve today.
 */
const declaredDependencies = Object.entries({
  ...pkg.dependencies,
  ...pkg.devDependencies
}).sort(([left], [right]) => left.localeCompare(right));
assert(declaredDependencies.length > 0, 'the dependency contract must cover a non-empty tree');
const EXACT_VERSION = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const unpinned = declaredDependencies
  .filter(([, range]) => !EXACT_VERSION.test(range))
  .map(([name, range]) => `${name}@${range}`);
assert.deepStrictEqual(unpinned, [],
  `every dependency must be pinned to an exact version: ${unpinned.join(', ')}`);
for (const [name, version] of declaredDependencies) {
  const locked = dependencyLock.packages[`node_modules/${name}`];
  assert(locked, `${name} must be present in the lockfile`);
  assert.strictEqual(locked.version, version,
    `${name} is declared ${version} but locked at ${locked.version}`);
}
const lockRoot = dependencyLock.packages[''];
assert.deepStrictEqual(
  { ...lockRoot.dependencies, ...lockRoot.devDependencies },
  { ...pkg.dependencies, ...pkg.devDependencies },
  'the lockfile root must declare the same versions as package.json'
);
/*
 * The page's DOMPurify is the pinned, patched package, bundled: the installed
 * copy is the pinned version, and the built entry carries that version's own
 * licence header, which only the package's code brings with it.
 */
assert.strictEqual(JSON.parse(read('node_modules/dompurify/package.json')).version, '3.5.1', 'the installed DOMPurify is not the pinned one');
{
  const builtEntry = fs.readdirSync(path.join(root, 'dist', 'web', 'build')).find(file => /^index-.+\.js$/.test(file));
  assert(builtEntry && read(`dist/web/build/${builtEntry}`).includes('DOMPurify 3.5.1'), 'the built page does not carry the pinned DOMPurify');
}
/*
 * The page's DOMPurify is the one its build bundles. The vendored copies, and
 * the route that served them, are retired (ADR-091): no copy of any version --
 * the vulnerable ones included -- is left to release or to serve.
 */
assert(!fs.existsSync(path.join(root, 'public', 'vendor')), 'no vendored browser copy remains releasable');
assert(!fs.existsSync(path.join(root, 'apps', 'api', 'src', 'http', 'routes', 'vendor.ts')), 'no route serves vendored copies');
const task6Artifacts = [
  'apps/api/src/modules/identity-access/domain/alpha-access.ts',
  'apps/api/src/modules/identity-access/persistence/alpha-access-store.ts',
  'scripts/alpha-invites.js',
  'db/migrations/014_alpha_access.sql',
  'test/alpha-access.test.js',
  'test/alpha-access-persistence-contract.test.js',
  'test/alpha-access-store.test.js',
  'test/alpha-access-server-contract.test.js',
  'test/alpha-repository-boundary.test.js',
  'test/alpha-invite-cli.test.js'
];
const task6Programs = [
  'test/alpha-access.test.js',
  'test/alpha-access-persistence-contract.test.js',
  'test/alpha-access-store.test.js',
  'test/alpha-access-server-contract.test.js',
  'test/alpha-repository-boundary.test.js',
  'test/alpha-invite-cli.test.js'
];
const task6SyntaxSources = [
  'apps/api/src/modules/identity-access/domain/alpha-access.ts',
  'apps/api/src/modules/identity-access/persistence/alpha-access-store.ts',
  'scripts/alpha-invites.js'
];
const task6Omissions = [];
const verifySource = read('scripts/verify.js');
for (const artifact of task6Artifacts) {
  if (!verifySource.includes(`'${artifact}'`)) {
    task6Omissions.push(`build gate does not require ${artifact}`);
  }
}
for (const program of task6Programs) {
  if (!unitGate.has(program)) task6Omissions.push(`unit gate does not execute ${program}`);
}
for (const source of task6SyntaxSources) {
  if (!syntaxChecks(source)) {
    task6Omissions.push(`syntax gate does not parse ${source}`);
  }
}
const envExample = read('.env.example');
for (const [key, value] of [
  ['NV_ALPHA_ACCESS_MODE', 'off'],
  ['NV_ALPHA_INVITE_PEPPER', ''],
  ['NV_ALPHA_TERMS_VERSION', '2026-07-29']
]) {
  if (!new RegExp(`^${key}=${value}$`, 'm').test(envExample)) {
    task6Omissions.push(`local configuration does not set ${key}=${value}`);
  }
}
for (const [key, value] of [
  ['NV_ALPHA_ACCESS_MODE', 'value: invite'],
  ['NV_ALPHA_INVITE_PEPPER', 'sync: false'],
  ['NV_ALPHA_TERMS_VERSION', 'value: 2026-07-29']
]) {
  const block = new RegExp(`- key: ${key}\\n\\s+${value.replace(/[.*+?^${}()|[\\]\\\\]/g, '\\$&')}`);
  if (!block.test(render)) task6Omissions.push(`hosted configuration does not bind ${key} with ${value}`);
}
const alphaDocumentation = `${read('docs/release/PUBLIC_ALPHA.md')}\n${read('docs/architecture/ARCHITECTURE.md')}`;
for (const [label, pattern] of [
  ['controlled invitation access', /controlled invitation access/i],
  ['exact repository allowlists', /exact canonical (?:sandbox-)?repository allowlists?/i],
  ['GitHub-only provider scope', /GitHub-only/i],
  ['experimental GitHub account operations', /repository creation\/deletion and notifications[\s\S]{0,100}experimental/i],
  ['server-enforced search and notification scope', /search and notifications enforce those\s+scopes on the server/i],
  ['deletion confirmation and permission requirements', /deletion also requires full-name confirmation, fresh\s+step-up, administrator access and provider deletion permission/i],
  ['unsupported notification connections', /installation and fine-grained\s+connections cannot read GitHub notifications/i],
  ['local-only invite CLI', /local-only invite CLI/i],
  ['digest-only invite persistence', /no[\s\S]{0,80}plaintext invitation[\s\S]{0,80}persisted/i],
  ['pending Plan 2 final branch review', /Plan 2[^\n]*final branch review[^\n]*pending/i],
  ['deferred Unicode count mismatch', /UTF-16 code-unit[^\n]*Unicode code point/i]
]) {
  if (!pattern.test(alphaDocumentation)) task6Omissions.push(`documentation omits ${label}`);
}
const adr57 = `## ADR-057 — Alpha invitation secrets are one-time, digest-only and managed outside the public web surface

**Status:** Accepted

The first cohort uses operator-issued high-entropy invitation codes. PostgreSQL stores only a keyed digest. Redemptions are single-use, transactional, rate-limited and enumeration-resistant. Cohort administration remains a local CLI so privileged invite operations do not enlarge the hosted web attack surface.`;
if (!read('docs/architecture/ARCHITECTURE_DECISIONS.md').includes(adr57)) {
  task6Omissions.push('architecture decisions omit the exact ADR-057 decision');
}
assert.deepStrictEqual(task6Omissions, [], `Task 6 binding omissions:\n- ${task6Omissions.join('\n- ')}`);

const uxArtifacts = [
  'apps/api/src/http/errors.ts', 'apps/web/src/features/access/alpha-ui.ts', 'apps/web/src/features/capabilities/capability-ui.ts', 'apps/web/src/features/trust/trust-ui.ts',
  'test/public-errors.test.js', 'test/public-errors-server-contract.test.js',
  'test/alpha-ui-contract.test.js', 'test/capability-ui-contract.test.js', 'test/trust-ui-contract.test.js',
  'test/e2e/public-alpha-fixtures.js', 'test/e2e/public-alpha-golden-path.spec.js',
  'test/e2e/public-alpha-states.spec.js', 'test/e2e/public-alpha-accessibility.spec.js',
  'docs/qualification/accessibility/PUBLIC_ALPHA_MANUAL_AUDIT.md'
];
const uxPrograms = [
  'test/public-errors.test.js', 'test/public-errors-server-contract.test.js',
  'test/alpha-ui-contract.test.js', 'test/capability-ui-contract.test.js', 'test/trust-ui-contract.test.js'
];
const uxSyntaxSources = [
  'apps/api/src/http/errors.ts', 'apps/web/src/features/access/alpha-ui.ts', 'apps/web/src/features/capabilities/capability-ui.ts', 'apps/web/src/features/trust/trust-ui.ts',
  'test/e2e/public-alpha-fixtures.js', 'test/e2e/public-alpha-golden-path.spec.js',
  'test/e2e/public-alpha-states.spec.js', 'test/e2e/public-alpha-accessibility.spec.js'
];
const uxOmissions = [];
for (const artifact of uxArtifacts) {
  if (!verifySource.includes(`'${artifact}'`)) uxOmissions.push(`build gate does not require ${artifact}`);
}
for (const program of uxPrograms) {
  if (!unitGate.has(program)) uxOmissions.push(`unit gate does not execute ${program}`);
}
for (const source of uxSyntaxSources) {
  if (!syntaxChecks(source)) uxOmissions.push(`syntax gate does not parse ${source}`);
}
const manualAudit = read('docs/qualification/accessibility/PUBLIC_ALPHA_MANUAL_AUDIT.md');
if (!/Status:\s*\*\*Not executed\*\*/.test(manualAudit)) uxOmissions.push('manual accessibility record does not remain explicitly Not executed');
if (!read('docs/vision/UX_VISION.md').includes('Automated public-alpha accessibility qualification passes')) uxOmissions.push('UX vision omits automated accessibility qualification status');
if (!read('docs/release/PUBLIC_ALPHA.md').includes('Manual VoiceOver on iOS and one desktop screen-reader pass remain required')) uxOmissions.push('public-alpha guide omits remaining manual accessibility gates');
const adr59 = `## ADR-059 — Public-alpha success is verification-gated and every conclusion carries an evidence state

**Status:** Accepted

The interface distinguishes provider-verified, deterministic, inferred, stale and unavailable evidence. A mutation does not display success until readback and required cleanup are complete. Tester-facing failures describe provider-change uncertainty, current safe state, next action and a correlation ID without exposing credentials or payloads.`;
if (!read('docs/architecture/ARCHITECTURE_DECISIONS.md').includes(adr59)) uxOmissions.push('architecture decisions omit the exact ADR-059 decision');
assert.deepStrictEqual(uxOmissions, [], `UX accessibility binding omissions:\n- ${uxOmissions.join('\n- ')}`);

const privacyArtifacts = [
  'apps/api/src/modules/identity-access/domain/alpha-privacy.ts',
  'apps/api/src/modules/identity-access/persistence/alpha-privacy-store.ts',
  'apps/api/src/modules/identity-access/domain/provider-disconnect.ts',
  'scripts/alpha-privacy.js',
  'db/migrations/015_alpha_privacy.sql',
  'test/alpha-privacy.test.js',
  'test/alpha-privacy-persistence-contract.test.js',
  'test/alpha-privacy-store.test.js',
  'test/provider-disconnect.test.js',
  'test/provider-disconnect-server-contract.test.js',
  'test/alpha-provider-session-lifecycle.test.js',
  'test/alpha-provider-webhook-lifecycle.test.js',
  'test/alpha-privacy-server-contract.test.js',
  'test/alpha-browser-purge.test.js',
  'test/alpha-privacy-cli.test.js'
];
const privacyPrograms = privacyArtifacts.filter(file => file.startsWith('test/'));
const privacySyntaxSources = [
  'apps/api/src/modules/identity-access/domain/alpha-privacy.ts',
  'apps/api/src/modules/identity-access/persistence/alpha-privacy-store.ts',
  'apps/api/src/modules/identity-access/domain/provider-disconnect.ts',
  'scripts/alpha-privacy.js'
];
const privacyOmissions = [];
for (const artifact of privacyArtifacts) {
  if (!verifySource.includes(`'${artifact}'`)) {
    privacyOmissions.push(`build gate does not require ${artifact}`);
  }
}
for (const program of privacyPrograms) {
  if (!unitGate.has(program)) privacyOmissions.push(`unit gate does not execute ${program}`);
}
for (const source of privacySyntaxSources) {
  if (!syntaxChecks(source)) {
    privacyOmissions.push(`syntax gate does not parse ${source}`);
  }
}
const privacyDocumentation = `${read('docs/release/PUBLIC_ALPHA.md')}\n${read('docs/architecture/ARCHITECTURE.md')}`;
for (const [label, pattern] of [
  ['local disconnect action', /Disconnect from Nebulavisory/],
  ['provider revocation action', /Revoke at provider/],
  ['alpha-session action', /End alpha session/],
  ['alpha deletion action', /Delete alpha data/],
  ['seven-day session retention', /7 days[^\n]*(?:alpha|provider) sessions/i],
  ['fourteen-day operational retention', /14 days[^\n]*operational/i],
  ['thirty-day event retention', /30 days[^\n]*(?:events|verified events)/i],
  ['thirty-day snapshot retention', /30 days[^\n]*snapshots/i],
  ['thirty-day evidence retention', /30 days[^\n]*(?:evidence|exports)/i],
  ['thirty-day cohort metadata retention', /30 days[^\n]*(?:invite|revocation) metadata/i],
  ['pseudonymous integrity metadata disclosure', /retained pseudonymous integrity metadata/i]
]) {
  if (!pattern.test(privacyDocumentation)) privacyOmissions.push(`documentation omits ${label}`);
}
const adr58 = `## ADR-058 — Provider cleanup is a verified lifecycle and deletion fails closed while cleanup is pending

**Status:** Accepted

Provider disconnect removes token-bearing application state, but it does not falsely claim provider-side PAT/OAuth/App revocation. Alpha-created webhooks and temporary resources must be deleted or verified absent. A failed cleanup creates a non-secret pending task and blocks completed data deletion and cohort close.`;
if (!read('docs/architecture/ARCHITECTURE_DECISIONS.md').includes(adr58)) {
  privacyOmissions.push('architecture decisions omit the exact ADR-058 decision');
}
assert.deepStrictEqual(privacyOmissions, [], `Privacy lifecycle binding omissions:\n- ${privacyOmissions.join('\n- ')}`);
assert.strictEqual(pkg.name, 'nebulavisory');
assert.strictEqual(pkg.version, '5.3.0-alpha.17.0');
assert.strictEqual(pkg.engines.node, '26.15.1');
assert.strictEqual(read('.nvmrc'), '26.15.1\n');
/*
 * One runtime everywhere: every setup-node step of every workflow names the version .nvmrc names, so no test runs on an
 * older release. The two aggregate gates set none up: they read the other jobs' results on the runner's own Node.
 */
{
  const pinned = read('.nvmrc').trim();
  const workflows = require('fs').readdirSync(path.join(__dirname, '..', '.github', 'workflows')).filter(name => /\.ya?ml$/.test(name));
  assert(workflows.length > 0, 'no workflow was found to check');
  for (const name of workflows) {
    const text = read(`.github/workflows/${name}`);
    const steps = (text.match(/uses: actions\/setup-node@/g) || []).length;
    const versions = [...text.matchAll(/node-version:\s*['"]?([^'"\s]+)['"]?/g)].map(match => match[1]);
    assert.strictEqual(versions.length, steps, `${name}: every setup-node step must name its version (${steps} steps, ${versions.length} versions)`);
    for (const version of versions) assert.strictEqual(version, pinned, `${name} sets up Node ${version}, not the ${pinned} that .nvmrc names`);
  }
  /* And every image: what is deployed is the runtime that was tested, by one digest, and not the one a patch left behind. */
  const digests = new Set();
  for (const name of ['deploy/genesis/Dockerfile', 'deploy/vps/app-net.Dockerfile']) {
    const bases = [...read(name).matchAll(/^FROM node:(\S+)/gm)].map(match => match[1]);
    assert(bases.length > 0, `${name} names no Node image`);
    for (const base of bases) {
      const [, version, digest] = /^([\d.]+)-bookworm-slim@(sha256:[0-9a-f]{64})$/.exec(base) || [];
      assert.strictEqual(version, pinned, `${name} runs Node ${base}, not the ${pinned} that .nvmrc names`);
      digests.add(digest);
    }
  }
  assert.strictEqual(digests.size, 1, `the images run one build of Node, not ${[...digests].join(' and ')}`);
  /* A digest cannot be read here, so the build of the main image asks its own Node, and the one digest speaks for the rest. */
  assert.match(read('deploy/genesis/Dockerfile'), /\nRUN node -e ".*process\.versions\.node !== node\) throw /, 'the image refuses to be built on another Node');
  assert.strictEqual(JSON.parse(read('package-lock.json')).packages[''].engines.node, pinned);
}
assert.strictEqual(pkg.scripts['package:release'], 'node scripts/package-release.js');
assert.strictEqual(pkg.scripts['foundation:gate'], 'node scripts/foundation-gate.js');
assert.strictEqual(pkg.scripts['test:e2e:evidence'], 'playwright test --reporter=json');
for (const source of [
  'src/work-continuity.js',
  'scripts/generate-continuity-docs.js',
  'scripts/package-release.js'
]) {
  assert(
    syntaxChecks(source),
    `syntax gate missing release-gate source ${source}`
  );
}
const lock = JSON.parse(read('package-lock.json'));
assert.strictEqual(lock.version, pkg.version);
assert.strictEqual(lock.packages[''].version, pkg.version);
for (const [packagePath, entry] of Object.entries(lock.packages || {})) {
  if (!entry || !entry.resolved) continue;
  assert(String(entry.resolved).startsWith('https://registry.npmjs.org/'), `non-public registry URL for ${packagePath}: ${entry.resolved}`);
}
assert(read('CHANGELOG.md').includes('## 5.3.0-alpha.17.0'));
const currentState = read('docs/current/PROJECT_STATE.md');
const phase1Roadmap = read('docs/history/phase-1/ROADMAP.md');
const architectureDecisions = read('docs/architecture/ARCHITECTURE_DECISIONS.md');
assert(currentState.includes('Current authored version: **5.3.0-alpha.17.0**'));
assert(phase1Roadmap.includes('| 6 | Governance API and Authorization Boundary | Complete'));
assert(phase1Roadmap.includes('| 7 | Policy Draft and Immutable Version Workflow | Complete'));
assert(phase1Roadmap.includes('| 8 | Reviewer Assignment and Approval Workflow | Complete'));
assert(phase1Roadmap.includes('| 9 | Policy Simulation Engine | Complete'));
assert(phase1Roadmap.includes('| 10 | Simulation Evidence and Impact Diff | Complete'));
assert(phase1Roadmap.includes('| 11 | Policy Activation and Rollback Service | Complete'));
assert(phase1Roadmap.includes('| 12 | Gateway Policy Evaluation Integration | Complete'));
assert(phase1Roadmap.includes('| 13 | Observe, Warn and Block Enforcement Modes | Complete'));
assert(phase1Roadmap.includes('| 14 | Exceptions, Waivers and Expiry Workflow | Complete'));
assert(phase1Roadmap.includes('| 15 | Policy Templates and Repository Baselines | Complete'));
assert(phase1Roadmap.includes('| 16 | Policy Digital Twin Read Model | Complete'));
assert(phase1Roadmap.includes('| 17 | Policy Digital Twin Interface | Complete'));
assert(phase1Roadmap.includes('| 18 | Full Mutation Coverage and Bulk Operation Governance | Complete'));
assert(phase1Roadmap.includes('| 19 | Governance Notifications, Webhooks and Audit Exports | Complete'));
assert(phase1Roadmap.includes('| 20 | End-to-End Staging, Security, Concurrency and Accessibility | Complete (18/19; alpha.16.1 blocked)'));
assert(phase1Roadmap.includes('| 21 | v5.3 Release Readiness, Migration, Documentation and Packaging | Complete (alpha.16.3 qualified)'));
assert(phase1Roadmap.includes('### Phase 5 — Customer-Controlled Evidence Retention'));
assert(phase1Roadmap.includes('Phase 1 Task 19 (signed evidence export format) must be complete and stable first'));
assert(architectureDecisions.includes('## ADR-041 — Customer-controlled evidence storage is S3-compatible and integrity-preserving'));
assert(architectureDecisions.includes('## ADR-042 — Bitbucket is intentionally out of scope pending demand'));
assert(architectureDecisions.includes('## ADR-046 — Policy templates and baselines are immutable, provenance-bound and non-activating'));
assert(architectureDecisions.includes('## ADR-047 — The Policy Digital Twin is a repeatable-read derived projection'));
assert(architectureDecisions.includes('## ADR-048 — The governance interface is live, permission-projected and non-persistent'));
assert(architectureDecisions.includes('## ADR-049 — Mutation coverage is machine-verifiable and execution-bounded'));
assert(architectureDecisions.includes('## ADR-050 — Aggregate mutations are exact-item-bound and explicit about atomicity'));
assert(architectureDecisions.includes('## ADR-051 — Governance delivery uses an immutable outbox and failure-isolated worker'));
assert(architectureDecisions.includes('## ADR-052 — Signed evidence envelopes are the stable boundary before external storage'));
assert(architectureDecisions.includes('## ADR-053 — Staging readiness is an expiring evidence gate, not a release assertion'));
assert(architectureDecisions.includes('## ADR-054 — Staging evidence is candidate-, catalog-, command-, and artifact-bound'));
for (const variable of ['GITHUB_APP_ID', 'GITHUB_APP_SLUG', 'GITHUB_APP_CLIENT_ID', 'GITHUB_APP_CLIENT_SECRET', 'GITHUB_APP_PRIVATE_KEY_BASE64', 'GITHUB_APP_CALLBACK_URL']) {
  assert(read('.env.example').includes(variable), `.env.example missing ${variable}`);
  assert(render.includes(variable), `render.yaml missing ${variable}`);
}
assert(read('.env.example').includes('NV_GOVERNANCE_AUDIT_SECRET'));
assert(read('.env.example').includes('NV_GOVERNANCE_RUNTIME_FAILURE_MODE=warn'));
assert(render.includes('NV_GOVERNANCE_RUNTIME_FAILURE_MODE'));
assert(read('.env.example').includes('NV_DEPLOYMENT_PROFILE=hosted-alpha'));
assert(read('.env.example').includes('NV_ALPHA_ACCESS_MODE=off'));
assert(render.includes('NV_DEPLOYMENT_PROFILE') && render.includes('value: hosted-alpha'));
assert(render.includes('NV_ALPHA_ACCESS_MODE') && render.includes('value: invite'));
for (const testFile of [
  'authorization-resolver.test.js', 'authorization-resolver-server-contract.test.js',
  'mutation-gateway.test.js', 'mutation-gateway-server-contract.test.js', 'continuity-contract.test.js',
  'governance-model.test.js', 'governance-persistence-contract.test.js', 'governance-store.test.js',
  'governance-api.test.js', 'governance-api-server-contract.test.js',
  'governance-draft-persistence-contract.test.js', 'governance-draft-store.test.js', 'governance-idempotency.test.js',
  'governance-review-model.test.js', 'governance-review-persistence-contract.test.js',
  'governance-review-store.test.js', 'governance-review-api.test.js',
  'governance-simulation.test.js', 'governance-simulation-api.test.js', 'governance-simulation-server-contract.test.js',
  'governance-activation-api.test.js', 'governance-activation-store.test.js',
  'governance-activation-server-contract.test.js', 'governance-activation-persistence-contract.test.js',
  'control-mapping.test.js', 'governance-enforcement.test.js', 'governance-enforcement-store.test.js',
  'governance-enforcement-observability.test.js', 'governance-enforcement-persistence-contract.test.js',
  'governance-enforcement-server-contract.test.js', 'governance-enforcement-deployment-contract.test.js',
  'mutation-gateway-policy.test.js',
  'governance-exception-model.test.js', 'governance-exception-persistence-contract.test.js',
  'governance-exception-store.test.js', 'governance-exception-api.test.js',
  'governance-exception-server-contract.test.js', 'governance-exception-enforcement.test.js',
  'governance-exception-runtime-limit.test.js', 'governance-exception-approval-limit.test.js',
  'governance-policy-decision-v1-compatibility.test.js', 'governance-policy-decision-v1-chain.test.js',
  'governance-templates.test.js', 'governance-digital-twin.test.js',
  'governance-digital-twin-store.test.js', 'governance-template-digital-twin-api.test.js',
  'governance-template-digital-twin-server-contract.test.js',
  'governance-interface-access.test.js', 'governance-interface-server-contract.test.js',
  'governance-interface-renderer.test.js', 'governance-interface-client-contract.test.js',
  'governance-interface-workflow-contract.test.js', 'governance-interface-ui-contract.test.js',
  'mutation-coverage.test.js', 'mutation-coverage-server-contract.test.js', 'mutation-gateway-execution.test.js',
  'github-app.test.js', 'provider-credentials.test.js', 'github-app-persistence-contract.test.js',
  'github-app-server-contract.test.js', 'github-app-disabled-server.test.js',
  'github-app-configured-server.test.js', 'github-app-ui-contract.test.js',
  'package-release.test.js',
  'governance-delivery-model.test.js', 'governance-delivery-persistence-contract.test.js', 'governance-delivery-store.test.js',
  'governance-delivery-api.test.js', 'governance-delivery-server-contract.test.js', 'governance-webhook-worker.test.js', 'governance-delivery-interface.test.js',
  'staging-validation.test.js', 'staging-validation-contract.test.js', 'staging-validation-cli.test.js', 'test-matrix.test.js'
]) {
  assert(unitGate.has(`test/${testFile}`), `unit gate does not execute ${testFile}`);
}
const publicAlphaPrograms = [
  'test/public-alpha-provenance.test.js', 'test/capability-registry.test.js',
  'test/capability-registry-server-contract.test.js', 'test/public-alpha-documentation.test.js'
];
for (const program of ['test/release-contract.test.js', ...publicAlphaPrograms]) {
  assert(unitGate.has(program), `unit gate does not execute ${program}`);
}
for (const source of ['apps/api/src/platform/authorization/authorization-resolver.ts', 'apps/api/src/platform/mutation-gateway/mutation-gateway.ts', 'apps/api/src/modules/kepler/domain/governance-model.ts', 'apps/api/src/modules/kepler/persistence/governance-store.ts', 'apps/api/src/modules/kepler/application/governance-api.ts', 'apps/api/src/modules/kepler/domain/governance-simulation.ts', 'apps/api/src/modules/kepler/domain/control-catalog.ts', 'apps/api/src/modules/kepler/domain/governance-enforcement.ts', 'apps/api/src/modules/kepler/domain/governance-exceptions.ts', 'apps/api/src/modules/kepler/domain/governance-templates.ts', 'apps/api/src/modules/kepler/domain/governance-digital-twin.ts', 'apps/api/src/modules/kepler/domain/governance-interface.ts', 'apps/api/src/platform/mutation-gateway/mutation-coverage.ts', 'apps/api/src/modules/kepler/delivery/governance-delivery.ts', 'apps/api/src/modules/kepler/delivery/governance-webhook-worker.ts', 'src/staging-validation.js', 'src/test-matrix.js', 'scripts/staging-gate.js', 'scripts/test-matrix.js', 'scripts/foundation-gate.js', 'test/e2e/task20-fixtures.js', 'test/e2e/task20-accessibility.spec.js', 'playwright.config.js', 'apps/web/src/features/governance/governance.ts', 'src/capability-registry.js']) {
  assert(syntaxChecks(source), `syntax gate missing ${source}`);
}
const verifyScript = read('scripts/verify.js');
for (const artifact of [
  ...phaseOneGovernanceHistory,
  'docs/history/phase-1/reports/PHASE_1_TASK_21_REPORT.md',
  'PUBLIC_ALPHA_PROVENANCE.json', 'config/public-alpha-capabilities.json', 'src/capability-registry.js',
  'docs/current/ROADMAP.md', 'docs/vision/PRODUCT_VISION.md',
  'docs/current/PROVIDER_CAPABILITIES.md', 'docs/architecture/ARCHITECTURE.md',
  'docs/release/RELEASE_SECURITY_GATES.md', 'docs/release/PUBLIC_ALPHA.md',
  'docs/vision/UX_VISION.md', 'docs/release/EVIDENCE_INDEX.md',
  'test/public-alpha-provenance.test.js', 'test/capability-registry.test.js',
  'test/capability-registry-server-contract.test.js', 'test/public-alpha-documentation.test.js',
  'apps/api/src/modules/kepler/domain/governance-templates.ts', 'apps/api/src/modules/kepler/domain/governance-digital-twin.ts', 'apps/api/src/modules/kepler/domain/governance-interface.ts', 'apps/api/src/platform/mutation-gateway/mutation-coverage.ts', 'apps/api/src/modules/kepler/delivery/governance-delivery.ts', 'apps/api/src/modules/kepler/delivery/governance-webhook-worker.ts', 'apps/web/src/features/governance/governance.ts', 'apps/web/src/features/governance/GovernanceView.tsx',
  'apps/api/src/modules/kepler/domain/control-catalog.ts', 'apps/api/src/modules/kepler/domain/governance-enforcement.ts',
  'db/migrations/010_governance_activation_evidence.sql', 'db/migrations/011_governance_policy_decisions.sql'
]) {
  assert(verifyScript.includes(artifact), `build verification missing ${artifact}`);
}
assert.strictEqual(require('../src/staging-validation').EVIDENCE_SCHEMA_VERSION, '1.2.0');
/* Staging evidence refused without its subject, an artifact, a way to verify one, or the prescribed command: test/staging-validation.test.js's. */
const stagingCli = read('scripts/staging-gate.js');
assert(stagingCli.includes('NV_STAGING_SUBJECT_SHA256'));
assert(stagingCli.includes('evidence subjectHash does not match NV_STAGING_SUBJECT_SHA256'));
assert(stagingCli.includes('artifact hash mismatch'));
assert(stagingCli.includes('regular non-symlink file'));
assert.strictEqual(pkg.scripts['test:matrix'], 'node scripts/test-matrix.js --allow-missing-dependencies');
assert.strictEqual(pkg.scripts['test:runtime:matrix'], 'node scripts/test-matrix.js --require-all');
assert.strictEqual(
  pkg.scripts['test:public-alpha:matrix'],
  'node scripts/test-matrix.js --require-all --require-subject --report staging/evidence/public-alpha-matrix.json'
);
const publicAlphaQualificationArtifacts = [
  'apps/api/src/platform/release/secret-scanner.ts',
  'apps/api/src/platform/release/secret-rules.ts',
  'scripts/check-secrets.js',
  'src/qualification-evidence.js',
  'src/public-alpha-qualification.js',
  'scripts/public-alpha-gate.js',
  'scripts/qualify-candidate-archive.js',
  'staging/PUBLIC_ALPHA_EVIDENCE_TEMPLATE.json',
  'test/helpers/public-alpha-pass-fixture.js',
  'ci/provider-alpha17-common.js',
  'ci/alpha17-fixtures.js',
  'ci/run-github-alpha17-validation.js',
  'ci/run-hosted-alpha17-validation.js',
  'ci/alpha17-json.js',
  'ci/alpha17-restore-attestation.js',
  'ci/run-alpha17-restore-validation.js',
  'ci/verify-alpha17-authorization.js',
  '.github/workflows/public-alpha-alpha17.yml',
  'docs/qualification/PUBLIC_ALPHA_KNOWN_LIMITATIONS.md',
  'docs/qualification/PUBLIC_ALPHA_COHORT_CHECKLIST.md'
];
const publicAlphaQualificationTests = [
  'test/secret-scanner.test.js',
  'test/qualify-candidate-archive.test.js',
  'test/public-alpha-qualification.test.js',
  'test/public-alpha-qualification-contract.test.js',
  'test/public-alpha-gate-cli.test.js',
  'test/alpha17-provider-harness.test.js',
  'test/alpha17-hosted-harness.test.js',
  'test/public-alpha-workflow-contract.test.js',
  'test/alpha17-restore-runner.test.js'
];
const publicAlphaQualificationSyntax = publicAlphaQualificationArtifacts.filter(
  artifact => artifact.endsWith('.js') && !artifact.startsWith('test/')
);
for (const artifact of [...publicAlphaQualificationArtifacts, ...publicAlphaQualificationTests]) {
  assert(fs.existsSync(path.join(root, artifact)), `public-alpha qualification artifact missing ${artifact}`);
  assert(verifyScript.includes(`'${artifact}'`), `build verification missing ${artifact}`);
}
for (const program of publicAlphaQualificationTests) {
  assert(unitGate.has(program), `unit gate does not execute ${program}`);
}
for (const source of publicAlphaQualificationSyntax) {
  assert(syntaxChecks(source), `syntax gate missing ${source}`);
}
const alpha17Workflow = read('.github/workflows/public-alpha-alpha17.yml');
assert(alpha17Workflow.includes('node scripts/qualify-candidate-archive.js'));
assert(alpha17Workflow.includes('${RUNNER_TEMP}/automated-evidence/public-alpha-matrix.json'));
assert(unitGate.has('test/provider-route-inventory.test.js'), 'full unit gate must run the exhaustive provider route inventory');
assert(read('docs/operations/DEPLOY_RENDER_NEON.md').includes('Nebulavisory'));
assert(read('docs/operations/DEPLOY_RENDER_NEON.md').includes('NV_GOVERNANCE_AUDIT_SECRET'));
const { shouldInclude } = require('../scripts/package-release');
for (const forbidden of [
  '.env', '.env.production', 'config/.env.example',
  '.git/config', '.hg/store/x', '.svn/wc.db', '.superpowers/review.md',
  '.agents/state.json', '.codex/state.json', '.cache/tool.bin', '.npm/cache.bin',
  /* Of .claude the skills at the root alone are the repository's: no setting, hook or agent, and no .claude further in. */
  '.claude/settings.json', '.claude/settings.local.json', '.claude/hooks/start.js', '.claude/agents/reviewer.md', '.claude/skills',
  'native/.claude/skills/verify/SKILL.md', '.claude/skills/verify/.claude/settings.json', '.claude/skills/verify/node_modules/x.js',
  '.impeccable/hook.cache.json', '.ruff_cache/0.1/x',
  '.yarn/cache/pkg.zip', '.pnpm-store/pkg', '.turbo/state', '.next/server.js',
  'node_modules/x.js', 'bower_components/x.js', 'coverage/index.html',
  'dist/server.js', 'build/server.js', 'out/server.js', 'tmp/upload.bin',
  '.tmp/upload.bin', 'temp/upload.bin', '.temp/upload.bin',
  'playwright-report/index.html', 'test-results/result.json',
  'debug.log', 'release.zip', 'release.zip.sha256',
  '.DS_Store', 'assets/._server.js', '__MACOSX/x',
  'staging/evidence/runtime.json',
  'evidence/Nebulavisory-v5.3.0-alpha.17.0-Public-Alpha-Qualification.json',
  'reports/Nebulavisory-v5.3.0-alpha.17.0-Public-Alpha-Closeout.md',
  'logs/provider-credential.log',
  'backups/db-backup-manifest.json'
]) assert.strictEqual(shouldInclude(forbidden), false, forbidden);
for (const allowed of [
  'apps/api/src/main.ts', '.env.example', '.gitignore', '.github/workflows/ci.yml',
  'apps/web/src/main.tsx', 'apps/web/public/manifest.webmanifest',
  'CLAUDE.md', '.claude/skills/verify/SKILL.md',
  ...task6Artifacts
]) assert.strictEqual(shouldInclude(allowed), true, allowed);

const hostedOperationsSources = [
  'apps/api/src/platform/persistence/hosted-readiness.ts',
  'apps/api/src/platform/persistence/backup-format.ts',
  'scripts/alpha-db.js',
  'scripts/alpha-smoke.js',
  'scripts/alpha-load.js'
];
const hostedOperationsTests = [
  'test/hosted-readiness.test.js',
  'test/hosted-readiness-server-contract.test.js',
  'test/backup-format.test.js',
  'test/alpha-db-cli.test.js',
  'test/alpha-smoke.test.js',
  'test/alpha-load.test.js',
  'test/render-public-alpha-contract.test.js',
  'test/runbook-contract.test.js'
];
const hostedOperationsRunbooks = [
  'docs/operations/runbooks/01-service-cold-start-outage.md',
  'docs/operations/runbooks/02-neon-outage-quota.md',
  'docs/operations/runbooks/03-provider-outage-rate-limit.md',
  'docs/operations/runbooks/04-credential-exposure.md',
  'docs/operations/runbooks/05-orphan-cleanup.md',
  'docs/operations/runbooks/06-failed-deploy-rollback.md',
  'docs/operations/runbooks/07-database-backup-restore.md',
  'docs/operations/runbooks/08-tester-revocation-deletion.md',
  'docs/operations/runbooks/09-capacity-saturation.md',
  'docs/operations/runbooks/10-alpha-shutdown.md',
  'docs/operations/runbooks/OPERATOR_CHECKLIST.md'
];
for (const artifact of [...hostedOperationsSources, ...hostedOperationsTests, ...hostedOperationsRunbooks]) {
  assert(fs.existsSync(path.join(root, artifact)), `hosted operations artifact missing ${artifact}`);
  assert(verifyScript.includes(artifact), `build verification missing ${artifact}`);
}
for (const program of hostedOperationsTests) {
  assert(unitGate.has(program), `unit gate does not execute ${program}`);
}
for (const source of hostedOperationsSources) {
  assert(syntaxChecks(source), `syntax gate missing ${source}`);
}

const publicAlpha = read('docs/release/PUBLIC_ALPHA.md');
assert(publicAlpha.includes('Local hosted-operations qualification'));
assert(publicAlpha.includes('Live Render/Neon qualification remains pending'));
assert(publicAlpha.includes('encrypted backup'));
assert(publicAlpha.includes('isolated restore'));
assert(publicAlpha.includes('/healthz') && publicAlpha.includes('/readyz'));
const architecture = read('docs/architecture/ARCHITECTURE.md');
assert(architecture.includes('verify-only hosted startup'));
assert(architecture.includes('external encrypted backup'));
assert(architecture.includes('isolated restore'));
const releaseSecurityGates = read('docs/release/RELEASE_SECURITY_GATES.md');
assert(releaseSecurityGates.includes('Local hosted-operations gate: passed'));
assert(releaseSecurityGates.includes('Live Render/Neon gate: pending'));
assert(read('docs/architecture/ARCHITECTURE_DECISIONS.md').includes(
  '## ADR-060 — Hosted-alpha migrations are backup-gated and verified by the web process'
));

/*
 * The unit gate names its programs by hand while scripts/test-matrix.js
 * discovers them from disk, so the two inventories can drift apart and a
 * program can stop running in the standard workflow without any gate saying
 * so. Compare the real inventories rather than a source pattern.
 */
/*
 * The first page in the markup is the access gate, so whatever else is marked
 * visible there is painted with it -- and on a cold start that is what a reader
 * looks at for tens of seconds before any script runs. The floating action was
 * painted over the gate's own Continue button for exactly that window.
 *
 * Asserted against the file rather than a rendered page: a browser test waits
 * for the app to settle, and settling is precisely what hides this.
 */
const shell = read('apps/web/index.html');
const fabTag = shell.slice(shell.indexOf('id="paletteFab"'));
assert(
  /^[^>]*\shidden[\s>]/.test(fabTag.slice(0, fabTag.indexOf('>') + 1)) ||
  /<button[^>]*\shidden[^>]*id="paletteFab"/.test(shell),
  'the floating action must be hidden in the markup until a screen claims it'
);
const gate = shell.slice(shell.indexOf('id="page-alpha-access"'));
assert(
  shell.includes('class="page active" id="page-alpha-access"'),
  'the access gate is expected to be the initially painted screen'
);
assert(gate.length > 0);

/*
 * The unit gate is the build verification, then the runner over every program
 * test/ holds (scripts/run-unit-tests.js). No hook around it runs programs of
 * its own: a program run only from a hook is one the runner cannot account for.
 */
assert.strictEqual(pkg.scripts['test:unit'], 'node scripts/verify.js && node scripts/run-unit-tests.js');
for (const hook of ['pretest:unit', 'posttest:unit', 'posttest']) {
  assert.strictEqual(pkg.scripts[hook], undefined, `${hook} runs programs outside the discovered unit gate`);
}
const discoveredPrograms = fs.readdirSync(path.join(root, 'test'), { withFileTypes: true })
  .filter(entry => entry.isFile() && entry.name.endsWith('.test.js'))
  .map(entry => `test/${entry.name}`)
  .sort();
assert(discoveredPrograms.length > 0, 'no test programs were discovered on disk');
/*
 * A program may instead belong to a gate the unit suite cannot run, because it
 * needs something the unit suite deliberately does without -- test:migrations
 * wants a live PostgreSQL. Such a gate still has to be executed by the standard
 * workflow, or the program is orphaned exactly as this check exists to prevent.
 * So the escape hatch is paid for twice: the script must name the program (the
 * runner refuses an exclusion its script does not run), and CI must run the
 * script.
 */
/* test:multi-instance wants the same live PostgreSQL, for the same reason and
   under the same terms: it starts two real server processes against one
   database, which is the one claim no fake can settle. */
/* test:code-audit-history is the audit history's store against the same server: its privacy rests on CHECK constraints and a cascade. */
/* test:composition-postgres builds the composed server on a database of its own: where a session lives and what a delivery leaves behind are the store's to show. */
/* test:database-resilience is the store's own behaviour on that server: connections lost and found, and the upkeep -- what a sweep removes, a backlog, two instances, the two pools -- and the event feed's page. */
const externallyGatedScripts = ['test:migrations', 'test:database-resilience', 'test:multi-instance', 'test:exposure-store', 'test:code-audit-history', 'test:governance-lifecycle', 'test:composition-postgres'];
const workflow = read('.github/workflows/ci.yml');
for (const script of externallyGatedScripts) {
  assert(pkg.scripts[script], `externally gated script is missing: ${script}`);
  assert(
    workflow.includes(`npm run ${script}`),
    `CI does not run the externally gated script: ${script}`
  );
}
for (const [program, script] of Object.entries(RUN_ELSEWHERE)) {
  assert(externallyGatedScripts.includes(script), `${program} is left to ${script}, which is not a gate CI runs`);
}
assert.deepStrictEqual(
  [...unitGate, ...Object.keys(RUN_ELSEWHERE)].sort(),
  discoveredPrograms,
  'every discovered test program is run by the unit gate or left, by name, to a gate CI runs'
);

/* The root package is not for the registry: npm refuses to publish a manifest marked private (EPRIVATE). No licence is declared here; that is the owner's decision. */
assert.strictEqual(pkg.private, true, 'the root package must stay private so it cannot be published to a registry by mistake');
assert.strictEqual(pkg.license, undefined, 'the repository licence is the owner\'s decision and is not declared in package.json');

console.log('package contract tests passed');
