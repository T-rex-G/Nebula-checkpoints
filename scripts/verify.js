'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const root = path.resolve(__dirname, '..');
const read = p => fs.readFileSync(path.join(root, p), 'utf8');
const ts = require('typescript');
/* The server's composition root, as the source checks read it (test/helpers/server-source.js). */
const { serverFiles } = require('../test/helpers/server-source');
const { PRODUCT_NAME } = require('../apps/api/src/platform/release/version.ts');
const renderReleaseTemplate = value => value.replaceAll('__NV_PRODUCT_NAME__', PRODUCT_NAME);
/* The page's modules in the order the browser evaluates them, and the packages they import by name. */
const { shellImports, pagePackages } = require('../test/helpers/web-shell');
/* A module under apps/ or packages/ is an ES module; everything else a classic script or CommonJS. */
function assertParses(file) {
  const source = read(file);
  if (/^(apps|packages)\//.test(file)) {
    const parsed = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true, file.endsWith('.tsx') ? ts.ScriptKind.TSX : file.endsWith('.ts') ? ts.ScriptKind.TS : ts.ScriptKind.JS);
    must(!parsed.parseDiagnostics.length, `${file} does not parse: ${parsed.parseDiagnostics.map(d => ts.flattenDiagnosticMessageText(d.messageText, ' ')).join('; ')}`);
  } else {
    new vm.Script(source, { filename: file });
  }
}
const must = (cond, msg) => { if (!cond) throw new Error(msg); };

const required = [
  'config/historical-document-integrity.json',
  'src/work-continuity.js', 'scripts/generate-continuity-docs.js', 'scripts/resume-work.js',
  'test/continuity-generation.test.js',
  'apps/api/src/modules/identity-access/domain/alpha-access.ts', 'apps/api/src/modules/identity-access/persistence/alpha-access-store.ts', 'scripts/alpha-invites.js',
  'db/migrations/014_alpha_access.sql', 'test/alpha-access.test.js',
  'test/alpha-access-persistence-contract.test.js', 'test/alpha-access-store.test.js',
  'test/alpha-access-server-contract.test.js', 'test/alpha-repository-boundary.test.js',
  'test/alpha-invite-cli.test.js',
  'apps/api/src/modules/identity-access/domain/alpha-privacy.ts', 'apps/api/src/modules/identity-access/persistence/alpha-privacy-store.ts', 'apps/api/src/modules/identity-access/domain/provider-disconnect.ts',
  'scripts/alpha-privacy.js', 'db/migrations/015_alpha_privacy.sql',
  'test/alpha-privacy.test.js', 'test/alpha-privacy-persistence-contract.test.js',
  'test/alpha-privacy-store.test.js', 'test/provider-disconnect.test.js',
  'test/provider-disconnect-server-contract.test.js',
  'test/alpha-provider-session-lifecycle.test.js',
  'test/alpha-provider-webhook-lifecycle.test.js',
  'test/alpha-privacy-server-contract.test.js', 'test/alpha-browser-purge.test.js',
  'test/alpha-privacy-cli.test.js',
  'apps/api/src/http/errors.ts', 'apps/web/src/features/access/alpha-ui.ts', 'apps/web/src/features/capabilities/capability-ui.ts', 'apps/web/src/features/trust/trust-ui.ts',
  'test/public-errors.test.js', 'test/public-errors-server-contract.test.js',
  'test/alpha-ui-contract.test.js', 'test/capability-ui-contract.test.js', 'test/trust-ui-contract.test.js',
  'test/e2e/public-alpha-fixtures.js', 'test/e2e/public-alpha-golden-path.spec.js',
  'test/e2e/public-alpha-states.spec.js', 'test/e2e/public-alpha-accessibility.spec.js',
  'docs/qualification/accessibility/PUBLIC_ALPHA_MANUAL_AUDIT.md',
  'apps/api/src/platform/release/secret-scanner.ts', 'apps/api/src/platform/release/secret-rules.ts', 'scripts/check-secrets.js',
  'apps/api/src/modules/kepler/delivery/governance-delivery.ts', 'apps/api/src/modules/kepler/delivery/governance-webhook-worker.ts',
  'apps/api/src/platform/release/release-fingerprint.ts', 'test/release-fingerprint.test.js',
  'src/qualification-evidence.js', 'src/public-alpha-qualification.js',
  'scripts/public-alpha-gate.js', 'scripts/qualify-candidate-archive.js',
  'staging/PUBLIC_ALPHA_EVIDENCE_TEMPLATE.json',
  'test/helpers/public-alpha-pass-fixture.js',
  'test/public-alpha-qualification.test.js',
  'test/public-alpha-qualification-contract.test.js',
  'test/public-alpha-gate-cli.test.js',
  'test/secret-scanner.test.js', 'test/qualify-candidate-archive.test.js',
  'ci/provider-alpha17-common.js', 'ci/alpha17-fixtures.js',
  'ci/run-github-alpha17-validation.js',
  'ci/run-hosted-alpha17-validation.js',
  'ci/alpha17-json.js',
  'ci/alpha17-restore-attestation.js',
  'ci/run-alpha17-restore-validation.js',
  'ci/verify-alpha17-authorization.js',
  'test/alpha17-provider-harness.test.js',
  'test/alpha17-hosted-harness.test.js',
  'test/alpha17-restore-runner.test.js',
  'test/public-alpha-workflow-contract.test.js',
  '.github/workflows/public-alpha-alpha17.yml',
  'docs/qualification/PUBLIC_ALPHA_KNOWN_LIMITATIONS.md',
  'docs/qualification/PUBLIC_ALPHA_COHORT_CHECKLIST.md',
  'apps/api/src/platform/persistence/hosted-readiness.ts', 'apps/api/src/platform/persistence/backup-format.ts',
  'scripts/alpha-db.js', 'scripts/alpha-smoke.js', 'scripts/alpha-load.js',
  'test/hosted-readiness.test.js', 'test/hosted-readiness-server-contract.test.js',
  'test/backup-format.test.js', 'test/alpha-db-cli.test.js',
  'test/alpha-smoke.test.js', 'test/alpha-load.test.js',
  'test/render-public-alpha-contract.test.js', 'test/runbook-contract.test.js',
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
  'docs/operations/runbooks/OPERATOR_CHECKLIST.md',
  'apps/api/src/modules/corona/domain/snapshot-signatures.ts', 'test/snapshot-signatures.test.js', 'PUBLIC_ALPHA_PROVENANCE.json', 'config/public-alpha-capabilities.json', 'src/capability-registry.js', 'docs/current/ROADMAP.md', 'docs/vision/PRODUCT_VISION.md', 'docs/current/PROVIDER_CAPABILITIES.md', 'docs/architecture/ARCHITECTURE.md', 'docs/release/RELEASE_SECURITY_GATES.md', 'docs/release/PUBLIC_ALPHA.md', 'docs/vision/UX_VISION.md', 'docs/release/EVIDENCE_INDEX.md', 'test/public-alpha-provenance.test.js', 'test/capability-registry.test.js', 'test/capability-registry-server-contract.test.js', 'test/public-alpha-documentation.test.js',
  ...serverFiles(root), 'package.json', 'package-lock.json', 'render.yaml', 'README.md', 'docs/README.md', 'docs/DOCUMENTATION_MANIFEST.json', 'docs/current/PROJECT_STATE.md', 'docs/history/phase-1/ROADMAP.md', 'docs/architecture/ARCHITECTURE_DECISIONS.md', 'docs/current/CONTINUATION_PROMPT.md', 'docs/history/phase-1/reports/PHASE_1_TASK_5_REPORT.md', 'docs/history/phase-1/reports/PHASE_1_TASK_6_7_REPORT.md', 'docs/history/phase-1/reports/PHASE_1_TASK_8_REPORT.md', 'docs/history/phase-1/specifications/TASK_8_REVIEWER_ASSIGNMENT_APPROVAL_SPEC.md', 'docs/history/phase-1/reports/PHASE_1_TASK_9_10_REPORT.md', 'docs/history/phase-1/specifications/TASK_9_10_POLICY_SIMULATION_SPEC.md', 'docs/history/phase-1/reports/PHASE_1_TASK_11_REPORT.md', 'docs/history/phase-1/specifications/TASK_11_POLICY_ACTIVATION_ROLLBACK_SPEC.md', 'docs/history/phase-1/reports/PHASE_1_TASK_12_13_REPORT.md', 'docs/history/phase-1/specifications/TASK_12_13_GATEWAY_POLICY_ENFORCEMENT_SPEC.md', 'docs/history/phase-1/reports/PHASE_1_TASK_14_REPORT.md', 'docs/history/phase-1/specifications/TASK_14_EXCEPTION_WAIVER_EXPIRY_SPEC.md', 'docs/history/phase-1/reports/PHASE_1_TASK_15_16_REPORT.md', 'docs/history/phase-1/specifications/TASK_15_16_POLICY_TEMPLATES_DIGITAL_TWIN_SPEC.md', 'docs/history/phase-1/reports/PHASE_1_TASK_17_REPORT.md', 'docs/history/phase-1/specifications/TASK_17_POLICY_DIGITAL_TWIN_INTERFACE_SPEC.md', 'docs/history/phase-1/reports/PHASE_1_TASK_18_REPORT.md', 'docs/history/phase-1/specifications/TASK_18_FULL_MUTATION_COVERAGE_BULK_GOVERNANCE_SPEC.md', 'docs/history/phase-1/reports/PHASE_1_TASK_19_REPORT.md', 'docs/history/phase-1/specifications/TASK_19_GOVERNANCE_DELIVERY_SIGNED_EXPORTS_SPEC.md', 'docs/history/phase-1/reports/PHASE_1_TASK_20_REPORT.md', 'docs/history/phase-1/specifications/TASK_20_STAGING_VALIDATION_SPEC.md', 'docs/history/phase-1/reports/PHASE_1_TASK_21_REPORT.md', 'docs/superpowers/specs/2026-07-22-provider-authorization-resolver-design.md', 'docs/superpowers/plans/2026-07-22-provider-authorization-resolver.md',
  'apps/web/index.html', 'apps/web/src/features/governance/governance.ts', 'apps/web/src/features/governance/GovernanceView.tsx', 'packages/contracts/src/offline-cache-policy.ts', 'apps/web/src/features/workbench/archive-safety.ts', 'apps/web/src/features/workbench/export-safety.ts', 'apps/web/src/legacy/app.js', 'apps/web/src/visualizations/neural.js', 'apps/web/src/styles/style.css', 'apps/web/src/offline/sw.js',
  'apps/api/src/modules/corona/index.ts', 'apps/api/src/platform/files/file-security.ts', 'apps/api/src/platform/config/config.ts', 'apps/api/src/platform/release/version.ts', 'apps/api/src/platform/persistence/migrations.ts', 'apps/api/src/platform/authorization/security-foundation.ts', 'apps/api/src/platform/authorization/authorization-resolver.ts', 'apps/api/src/modules/github-provider/client/github-app.ts', 'apps/api/src/modules/github-provider/domain/provider-credentials.ts', 'apps/api/src/modules/kepler/domain/governance-model.ts', 'apps/api/src/modules/kepler/persistence/governance-store.ts', 'apps/api/src/modules/kepler/application/governance-api.ts', 'apps/api/src/modules/kepler/domain/governance-simulation.ts', 'apps/api/src/modules/kepler/domain/control-catalog.ts', 'apps/api/src/modules/kepler/domain/governance-enforcement.ts', 'apps/api/src/modules/kepler/domain/governance-exceptions.ts', 'apps/api/src/modules/kepler/domain/governance-templates.ts', 'apps/api/src/modules/kepler/domain/governance-digital-twin.ts', 'apps/api/src/modules/kepler/domain/governance-interface.ts', 'apps/api/src/platform/mutation-gateway/mutation-coverage.ts', 'src/staging-validation.js', 'src/test-matrix.js', 'db/migrations/001_sessions.sql', 'db/migrations/002_security.sql', 'db/migrations/003_intelligence.sql', 'db/migrations/004_recovery.sql', 'db/migrations/005_evidence.sql', 'db/migrations/006_github_app.sql', 'db/migrations/007_governance.sql', 'db/migrations/008_governance_drafts.sql', 'db/migrations/009_governance_reviews.sql', 'db/migrations/010_governance_activation_evidence.sql', 'db/migrations/011_governance_policy_decisions.sql', 'db/migrations/013_governance_notifications_exports.sql', 'db/migrations/012_governance_exceptions.sql', 'scripts/copy-vendor.js', 'scripts/staging-gate.js', 'scripts/test-matrix.js', 'staging/TASK_20_EVIDENCE_TEMPLATE.json', 'playwright.config.js', 'test/e2e/task20-fixtures.js', 'test/e2e/task20-accessibility.spec.js', 'test/staging-validation.test.js', 'test/staging-validation-contract.test.js', 'test/staging-validation-cli.test.js', 'test/test-matrix.test.js', 'test/intelligence.test.js', 'test/config-startup.test.js', 'test/archive-safety.test.js', 'test/export-safety.test.js', 'test/file-security.test.js', 'test/hardening-contract.test.js', 'test/security-foundation.test.js', 'test/security-foundation-contract.test.js', 'test/security-foundation-server.test.js', 'test/authorization-resolver.test.js', 'test/authorization-resolver-server-contract.test.js', 'test/governance-model.test.js', 'test/governance-persistence-contract.test.js', 'test/governance-store.test.js', 'test/governance-review-model.test.js', 'test/governance-review-persistence-contract.test.js', 'test/governance-review-store.test.js', 'test/governance-review-api.test.js', 'test/governance-templates.test.js', 'test/governance-digital-twin.test.js', 'test/governance-digital-twin-store.test.js', 'test/governance-template-digital-twin-api.test.js', 'test/governance-template-digital-twin-server-contract.test.js', 'test/governance-interface-access.test.js', 'test/governance-interface-server-contract.test.js', 'test/governance-interface-renderer.test.js', 'test/governance-interface-client-contract.test.js', 'test/governance-interface-workflow-contract.test.js', 'test/governance-interface-ui-contract.test.js', 'test/mutation-coverage.test.js', 'test/mutation-coverage-server-contract.test.js', 'test/mutation-gateway-execution.test.js', 'test/server-smoke.test.js',
  'public/vendor/codemirror/5.65.16/codemirror.min.js', 'public/vendor/marked/15.0.12/marked.min.js', 'public/vendor/dompurify/3.4.17/purify.min.js'
];
for (const file of required) must(fs.existsSync(path.join(root, file)), `Missing ${file}`);

for (const file of [
  ...serverFiles(root), 'src/work-continuity.js', 'scripts/generate-continuity-docs.js',
  'scripts/resume-work.js', 'apps/api/src/modules/identity-access/domain/alpha-access.ts', 'apps/api/src/modules/identity-access/persistence/alpha-access-store.ts', 'scripts/alpha-invites.js',
  'apps/api/src/modules/identity-access/domain/alpha-privacy.ts', 'apps/api/src/modules/identity-access/persistence/alpha-privacy-store.ts', 'apps/api/src/modules/identity-access/domain/provider-disconnect.ts',
  'scripts/alpha-privacy.js', 'apps/api/src/http/errors.ts',
  'apps/api/src/platform/persistence/hosted-readiness.ts', 'apps/api/src/platform/persistence/backup-format.ts',
  'scripts/alpha-db.js', 'scripts/alpha-smoke.js', 'scripts/alpha-load.js',
  'apps/api/src/platform/release/secret-scanner.ts', 'apps/api/src/platform/release/secret-rules.ts',
  'scripts/check-secrets.js', 'apps/api/src/modules/corona/domain/snapshot-signatures.ts',
  'apps/api/src/platform/release/release-fingerprint.ts',
  'src/qualification-evidence.js', 'src/public-alpha-qualification.js',
  'scripts/public-alpha-gate.js', 'scripts/qualify-candidate-archive.js',
  'ci/provider-alpha17-common.js', 'ci/alpha17-fixtures.js',
  'ci/run-github-alpha17-validation.js',
  'ci/run-hosted-alpha17-validation.js',
  'ci/alpha17-json.js', 'ci/alpha17-restore-attestation.js',
  'ci/run-alpha17-restore-validation.js',
  'ci/verify-alpha17-authorization.js',
  'packages/contracts/src/offline-cache-policy.ts', 'apps/web/src/features/workbench/archive-safety.ts', 'apps/web/src/features/workbench/export-safety.ts',
  'apps/web/src/features/access/alpha-ui.ts', 'apps/web/src/features/capabilities/capability-ui.ts', 'apps/web/src/features/trust/trust-ui.ts',
  'apps/web/src/legacy/app.js', 'apps/web/src/features/governance/governance.ts', 'apps/web/src/features/governance/GovernanceView.tsx', 'apps/web/src/visualizations/neural.js',
  'apps/web/src/features/uranus/audit-terms.ts', 'apps/web/src/features/uranus/audit-memory.ts', 'apps/web/src/features/uranus/audit-reports.ts', 'apps/web/src/features/uranus/audit-sbom.ts',
  'apps/web/src/features/uranus/audit-marks.ts', 'apps/web/src/features/uranus/audit-screen.ts', 'apps/web/src/features/uranus/audit-cards.ts',
  'apps/web/src/features/uranus/audit-findings.ts', 'apps/web/src/features/uranus/audit-history.ts', 'apps/web/src/features/uranus/audit-site.ts',
  'apps/web/src/features/uranus/AuditScreen.tsx', 'apps/web/src/features/uranus/AuditParts.tsx', 'apps/web/src/features/uranus/AuditCards.tsx',
  'apps/web/src/features/uranus/AuditFindings.tsx', 'apps/web/src/features/uranus/AuditHistory.tsx', 'apps/web/src/features/uranus/AuditSite.tsx',
  'apps/api/src/modules/uranus/index.ts', 'apps/api/src/platform/concurrency/bounded-map.ts', 'apps/api/src/modules/uranus/domain/advisories.ts',
  'apps/api/src/modules/uranus/domain/audit-catalog.ts', 'apps/api/src/modules/uranus/domain/audit-database.ts', 'apps/api/src/modules/uranus/domain/audit-files.ts',
  'apps/api/src/modules/uranus/domain/audit-findings.ts', 'apps/api/src/modules/uranus/domain/audit-infrastructure.ts', 'apps/api/src/modules/uranus/domain/audit-ledger.ts',
  'apps/api/src/modules/uranus/domain/audit-secrets.ts', 'apps/api/src/modules/uranus/domain/audit-text.ts', 'apps/api/src/modules/uranus/domain/code-audit.ts',
  'apps/api/src/modules/uranus/domain/dependencies.ts', 'apps/api/src/modules/uranus/domain/ecosystems.ts', 'apps/api/src/modules/uranus/domain/licences.ts',
  'apps/api/src/modules/uranus/domain/line-rules.ts', 'apps/api/src/modules/uranus/domain/popular-packages.ts', 'apps/api/src/modules/uranus/domain/uranus-cfamily.ts',
  'apps/api/src/modules/uranus/domain/uranus-flow.ts', 'apps/api/src/modules/uranus/domain/uranus-lex.ts', 'apps/api/src/modules/uranus/domain/uranus-reach.ts',
  'apps/api/src/modules/uranus/domain/uranus-surface.ts', 'apps/api/src/modules/uranus/client/advisory-lookup.ts', 'apps/api/src/modules/uranus/client/exploit-intel.ts',
  'apps/api/src/modules/uranus/client/licence-lookup.ts', 'apps/api/src/modules/uranus/application/audit-engine.ts', 'apps/api/src/modules/uranus/application/audit-repository.ts',
  'apps/api/src/modules/uranus/application/audit-worker.ts', 'apps/api/src/modules/uranus/application/audit-watch.ts', 'apps/api/src/modules/uranus/application/merge-gate.ts',
  'apps/api/src/modules/uranus/domain/audit-cancellation.ts', 'apps/api/src/modules/uranus/domain/audit-triage.ts',
  'apps/api/src/modules/uranus/persistence/audit-history-rows.ts', 'apps/api/src/modules/uranus/persistence/audit-history-records.ts',
  'apps/api/src/modules/uranus/persistence/audit-history-sql.ts', 'apps/api/src/modules/uranus/persistence/audit-history-store.ts',
  'apps/api/src/modules/uranus/persistence/audit-workspace-reads.ts', 'apps/api/src/modules/uranus/persistence/audit-triage-store.ts',
  'apps/api/src/platform/jobs/audit-jobs.ts',
  'apps/api/src/platform/values/fields.ts', 'apps/api/src/modules/posture/index.ts',
  'apps/api/src/modules/posture/domain/security-standards.ts', 'apps/api/src/modules/posture/domain/workspace-posture.ts',
  'apps/api/src/modules/posture/domain/posture-summary.ts', 'apps/api/src/modules/posture/domain/findings-inbox.ts',
  'apps/api/src/modules/posture/domain/pull-list.ts', 'apps/api/src/modules/posture/domain/branch-rules.ts',
  'apps/api/src/modules/posture/application/posture-reader.ts', 'apps/api/src/modules/posture/application/branch-protection.ts',
  'apps/api/src/modules/posture/persistence/recovery-points.ts',
  'apps/api/src/modules/parallax/index.ts', 'apps/api/src/modules/parallax/domain/url-privacy.ts',
  'apps/api/src/modules/parallax/domain/site-rules.ts', 'apps/api/src/modules/parallax/domain/site-address.ts',
  'apps/api/src/modules/parallax/domain/site-headers.ts', 'apps/api/src/modules/parallax/domain/site-markup.ts',
  'apps/api/src/modules/parallax/domain/site-email.ts', 'apps/api/src/modules/parallax/domain/rendered-address.ts',
  'apps/api/src/modules/parallax/application/site-check.ts', 'apps/api/src/modules/parallax/application/rendered-audit.ts',
  'apps/api/src/modules/parallax/application/rendered-runner.ts', 'apps/api/src/modules/parallax/application/rendered-worker.ts',
  'apps/api/src/modules/parallax/http/parallax-routes.ts',
  'apps/api/src/modules/posture/http/posture-routes.ts',
  'apps/api/src/modules/quasar/http/exposure-routes.ts', 'apps/api/src/modules/quasar/http/finding-payload.ts',
  'apps/api/src/modules/uranus/application/code-audit-service.ts', 'apps/api/src/modules/uranus/http/code-audit-routes.ts',
  'apps/api/src/modules/corona/application/recovery.ts', 'apps/api/src/modules/corona/http/recovery-routes.ts',
  'apps/api/src/modules/corona/http/safeguard-routes.ts', 'apps/api/src/modules/corona/http/access-surface-routes.ts',
  'apps/api/src/modules/corona/http/evidence-routes.ts',
  'apps/api/src/modules/kepler/http/governance-routes.ts',
  'apps/api/src/modules/workbench/index.ts', 'apps/api/src/modules/workbench/domain/head-checks.ts',
  'apps/api/src/modules/workbench/domain/repository-view.ts', 'apps/api/src/modules/workbench/domain/raw-content.ts',
  'apps/api/src/modules/workbench/application/commit-writer.ts', 'apps/api/src/modules/workbench/application/repository-list.ts',
  'apps/api/src/modules/workbench/application/lfs.ts', 'apps/api/src/modules/workbench/http/provider-values.ts',
  'apps/api/src/modules/workbench/http/codeowners-route.ts', 'apps/api/src/modules/workbench/http/repository-routes.ts',
  'apps/api/src/modules/workbench/http/content-routes.ts', 'apps/api/src/modules/workbench/http/history-routes.ts',
  'apps/api/src/modules/workbench/domain/git-objects.ts', 'apps/api/src/modules/workbench/domain/manifests.ts',
  'apps/api/src/modules/workbench/application/native-push.ts', 'apps/api/src/modules/workbench/application/upload-intake.ts',
  'apps/api/src/modules/workbench/http/collaboration-routes.ts', 'apps/api/src/modules/workbench/http/upload-routes.ts',
  'apps/api/src/modules/workbench/http/folder-move-route.ts', 'apps/api/src/modules/workbench/http/dependency-audit-route.ts',
  'apps/api/src/modules/pulsar/index.ts', 'apps/api/src/modules/pulsar/domain/webhook-events.ts',
  'apps/api/src/modules/pulsar/domain/webhook-signature.ts', 'apps/api/src/modules/pulsar/domain/activity-feed.ts',
  'apps/api/src/modules/pulsar/application/live-stream.ts',
  'apps/api/src/modules/pulsar/application/live-hub.ts', 'apps/api/src/modules/pulsar/domain/event-cursor.ts',
  'apps/api/src/modules/pulsar/http/activity-routes.ts', 'apps/api/src/modules/pulsar/http/live-event-routes.ts',
  'apps/api/src/modules/corona/index.ts', 'apps/api/src/modules/corona/domain/evidence-ledger.ts',
  'apps/api/src/modules/corona/domain/safeguards.ts', 'apps/api/src/modules/corona/domain/recovery-names.ts',
  'apps/api/src/modules/corona/domain/snapshots.ts', 'apps/api/src/modules/corona/domain/snapshot-signatures.ts',
  'apps/api/src/modules/corona/domain/access-surface.ts',
  'apps/api/src/modules/github-provider/domain/provider-references.ts',
  'apps/api/src/platform/values/stable-hash.ts', 'apps/api/src/platform/values/text.ts',
  'apps/api/src/platform/values/path-patterns.ts', 'apps/api/src/platform/crypto/hmac.ts',
  'apps/api/src/platform/persistence/backup-format.ts',
  'apps/api/src/http/routes/index.ts', 'apps/api/src/http/routes/probes.ts', 'apps/api/src/http/routes/public-files.ts',
  'apps/api/src/http/routes/vendor.ts', 'apps/api/src/http/routes/webhook-intake.ts', 'apps/api/src/http/routes/config.ts',
  'apps/api/src/http/routes/provider-rate.ts', 'apps/api/src/http/routes/release.ts',
  'apps/api/src/modules/identity-access/http/alpha-sessions.ts', 'apps/api/src/modules/identity-access/http/alpha-access-routes.ts',
  'test/alpha-access-routes.test.js',
  'apps/api/src/modules/identity-access/http/disconnect-answers.ts', 'apps/api/src/modules/identity-access/http/account-routes.ts',
  'apps/api/src/modules/identity-access/http/alpha-lifecycle-routes.ts', 'test/identity-account-routes.test.js',
  'apps/api/src/modules/identity-access/http/github-app-routes.ts', 'apps/api/src/modules/identity-access/http/security-routes.ts',
  'apps/api/src/modules/identity-access/http/oauth-routes.ts', 'test/identity-security-routes.test.js',
  'apps/api/src/platform/config/server-settings.ts', 'test/server-settings.test.js',
  'apps/api/src/platform/persistence/database-lifecycle.ts', 'test/database-lifecycle.test.js',
  'apps/api/src/modules/identity-access/application/alpha-privacy-retention.ts', 'test/alpha-privacy-retention.test.js',
  'apps/api/src/platform/authorization/session-cookie.ts', 'test/session-cookie.test.js',
  'apps/api/src/modules/identity-access/domain/account-identity.ts', 'apps/api/src/modules/identity-access/domain/hosted-session-merge.ts',
  'test/account-identity.test.js', 'apps/api/src/modules/identity-access/application/provider-sessions.ts', 'test/provider-sessions.test.js',
  'apps/api/src/modules/identity-access/application/session-security.ts', 'test/session-security.test.js',
  'apps/api/src/platform/network/timed-fetch.ts', 'apps/api/src/modules/github-provider/client/github-rest.ts', 'test/github-rest.test.js',
  'apps/api/src/modules/corona/domain/safety-controls.ts', 'apps/api/src/modules/corona/application/safety-state.ts', 'test/corona-safety-state.test.js',
  'apps/api/src/modules/corona/application/evidence-chain.ts', 'test/corona-evidence-chain.test.js',
  'apps/api/src/modules/corona/domain/safety-guard.ts', 'apps/api/src/modules/corona/domain/evidence-keys.ts', 'test/corona-safety-guard.test.js',
  'apps/api/src/modules/pulsar/application/webhook-limiter.ts', 'apps/api/src/modules/pulsar/application/webhook-intake.ts',
  'apps/api/src/modules/pulsar/domain/public-callback.ts', 'test/pulsar-webhook-intake.test.js',
  'apps/api/src/modules/identity-access/application/request-guards.ts', 'test/request-guards.test.js',
  'apps/api/src/platform/mutation-gateway/mutation-context.ts', 'apps/api/src/modules/uranus/application/merge-facts.ts', 'test/mutation-context.test.js',
  'apps/api/src/modules/kepler/http/governance-context.ts', 'apps/api/src/modules/kepler/domain/governance-mutation-metadata.ts', 'test/governance-context.test.js',
  'apps/api/src/modules/identity-access/application/repository-access.ts', 'test/repository-access.test.js',
  'apps/api/src/platform/authorization/capability-access.ts', 'test/capability-access.test.js',
  'apps/api/src/modules/identity-access/application/account-lifecycle.ts', 'test/account-lifecycle.test.js',
  'apps/api/src/modules/identity-access/domain/github-app-audit.ts', 'apps/api/src/modules/identity-access/application/github-app-records.ts', 'test/github-app-records.test.js',
  'apps/api/src/modules/workbench/application/upload-scan.ts', 'apps/api/src/modules/workbench/application/upload-upkeep.ts', 'test/upload-scan.test.js',
  'apps/api/src/platform/rate-limit/durable-stores.ts', 'test/durable-stores.test.js',
  'apps/api/src/modules/kepler/application/governance-host.ts', 'test/governance-host.test.js',
  'apps/api/src/modules/quasar/application/exposure-host.ts', 'test/exposure-host.test.js',
  'apps/api/src/platform/lifecycle/graceful-shutdown.ts', 'test/graceful-shutdown.test.js',
  'apps/api/src/http/pipeline/index.ts', 'apps/api/src/http/pipeline/environment.ts',
  'apps/api/src/http/pipeline/legacy-cookies.ts', 'apps/api/src/http/pipeline/correlation-id.ts',
  'apps/api/src/http/pipeline/request-log.ts', 'apps/api/src/http/pipeline/security-headers.ts',
  'apps/api/src/http/pipeline/api-cache.ts', 'apps/api/src/http/pipeline/same-origin.ts',
  'apps/api/src/http/pipeline/rate-admission.ts', 'apps/api/src/http/pipeline/static-files.ts',
  'apps/api/src/http/pipeline/maintenance.ts'
]) {
  assertParses(file);
}
assertParses('apps/web/src/offline/sw.js');

const htmlSource = read('apps/web/index.html');
const html = renderReleaseTemplate(htmlSource);
const ids = [...html.matchAll(/\bid="([^"]+)"/g)].map(m => m[1]);
const duplicates = ids.filter((id, i) => ids.indexOf(id) !== i);
must(!duplicates.length, `Duplicate HTML IDs: ${[...new Set(duplicates)].join(', ')}`);
for (const id of [
  'tab-neural', 'neuralCanvas', 'neuralCard', 'neuralLegend', 'neuralTimeline',
  'neuralEmergencyBtn', 'neuralModeList', 'neuralRiskScore', 'neuralLiveBtn', 'neuralExplainBtn'
]) must(ids.includes(id), `Missing #${id}`);
must(/neuralView\.show\(\)/.test(read('apps/web/src/legacy/app.js')) && /import\('\.\.\/visualizations\/neural\.js'\)/.test(read('apps/web/src/legacy/app.js')),
  'Neural module is not wired for lazy loading in app.js');
/* The worker precaches every built chunk but the artwork and its library, which it caches on first use. */
const notPrecached = /const NOT_PRECACHED = (\/.*\/);/.exec(read('scripts/build-web.js'));
must(notPrecached && !/neural/.test(notPrecached[1]), 'Neural module is not precached by the service worker');
must(html.includes('data-tab="neural"'), 'Desktop Neural tab missing');
must(html.includes('data-act="neural"'), 'Mobile Neural entry missing');


for (const id of ['tab-governance', 'govRoot', 'govLive']) must(ids.includes(id), `Missing #${id}`);
must(html.includes('data-tab="governance"') && html.includes('data-act="governance"'), 'Governance desktop/mobile navigation missing');
must(shellImports().includes('apps/web/src/features/governance/GovernanceView.tsx'), 'Governance view must be loaded and precached');
must(shellImports().includes('apps/web/src/features/uranus/AuditScreen.tsx'), 'The code audit screen must be loaded and precached');
/*
 * The server's half of these is asked of the server: governance's answers
 * are sent to the network only, as is every read but the sixteen a reader
 * browses offline (test/offline-cache-policy.test.js); the digital twin
 * answers with what the caller may do, a reader's and an administrator's
 * differing (test/kepler-governance-routes.test.js).
 */


const pkg = JSON.parse(read('package.json'));
const accessPrograms = [
  'test/alpha-access.test.js',
  'test/alpha-access-persistence-contract.test.js',
  'test/alpha-access-store.test.js',
  'test/alpha-access-server-contract.test.js',
  'test/alpha-repository-boundary.test.js',
  'test/alpha-invite-cli.test.js'
];
let previousAccessProgram = -1;
for (const program of accessPrograms) {
  const programIndex = pkg.scripts?.['test:unit']?.indexOf(`node ${program}`) ?? -1;
  must(programIndex > previousAccessProgram, `Unit gate must execute ${program} in deterministic access order`);
  previousAccessProgram = programIndex;
}
for (const source of ['apps/api/src/modules/identity-access/domain/alpha-access.ts', 'apps/api/src/modules/identity-access/persistence/alpha-access-store.ts', 'scripts/alpha-invites.js']) {
  /* node --check reads JavaScript only; a server TypeScript source is checked when its tsc project runs. */
  const checked = source.endsWith('.ts')
    ? String(pkg.scripts?.typecheck || '').split(/\s*&&\s*/).includes('tsc --project apps/api')
    : Boolean(pkg.scripts?.['check:syntax']?.includes(`node --check ${source}`));
  must(checked, `Syntax gate missing ${source}`);
}
const qualificationTests = [
  'test/public-alpha-qualification.test.js',
  'test/public-alpha-qualification-contract.test.js',
  'test/public-alpha-gate-cli.test.js',
  'test/alpha17-provider-harness.test.js',
  'test/alpha17-hosted-harness.test.js',
  'test/public-alpha-workflow-contract.test.js',
  'test/alpha17-restore-runner.test.js'
];
let previousQualificationTest = -1;
const qualificationUnitGate = `${pkg.scripts?.['test:unit'] || ''} ${pkg.scripts?.['posttest:unit'] || ''}`;
for (const program of qualificationTests) {
  const index = qualificationUnitGate.indexOf(`node ${program}`);
  must(index > previousQualificationTest, `Unit gate missing or misorders ${program}`);
  previousQualificationTest = index;
}
must(
  pkg.scripts?.['test:public-alpha:matrix'] ===
    'node scripts/test-matrix.js --require-all --require-subject --report staging/evidence/public-alpha-matrix.json',
  'Subject-bound public-alpha matrix script is missing'
);
must(pkg.dependencies?.codemirror === '5.65.16', 'CodeMirror must be pinned and bundled');
must(pkg.dependencies?.marked === '15.0.12', 'Marked must be pinned to the Node 18-compatible browser build');
must(pkg.dependencies?.dompurify === '3.4.17', 'DOMPurify must be pinned to the patched browser build');
/*
 * The libraries are imported by the modules that use them, from their pinned
 * packages; no module reads one off the window, which the page no longer
 * publishes anything on (test/e2e/no-globals.spec.js).
 */
const packages = pagePackages();
for (const name of ['marked', 'dompurify', 'codemirror']) must(packages.includes(name), `Pinned ${name} is not bundled`);
const imports = shellImports();
const at = name => imports.indexOf(name);
const appAt = at('apps/web/src/legacy/app.js');
must(at('apps/web/src/features/workbench/archive-safety.ts') > -1 && at('apps/web/src/features/workbench/archive-safety.ts') < appAt, 'Archive validator must load before app.js');
must(at('apps/web/src/features/workbench/export-safety.ts') > -1 && at('apps/web/src/features/workbench/export-safety.ts') < appAt, 'Export safety helper must load before app.js');
/* Named by content at build time: no URL in the page carries a stamp. */
must(!/\?v=/.test(html), 'An asset stamp is back in the page');
must(html.includes('<script type="module" src="/src/main.js"></script>'), 'The page must load the one module entry');

const app = read('apps/web/src/legacy/app.js');
must(app.includes("{ name: 'neural', shown: () => neuralView.show()"), 'Neural tab activation hook missing');
/* Leaving the Neural tab stops the graph drawing: test/e2e/neural-layout.spec.js reads it off the probe. */
/*
 * Every destination in the workbench is reachable by name. Governance had no
 * entry here at all while every other one did, which is how the surface that
 * is hardest to see in the tab strip came to be the one that could not be
 * jumped to either.
 */
for (const destination of ['Neural', 'Governance', 'Pull requests', 'Issues', 'Releases', 'Compare branches', 'Commits', 'Actions (CI)']) {
  must(app.includes(`label: '${destination}'`), `Command palette entry missing for ${destination}`);
}

/*
 * A session's own security routes -- its sessions, revoking the others, the
 * CSRF token and the step-up -- answer with the chains test/route-surface.test.js
 * holds them to; a step-up grant is spent once, in the database when there
 * is one (test/session-security.test.js), and the composed server answers
 * them (test/composition.test.js).
 */
/* That the composed server tells a signed-in account the release package.json names is test/composition.test.js's. */

const render = read('render.yaml');
must(/\bplan:\s*free\b/.test(render), 'Render web service is not on the free plan');
must(!/^databases:/m.test(render), 'A Render-managed database must not be added');
must(!/fromDatabase:/.test(render), 'Blueprint must continue using the existing optional Neon DATABASE_URL');
const envExample = read('.env.example');
must(/^NV_ALPHA_ACCESS_MODE=off$/m.test(envExample), '.env.example must default alpha access off');
must(/^NV_ALPHA_INVITE_PEPPER=$/m.test(envExample), '.env.example must keep the invite pepper empty');
must(/^NV_ALPHA_TERMS_VERSION=2026-07-29$/m.test(envExample), '.env.example has a stale alpha terms version');
must(/- key: NV_ALPHA_ACCESS_MODE\n\s+value: invite/.test(render), 'Render must enable invitation access');
must(/- key: NV_ALPHA_INVITE_PEPPER\n\s+sync: false/.test(render), 'Render must require an operator-supplied invite pepper');
must(/- key: NV_ALPHA_TERMS_VERSION\n\s+value: 2026-07-29/.test(render), 'Render has a stale alpha terms version');
must(/- key: DATABASE_URL\n\s+sync: false/.test(render), 'Render must require an operator-supplied DATABASE_URL');
must(!/fromDatabase:/.test(render), 'Render must not provision or bind a managed database');

const sw = read('apps/web/src/offline/sw.js');
must(/const PRECACHE = __NV_PRECACHE__;/.test(sw), 'The shell list must be the one the build writes in');
/* Optional private repository caching must be explicit, scoped and bounded: its limits, lifetime and versioned names are test/offline-cache-policy.test.js's. */
must(sw.includes("import * as POLICY from '../../../../packages/contracts/src/offline-cache-policy.ts';"), 'Service worker must load the audited offline cache policy');
must(sw.includes('POLICY.classifyApiRequest') && sw.includes('privateNetworkFirst'), 'Service worker must use the scoped cache classifier');
/* The purge is the account boundary's (features/access/account-boundary.ts); what it deletes is test/page-session.test.js's. */
{
  const boundary = read('apps/web/src/features/access/account-boundary.ts');
  must(/export const PRIVATE_CACHE_PREFIX = 'nv-api-';/.test(boundary) && /startsWith\(PRIVATE_CACHE_PREFIX\)/.test(boundary), 'Identity boundaries must purge scoped API caches');
}
must(sw.includes("cache: 'no-store'"), 'Network-only API responses must not use browser HTTP caches');
must(!sw.includes("const API = 'nv-api-perm'"), 'A shared persistent API cache must not exist');
must(sw.includes("key === 'nv-api-perm'") && sw.includes("key === 'nv-api'"), 'Service worker upgrades must delete legacy shared API caches');
/*
 * A delivery is accepted only signed, and a sender held to the delivery
 * rate (test/pulsar-webhook-intake.test.js); the composed server's intake,
 * its route and its limiter are asked of the server (test/composition.test.js).
 */
{
  const { contentSecurityPolicy } = require('../apps/api/src/http/pipeline/index.ts');
  must([true, false].every(production => {
    const directives = contentSecurityPolicy(production).split('; ');
    return directives.includes("object-src 'none'") && directives.includes("base-uri 'none'");
  }), 'CSP active-content restrictions are incomplete');
}
/*
 * The vendor route serves only its allowlist, its own copy first, and a
 * fallback bounded (test/platform-routes.test.js); the interface's own faces
 * are served from this origin (test/server-smoke.test.js), and the server
 * names no third-party font host and no proxy for one (test/module-rules.test.js);
 * the composed server answers neither former font route, serves pinned
 * libraries and answers readiness (test/composition.test.js, test/platform-routes.test.js).
 * The store is opened on DATABASE_URL as settings normalize it
 * (test/server-settings.test.js), on a pool that binds its credentials to the
 * channel within its budgets (test/database-lifecycle.test.js), and migrated
 * (test/composition-postgres.test.js).
 */
/*
 * Markdown is sanitised before it is drawn, in a file's preview and wherever
 * a provider's text is shown: test/e2e/workbench-reading.spec.js previews a
 * document and opens a pull request and an issue, each carrying a script, an
 * event handler, a frame and a javascript: link, and none of them survives
 * or runs. An archive is validated before anything in it is
 * extracted: test/e2e/upload-archive.spec.js offers one that climbs out of
 * the folder and sees it refused with nothing queued.
 */
/*
 * What an archive extracts is held to the guard's ceiling twice over: one
 * whose declared sizes pass it is refused before anything in it is inflated,
 * and each entry is inflated within the size it declares and refused at the
 * first byte past it (test/page-zip-intake.test.js, and in the browser
 * test/e2e/upload-archive.spec.js, with what the page inflated counted).
 */
/* That the composed server's live events are connected through their route and stream a delivery is test/composition-postgres.test.js's. */
const migrationSql = fs.readdirSync(path.join(root, 'db', 'migrations')).filter(name => name.endsWith('.sql')).sort().map(name => read('db/migrations/' + name)).join('\n');
/*
 * Corona's routes -- the evidence export and the chain it verifies, the
 * access surface and its risk, the snapshot comparison and the restore
 * preview -- are asked of the composed server, on its database, by
 * test/composition-postgres.test.js.
 */

must(migrationSql.includes('nv_governance_policies') && migrationSql.includes('nv_governance_policy_versions'), 'Governance persistence schema is missing');
must(migrationSql.includes('nv_governance_reject_history_mutation') && migrationSql.includes('BEFORE TRUNCATE'), 'Governance history must be append-only at the database layer');
/* Activation refused without its approvals or over a changed revision, and the audit chain kept under lock: test/governance-store.test.js's. */

/* That a protection holds in every session of the identity is test/composition-postgres.test.js's, as is the runner applying every migration. */
must(migrationSql.includes('nv_schema_migrations') === false, 'The numbered migration runner keeps the migration record; no migration may');
/* The activity export's CSV defuses a cell a spreadsheet would run: test/e2e/activity-export.spec.js reads the file. */
/* Wildcard locks -- a pattern read as the server reads it, and the field that locks one -- are test/page-safety.test.js's and test/page-safeguards.test.js's; test/e2e/safeguards.spec.js locks one by pattern. */
const neural = read('apps/web/src/visualizations/neural.js');
/* "Explain this connection": the shortest chain of relations (features/neural/graph-path.ts) is test/neural-graph-interaction.test.js's, and the dialog it opens test/e2e/neural-safety.spec.js's. */
/* The verified live stream -- an EventSource the map calls live only once it is ready, and opens again on return -- is test/pulsar-reliability.test.js's; its words, test/neural-graph-panels.test.js's. */
must(neural.includes('catchUpIntelligence') && neural.includes('after=${encodeURIComponent(after)}'), 'Cursor-based Neural event catch-up is missing');
must(neural.includes('/emergency-manifest'), 'Signed Emergency Shield transaction is missing from the Neural client');
/* That an upload carrying a malware signature is refused, MALWARE_DETECTED, is test/composition.test.js's. */
/* That the composed mutation context binds a restore to its preview is test/composition-postgres.test.js's. */
/*
 * A file batch and a restore are recorded as what they would do
 * (test/mutation-context.test.js), against the coverage inventory
 * (test/mutation-coverage.test.js), and provider writes are held to their
 * contract (test/mutation-gateway-execution.test.js); an evidence export
 * holds at most a thousand events (test/governance-delivery-model.test.js)
 * and webhooks are delivered by their worker (test/governance-webhook-worker.test.js).
 * The page's half -- the notifications, signed exports and webhooks the
 * governance screen draws -- is rendered and read as markup by
 * test/governance-delivery-interface.test.js.
 */

must(require('../src/staging-validation').EVIDENCE_SCHEMA_VERSION === '1.2.0', 'Task 20 evidence schema 1.2.0 is missing');
/* Staging evidence bound to the catalog, the release subject, its command and its verified artifacts: test/staging-validation.test.js's. */
must(read('scripts/staging-gate.js').includes('NV_STAGING_SUBJECT_SHA256') && read('scripts/staging-gate.js').includes('versioned object envelope') && read('scripts/staging-gate.js').includes('artifact hash mismatch'), 'Task 20 staging CLI is not fail-closed');
must(read('scripts/test-matrix.js').includes('--allow-missing-dependencies') && typeof require('../src/test-matrix').runTestMatrix === 'function', 'Task 20 independent test matrix is missing');
const task20Browser = read('test/e2e/task20-accessibility.spec.js');
/*
 * The governance workspace used to be reached by a data attribute, so this
 * asked for that attribute by name. The spec reaches it by the name a reader
 * reads instead, which is what has to keep being covered -- the destination and
 * the keyboard and offline behaviour around it, not the selector that finds it.
 */
for (const signal of [
  'Shift+Tab', 'toBeFocused', 'setOffline(true)', "unroute('**/api/**')",
  "getByRole('region', { name: 'Governance' })", 'openGovernance'
]) must(task20Browser.includes(signal), `Task 20 browser behavior missing: ${signal}`);

console.log('Nebulaverse-X build verification passed.');
