/*
 * Posture's decisions, and nothing that fetches or keeps them: the module's
 * domain layer, for code that must load no transport, session, persistence or
 * provider client -- another module's domain layer, and the analysis worker
 * (test/module-boundaries.test.js holds both). index.ts exports all of it too.
 */

export {
  CWE_NAMES,
  CWE_TOP25_2025,
  MAP as STANDARDS_MAP,
  MAPPED_RULES,
  OWASP_2025,
  OWASP_2025_CWES,
  OWASP_EDITION,
  standardsFor
} from './domain/security-standards.ts';
export type { OwaspBasis, OwaspCategory, Standards } from './domain/security-standards.ts';
export { GITHUB_BROAD_SCOPES, credentialPosture, exposureSummary, githubTokenKind } from './domain/workspace-posture.ts';
export type { CredentialInput, CredentialPosture, RepositoryExposure, TokenKind } from './domain/workspace-posture.ts';
export { EXPOSURE_CATEGORY, SEVERITIES, TOP_REPOSITORIES, summarizePosture } from './domain/posture-summary.ts';
export type { PostureInput } from './domain/posture-summary.ts';
export { EXPOSURE_KIND, NEW_WINDOW_MS, STATES as INBOX_STATES, buildInbox } from './domain/findings-inbox.ts';
export type { InboxInput, InboxItem } from './domain/findings-inbox.ts';
export { MAX_LABELS, MAX_LABEL_LENGTH, pullListItem } from './domain/pull-list.ts';
export type { PullListItem } from './domain/pull-list.ts';
export { CONTROLS as BRANCH_CONTROLS } from './domain/branch-rules.ts';
export { appraise as appraiseClaim, ciBaseline as recallCiBaseline, recallClaim } from './domain/assurance-recall.ts';
export type { ChangeEvent, Claim, Dependency, Fact, PolicyTerms, RecallStatus, Recalled } from './domain/assurance-recall.ts';
export type { ControlId, ControlReading } from './domain/branch-rules.ts';
