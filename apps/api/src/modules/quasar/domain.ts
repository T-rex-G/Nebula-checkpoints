/*
 * Quasar's decisions, and nothing that fetches or keeps them: the module's
 * domain layer, for code that must load no transport, session, persistence or
 * provider client -- another module's domain layer, and the analysis worker
 * (test/module-boundaries.test.js holds both). index.ts exports all of it too.
 */

export { KEY_KINDS, KEY_PATTERN, MAX_KEY_LENGTH, classifyKey } from './domain/supabase-key-kinds.ts';
export type { KeyClassification, KeyKind } from './domain/supabase-key-kinds.ts';
export { EXPOSURE_RULES, MIN_ENTROPY_BITS, PATH_RULES, plausibleConnectionString, plausibleSecret, shannonEntropy } from './domain/exposure-rules.ts';
export type { ExposureRule, PathRule } from './domain/exposure-rules.ts';
export {
  DETECTION_ENGINE_VERSION,
  MAX_CANDIDATES_PER_FILE,
  MAX_MATCHES_PER_FILE,
  MAX_OCCURRENCES_PER_CANDIDATE,
  MAX_TEXT_BYTES,
  RULES_VERSION,
  createLocator,
  detectInHunks,
  detectInPath,
  detectInText,
  sanitizeCandidate
} from './domain/exposure-detection.ts';
export type { DetectedCandidate, DetectionInput, DetectionResult, Location, SanitizedCandidate } from './domain/exposure-detection.ts';
export {
  CandidateSecret,
  FINGERPRINT_KEY_VERSION,
  buildFindings,
  fingerprintFor,
  fingerprintKeyId,
  reconcileFindings,
  revealForVerification
} from './domain/exposure-findings.ts';
export type {
  BuildFindingsInput,
  BuiltFindings,
  Finding,
  FindingScope,
  FingerprintInput,
  Reconciliation,
  RevealedProbe,
  VerificationProbe
} from './domain/exposure-findings.ts';
export {
  MAX_ARCHIVE_BYTES,
  MAX_ARCHIVE_MEMBERS,
  MAX_EXPANDED_BYTES,
  MAX_MEMBER_BYTES,
  MEMBER_SKIPS,
  ZIP_EXTENSIONS,
  archiveKind,
  openArchive,
  safeMemberPath
} from './domain/exposure-archives.ts';
export type { ArchiveKind, ArchiveMember, DecodeText, MemberSkip, NamedMember, OpenArchiveInput, OpenedArchive } from './domain/exposure-archives.ts';
export {
  REASONS as VERIFICATION_REASONS,
  VERIFICATION_FRESHNESS_MS,
  VERIFICATION_STATES,
  verificationFreshness
} from './domain/verification-outcomes.ts';
export type { VerificationReason, VerificationState } from './domain/verification-outcomes.ts';
export { PROBE_STATES, REASONS as PROBE_REASONS } from './domain/readability-outcomes.ts';
export type { ProbeReason, ProbeState } from './domain/readability-outcomes.ts';
export {
  DISPOSITION_NARRATION,
  NARRATION_VERSION,
  PROBE_NARRATION,
  RULE_NARRATION,
  VERIFICATION_NARRATION,
  describeDisposition,
  describeFinding,
  describeLocation,
  describeProbe,
  describeVerification,
  narrationForRule,
  exposureSeverityOf,
  observationFreshness,
  safeDisplayPath
} from './domain/exposure-narration.ts';
export type { FindingNarration, NarrationInput, ObservationFreshness, RuleNarration } from './domain/exposure-narration.ts';
