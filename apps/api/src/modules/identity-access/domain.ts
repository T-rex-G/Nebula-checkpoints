/*
 * Identity and access's decisions, and nothing that fetches or keeps them: the module's
 * domain layer, for code that must load no transport, session, persistence or
 * provider client -- another module's domain layer, and the analysis worker
 * (test/module-boundaries.test.js holds both). index.ts exports all of it too.
 */

export {
  AlphaAccessError,
  canonicalRepositoryScope,
  digestInviteSecret,
  inviteUnbound,
  parseInviteCode,
  parseRepositoryScope,
  parseStoredRepositoryScope,
  repositoryAllowed
} from './domain/alpha-access.ts';
export type { ParsedRepositoryScope } from './domain/alpha-access.ts';
export {
  alphaActorLabel,
  alphaRetentionPolicy,
  buildSupportBundle,
  providerRevocationGuidance,
  sanitizeFeedback
} from './domain/alpha-privacy.ts';
export type { AlphaRetentionPolicy, RevocationGuidance, SupportBundle } from './domain/alpha-privacy.ts';
export { disconnectProviderAccount, providerResourceKeyHash, providerSessionKeyHash } from './domain/provider-disconnect.ts';
export type { DisconnectOptions, DisconnectResult } from './domain/provider-disconnect.ts';
export {
  assertGithubAccount, carriesIdentity, currentBinding, githubSession, identityKey, isGithubAccount, legacyNameKeys, persistedSession,
  providerAuthority, providerIdentityKey, providerSubject, sameProviderAccount, sessionAccountCapacity
} from './domain/account-identity.ts';
export { safeGithubAppAuditDetails } from './domain/github-app-audit.ts';
export type { AccountLike, ProviderSubject, ScopeStanding, SessionAccounts } from './domain/account-identity.ts';
export { hostedAccountKey, mergeHostedSessionValue, recomputeHostedSessionMutation } from './domain/hosted-session-merge.ts';
export type { HostedSession } from './domain/hosted-session-merge.ts';
