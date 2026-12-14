/*
 * Identity and access: who may use the alpha, the provider identities they
 * bind, and the privacy lifecycle that ends them. The rest of the server
 * reaches this module through this file, or through domain.ts for its decisions
 * alone.
 */

export * from './domain.ts';
export { AlphaAccessOperationalError, AlphaAccessStore, GENERIC_REDEMPTION_ERROR } from './persistence/alpha-access-store.ts';
export type { AlphaSession, AlphaTester, IssuedInvite, Redemption } from './persistence/alpha-access-store.ts';
export { createIdentityDirectory } from './persistence/identity-directory.ts';
export { ACCOUNT_SESSION_SECONDS, ACCOUNT_VERIFIED_SECONDS, createAccountSessions } from './persistence/account-sessions.ts';
export type { AccountSessionDeps, AccountSessions, AccountSessionState, AccountView, AccountWorkspace, SignedIn } from './persistence/account-sessions.ts';
export {
  ACCOUNT_PROVIDER, accountScopeKey, accountSessionHash, accountSessionLineage, accountSessionValueIssued, accountSubject, githubSignInClosedRefusal
} from './domain/account-binding.ts';
export type { AccountSignIn } from './domain/account-binding.ts';
export { ClerkTokenError, clerkKeyset, createClerkTokenVerifier } from './domain/clerk-session-token.ts';
export type { ClerkTokenRefusal, ClerkTokenVerifier, ClerkVerifierOptions, VerifiedClerkToken } from './domain/clerk-session-token.ts';
export {
  ACCOUNT_COOKIE, ACCOUNT_COOKIE_SECURE, ACCOUNT_SESSION, WORKSPACE_CONTEXT, accountCookieName, createAccountGuards, registerAccountSessionRoutes, workspaceContextOf
} from './http/account-session-routes.ts';
export type { AccountGuardDeps, WorkspaceContext } from './http/account-session-routes.ts';
export { accountSessionLookup } from './application/account-session-lookup.ts';
export type { AccountSessionAnswer, AccountSessionLookup } from './application/account-session-lookup.ts';
export { accountPageHtml, accountPagePolicy, registerAccountPageRoute } from './http/account-page-route.ts';
export type { AccountSessionRouteDeps } from './http/account-session-routes.ts';
export type { Admission, AdmissionRequest, IdentityDirectory, IdentityDirectoryDeps, OperatorDecision, PrincipalDescription, PrincipalQuery, ScopeClaim, ScopeDescription, ScopeRefusal, ScopeSummary, ShownIdentity } from './persistence/identity-directory.ts';
export { AlphaPrivacyStore, AlphaPrivacyStoreError } from './persistence/alpha-privacy-store.ts';
export type { PurgeReport, SessionCodec } from './persistence/alpha-privacy-store.ts';
export {
  alphaConnectionRefusal, createProviderSessions, HOSTED_SESSION_BASE, HOSTED_SESSION_REVISION, ownedSessionRefusal
} from './application/provider-sessions.ts';
export type { ProviderSessionDeps, ProviderSessions } from './application/provider-sessions.ts';
export { createSessionSecurity, CSRF_TTL_MS, STEP_UP_TTL_MS } from './application/session-security.ts';
export type { SessionSecurity, SessionSecurityDeps } from './application/session-security.ts';
export { createRequestGuards } from './application/request-guards.ts';
export type { RequestGuardDeps, RequestGuards } from './application/request-guards.ts';
export { createRepositoryAccess } from './application/repository-access.ts';
export type { RepositoryAccess, RepositoryAccessDeps } from './application/repository-access.ts';
export { RETIRED_CLEANUP, createAccountLifecycle } from './application/account-lifecycle.ts';
export type { AccountLifecycle, AccountLifecycleDeps, LifecyclePrivacyStore } from './application/account-lifecycle.ts';
export { createGithubAppRecords } from './application/github-app-records.ts';
export type { AuthorizingUser, GithubAppRecords, GithubAppRecordsDeps, InstallationRecord } from './application/github-app-records.ts';
export { createAlphaPrivacyRetention } from './application/alpha-privacy-retention.ts';
export type { AlphaPrivacyRetention, AlphaPrivacyRetentionDeps } from './application/alpha-privacy-retention.ts';
export { ALPHA_COOKIE, createAlphaSessions } from './http/alpha-sessions.ts';
export type { AlphaSessionDeps, AlphaSessions, AlphaSessionView } from './http/alpha-sessions.ts';
export { registerAlphaAccessRoutes } from './http/alpha-access-routes.ts';
export type { AlphaAccessRouteDeps } from './http/alpha-access-routes.ts';
export { providerDisconnectPending, uniqueGuidance } from './http/disconnect-answers.ts';
export type { DisconnectProviderAccounts, ProviderCleanup, ProviderSession, RevocationStep } from './http/disconnect-answers.ts';
export { registerAccountRoutes, registerMeRoute, registerSignOutRoute } from './http/account-routes.ts';
export type { AccountRouteDeps, MeRouteDeps } from './http/account-routes.ts';
export { registerAlphaDisconnectRoutes, registerAlphaPrivacyRoutes } from './http/alpha-lifecycle-routes.ts';
export type { AlphaDisconnectRouteDeps, AlphaFeedbackRouteDeps, AlphaPrivacyOperations, AlphaPrivacyRouteDeps } from './http/alpha-lifecycle-routes.ts';
export { createGithubAppConnectionView, registerGithubAppRoutes } from './http/github-app-routes.ts';
export type { GithubAppBrokerOperations, GithubAppClient, GithubAppConnectionViewDeps, GithubAppRouteDeps } from './http/github-app-routes.ts';
export { registerSecurityRoutes, registerSessionContainmentRoutes } from './http/security-routes.ts';
export type { SecurityRouteDeps, SessionContainmentRouteDeps } from './http/security-routes.ts';
export { registerOAuthRoutes } from './http/oauth-routes.ts';
export type { OAuthRouteDeps } from './http/oauth-routes.ts';
