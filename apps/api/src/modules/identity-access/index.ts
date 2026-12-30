/*
 * Identity and access: who an account is, the session it signed in with, and
 * the workspace it acts in. The rest of the server reaches this module through
 * this file.
 */

export { createIdentityDirectory } from './persistence/identity-directory.ts';
export { ACCOUNT_SESSION_SECONDS, ACCOUNT_VERIFIED_SECONDS, createAccountSessions } from './persistence/account-sessions.ts';
export type { AccountSessionDeps, AccountSessions, AccountSessionState, AccountView, AccountWorkspace, SignedIn } from './persistence/account-sessions.ts';
export {
  ACCOUNT_PROVIDER, accountScopeKey, accountSessionHash, accountSessionLineage, accountSessionValueIssued, accountSubject
} from './domain/account-binding.ts';
export type { AccountSignIn } from './domain/account-binding.ts';
export { ClerkTokenError, clerkKeyset, createClerkTokenVerifier } from './domain/clerk-session-token.ts';
export type { ClerkTokenRefusal, ClerkTokenVerifier, ClerkVerifierOptions, VerifiedClerkToken } from './domain/clerk-session-token.ts';
export {
  ACCOUNT_COOKIE, ACCOUNT_COOKIE_SECURE, ACCOUNT_SESSION, accountCookieName, createAccountGuards, registerAccountSessionRoutes, workspaceContextOf
} from './http/account-session-routes.ts';
export type { AccountGuardDeps, WorkspaceContext } from './http/account-session-routes.ts';
export { accountSessionLookup } from './application/account-session-lookup.ts';
export type { AccountSessionAnswer, AccountSessionLookup } from './application/account-session-lookup.ts';
export { accountPageHtml, accountPagePolicy, registerAccountPageRoute } from './http/account-page-route.ts';
export type { AccountSessionRouteDeps } from './http/account-session-routes.ts';
export type { Admission, AdmissionRequest, IdentityDirectory, IdentityDirectoryDeps, OperatorDecision, PrincipalDescription, PrincipalQuery, ScopeClaim, ScopeDescription, ScopeRefusal, ScopeSummary, ShownIdentity } from './persistence/identity-directory.ts';
