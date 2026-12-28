/*
 * The API's addresses: every route the server answers, and the prefixes of
 * those it no longer has. http/pipeline/account-route-policy.ts applies both.
 *
 * A route is let through by its method and path; it still runs its own guards.
 * The connected-asset, site and code-security routes are bridged to the native
 * control plane (NX-4, NX-5) and registered only where one is configured: the
 * plane authenticates the session and makes its own refusals. A route the
 * server registers and this table does not name answers 404, and so does one
 * it names that the deployment does not register
 * (test/account-route-policy.test.js holds the two together).
 */
import type { AccountRoute } from '../http/pipeline/index.ts';

export const ACCOUNT_ROUTE_TABLE: readonly AccountRoute[] = Object.freeze([
  ['POST', '/api/account/session'],
  ['GET', '/api/account'],
  ['DELETE', '/api/account/session'],
  ['GET', '/api/account/keys'],
  ['GET', '/api/workspaces/current'],
  ['GET', '/api/workspaces/current/contract'],
  ['GET', '/api/workspaces/:workspaceId'],
  ['GET', '/api/assets/v1/activity'],
  ['GET', '/api/assets/v1/activity/days'],
  ['GET', '/api/assets/v1/activity/stream'],
  ['GET', '/api/assets/v1/sites'],
  ['POST', '/api/assets/v1/sites'],
  ['GET', '/api/assets/v1/sites/:assetId'],
  ['DELETE', '/api/assets/v1/sites/:assetId'],
  ['POST', '/api/assets/v1/sites/:assetId/challenge'],
  ['POST', '/api/assets/v1/sites/:assetId/verify'],
  ['POST', '/api/assets/v1/sites/:assetId/policy'],
  ['DELETE', '/api/assets/v1/sites/:assetId/policy'],
  ['POST', '/api/assets/v1/sites/:assetId/observe'],
  ['GET', '/api/assets/v1/sites/:assetId/observations'],
  ['GET', '/api/assets/v1/overview'],
  ['POST', '/api/assets/v1/connections/github/start'],
  ['GET', '/api/assets/v1/connections/github/setup'],
  ['GET', '/api/assets/v1/connections/github/callback'],
  ['POST', '/api/assets/v1/connections/:connectionId/verify'],
  ['POST', '/api/assets/v1/connections/:connectionId/disconnect'],
  ['POST', '/api/assets/v1/repositories/:assetId/select'],
  ['POST', '/api/assets/v1/repositories/:assetId/deselect'],
  ['GET', '/api/code-security/v1/scans'],
  ['POST', '/api/code-security/v1/scans'],
  ['GET', '/api/code-security/v1/scans/:scanId'],
  ['POST', '/api/code-security/v1/scans/:scanId/cancel'],
  ['GET', '/api/code-security/v1/findings'],
  ['GET', '/api/code-security/v1/posture'],
  ['GET', '/api/code-security/v1/trends'],
  ['GET', '/api/code-security/v1/investigation'],
  ['GET', '/api/code-security/v1/assets/:assetId/findings/:findingId/decisions'],
  ['POST', '/api/code-security/v1/assets/:assetId/findings/:findingId/decisions'],
  ['GET', '/api/code-security/v1/assurance'],
  ['POST', '/api/code-security/v1/assurance/policies/revoke'],
  ['GET', '/api/code-security/v1/assets/:assetId/assurance'],
  ['POST', '/api/code-security/v1/assets/:assetId/assurance/records'],
  ['GET', '/api/code-security/v1/assets/:assetId/dependencies'],
  ['GET', '/api/code-security/v1/assets/:assetId/dependencies/sbom'],
  ['POST', '/api/code-security/v1/assets/:assetId/dependencies/consent'],
  ['DELETE', '/api/code-security/v1/assets/:assetId/dependencies/consent'],
  ['POST', '/api/code-security/v1/assets/:assetId/head'],
  ['GET', '/api/code-security/v1/watches'],
  ['GET', '/api/code-security/v1/assets/:assetId/watch'],
  ['POST', '/api/code-security/v1/assets/:assetId/watch'],
  ['DELETE', '/api/code-security/v1/assets/:assetId/watch'],
  ['GET', '/api/code-security/v1/assets/:assetId/changes'],
  ['GET', '/api/code-security/v1/assets/:assetId/relationships'],
  ['GET', '/api/version']
] as const);

/*
 * Where the earlier product answered: GitHub and invitation sign-in, its
 * repository pages and its webhooks. Each covers itself and everything below
 * it, and no address of the table lies under one.
 */
export const RETIRED_PREFIXES: readonly string[] = Object.freeze([
  '/hooks', '/api/account/capabilities', '/api/accounts', '/api/activity', '/api/alpha', '/api/capabilities', '/api/code-audit',
  '/api/config', '/api/github-app', '/api/login', '/api/logout', '/api/me', '/api/notifications', '/api/oauth', '/api/rate',
  '/api/repo', '/api/repos', '/api/safety', '/api/search', '/api/security', '/api/site-check', '/api/site-rendered', '/api/workspace'
]);
