/*
 * The global pipeline and the routes that stand outside the session: the
 * steps every request passes, in the order the route policy records, with the
 * probes, the public files, the browser's libraries, GitHub's webhook intake,
 * the page and the static files in their places among them. Each step is built
 * in http/pipeline; where it is installed is policy, so it is installed here.
 */
import { randomUUID } from 'node:crypto';
import type { Application } from 'express';
import { securityContact } from './commonjs.ts';
import { scopedEvidenceKey } from '../modules/corona/index.ts';
import { createWebhookIntake, createWebhookLimiter } from '../modules/pulsar/index.ts';
import {
  ACCOUNT_JSON_BODY_LIMIT, RECORD_JSON_BODY_LIMIT, accountRoutePolicy, retiredHookIntake, sendRouteRetired, apiDatabaseReadiness, apiMaintenance, apiNoStore, apiRateAdmission, apiSameOrigin, closedDuringMaintenance, correlationId, jsonBody,
  maintenanceMode, retireLegacyCookies, securityHeaders, stagingAccess, staticFiles, structuredLogging
} from '../http/pipeline/index.ts';
import { sendFailure } from '../http/errors.ts';
import { ACCOUNT_ROUTE_TABLE } from './account-route-table.ts';
import { describeStagingAccess } from '../platform/config/staging-access.ts';
import { NATIVE_ASSET_WEBHOOK_PATH, nativeDeliveryBucket, registerNativeAssetWebhook, registerProbeRoutes, registerPublicFileRoutes, registerWebhookIntakeRoute, registerWebShellRoutes } from '../http/routes/index.ts';
import { readCookie } from '../platform/authorization/session-cookie.ts';
import { accountCookieName, accountSessionLineage, accountSessionValueIssued, githubSignInClosedRefusal } from '../modules/identity-access/index.ts';
import { createRequestAttribution } from './rate-attribution.ts';
import type { Release, Settings } from './configuration.ts';
import type { Core } from './core.ts';

export function registerPipeline(app: Application, release: Release, settings: Settings, core: Core) {
  const { secrets, databaseConfigured } = settings;
  /* Whether this deployment signs accounts in (NV_IDENTITY_PROVIDER): its API is the account's, and its pages lead to /account. */
  const accountsSignIn = Boolean(core.accountSessions && core.accountVerifier);
  app.disable('x-powered-by');
  app.use(retireLegacyCookies(process.env));
  app.use(correlationId());
  /* GitHub's deliveries for the native plane's connections, signed and checked there: in the request log and past the boundary below only where that route is registered. */
  const signedDeliveries = accountsSignIn && settings.settings.nativeAssetHalves.repositories ? [NATIVE_ASSET_WEBHOOK_PATH] : [];
  app.use(structuredLogging({ deliveries: signedDeliveries }));
  app.use(securityHeaders(process.env));
  /*
   * The staging access boundary (ADR-103), before every route, probe, file
   * and page: off unless configured, required where accounts run hosted.
   */
  if (settings.stagingAccess.config.mode !== 'off') {
    console.log(JSON.stringify({ t: new Date().toISOString(), event: 'staging-access', ...describeStagingAccess(settings.stagingAccess.config), signedDeliveries }));
  }
  app.use(stagingAccess({
    config: settings.stagingAccess.config, cookieKey: settings.stagingAccess.cookieKey,
    secureCookies: process.env.NODE_ENV === 'production', signedDeliveries
  }));
  app.use('/api', apiNoStore(core.security.offlineCacheResponseBinding));
  app.use('/api', apiSameOrigin(process.env));
  /*
   * Rate admission (ADR-105): 300 API requests a minute for each caller and
   * 3,000 for each network, before the body is read. A caller is who the
   * request can be shown to be -- a principal whose account session the
   * database found live, the subject a sign-in's verified token names, a
   * GitHub session the server sealed where GitHub still signs people in --
   * or else its network. composition/rate-attribution.ts says which; the
   * step counts it, in this process first and then in the shared counter,
   * and a counter that cannot answer refuses. With a database, nothing is
   * ever counted only here.
   */
  const accountSessionFor = core.accountSessionFor;
  const rateAttribution = createRequestAttribution({
    hmacKey: secrets.keys.rateLimitIdentity, readCookie, unseal: core.unseal,
    accounts: core.accountSessions && core.accountVerifier && accountSessionFor ? {
      cookieName: () => accountCookieName(process.env.NODE_ENV === 'production'),
      issued: value => accountSessionValueIssued(value, secrets.keys.accountSessionValueTag),
      lineageOf: accountSessionLineage, sessionFor: accountSessionFor
    } : null
  });
  app.use('/api', apiRateAdmission({ classify: rateAttribution.classify, counter: core.apiRateLimitStore, distributed: databaseConfigured }));
  /*
   * Account mode's route policy (NX-2 S1): where accounts sign in, every /api
   * route is allowed through or refused here, counted by admission first and
   * before the body is read, any guard runs or the database is asked; a route
   * the table does not name is the API's 404. Where accounts are off only the
   * table's retirements apply (NX-2 closure): a retired route answers 410 in
   * every profile, and nothing else is decided here.
   */
  app.use('/api', accountRoutePolicy(ACCOUNT_ROUTE_TABLE, {
    'provider-session': res => res.status(401).json({ error: 'Not signed in', code: 'AUTH_REQUIRED' }),
    'github-sign-in': res => sendFailure(res, githubSignInClosedRefusal()),
    'github-app': res => res.status(404).json({ error: 'GitHub App authentication is not configured', code: 'GITHUB_APP_DISABLED' }),
    oauth: res => res.status(404).json({ error: 'OAuth not configured' }),
    'not-found': res => res.status(404).json({ error: 'Not found' }),
    retired: sendRouteRetired
  }, accountsSignIn ? 'account' : 'retired-only'));
  /*
   * Where accounts sign in, GitHub's deliveries to the hooks the application
   * created are refused as retired, before their body is read. Elsewhere they
   * are still heard, read-only, from hooks made before the creating route was
   * retired (account-route-policy.ts says until when).
   */
  app.use('/hooks', retiredHookIntake(accountsSignIn));
  /* Maintenance mode, read once at startup (http/pipeline/maintenance.ts says why). */
  const maintenance = maintenanceMode(process.env);
  /*
   * Opaque and fresh each time the process starts: a restart is something an
   * operator has to be able to see happen, without the process saying how long
   * it has been up.
   */
  const bootId = randomUUID();
  registerProbeRoutes(app, {
    maintenance, bootId, hostedAlpha: secrets.hostingProfile === 'hosted-alpha',
    databaseConfigured: () => databaseConfigured, databaseReady: () => core.ready(), selectOne: () => core.pool().query('SELECT 1'),
    readiness: core.database.readiness, migration: core.database.migration, invalidateDatabaseReady: core.database.invalidate
  });
  registerPublicFileRoutes(app, {
    securityContact: () => securityContact(process.env.NV_SECURITY_CONTACT),
    configuredOrigin: () => String(process.env.PUBLIC_BASE_URL || process.env.RENDER_EXTERNAL_URL || ''),
    webRoot: release.webRoot
  });
  /* GitHub's webhook deliveries: the sender's rate, then the delivery, read raw for their signature before the JSON parser. */
  const { allowWebhookRequest } = createWebhookLimiter({ counter: core.apiRateLimitStore, hmacKey: secrets.keys.rateLimitIdentity });
  const { receiveGithubWebhook } = createWebhookIntake({
    allow: allowWebhookRequest, ready: core.ready, pool: core.pool, unseal: core.unseal,
    protectedPatternsForIdentity: core.safety.protectedPatternsForIdentity,
    evidenceKey: scopedEvidenceKey, appendEvidence: core.evidenceChain.appendEvidence, liveHub: core.liveHub
  });
  registerWebhookIntakeRoute(app, { receiveGithubWebhook: closedDuringMaintenance(maintenance, receiveGithubWebhook) });
  /* GitHub's deliveries for the native control plane's connections, read raw like the intake's, where accounts sign in and the bridge serves repositories (NX-4). */
  const { nativeAssets, nativeAssetHalves } = settings.settings;
  if (accountsSignIn && nativeAssets && nativeAssetHalves.repositories) registerNativeAssetWebhook(app, { target: nativeAssets, allow: req => allowWebhookRequest(req, nativeDeliveryBucket(req.headers)) });
  app.use(jsonBody(...(accountsSignIn ? [ACCOUNT_JSON_BODY_LIMIT, RECORD_JSON_BODY_LIMIT] : [])));
  registerWebShellRoutes(app, { webBuild: release.webBuild, accountEntry: accountsSignIn });
  app.use('/api', apiMaintenance(maintenance));
  /* The API answers only while the database it was verified against is ready (ADR-103). */
  app.use('/api', apiDatabaseReadiness({
    configured: databaseConfigured, ready: () => core.ready(), state: () => core.database.readiness().state
  }));
  app.use(staticFiles(release.webRoot, { routedPages: accountsSignIn ? ['index.html'] : [] }));
  return { maintenance, rateAttribution };
}
