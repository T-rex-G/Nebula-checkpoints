/*
 * The global pipeline and the routes that stand outside the session: the
 * steps every request passes, in the order the route policy records, with the
 * probes, the public files, GitHub's deliveries for the native control plane,
 * the earlier application's addresses and the static files in their places
 * among them. Each step is built in http/pipeline; where it is installed is
 * policy, so it is installed here.
 */
import { randomUUID } from 'node:crypto';
import type { Application } from 'express';
import publicAssets from '../../../../src/public-assets.js';
import { createWebhookLimiter } from '../modules/pulsar/index.ts';
import {
  accountRoutePolicy, apiDatabaseReadiness, apiMaintenance, apiNoStore, apiRateAdmission, apiSameOrigin, correlationId, jsonBody, maintenanceMode,
  retiredRoute, retireLegacyCookies, securityHeaders, stagingAccess, staticFiles, structuredLogging
} from '../http/pipeline/index.ts';
import { ACCOUNT_ROUTE_TABLE, RETIRED_PREFIXES } from './account-route-table.ts';
import { describeStagingAccess } from '../platform/config/staging-access.ts';
import { NATIVE_ASSET_WEBHOOK_PATH, nativeDeliveryBucket, registerNativeAssetWebhook, registerProbeRoutes, registerPublicFileRoutes, registerWebShellRoutes } from '../http/routes/index.ts';
import { readCookie } from '../platform/authorization/session-cookie.ts';
import { accountCookieName, accountSessionLineage, accountSessionValueIssued } from '../modules/identity-access/index.ts';
import { createRequestAttribution } from './rate-attribution.ts';
import type { Release, Settings } from './configuration.ts';
import type { Core } from './core.ts';

export function registerPipeline(app: Application, release: Release, settings: Settings, core: Core) {
  const { keys } = settings.secrets;
  const { nativeAssets, nativeAssetHalves } = settings.settings;
  app.disable('x-powered-by');
  app.use(retireLegacyCookies(process.env));
  app.use(correlationId());
  /* GitHub's deliveries for the native plane's connections, signed and checked there: in the request log and past the boundary below only where that route is registered. */
  const signedDeliveries = nativeAssetHalves.repositories ? [NATIVE_ASSET_WEBHOOK_PATH] : [];
  app.use(structuredLogging({ deliveries: signedDeliveries }));
  app.use(securityHeaders(process.env));
  /*
   * The staging access boundary (ADR-103), before every route, probe, file
   * and page: off unless configured, required on a hosted deployment.
   */
  if (settings.stagingAccess.mode !== 'off') {
    console.log(JSON.stringify({ t: new Date().toISOString(), event: 'staging-access', ...describeStagingAccess(settings.stagingAccess), signedDeliveries }));
  }
  app.use(stagingAccess({
    config: settings.stagingAccess, cookieKey: keys.stagingAccessCookie,
    secureCookies: process.env.NODE_ENV === 'production', signedDeliveries
  }));
  app.use('/api', apiNoStore());
  app.use('/api', apiSameOrigin(process.env));
  /*
   * The earlier product's addresses are gone, for every caller and by every
   * method. Before admission, which may ask the database whose session a
   * request carries, and before any body is read.
   */
  app.use([...RETIRED_PREFIXES], retiredRoute());
  /*
   * Rate admission (ADR-105): 300 API requests a minute for each caller and
   * 3,000 for each network, before the body is read. A caller is who the
   * request can be shown to be -- a principal whose account session the
   * database found live, the subject a sign-in's verified token names -- or
   * else its network. composition/rate-attribution.ts says which; the step
   * counts it, in this process first and then in the shared counter, and a
   * counter that cannot answer refuses. Nothing is ever counted only here.
   */
  const rateAttribution = createRequestAttribution({
    hmacKey: keys.rateLimitIdentity, readCookie,
    accounts: {
      cookieName: () => accountCookieName(process.env.NODE_ENV === 'production'),
      issued: value => accountSessionValueIssued(value, keys.accountSessionValueTag),
      lineageOf: accountSessionLineage, sessionFor: core.accountSessionFor
    }
  });
  app.use('/api', apiRateAdmission({ classify: rateAttribution.classify, counter: core.apiRateLimitStore }));
  /*
   * The route policy (NX-2 S1): an /api route the table names goes on, and any
   * other is the API's 404, counted by admission first and before the body is
   * read, any guard runs or the database is asked.
   */
  app.use('/api', accountRoutePolicy(ACCOUNT_ROUTE_TABLE));
  /* Maintenance mode, read once at startup (http/pipeline/maintenance.ts says why). */
  const maintenance = maintenanceMode(process.env);
  /*
   * Opaque and fresh each time the process starts: a restart is something an
   * operator has to be able to see happen, without the process saying how long
   * it has been up.
   */
  const bootId = randomUUID();
  registerProbeRoutes(app, {
    maintenance, bootId, databaseReady: () => core.database.ready(), selectOne: () => core.database.pool().query('SELECT 1'),
    readiness: core.database.readiness, migration: core.database.migration, invalidateDatabaseReady: core.database.invalidate
  });
  registerPublicFileRoutes(app, {
    securityContact: () => publicAssets.securityContact(process.env.NV_SECURITY_CONTACT),
    configuredOrigin: () => String(process.env.PUBLIC_BASE_URL || process.env.RENDER_EXTERNAL_URL || ''),
    webRoot: release.webRoot
  });
  /* GitHub's deliveries for the native control plane's connections (NX-4): the sender's rate, then the delivery, read raw for its signature before the JSON parser. */
  const { allowWebhookRequest } = createWebhookLimiter({ counter: core.apiRateLimitStore, hmacKey: keys.rateLimitIdentity });
  if (nativeAssets && nativeAssetHalves.repositories) registerNativeAssetWebhook(app, { target: nativeAssets, allow: req => allowWebhookRequest(req, nativeDeliveryBucket(req.headers)) });
  app.use(jsonBody());
  registerWebShellRoutes(app);
  app.use('/api', apiMaintenance(maintenance));
  /* The API answers only while the database it was verified against is ready (ADR-103). */
  app.use('/api', apiDatabaseReadiness({ ready: () => core.database.ready(), state: () => core.database.readiness().state }));
  app.use(staticFiles(release.webRoot));
  return { rateAttribution };
}
