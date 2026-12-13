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
  apiDatabaseReadiness, apiMaintenance, apiNoStore, apiRateAdmission, apiSameOrigin, closedDuringMaintenance, correlationId, jsonBody,
  maintenanceMode, retireLegacyCookies, securityHeaders, stagingAccess, staticFiles, structuredLogging
} from '../http/pipeline/index.ts';
import { describeStagingAccess } from '../platform/config/staging-access.ts';
import { registerProbeRoutes, registerPublicFileRoutes, registerWebhookIntakeRoute, registerWebShellRoutes } from '../http/routes/index.ts';
import { readCookie } from '../platform/authorization/session-cookie.ts';
import { accountCookieName, accountSessionLineage, accountSessionValueIssued } from '../modules/identity-access/index.ts';
import { createRequestAttribution } from './rate-attribution.ts';
import type { Release, Settings } from './configuration.ts';
import type { Core } from './core.ts';

export function registerPipeline(app: Application, release: Release, settings: Settings, core: Core) {
  const { secrets, databaseConfigured } = settings;
  app.disable('x-powered-by');
  app.use(retireLegacyCookies(process.env));
  app.use(correlationId());
  app.use(structuredLogging());
  app.use(securityHeaders(process.env));
  /*
   * The staging access boundary (ADR-103), before every route, probe, file
   * and page: off unless configured, required where accounts run hosted.
   */
  if (settings.stagingAccess.config.mode !== 'off') {
    console.log(JSON.stringify({ t: new Date().toISOString(), event: 'staging-access', ...describeStagingAccess(settings.stagingAccess.config) }));
  }
  app.use(stagingAccess({
    config: settings.stagingAccess.config, cookieKey: settings.stagingAccess.cookieKey,
    secureCookies: process.env.NODE_ENV === 'production'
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
  app.use(jsonBody());
  registerWebShellRoutes(app, { webBuild: release.webBuild });
  app.use('/api', apiMaintenance(maintenance));
  /* The API answers only while the database it was verified against is ready (ADR-103). */
  app.use('/api', apiDatabaseReadiness({
    configured: databaseConfigured, ready: () => core.ready(), state: () => core.database.readiness().state
  }));
  app.use(staticFiles(release.webRoot));
  return { maintenance, rateAttribution };
}
