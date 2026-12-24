/*
 * The alpha's front door and everything about the signed-in person rather
 * than a repository: their accounts, the deployment's configuration and
 * capabilities, a GitHub App connection, the session's own security, OAuth
 * sign-in, a tester's own data, signing out, who the account is, its GitHub
 * API budget, and the workspace and security posture. Registered in the order
 * the route policy records.
 */
import type { Application } from 'express';
import { projectCapabilities } from './commonjs.ts';
import { withdrawEveryCapability } from './withdrawn-capabilities.ts';
import { GithubAppError, createGithubAppState, verifyGithubAppState } from '../modules/github-provider/index.ts';
import { createActivityStream } from '../modules/pulsar/index.ts';
import {
  CSRF_TTL_MS, STEP_UP_TTL_MS, accountCookieName, identityKey, isGithubAccount, registerAccountPageRoute, registerAccountRoutes, registerAccountSessionRoutes, registerAlphaAccessRoutes, registerAlphaDisconnectRoutes,
  registerAlphaPrivacyRoutes, registerGithubAppRoutes, registerMeRoute, registerOAuthRoutes, registerSecurityRoutes, registerSignOutRoute
} from '../modules/identity-access/index.ts';
import { normalizePolicyScope } from '../modules/kepler/index.ts';
import { registerWorkspacePostureRoutes } from '../modules/posture/index.ts';
import { exposureSeverityOf, safeDisplayPath } from '../modules/quasar/index.ts';
import { auditTriage } from '../modules/uranus/index.ts';
import { sendFailure } from '../http/errors.ts';
import { registerConfigRoutes, registerNativeAssetRoutes, registerProviderRateRoute } from '../http/routes/index.ts';
import type { maintenanceMode } from '../http/pipeline/index.ts';
import { scannerStatus } from '../platform/files/file-security.ts';
import { readCookie } from '../platform/authorization/session-cookie.ts';
import { fetchWithDeadline } from '../platform/network/timed-fetch.ts';
import { APP_VERSION } from '../platform/release/version.ts';
import { BYTES_PER_MB, DEPLOYMENT_PROFILE, type Release, type Settings } from './configuration.ts';
import type { Core } from './core.ts';
import type { Access } from './access.ts';
import { accountOf } from './request-context.ts';
import { admitDeferred } from '../http/pipeline/index.ts';
import type { RequestAttribution } from './rate-attribution.ts';

type Maintenance = ReturnType<typeof maintenanceMode>;

export function registerSessionSurface(app: Application, release: Release, settings: Settings, core: Core, access: Access, maintenance: Maintenance, rateAttribution: RequestAttribution) {
  const { secrets, settings: env, limits, databaseConfigured } = settings;
  const alphaConfig = env.alphaAccess;
  const { guards, repositories, lifecycle } = access;
  const { capabilityAccess, providerCapabilities, providerCapabilityContext } = core.capabilities;
  const { sessions, security, github } = core;
  const disconnect = { disconnectProviderAccounts: lifecycle.disconnectAlphaProviderAccount, clearProviderSessionCookie: lifecycle.clearProviderSessionCookie };

  registerAlphaAccessRoutes(app, { sessions: access.alphaSessions, config: alphaConfig, store: core.alphaStore, seal: core.seal, getCookie: readCookie });
  /* Accounts: sign-in with a token, the list, switching and removing one; signing out reads the same. */
  const accountDeps = {
    accountAuth: guards.accountAuth, config: alphaConfig, githubSignInClosed: env.accountIdentity.enabled, fail: sendFailure,
    providerIdentity: lifecycle.providerIdentity, addAccount: lifecycle.addAccount,
    signedOutWithoutGithub: guards.signedOutWithoutGithub, retainedActor: repositories.retainedActor, githubAppConnectionView: access.githubAppConnectionView,
    isGithubAccount, clearStepUpAuthorization: security.clearStepUpAuthorization, setSession: sessions.setSession, sessionOf: sessions.sessionOf,
    destroySession: sessions.destroySession, ...disconnect
  };
  registerAccountRoutes(app, accountDeps);
  /* An account's sign-in with the identity provider, its session and its workspace: registered only where the deployment names a provider. */
  if (core.accountSessions && core.accountVerifier) {
    const halves = env.nativeAssetHalves;
    registerAccountSessionRoutes(app, {
      verifier: core.accountVerifier, sessions: core.accountSessions, fail: sendFailure, readCookie, production: () => process.env.NODE_ENV === 'production',
      record: (event, detail) => console.log(JSON.stringify({ level: 'warn', event, ...detail })),
      sessionFor: core.accountSessionFor ?? undefined,
      /* A sign-in is counted as the subject its verified token names, before the database is asked anything (ADR-105). */
      admitSignIn: (req, res, verified) => admitDeferred(req, res, rateAttribution.subjectKey(verified)),
      /*
       * The pages the native control plane's routes serve, each half's offered only where that half is served (NX-4, NX-5,
       * NX-6). Activity, and Neural, which the browser draws from what those routes answer, go with either.
       */
      offered: [
        ...(halves.repositories ? ['assets', 'integrations', 'code-security', 'findings', 'reports'] : []),
        ...(halves.sites ? ['sites'] : []),
        ...(halves.repositories || halves.sites ? ['activity', 'neural'] : [])
      ]
    });
    /*
     * The connected-asset and code-security routes, bridged to the native control plane where the deployment names one
     * (NV_NATIVE_ASSETS_URL): behind this pipeline like the account's own, and decided by the plane. A route of a half it
     * does not serve is not registered, so nothing of it is ever asked of the plane.
     */
    if (env.nativeAssets) {
      /* Its live activity is counted by whose session it is, beside the other streams this process holds, and told when the process stops. */
      const follow = createActivityStream({
        target: env.nativeAssets, hub: core.liveHub, fail: sendFailure,
        accountOf: async req => {
          const state = await core.accountSessionFor?.(req, readCookie(req, accountCookieName(process.env.NODE_ENV === 'production')) ?? '');
          return state && !('superseded' in state) ? state.principalId : null;
        }
      });
      registerNativeAssetRoutes(app, { target: env.nativeAssets, serves: halves, follow });
    }
    registerAccountPageRoute(app, {
      page: release.webBuild.accountPage, frontendApi: env.accountIdentity.issuer, publishableKey: env.accountIdentity.publishableKey,
      production: () => process.env.NODE_ENV === 'production'
    });
  }
  /*
   * Where accounts sign in, no GitHub account is connected and none can be
   * (G1a): the configuration offers neither GitHub sign-in nor the App, and
   * the capability document is served with every feature withdrawn. What a
   * workspace offers is its contract, /api/workspaces/current/contract.
   */
  const accountsSignIn = Boolean(core.accountSessions && core.accountVerifier);
  const servedCapabilities = accountsSignIn ? withdrawEveryCapability(release.capabilityDocument) : release.capabilityDocument;
  registerConfigRoutes(app, {
    providerSessionAccess: guards.providerSessionAccess,
    hostedConfig: () => ({
      profile: secrets.hostingProfile, alphaMode: alphaConfig.mode, termsVersion: alphaConfig.termsVersion,
      limits: env.publicAlphaLimits, database: core.database.readiness()
    }),
    oauth: !accountsSignIn && !!(env.oauth.clientId && env.oauth.clientSecret),
    githubApp: accountsSignIn ? { enabled: false, webhookConfigured: false }
      : { enabled: env.githubApp.enabled, webhookConfigured: env.githubApp.enabled && env.githubApp.webhookConfigured },
    /* Published because the browser labels queued files against them; a copy written into the browser would be a second source of truth. */
    uploads: { uploadMaxMb: env.uploadMaxMb, gitDataMaxMb: env.gitDataMaxMb, nativePushMaxMb: env.nativePushMaxMb, contentsMaxMb: limits.contentsMax / BYTES_PER_MB },
    qualificationCapabilities: release.qualificationCapabilities,
    projectCapabilities: context => projectCapabilities(servedCapabilities, context),
    deployment: DEPLOYMENT_PROFILE,
    accountCapabilityContext: providerCapabilityContext, account: accountOf
  });
  registerGithubAppRoutes(app, {
    auth: guards.auth, accountAuth: guards.accountAuth, fail: sendFailure, config: alphaConfig, identityKey, githubApp: env.githubApp,
    broker: () => core.githubAppBroker,
    client: { AppError: GithubAppError, createState: createGithubAppState, verifyState: verifyGithubAppState },
    stateSecret: secrets.keys.githubAppState, replayKey: secrets.keys.githubAppStateReplay,
    databaseConfigured: () => databaseConfigured, durableSingleUseStore: core.durableSingleUseStore, connectionView: access.githubAppConnectionView,
    providerIdentity: lifecycle.providerIdentity, requestSecurityContext: security.requestSecurityContext, sessionSecurityState: security.sessionSecurityState,
    ensureSessionSecurity: security.ensureSessionSecurity, sessionOf: sessions.sessionOf, setSession: sessions.setSession, destroySession: sessions.destroySession,
    addAccount: lifecycle.addAccount, clearStepUpAuthorization: security.clearStepUpAuthorization, ...disconnect,
    persistGithubAppInstallation: core.githubAppRecords.persistGithubAppInstallation, recordGithubAppAudit: core.githubAppRecords.recordGithubAppAudit,
    retainedActor: repositories.retainedActor
  });
  registerSecurityRoutes(app, {
    auth: guards.auth, accountAuth: guards.accountAuth, providerSessionAccess: guards.providerSessionAccess, capabilityAccess,
    alphaStepUpRepositoryAccess: repositories.alphaStepUpRepositoryAccess, fail: sendFailure,
    csrf: { secret: secrets.keys.csrf, ttlMs: CSRF_TTL_MS }, stepUp: { secret: secrets.keys.stepUp, ttlMs: STEP_UP_TTL_MS },
    requestSecurityContext: security.requestSecurityContext, sessionSecurityState: security.sessionSecurityState, setSession: sessions.setSession,
    providerIdentity: lifecycle.providerIdentity, getInstallation: installationId => core.githubAppBroker!.getInstallation(installationId), identityKey, scannerStatus
  });
  registerOAuthRoutes(app, {
    oauth: { clientId: env.oauth.clientId, clientSecret: env.oauth.clientSecret }, production: () => process.env.NODE_ENV === 'production',
    getCookie: readCookie, fetch: fetchWithDeadline, gh: github.gh, addAccount: lifecycle.addAccount
  });
  registerAlphaPrivacyRoutes(app, { config: alphaConfig, privacyStore: core.alphaPrivacyStore, releaseVersion: APP_VERSION });
  registerSignOutRoute(app, accountDeps);
  registerAlphaDisconnectRoutes(app, {
    config: alphaConfig, privacyStore: core.alphaPrivacyStore, accountAuth: guards.accountAuth, fail: sendFailure, sessions: access.alphaSessions, ...disconnect
  });
  registerMeRoute(app, {
    accountAuth: guards.accountAuth, config: alphaConfig, fail: sendFailure, signedOutWithoutGithub: guards.signedOutWithoutGithub, isGithubAccount,
    retainedActor: repositories.retainedActor, githubAppConnectionView: access.githubAppConnectionView, gh: github.gh, providerCapabilities,
    offlineCacheScope: security.offlineCacheScope, releaseVersion: APP_VERSION
  });
  registerProviderRateRoute(app, { auth: guards.auth, capabilityAccess, account: accountOf, fail: sendFailure, gh: github.gh });
  registerWorkspacePostureRoutes(app, {
    providerSessionAccess: guards.providerSessionAccess, capabilityAccess, auth: guards.auth, account: accountOf, fail: sendFailure,
    /*
     * The reads across a whole workspace -- the recovery points, the audit history and exposure -- go through the
     * background pool, so the slow one among them takes no connection a request is waiting for. The count of the
     * reader's own merges this week is a request's read, and stays one.
     */
    gh: github.gh, dbReady: core.ready, pool: core.background, identityKey, normalizePolicyScope,
    databaseConfigured, maintenance, hostedAlpha: secrets.hostingProfile === 'hosted-alpha',
    auditHistory: () => core.codeAudit.workspaceHistory(), exposureService: core.exposure.workspaceService, governanceStore: core.governance.ensureGovernanceStore,
    severityOf: exposureSeverityOf, displayPath: safeDisplayPath, triageVocabulary: auditTriage.VOCABULARY
  });
}
