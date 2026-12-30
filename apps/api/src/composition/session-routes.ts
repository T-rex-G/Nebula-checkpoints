/*
 * What stands behind the pipeline: the account's sign-in, its session and its
 * workspace, what the native control plane serves of that workspace, the
 * account page, which build is answering, and last the answer to an address
 * nothing else took. Registered in the order the route policy records.
 */
import type { Application } from 'express';
import { createActivityStream } from '../modules/pulsar/index.ts';
import { accountCookieName, registerAccountPageRoute, registerAccountSessionRoutes } from '../modules/identity-access/index.ts';
import { sendFailure } from '../http/errors.ts';
import { registerNativeAssetRoutes, registerShellFallback, registerVersionRoute } from '../http/routes/index.ts';
import { admitDeferred } from '../http/pipeline/index.ts';
import { readCookie } from '../platform/authorization/session-cookie.ts';
import { PRODUCT_NAME } from '../platform/release/version.ts';
import type { Release, Settings } from './configuration.ts';
import type { Core } from './core.ts';
import type { RequestAttribution } from './rate-attribution.ts';

const production = (): boolean => process.env.NODE_ENV === 'production';

export function registerSessionSurface(app: Application, release: Release, { settings }: Settings, core: Core, rateAttribution: RequestAttribution) {
  const { accountIdentity, nativeAssets, nativeAssetHalves: halves } = settings;
  registerAccountSessionRoutes(app, {
    verifier: core.accountVerifier, sessions: core.accountSessions, fail: sendFailure, readCookie, production,
    record: (event, detail) => console.log(JSON.stringify({ level: 'warn', event, ...detail })),
    sessionFor: core.accountSessionFor,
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
  if (nativeAssets) {
    /* Its live activity is counted by whose session it is, beside the other streams this process holds, and told when the process stops. */
    const follow = createActivityStream({
      target: nativeAssets, hub: core.liveHub, fail: sendFailure,
      accountOf: async req => {
        const state = await core.accountSessionFor(req, readCookie(req, accountCookieName(production())) ?? '');
        return state && !('superseded' in state) ? state : null;
      }
    });
    registerNativeAssetRoutes(app, { target: nativeAssets, serves: halves, follow });
  }
  registerAccountPageRoute(app, {
    page: release.webBuild.accountPage, frontendApi: accountIdentity.issuer, publishableKey: accountIdentity.publishableKey, production
  });
  registerVersionRoute(app, {
    product: PRODUCT_NAME, releaseTreeSha256: release.releaseTreeSha256, servedAssetsSha256: release.webBuild.servedAssetsSha256,
    serverRuntime: { mode: release.runtime.mode, buildSha256: release.runtime.buildSha256 }
  });
  registerShellFallback(app);
}
