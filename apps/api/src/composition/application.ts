/*
 * The application, put together: what main.ts listens with, and what a test
 * builds in its own process to ask the composed server how it behaves. One
 * function, so the order the parts are put together in -- itself policy --
 * is written once:
 *
 *   1. That accounts sign in here: a server that names no identity provider,
 *      or another, is refused before anything is read.
 *   2. What the tree is -- the release's identity and the built page -- then
 *      the proxies to trust, then the secrets and settings (configuration.ts).
 *      A deployment configured wrong is refused before anything is built.
 *   3. The services everything stands on (core.ts). Building one starts nothing.
 *   4. The routes, in the order the route policy records: the global pipeline
 *      and the public routes (pipeline.ts), then the account's, the native
 *      plane's and the page's, with the fallback last (session-routes.ts).
 *      After all of them stands what answers for one that threw.
 *
 * Everything is read from process.env, as the pipeline's own steps read it.
 * Nothing here listens or starts work beside requests: main.ts does both.
 */
import type { Server } from 'node:http';
import type { Application } from 'express';
import { loadTrustedProxies, requireIdentityProvider } from '../platform/config/config.ts';
import { loadRelease, loadSettings } from './configuration.ts';
import { composeCore } from './core.ts';
import { failedRequest } from '../http/pipeline/index.ts';
import { registerPipeline } from './pipeline.ts';
import { registerSessionSurface } from './session-routes.ts';

/* `httpServer` is only known once the application listens; the shutdown reaches it when it runs. */
export function registerApplication(app: Application, root: string, httpServer: () => Server) {
  requireIdentityProvider(process.env);
  const release = loadRelease(root);
  app.set('trust proxy', loadTrustedProxies(process.env.NV_TRUSTED_PROXIES));
  /* A query holds text, or a list of texts. Read as nested objects, `?a[toString]=x` is a value that throws where it is made a string. */
  app.set('query parser', 'simple');
  const settings = loadSettings(process.env);
  const core = composeCore(release, settings, httpServer);
  const { rateAttribution } = registerPipeline(app, release, settings, core);
  registerSessionSurface(app, release, settings, core, rateAttribution);
  app.use(failedRequest());
  return { running: release, settings, core };
}

export type ComposedApplication = ReturnType<typeof registerApplication>;
