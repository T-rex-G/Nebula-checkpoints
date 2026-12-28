/*
 * Nebulavisory: the server.
 *
 * The account workspace: one process serving the page, the account's sign-in
 * and session, and the bridge to the native control plane that holds and scans
 * what is connected. The application is put together in
 * composition/application.ts, in an order that is itself policy; this file
 * listens with it, then readies its database whether or not anybody asks. A
 * signal stops all of it once (platform/lifecycle/graceful-shutdown.ts).
 *
 * The modules own what each part does; the platform owns what they share.
 * Natively this file runs as written (ADR-088); the compiled fallback runs
 * the same from dist/server.
 */
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import { APP_VERSION, PRODUCT_NAME } from './platform/release/version.ts';
import { readyAtStart } from './platform/persistence/database-lifecycle.ts';
import { registerApplication } from './composition/application.ts';

/* The tree the server runs from: the checkout natively, dist/server when compiled, laid out alike. */
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..');

const app = express();
const { running, settings, core } = registerApplication(app, ROOT, () => httpServer);
/* Which release writes the lines around it: by the name its image was given, which is a commit's, and as /api/version names it. A log read later has no route to ask. */
console.log(JSON.stringify({
  t: new Date().toISOString(), event: 'release', image: process.env.NV_IMAGE_TAG || null, releaseTreeSha256: running.releaseTreeSha256, servedAssetsSha256: running.webBuild.servedAssetsSha256,
  serverRuntime: running.runtime.mode, node: process.version
}));

const { port } = settings.secrets;
/* Express hands a port that is taken to this callback. Thrown, it ends the process and says why, as it would anywhere else. */
const httpServer = app.listen(port, error => {
  if (error) throw error;
  console.log(`${PRODUCT_NAME} v${APP_VERSION} orbiting on :${port}`);
});
void readyAtStart(core.database.ready, core.shuttingDown);
process.once('SIGTERM', () => core.shutdown('SIGTERM'));
process.once('SIGINT', () => core.shutdown('SIGINT'));
