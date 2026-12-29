/*
 * What the server is configured with: everything the tree it runs from and
 * the environment decide at startup, each read once, before anything is built.
 *
 * Two reads, in the order the server has always made them, so a deployment
 * with more than one thing wrong is refused for the same one first: the tree
 * (the release's identity and the built page), then -- once the proxies to
 * trust are read -- the secrets, the keys derived from them and the rest of
 * the settings.
 */
import * as path from 'node:path';
import { loadServerSecrets, loadServerSettings } from '../platform/config/server-settings.ts';
import { loadStagingAccessConfig, stagingAccessRequired } from '../platform/config/staging-access.ts';
import { computeReleaseFingerprint } from '../platform/release/release-fingerprint.ts';
import { describeServerRuntime } from '../platform/release/server-runtime.ts';
import { loadWebBuild } from '../platform/release/web-build.ts';

/*
 * The tree: where the server runs from, and what it is.
 *
 * `root` is the checkout natively and dist/server in the compiled runtime
 * (ADR-088), laid out alike, so every file read beside it resolves in both.
 * ADR-067/ADR-072 bind /api/version to bytes observed at startup: an embedded
 * build-time digest would be circular and could attest different bytes. The
 * compiled server still names the source it was built from, and its own tree
 * beside it. The page is read once; the server will not start without it.
 */
export function loadRelease(root: string) {
  const runtime = describeServerRuntime(root);
  const releaseTreeSha256 = computeReleaseFingerprint(runtime.sourceRoot);
  const webRoot = path.join(root, 'dist', 'web');
  const webBuild = loadWebBuild(webRoot);
  return Object.freeze({ root, runtime, releaseTreeSha256, webRoot, webBuild });
}

/* The secrets, the keys derived from them, and everything else the environment sets (platform/config/server-settings.ts). */
export function loadSettings(env: NodeJS.ProcessEnv) {
  const secrets = loadServerSecrets(env);
  const settings = loadServerSettings(env, secrets);
  /* The staging access boundary (ADR-103): required on a hosted deployment, refused at startup if malformed. */
  const isHosted = stagingAccessRequired(env, secrets.hostingProfile);
  const stagingAccess = loadStagingAccessConfig(env, { required: isHosted });
  /* The secret, the cookies, the database's TLS and its role's rights are held to by NODE_ENV alone, so a hosted deployment without it would have none of them. */
  if (isHosted && env.NODE_ENV !== 'production') throw new Error('NODE_ENV must be production on a hosted deployment: another value starts a development server');
  return Object.freeze({ secrets, settings, stagingAccess });
}

export type Release = ReturnType<typeof loadRelease>;
export type Settings = ReturnType<typeof loadSettings>;
