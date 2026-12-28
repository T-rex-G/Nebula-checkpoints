/*
 * The built browser application, as the server serves it.
 *
 * The page and its modules are produced by scripts/build-web.js into dist/web.
 * The server reads that build once at start and refuses to start without it: a
 * deployment whose build step did not run would otherwise answer every visitor
 * with a page whose scripts 404.
 *
 * servedAssetsSha256 names exactly the bytes served -- every file of the
 * build, by its path and its SHA-256, in byte order of the path. It sits beside
 * the release fingerprint in /api/version: the fingerprint names the source,
 * this names what was built from it, and qualification compares both.
 */
import { existsSync, readFileSync } from 'node:fs';
import * as path from 'node:path';
import { directoryDigest } from './directory-digest.ts';

export interface WebBuild {
  readonly root: string;
  /* The account page (ADR-102), served at /account. */
  readonly accountPage: string;
  readonly servedAssetsSha256: string;
}

export function servedAssetsDigest(root: string): string {
  return directoryDigest(root, 'the browser build');
}

export function loadWebBuild(root: string): WebBuild {
  const shown = path.relative(process.cwd(), root) || root;
  const accountFile = path.join(root, 'account.html');
  if (!existsSync(accountFile)) throw new Error(`The browser application is not built (${shown}); run npm run build:web`);
  /* The earlier application's page: a folder that holds it holds its scripts as well, and every file of the folder is served. */
  if (existsSync(path.join(root, 'index.html'))) throw new Error(`The browser build is an earlier release's, with its index.html (${shown}); run npm run build:web`);
  return Object.freeze({ root, accountPage: readFileSync(accountFile, 'utf8'), servedAssetsSha256: servedAssetsDigest(root) });
}

/* Content-hashed files never change under their names; everything else is revalidated. */
export function webCacheControl(root: string, filePath: string): string {
  const relative = path.relative(root, filePath).split(path.sep).join('/');
  return relative.startsWith('build/') ? 'public, max-age=31536000, immutable' : 'no-cache';
}
