/*
 * A deployment's identity, held to its candidate's (ADR-091).
 *
 * /api/version names what a deployment runs: the source tree it was released
 * from (releaseTreeSha256), the browser build it serves (servedAssetsSha256),
 * and how the server runs (serverRuntime) -- natively from its source, or from
 * the compiled tree, which it then names too (serverBuildSha256). A gate that
 * compared the source alone passed a deployment whose build step produced
 * other bytes than the candidate's. So each hosted gate asks all of it of one
 * candidate: its clean checkout, the page built there and, for a deployment
 * that runs compiled, the server compiled there.
 */
import { existsSync } from 'node:fs';
import * as path from 'node:path';
import { SHA256_HEX } from '../../../../../packages/contracts/src/ids.ts';
import { read } from '../values/fields.ts';
import { computeReleaseFingerprint } from './release-fingerprint.ts';
import { COMPILED_DIRECTORY, serverBuildDigest } from './server-runtime.ts';
import { servedAssetsDigest } from './web-build.ts';

export interface CandidateIdentity {
  readonly releaseTreeSha256: string;
  readonly servedAssetsSha256: string;
  /* The server compiled in the candidate's checkout, or null when it was not compiled there. */
  readonly serverBuildSha256: string | null;
}

/* A digest the server writes, and never the all-zero one: no build hashes to nothing. */
const isDigest = (value: unknown): value is string => typeof value === 'string' && SHA256_HEX.test(value) && !/^0{64}$/.test(value);

/* An identity a gate can hold a deployment to: two digests, and a third or null. */
export function isCandidateIdentity(value: unknown): value is CandidateIdentity {
  const build = read(value, 'serverBuildSha256');
  return isDigest(read(value, 'releaseTreeSha256')) && isDigest(read(value, 'servedAssetsSha256')) && (build === null || isDigest(build));
}

/*
 * The candidate as its checkout names it. Its page must have been built there
 * (npm run build:web); its server need be compiled there (npm run build:server)
 * only when the deployment runs compiled. A clean checkout is required unless
 * the caller says otherwise: git-ignored files in a working tree change the
 * release fingerprint and would read as a deployment that is not the candidate
 * (release-fingerprint.ts). The builds themselves never enter it.
 */
export function candidateIdentity(root: string, options: { readonly requireClean?: boolean } = {}): CandidateIdentity {
  const web = path.join(root, 'dist', 'web');
  if (!existsSync(path.join(web, 'account.html'))) {
    throw new Error('The candidate\'s page is not built in its checkout; run npm run build:web there first');
  }
  const server = path.join(root, COMPILED_DIRECTORY);
  return Object.freeze({
    releaseTreeSha256: computeReleaseFingerprint(root, { requireClean: options.requireClean !== false }),
    servedAssetsSha256: servedAssetsDigest(web),
    serverBuildSha256: existsSync(server) ? serverBuildDigest(server) : null
  });
}

/*
 * The names in a deployment's /api/version answer that differ from the
 * candidate's; none when it serves the candidate. A native server names no
 * compiled tree. A compiled one must name the candidate's, so a candidate whose
 * server was not compiled is matched by no compiled deployment. An answer that
 * names no runtime is not the candidate's either.
 */
export function identityMismatches(version: unknown, candidate: CandidateIdentity): string[] {
  const mismatches: string[] = [];
  if (read(version, 'releaseTreeSha256') !== candidate.releaseTreeSha256) mismatches.push('releaseTreeSha256');
  if (read(version, 'servedAssetsSha256') !== candidate.servedAssetsSha256) mismatches.push('servedAssetsSha256');
  const runtime = read(version, 'serverRuntime');
  const build = read(version, 'serverBuildSha256');
  if (runtime === 'native-ts') {
    if (build !== undefined) mismatches.push('serverBuildSha256');
  } else if (runtime === 'compiled') {
    if (candidate.serverBuildSha256 === null || build !== candidate.serverBuildSha256) mismatches.push('serverBuildSha256');
  } else {
    mismatches.push('serverRuntime');
  }
  return mismatches;
}
