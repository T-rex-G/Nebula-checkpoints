import { createHash, type Hash } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { spawnSync } from 'node:child_process';

const DOMAIN = Buffer.from('nebulaverse-x.release-tree.v1\0', 'utf8');
const MAX_FILES = 20_000;
const MAX_ENTRIES = 100_000;
const MAX_DEPTH = 64;
const MAX_PATH_BYTES = 1024;
const MAX_FILE_BYTES = 512 * 1024 * 1024;
const MAX_TOTAL_BYTES = 1024 * 1024 * 1024;
const FORBIDDEN_SEGMENTS: readonly string[] = Object.freeze([
  '.git', '.hg', '.svn', '.superpowers', '.agents', '.codex',
  /* What a developer's agent tools leave in a checkout (NX-3 C4): state, indexes, sockets and receipts, never the product. */
  '.claude', '.cto-toolkit', '.harnesskit', '.serena', '.graph-indexer', '.impeccable', '.ruff_cache', 'receipts', 'review-receipts',
  /* Cargo's build output (ignored by git, as dist/ is): gigabytes the release never carries. */
  'target',
  '.cache', '.npm', '.yarn', '.pnpm-store', '.turbo', '.next',
  'node_modules', 'bower_components', '__MACOSX', 'coverage',
  'playwright-report', 'test-results', '.tmp', 'tmp', '.temp', 'temp',
  'dist', 'build', 'out'
]);
const FORBIDDEN_NAMES: readonly string[] = Object.freeze(['.DS_Store', '.eslintcache']);
/*
 * The plane's program, compiled inside the image (deploy/genesis/Dockerfile). Its bytes are of the build and not of the
 * sources: counted, no checkout could say by which digest the image is known, and every deployment would look like
 * another release. What it was built from is counted: the same build writes one digest of those sources beside it.
 */
const PLANE_PROGRAM = 'bin/nv-control-plane';
/* The one part of .claude that is the repository's own: its skills, tracked and reviewed as any document is. */
const OWN_SKILLS = '.claude/skills/';

export interface ReleaseFile {
  readonly absolute: string;
  readonly relative: string;
}

function fail(message: string): never {
  throw new TypeError(message);
}

function normalizeReleasePath(relative: unknown): string | null {
  const normalized = String(relative || '').replace(/\\/g, '/');
  if (
    !normalized ||
    path.posix.isAbsolute(normalized) ||
    path.posix.normalize(normalized) !== normalized ||
    normalized.split('/').some(part => part === '' || part === '.' || part === '..') ||
    Buffer.byteLength(normalized, 'utf8') > MAX_PATH_BYTES
  ) return null;
  return normalized;
}

function hasForbiddenLocation(normalized: string): boolean {
  const parts = normalized.split('/');
  const judged = normalized.startsWith(OWN_SKILLS) ? parts.slice(1) : parts;
  if (judged.some(part => FORBIDDEN_SEGMENTS.includes(part))) return true;
  if (normalized !== '.env.example' && parts.some(part => part.startsWith('.env'))) return true;
  return normalized === 'staging/evidence' || normalized.startsWith('staging/evidence/');
}

export function shouldTraverseReleaseDirectory(relative: unknown): boolean {
  const normalized = normalizeReleasePath(relative);
  /* .claude is walked only to reach its skills: nothing else in it is ever included. */
  return normalized !== null && (OWN_SKILLS.startsWith(`${normalized}/`) || !hasForbiddenLocation(normalized));
}

export function shouldIncludeReleasePath(relative: unknown): boolean {
  const normalized = normalizeReleasePath(relative);
  if (normalized === null || hasForbiddenLocation(normalized)) return false;
  const parts = normalized.split('/');
  const name = parts[parts.length - 1] ?? '';
  if (normalized === PLANE_PROGRAM || FORBIDDEN_NAMES.includes(name) || name.startsWith('._')) return false;
  if (/\.(?:log|zip|sha256)$/i.test(name)) return false;
  if (/-Public-Alpha-(?:Qualification\.json|Closeout\.md)$/i.test(name)) return false;
  if (/(?:provider[-_]?credential|credential[-_]?provider).*\.log$/i.test(name)) return false;
  if (/(?:database|db)[-_]?backup[-_]?manifest(?:\.[^.]+)?$/i.test(name)) return false;
  return true;
}

export function discoverReleaseFiles(root: string): ReleaseFile[] {
  const files: ReleaseFile[] = [];
  let entries = 0;
  function visit(directory: string, prefix: string, depth: number): void {
    if (depth > MAX_DEPTH) fail('release tree exceeds the safe directory depth');
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      entries += 1;
      if (entries > MAX_ENTRIES) fail('release tree exceeds the safe entry limit');
      const relative = prefix ? `${prefix}/${entry.name}` : entry.name;
      const absolute = path.join(directory, entry.name);
      if (entry.isDirectory()) {
        if (shouldTraverseReleaseDirectory(relative)) visit(absolute, relative, depth + 1);
        continue;
      }
      if (!shouldIncludeReleasePath(relative)) continue;
      if (entry.isSymbolicLink()) fail(`release tree contains a symbolic link: ${relative}`);
      if (!entry.isFile()) fail(`release tree contains a non-regular entry: ${relative}`);
      files.push(Object.freeze({ absolute, relative }));
      if (files.length > MAX_FILES) fail('release tree exceeds the safe file limit');
    }
  }
  visit(root, '', 0);
  if (!files.length) fail('release tree contains no releasable files');
  files.sort((left, right) => Buffer.from(left.relative).compare(Buffer.from(right.relative)));
  return files;
}

function hashStableFile(hash: Hash, file: ReleaseFile, totalBytes: number): number {
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  let descriptor: number;
  try {
    descriptor = fs.openSync(file.absolute, flags);
  } catch (error) {
    fail(`release tree cannot open a regular file: ${file.relative}: ${(error as NodeJS.ErrnoException).code || 'unknown error'}`);
  }
  try {
    const before = fs.fstatSync(descriptor, { bigint: true });
    if (!before.isFile()) fail(`release tree contains a non-regular entry: ${file.relative}`);
    if (before.size < 0n || before.size > BigInt(MAX_FILE_BYTES)) {
      fail(`release tree file exceeds the safe size limit: ${file.relative}`);
    }
    const nextTotal = totalBytes + Number(before.size);
    if (!Number.isSafeInteger(nextTotal) || nextTotal > MAX_TOTAL_BYTES) {
      fail('release tree exceeds the safe expanded size limit');
    }

    const pathBytes = Buffer.from(file.relative, 'utf8');
    const header = Buffer.alloc(12);
    header.writeUInt32BE(pathBytes.length, 0);
    header.writeBigUInt64BE(before.size, 4);
    hash.update(header);
    hash.update(pathBytes);

    const buffer = Buffer.allocUnsafe(64 * 1024);
    let offset = 0;
    const size = Number(before.size);
    while (offset < size) {
      const length = Math.min(buffer.length, size - offset);
      const bytesRead = fs.readSync(descriptor, buffer, 0, length, offset);
      if (bytesRead === 0) fail(`release tree file changed during hashing: ${file.relative}`);
      hash.update(buffer.subarray(0, bytesRead));
      offset += bytesRead;
    }

    const after = fs.fstatSync(descriptor, { bigint: true });
    if (
      after.size !== before.size ||
      after.dev !== before.dev ||
      after.ino !== before.ino ||
      after.mtimeNs !== before.mtimeNs ||
      after.ctimeNs !== before.ctimeNs
    ) fail(`release tree file changed during hashing: ${file.relative}`);
    return nextTotal;
  } finally {
    fs.closeSync(descriptor);
  }
}

/*
 * The release is defined by what git tracks -- scripts/package-release.js ships
 * exactly `git ls-files --cached`. This walks the filesystem instead, so any
 * ignored file that survives the forbidden-segment list lands in the digest.
 *
 * That is only ever wrong in one direction, and it is the direction that
 * matters: an operator computing the expected digest inside a working tree
 * gets a number no deployment can ever report, and reads it as a candidate
 * mismatch. Scratch directories are the usual cause, and they are invisible
 * precisely because git is already ignoring them.
 *
 * So callers that compare against a deployment ask for `requireClean` and are
 * refused rather than misled. The runtime does not: a deployed tree has no
 * ignored files, and a server must not fail to boot over a local-tooling
 * concern. When git cannot answer, nothing is claimed either way.
 */
function ignoredPathsWithinRelease(root: string): string[] | null {
  const result = spawnSync(
    'git',
    ['-C', root, 'ls-files', '--others', '--ignored', '--exclude-standard', '-z'],
    { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 }
  );
  if (result.error || result.status !== 0) return null;
  return String(result.stdout || '')
    .split('\0')
    .filter(Boolean)
    .filter(relative => shouldIncludeReleasePath(relative));
}

export function assertCleanReleaseTree(rootDirectory: unknown): void {
  const root = fs.realpathSync(path.resolve(String(rootDirectory || '')));
  const ignored = ignoredPathsWithinRelease(root);
  if (ignored === null || ignored.length === 0) return;
  const sample = ignored.slice(0, 5).join(', ');
  const rest = ignored.length > 5 ? `, and ${ignored.length - 5} more` : '';
  fail(
    'release tree contains git-ignored files that would change the fingerprint: ' +
    `${sample}${rest}. Compute the digest from a clean checkout ` +
    '(git archive <commit> into an empty directory), not from a working tree.'
  );
}

export function computeReleaseFingerprint(rootDirectory: unknown, options: { readonly requireClean?: boolean } = {}): string {
  if (options && options.requireClean) assertCleanReleaseTree(rootDirectory);
  const requestedRoot = path.resolve(String(rootDirectory || ''));
  let rootMetadata: fs.Stats;
  try {
    rootMetadata = fs.lstatSync(requestedRoot);
  } catch {
    fail('release tree root must be a readable directory');
  }
  if (rootMetadata.isSymbolicLink() || !rootMetadata.isDirectory()) {
    fail('release tree root must be a non-symlink directory');
  }
  const root = fs.realpathSync(requestedRoot);
  const files = discoverReleaseFiles(root);
  const hash = createHash('sha256');
  hash.update(DOMAIN);
  const count = Buffer.alloc(4);
  count.writeUInt32BE(files.length, 0);
  hash.update(count);
  let totalBytes = 0;
  for (const file of files) totalBytes = hashStableFile(hash, file, totalBytes);
  return hash.digest('hex');
}

