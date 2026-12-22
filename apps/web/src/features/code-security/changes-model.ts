/*
 * What changed in a repository's files between its latest succeeded scan and an earlier one, the one before it unless
 * another is named, as the plane answers (GET /api/code-security/v1/assets/{assetId}/changes, nv_authority_pg::changes): the two scans' recorded listings
 * joined on path. Each count is exact, and each kind names at most PATHS of its paths, in byte order.
 *
 * Read strictly: anything not in the form the plane writes makes the whole answer unreadable, and so does an answer
 * whose status or reason is not the one its two sides give. An answer the plane could not compare has no counts, and
 * none is ever shown as a nought.
 */
import { isCommitSha } from '../../../../../packages/contracts/src/ids.ts';

/* The most paths the plane names for each kind of change (changes.rs PATHS). */
export const PATHS = 100;
export const CHANGE_KINDS = Object.freeze(['added', 'removed', 'modified', 'uncompared'] as const);
export type ChangeKind = (typeof CHANGE_KINDS)[number];
export const UNKNOWN_REASONS = Object.freeze(['fewer_than_two_scans', 'listing_missing', 'listing_truncated'] as const);
export type UnknownReason = (typeof UNKNOWN_REASONS)[number];

/* One of the two scans compared; its listing is the commit's tree as the broker read it, if it was recorded. */
export interface Side {
  readonly scanId: string; readonly commitSha: string; readonly finishedAt: string; readonly listedAt: string | null; readonly treeTruncated: boolean | null;
}
/* Of a kind's paths, all of them and not only the named: `workflows` are under .github/workflows/, `credentialNames` are named as keys or environment files are. */
export interface Paths { readonly count: number; readonly workflows: number; readonly credentialNames: number; readonly paths: readonly string[] }
export type Diff = Readonly<Record<ChangeKind, Paths>>;
interface Asset { readonly assetId: string; readonly fullName: string }
/* `from` is the earlier scan, `to` the latest; with fewer than two succeeded scans, `from` is absent. */
export type Changes = Asset & (
  | { readonly status: 'compared'; readonly reason: null; readonly from: Side; readonly to: Side; readonly changes: Diff }
  | { readonly status: 'unknown'; readonly reason: UnknownReason; readonly from: Side | null; readonly to: Side | null; readonly changes: null }
);

/* Against the latest succeeded scan: from the one before it, or from the succeeded scan named. */
export const changesPath = (assetId: string, from: string | null = null): string =>
  `/api/code-security/v1/assets/${encodeURIComponent(assetId)}/changes${from ? `?from=${encodeURIComponent(from)}` : ''}`;

/* ---- Reading: undefined is not what the plane writes, and refuses the whole answer ---- */

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);
const isText = (value: unknown): value is string => typeof value === 'string' && value.length > 0;
const isCount = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
/* A time as the plane writes one (changes.rs TIME): "2026-12-21T04:00:00Z" matches; "yesterday" does not.
   https://regex101.com/?flavor=javascript&regex=%5E%5Cd%7B4%7D-%5Cd%7B2%7D-%5Cd%7B2%7DT%5Cd%7B2%7D%3A%5Cd%7B2%7D%3A%5Cd%7B2%7DZ%24&testString=2026-12-21T04%3A00%3A00Z%0Ayesterday */
const INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const isInstant = (value: unknown): value is string => typeof value === 'string' && INSTANT.test(value);

/* The broker records a listing and whether GitHub truncated it together, so one is null exactly when the other is. */
function readSide(one: unknown): Side | null | undefined {
  if (one === null) return null;
  if (!isRecord(one)) return undefined;
  const { scanId, commitSha, finishedAt, listedAt, treeTruncated } = one;
  if (!isText(scanId) || !isText(commitSha) || !isCommitSha(commitSha) || !isInstant(finishedAt)) return undefined;
  if (listedAt === null && treeTruncated === null) return { scanId, commitSha, finishedAt, listedAt, treeTruncated };
  return isInstant(listedAt) && typeof treeTruncated === 'boolean' ? { scanId, commitSha, finishedAt, listedAt, treeTruncated } : undefined;
}

/* A kind's paths: as many as its count, up to PATHS, and never more. */
function readPaths(one: unknown): Paths | undefined {
  if (!isRecord(one) || !isCount(one.count) || !Array.isArray(one.paths)) return undefined;
  const { count, workflows, credentialNames } = one;
  if (!isCount(workflows) || !isCount(credentialNames) || Math.max(workflows, credentialNames) > count) return undefined;
  const paths = one.paths.filter(isText);
  return paths.length === one.paths.length && paths.length === Math.min(count, PATHS) ? { count, workflows, credentialNames, paths } : undefined;
}

function readDiff(one: unknown): Diff | undefined {
  if (!isRecord(one)) return undefined;
  const [added, removed, modified, uncompared] = CHANGE_KINDS.map(kind => readPaths(one[kind]));
  return added && removed && modified && uncompared ? { added, removed, modified, uncompared } : undefined;
}

/* Why two sides cannot be compared, as the plane decides it (changes.rs unknown); null when they can. */
function reasonOf(from: Side | null, to: Side | null): UnknownReason | null {
  if (!from || !to) return 'fewer_than_two_scans';
  if (from.listedAt === null || to.listedAt === null) return 'listing_missing';
  return from.treeTruncated === false && to.treeTruncated === false ? null : 'listing_truncated';
}

/* What changed, or null when the answer is not in the form the plane writes. */
export function readChanges(body: unknown): Changes | null {
  if (!isRecord(body) || !isText(body.assetId) || !isText(body.fullName)) return null;
  const { assetId, fullName, status, reason } = body;
  const from = readSide(body.from);
  const to = readSide(body.to);
  /* The plane names the latest scan first: an earlier one with no latest is not what it writes. */
  if (from === undefined || to === undefined || (from && !to)) return null;
  const expected = reasonOf(from, to);
  if (reason !== expected) return null;
  if (expected !== null) return status === 'unknown' && body.changes === null ? { assetId, fullName, status, reason: expected, from, to, changes: null } : null;
  const changes = readDiff(body.changes);
  return status === 'compared' && changes && from && to ? { assetId, fullName, status, reason: null, from, to, changes } : null;
}

/* ---- Saying it ---- */

const REASON_TEXT: Readonly<Record<UnknownReason, string>> = Object.freeze({
  fewer_than_two_scans: 'This repository has fewer than two succeeded scans, so there is nothing to compare yet. What changed is not known.',
  listing_missing: 'One of the two scans kept no listing of the repository\'s files, so what changed between them is not known.',
  listing_truncated: 'GitHub cut short the listing of the repository\'s files for one of the two scans, so what changed between them is not known.'
});
export const reasonText = (reason: UnknownReason): string => REASON_TEXT[reason];

const KIND_LABELS: Readonly<Record<ChangeKind, string>> = Object.freeze({ added: 'Added', removed: 'Removed', modified: 'Modified', uncompared: 'Not compared' });
export const kindLabel = (kind: ChangeKind): string => KIND_LABELS[kind];

const KIND_MEANINGS: Readonly<Record<ChangeKind, string>> = Object.freeze({
  added: 'In the later commit, not the earlier.',
  removed: 'In the earlier commit, not the later.',
  modified: 'The same path with other contents or another kind of entry.',
  uncompared: 'Symlinks, submodules and other entries that are not files, on both sides: whether they changed is not known.'
});
export const kindMeaning = (kind: ChangeKind): string => KIND_MEANINGS[kind];

const files = (count: number): string => `${count.toLocaleString('en')} ${count === 1 ? 'file' : 'files'}`;
/* What a reader looks at first among a kind's paths; null when there is none. It is said of a path's name, never of what the file holds. */
export function notableText(one: Paths): string | null {
  const parts = [
    ...(one.workflows ? [`${files(one.workflows)} under .github/workflows`] : []),
    ...(one.credentialNames ? [`${files(one.credentialNames)} named like a key or an environment file`] : [])
  ];
  return parts.length ? `Among them: ${parts.join(' and ')}.` : null;
}

/*
 * What going back to the earlier commit would do to the files, kind by kind, in Corona's meaning
 * (apps/api/src/modules/corona/domain/snapshots.ts, compareSnapshots): what is gone comes back, what changed returns to
 * its earlier content, and what is newer is kept. A preview in words: nothing here restores anything.
 */
export function previewLines({ removed, modified, added, uncompared }: Diff): readonly string[] {
  const lines = [
    ...(removed.count ? [`${files(removed.count)} would come back.`] : []),
    ...(modified.count ? [`${files(modified.count)} would return to earlier content.`] : []),
    ...(added.count ? [`${files(added.count)} added since would be kept.`] : []),
    ...(uncompared.count === 1 ? ['1 entry that is not a file (a symlink, a submodule or another kind) could not be compared, so what would happen to it is not known.'] : []),
    ...(uncompared.count > 1 ? [`${uncompared.count.toLocaleString('en')} entries that are not files (symlinks, submodules and others) could not be compared, so what would happen to them is not known.`] : [])
  ];
  return lines.length ? lines : ['Nothing: the two commits hold the same files.'];
}
export const PREVIEW_NOTE = 'This compares two scanned commits, not the branch as it is now, and nothing can be restored from here.';

/* Said when a kind has more paths than are named. */
export const moreText = (one: Paths): string | null => (one.paths.length < one.count ? `The first ${one.paths.length} of ${one.count}, in byte order.` : null);
