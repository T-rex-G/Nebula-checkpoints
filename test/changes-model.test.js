'use strict';

/*
 * What changed between a repository's two latest succeeded scans, as the workspace reads it
 * (apps/web/src/features/code-security/changes-model.ts):
 *
 *   - the answer is read only as the plane writes it (nv_authority_pg::changes); anything else refuses the whole answer;
 *   - its status and reason must be the ones its two sides give, so an answer cannot claim counts the plane would not have;
 *   - each time is an instant as the plane writes it, and a side's listing and its truncation are both given or neither;
 *   - each kind names as many paths as its count, up to 100, and never more;
 *   - an answer the plane could not compare carries no counts, and says why in words.
 */
const assert = require('node:assert/strict');
const { readChanges, reasonText, kindLabel, kindMeaning, moreText, notableText, previewLines, PREVIEW_NOTE, changesPath, CHANGE_KINDS, PATHS } = require('../apps/web/src/features/code-security/changes-model.ts');

const ASSET = '6f1c2d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f';
const side = (n, over = {}) => ({
  scanId: `0b8f5e2a-7c1d-4e3f-9a6b-5c4d3e2f1a0${n}`, commitSha: String(n).repeat(40), finishedAt: `2026-12-2${n}T04:00:00Z`, listedAt: `2026-12-2${n}T03:59:00Z`,
  treeTruncated: false, ...over
});
const paths = (count, over = {}) => ({ count, workflows: 0, credentialNames: 0, paths: Array.from({ length: Math.min(count, PATHS) }, (_, i) => `src/f${String(i).padStart(3, '0')}.ts`), ...over });
const compared = (over = {}) => ({
  assetId: ASSET, fullName: 'octo/alpha', status: 'compared', reason: null, from: side(1), to: side(2),
  changes: { added: paths(2), removed: paths(0), modified: paths(150), uncompared: paths(1) }, ...over
});
const unknown = (reason, from, to) => ({ assetId: ASSET, fullName: 'octo/alpha', status: 'unknown', reason, from, to, changes: null });

/* Compared: every count exact, the paths as named. */
const read = readChanges(compared());
assert.ok(read && read.status === 'compared');
assert.deepEqual(CHANGE_KINDS.map(kind => read.changes[kind].count), [2, 0, 150, 1]);
assert.equal(read.changes.modified.paths.length, 100);
assert.equal(moreText(read.changes.modified), 'The first 100 of 150, in byte order.', 'more than are named says how many');
assert.equal(moreText(read.changes.added), null, 'all named, nothing more said');
assert.equal(changesPath(ASSET), `/api/code-security/v1/assets/${ASSET}/changes`);
assert.equal(changesPath(ASSET, side(1).scanId), `/api/code-security/v1/assets/${ASSET}/changes?from=${side(1).scanId}`, 'from an earlier scan, named');

/* What to look at first is said of names, counted over all of a kind's paths, and only when there is some. */
assert.equal(notableText(paths(3)), null);
assert.equal(notableText(paths(150, { workflows: 1, credentialNames: 1200 - 1100 })), 'Among them: 1 file under .github/workflows and 100 files named like a key or an environment file.');
assert.equal(notableText(paths(1, { credentialNames: 1 })), 'Among them: 1 file named like a key or an environment file.');

/* Going back is told in words, kind by kind; what could not be compared is never said to stay or change. */
assert.deepEqual(previewLines(read.changes), [
  '150 files would return to earlier content.', '2 files added since would be kept.',
  '1 entry that is not a file (a symlink, a submodule or another kind) could not be compared, so what would happen to it is not known.'
]);
assert.deepEqual(previewLines({ added: paths(0), removed: paths(1), modified: paths(0), uncompared: paths(2) }), [
  '1 file would come back.', '2 entries that are not files (symlinks, submodules and others) could not be compared, so what would happen to them is not known.'
]);
assert.deepEqual(previewLines({ added: paths(0), removed: paths(0), modified: paths(0), uncompared: paths(0) }), ['Nothing: the two commits hold the same files.']);
assert.match(PREVIEW_NOTE, /nothing can be restored from here/);

/* Unknown, for each reason the plane gives, with no counts. */
for (const [reason, from, to, words] of [
  ['fewer_than_two_scans', null, null, /fewer than two succeeded scans/],
  ['fewer_than_two_scans', null, side(2), /fewer than two succeeded scans/],
  ['listing_missing', side(1, { listedAt: null, treeTruncated: null }), side(2), /kept no listing/],
  ['listing_truncated', side(1), side(2, { treeTruncated: true }), /cut short/]
]) {
  const one = readChanges(unknown(reason, from, to));
  assert.ok(one && one.status === 'unknown' && one.changes === null, reason);
  assert.equal(one.reason, reason);
  assert.match(reasonText(one.reason), words);
  assert.match(reasonText(one.reason), /not known/, 'never a nought, never clean');
}

/* Malformed: the whole answer is refused. */
for (const [what, value] of [
  ['not an object', []],
  ['no asset', compared({ assetId: '' })],
  ['an unknown status', compared({ status: 'same' })],
  ['compared without changes', compared({ changes: null })],
  ['compared with a reason', compared({ reason: 'listing_missing' })],
  ['compared over a truncated listing', compared({ to: side(2, { treeTruncated: true }) })],
  ['compared over a missing listing', compared({ from: side(1, { listedAt: null }) })],
  ['compared with one side', compared({ from: null })],
  ['unknown with counts', { ...unknown('listing_truncated', side(1), side(2, { treeTruncated: true })), changes: compared().changes }],
  ['unknown with no reason', unknown(null, null, null)],
  ['a reason the sides do not give', unknown('listing_missing', null, side(2))],
  ['a reason not known', unknown('gone', null, null)],
  ['two whole listings called unknown', unknown('listing_truncated', side(1), side(2))],
  ['a side without a commit', compared({ to: side(2, { commitSha: 'main' }) })],
  ['a side without a finish', compared({ from: side(1, { finishedAt: undefined }) })],
  ['a finish not a time', compared({ from: side(1, { finishedAt: 'yesterday' }) })],
  ['a listing not a time', compared({ to: side(2, { listedAt: 'whenever' }) })],
  ['a listing with no word on truncation', unknown('listing_truncated', side(1, { treeTruncated: null }), side(2))],
  ['a truncation with no listing', unknown('listing_missing', side(1, { listedAt: null, treeTruncated: false }), side(2))],
  ['an earlier scan with no latest', unknown('fewer_than_two_scans', side(1), null)],
  ['a kind missing', compared({ changes: { added: paths(1), removed: paths(0), modified: paths(0) } })],
  ['a kind with no count of workflows', compared({ changes: { ...compared().changes, added: paths(1, { workflows: undefined }) } })],
  ['more key names than paths', compared({ changes: { ...compared().changes, added: paths(1, { credentialNames: 2 }) } })],
  ['a count not a count', compared({ changes: { ...compared().changes, added: paths(1, { count: -1 }) } })],
  ['paths beyond the count', compared({ changes: { ...compared().changes, added: { count: 1, paths: ['a', 'b'] } } })],
  ['fewer paths than named', compared({ changes: { ...compared().changes, modified: paths(150, { paths: paths(99).paths }) } })],
  ['more than 100 paths', compared({ changes: { ...compared().changes, modified: { count: 101, paths: paths(101).paths.concat('src/x.ts') } } })],
  ['an empty path', compared({ changes: { ...compared().changes, uncompared: { count: 1, paths: [''] } } })]
]) assert.equal(readChanges(value), null, what);

assert.deepEqual(CHANGE_KINDS.map(kindLabel), ['Added', 'Removed', 'Modified', 'Not compared']);
assert.match(kindMeaning('uncompared'), /symlinks, submodules/i);
assert.match(kindMeaning('uncompared'), /whether they changed is not known/);

console.log('changes model: compared, unknown and malformed answers read as the plane writes them');
