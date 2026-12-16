'use strict';

/*
 * The tracked paths of the tree a test runs in.
 *
 * In a checkout, git says: `git ls-files`. A candidate is qualified in its
 * release archive, extracted without `.git` (scripts/qualify-candidate-archive.js),
 * where git has nothing to say. There the release is the tracked set: packaging
 * ships exactly `git ls-files --cached` and stops on any tracked path its filter
 * would drop (scripts/package-release.js), and the qualifier checks the extracted
 * tree against the archive. So the release files on disk are read instead,
 * through the filter packaging used (discoverReleaseFiles).
 *
 * Git is asked only when the tree's own root is a work tree's top level: a tree
 * extracted inside some other repository is still an extracted tree.
 */
const fs = require('node:fs');
const { spawnSync } = require('node:child_process');
const { discoverReleaseFiles } = require('../../apps/api/src/platform/release/release-fingerprint.ts');

function trackedPaths(root) {
  const top = spawnSync('git', ['rev-parse', '--show-toplevel'], { cwd: root, encoding: 'utf8' });
  if (top.status === 0 && fs.realpathSync(top.stdout.trim()) === fs.realpathSync(root)) {
    const listed = spawnSync('git', ['ls-files', '-z'], { cwd: root, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
    if (listed.status !== 0) throw new Error(`git ls-files failed in ${root}: ${String(listed.stderr).trim()}`);
    return { source: 'git', paths: listed.stdout.split('\0').filter(Boolean) };
  }
  return { source: 'the release tree', paths: discoverReleaseFiles(root).map(file => file.relative) };
}

module.exports = { trackedPaths };
