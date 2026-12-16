'use strict';

/*
 * test/helpers/tracked-paths.js gives a test the tree's tracked paths: from git
 * in a checkout, and from the release files in a candidate extracted without
 * .git, where the alpha.17 qualification runs the matrix. Pinned here:
 *
 *   - a tree with no .git reads its release files, through packaging's filter;
 *   - a work tree's top level reads git's index, not its untracked files;
 *   - a tree without .git inside another repository is still read from disk;
 *   - this repository's tracked paths, copied to a tree without .git, read back
 *     the same, and the two tests that need them pass there (alpha.17 run
 *     49659700083 failed both with `fatal: not a git repository`).
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { trackedPaths } = require('./helpers/tracked-paths');

const root = path.join(__dirname, '..');
const RELEASE_TREE = 'the release tree';
const write = (base, file, text = '\n') => {
  fs.mkdirSync(path.dirname(path.join(base, file)), { recursive: true });
  fs.writeFileSync(path.join(base, file), text);
};
const git = (cwd, ...args) => {
  const result = spawnSync('git', args, { cwd, encoding: 'utf8' });
  assert.strictEqual(result.status, 0, result.stderr);
};

const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-tracked-paths-'));
try {
  /* An extracted tree: its release files, without what packaging leaves out. */
  const extracted = path.join(scratch, 'extracted');
  for (const file of ['package.json', 'src/a.js', 'node_modules/x/index.js', 'dist/web/app.js', 'test-results/out.txt']) write(extracted, file);
  assert.deepStrictEqual(trackedPaths(extracted), { source: RELEASE_TREE, paths: ['package.json', 'src/a.js'] });

  /* A checkout: git's index, and nothing untracked. */
  const checkout = path.join(scratch, 'checkout');
  write(checkout, 'tracked.txt');
  write(checkout, 'untracked.txt');
  git(checkout, 'init', '--quiet');
  git(checkout, 'add', 'tracked.txt');
  assert.deepStrictEqual(trackedPaths(checkout), { source: 'git', paths: ['tracked.txt'] });

  /* A tree inside a checkout that is not its top level is read from disk. */
  write(checkout, 'nested/inner.txt');
  assert.deepStrictEqual(trackedPaths(path.join(checkout, 'nested')), { source: RELEASE_TREE, paths: ['inner.txt'] });

  /* This repository, as the qualifier extracts it: the same paths, and the tests that need them pass. */
  const here = trackedPaths(root);
  const copy = path.join(scratch, 'candidate');
  for (const file of here.paths) {
    fs.mkdirSync(path.dirname(path.join(copy, file)), { recursive: true });
    fs.copyFileSync(path.join(root, file), path.join(copy, file));
  }
  const copied = trackedPaths(copy);
  assert.strictEqual(copied.source, RELEASE_TREE);
  assert.deepStrictEqual([...copied.paths].sort(), [...here.paths].sort(), 'the release files are the tracked paths');
  for (const program of ['test/current-ownership-map.test.js', 'test/repository-codeowners.test.js']) {
    const run = spawnSync(process.execPath, [program], { cwd: copy, encoding: 'utf8' });
    assert.strictEqual(run.status, 0, `${program} in a tree without .git:\n${run.stderr}`);
    assert.match(run.stdout, /tracked paths from the release tree/, `${program} read the release files`);
  }
  console.log(`tracked paths tests passed (${here.paths.length} paths from ${here.source}, read back from a tree without .git)`);
} finally {
  fs.rmSync(scratch, { recursive: true, force: true });
}
