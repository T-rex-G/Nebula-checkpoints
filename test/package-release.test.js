'use strict';
const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { trackedPaths } = require('./helpers/tracked-paths');
const { checks: foundationChecks, prerequisites: foundationPrerequisites } = require('../scripts/foundation-gate');

/*
 * Everything below happens in a copy of the tree, never in the tree itself.
 *
 * The packager reads the tree its own script stands in, and this program breaks
 * that tree on purpose: a generated document is changed, a foundation record is
 * deleted and then made stale, tool state is left about. Done to the checkout,
 * each was there for whatever read it meanwhile -- the provenance test found its
 * file gone, the alpha gate hashed a tree that changed under it -- and a run
 * stopped at its time limit left the checkout broken for every program after it.
 *
 * The copy holds what the checkout tracks, the page as it was built (the
 * foundation gate builds one when there is none), and a link to each installed
 * package inside a node_modules of its own, so that what is written there is
 * the copy's too.
 */
const checkout = path.resolve(__dirname, '..');
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nebulavisory-package-tree-'));
process.once('exit', () => fs.rmSync(root, { recursive: true, force: true }));
/* A git hook that runs this program names the checkout's own repository; the copy is another. */
for (const name of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE']) delete process.env[name];

/* The checkout's own copies of what is broken below. Any write moves these, put back or not. */
const standing = () => ['PUBLIC_ALPHA_PROVENANCE.json', 'docs/current/PROJECT_STATE.md'].map(file => {
  const { ino, mtimeNs, ctimeNs } = fs.statSync(path.join(checkout, file), { bigint: true });
  return [file, ino, mtimeNs, ctimeNs];
});
const asItStood = standing();

const tracked = trackedPaths(checkout).paths;
for (const file of tracked) {
  fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
  fs.copyFileSync(path.join(checkout, file), path.join(root, file));
}
if (fs.existsSync(path.join(checkout, 'dist', 'web'))) fs.cpSync(path.join(checkout, 'dist', 'web'), path.join(root, 'dist', 'web'), { recursive: true });
fs.mkdirSync(path.join(root, 'node_modules'));
for (const entry of fs.readdirSync(path.join(checkout, 'node_modules')).filter(name => !name.startsWith('.'))) {
  fs.symlinkSync(path.join(checkout, 'node_modules', entry), path.join(root, 'node_modules', entry));
}
/* The packager asks git which paths are tracked, never for their bytes, so git is told of the paths and stores none. */
for (const args of [['init', '--quiet'], ['add', '--intent-to-add', '--all']]) {
  const result = spawnSync('git', args, { cwd: root, encoding: 'utf8' });
  assert.strictEqual(result.status, 0, result.stderr || result.stdout);
}

const packageScript = path.join(root, 'scripts', 'package-release.js');
const {
  GENERATED_DOCUMENTATION_TIMEOUT_MS,
  assertGeneratedDocumentationCurrent,
  createZipArchive,
  discoverReleaseManifest
} = require(packageScript);
assert.deepStrictEqual(discoverReleaseManifest().map(file => file.relative), [...tracked].sort(),
  'the copy releases exactly what the checkout tracks');

const foundationArtifacts = [
  'PUBLIC_ALPHA_PROVENANCE.json', 'config/public-alpha-capabilities.json', 'src/capability-registry.js',
  'docs/current/ROADMAP.md', 'docs/vision/PRODUCT_VISION.md',
  'docs/current/PROVIDER_CAPABILITIES.md', 'docs/architecture/ARCHITECTURE.md',
  'docs/release/RELEASE_SECURITY_GATES.md', 'docs/release/PUBLIC_ALPHA.md',
  'docs/vision/UX_VISION.md', 'docs/release/EVIDENCE_INDEX.md',
  'test/public-alpha-provenance.test.js', 'test/capability-registry.test.js',
  'test/capability-registry-server-contract.test.js', 'test/provider-route-inventory.test.js',
  'test/public-alpha-documentation.test.js'
];
assert.deepStrictEqual(foundationPrerequisites, ['scripts/build-web.js'],
  'a release is cut from a clean checkout, so the gate builds the page its server checks need');
assert.deepStrictEqual(foundationChecks, [
  'scripts/verify.js',
  'test/public-alpha-provenance.test.js',
  'test/capability-registry.test.js',
  'test/capability-registry-server-contract.test.js',
  'test/provider-route-inventory.test.js',
  'test/public-alpha-documentation.test.js'
]);

function runPackager(output, options = {}) {
  return spawnSync(process.execPath, [packageScript, output], {
    cwd: root,
    encoding: 'utf8',
    env: { ...process.env, ...(options.env || {}) }
  });
}

function zipMembers(zip) {
  const result = spawnSync('unzip', ['-Z1', zip], { encoding: 'utf8' });
  assert.strictEqual(result.status, 0, result.stderr || result.stdout);
  return result.stdout.trim().split('\n').filter(Boolean);
}

function assertZipIntegrity(zip) {
  const result = spawnSync('unzip', ['-t', zip], { encoding: 'utf8' });
  assert.strictEqual(result.status, 0, result.stderr || result.stdout);
  assert.match(result.stdout, /No errors detected/);
}

/* Each case below starts from a whole tree, so what a case broke is put back for the next. */
function withArtifact(file, value, callback) {
  const target = path.join(root, file);
  const original = fs.readFileSync(target);
  if (value === null) fs.rmSync(target);
  else fs.writeFileSync(target, value);
  callback();
  fs.writeFileSync(target, original);
}

function withIgnoredSentinels(callback) {
  const sentinelId = `release-containment-${crypto.randomUUID()}`;
  const sentinels = [
    [`node_modules/.${sentinelId}.txt`, 'synthetic ignored dependency-state sentinel\n'],
    /* The compiled server is derived from the release, never part of it. */
    [`dist/server/.${sentinelId}.js`, 'synthetic compiled-server sentinel\n'],
    /* What a developer's agent tools leave, untracked and unignored: neither packed nor a reason to refuse packing (NX-3 C4). */
    [`.serena/${sentinelId}.yml`, 'synthetic agent-tool state sentinel\n'],
    /* Beside the skills, which are packed. */
    [`.claude/${sentinelId}.json`, 'synthetic agent-tool settings sentinel\n'],
    [`.graph-indexer/${sentinelId}.json`, 'synthetic agent-tool index sentinel\n'],
    [`receipts/${sentinelId}.json`, 'synthetic agent-tool receipt sentinel\n'],
    [`native/apps/nv-control-plane/review-receipts/${sentinelId}.json`, 'synthetic agent-tool receipt sentinel\n']
  ];
  for (const [file, value] of sentinels) {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.writeFileSync(path.join(root, file), value);
  }
  callback(sentinels.map(([file]) => file));
  for (const [file] of sentinels) fs.rmSync(path.join(root, file));
}

const archive = createZipArchive();
assert.strictEqual(typeof archive.file, 'function');
assert.strictEqual(typeof archive.finalize, 'function');
assert.strictEqual(typeof archive.abort, 'function');
archive.abort();

let generatedDocsSpawnOptions;
assertGeneratedDocumentationCurrent((command, args, options) => {
  generatedDocsSpawnOptions = options;
  return { status: 0, signal: null, stdout: '', stderr: '' };
});
assert(
  generatedDocsSpawnOptions && generatedDocsSpawnOptions.maxBuffer >= 16 * 1024 * 1024,
  'generated documentation checks must use an explicit bounded output buffer'
);
assert.strictEqual(
  generatedDocsSpawnOptions.timeout,
  GENERATED_DOCUMENTATION_TIMEOUT_MS,
  'generated documentation checks must use the finite packaging timeout'
);
assert.throws(
  () => assertGeneratedDocumentationCurrent(() => ({
    status: null,
    signal: null,
    stdout: '',
    stderr: '',
    error: Object.assign(new Error('spawnSync timed out'), { code: 'ETIMEDOUT' })
  })),
  new RegExp(`timed out after ${GENERATED_DOCUMENTATION_TIMEOUT_MS} ms`, 'i')
);
assert.throws(
  () => assertGeneratedDocumentationCurrent(() => ({
    status: null,
    signal: 'SIGTERM',
    stdout: '',
    stderr: ''
  })),
  /terminated by signal SIGTERM/i
);

const digests = [];
const roots = [];
try {
  for (let index = 0; index < 4; index += 1) {
    const output = fs.mkdtempSync(path.join(os.tmpdir(), 'nebulavisory-package-release-'));
    roots.push(output);
    const result = runPackager(output);
    assert.strictEqual(result.status, 0, result.stderr || result.stdout);
    const zip = path.join(output, 'Nebulavisory-v5.3.0-alpha.17.0.zip');
    digests.push(crypto.createHash('sha256').update(fs.readFileSync(zip)).digest('hex'));
    if (index === 0) {
      assertZipIntegrity(zip);
      const memberList = zipMembers(zip);
      const expectedMembers = discoverReleaseManifest().map(
        file => `Nebulavisory-v5.3.0-alpha.17.0/${file.relative}`
      );
      assert.deepStrictEqual(
        memberList,
        expectedMembers,
        'release ZIP members must exactly match the vetted tracked manifest'
      );
      const members = new Set(memberList);
      for (const artifact of foundationArtifacts) {
        assert(members.has(`Nebulavisory-v5.3.0-alpha.17.0/${artifact}`), `release ZIP missing ${artifact}`);
      }
    }
  }
  assert.strictEqual(new Set(digests).size, 1, `release ZIP is nondeterministic: ${digests.join(', ')}`);

  const driftOutput = fs.mkdtempSync(path.join(os.tmpdir(), 'nebulavisory-package-doc-drift-'));
  roots.push(driftOutput);
  const generatedState = fs.readFileSync(
    path.join(root, 'docs', 'current', 'PROJECT_STATE.md'),
    'utf8'
  );
  withArtifact('docs/current/PROJECT_STATE.md', `${generatedState}\nsynthetic generated drift\n`, () => {
    const result = runPackager(driftOutput);
    assert.notStrictEqual(result.status, 0, 'packager must fail when generated continuity drifts');
    assert.match(result.stderr, /Generated continuity document is stale/);
    assert(!fs.existsSync(
      path.join(driftOutput, 'Nebulavisory-v5.3.0-alpha.17.0.zip')
    ), 'generated drift must fail before archive creation');
  });

  const nestedOutput = fs.mkdtempSync(path.join(root, 'node_modules', 'release-output-sentinel-'));
  const nestedResult = runPackager(nestedOutput);
  assert.notStrictEqual(nestedResult.status, 0, 'packager must reject an output directory inside the source root');
  assert.match(nestedResult.stderr, /release output directory must be outside the source root/i);
  assert.deepStrictEqual(fs.readdirSync(nestedOutput), [], 'and writes nothing there');

  const noGitBin = fs.mkdtempSync(path.join(os.tmpdir(), 'nebulavisory-package-no-git-bin-'));
  roots.push(noGitBin);
  const noGitOutput = path.join(noGitBin, 'release');
  const noGitResult = runPackager(noGitOutput, { env: { PATH: noGitBin } });
  assert.notStrictEqual(noGitResult.status, 0, 'packager must fail when tracked-manifest discovery is unavailable');
  assert.match(noGitResult.stderr, /Release manifest discovery failed: git is unavailable/);
  assert(!fs.existsSync(noGitOutput), 'manifest discovery failure must not create release output');

  const inconsistentOutput = path.join(
    fs.mkdtempSync(path.join(os.tmpdir(), 'nebulavisory-package-inconsistent-manifest-')),
    'release'
  );
  roots.push(path.dirname(inconsistentOutput));
  const missingGitBin = fs.mkdtempSync(path.join(os.tmpdir(), 'nebulavisory-package-missing-git-'));
  roots.push(missingGitBin);
  const missingMember = 'test/fixtures/synthetic-missing-release-member.js';
  const missingGit = path.join(missingGitBin, 'git');
  fs.writeFileSync(missingGit, [
    '#!/bin/sh',
    'if [ "$2" = "--cached" ]; then',
    `  printf 'package.json\\000${missingMember}\\000'`,
    'fi',
    ''
  ].join('\n'), { mode: 0o700 });
  const inconsistentResult = runPackager(inconsistentOutput, {
    env: { PATH: `${missingGitBin}${path.delimiter}${process.env.PATH || ''}` }
  });
  assert.notStrictEqual(inconsistentResult.status, 0, 'packager must fail when a tracked manifest member is missing');
  assert.match(inconsistentResult.stderr, new RegExp(
    `Release manifest is inconsistent: tracked file is missing: ${missingMember.replaceAll('.', '\\.')}`
  ));
  assert(!fs.existsSync(inconsistentOutput), 'inconsistent manifest must not create release output');

  const untrackedOutput = path.join(
    fs.mkdtempSync(path.join(os.tmpdir(), 'nebulavisory-package-untracked-manifest-')),
    'release'
  );
  roots.push(path.dirname(untrackedOutput));
  const fakeGitBin = fs.mkdtempSync(path.join(os.tmpdir(), 'nebulavisory-package-fake-git-'));
  roots.push(fakeGitBin);
  const untrackedSentinel = 'synthetic-untracked-release-member.txt';
  const fakeGit = path.join(fakeGitBin, 'git');
  fs.writeFileSync(fakeGit, [
    '#!/bin/sh',
    'if [ "$2" = "--cached" ]; then',
    "  printf 'package.json\\000'",
    'else',
    `  printf '${untrackedSentinel}\\000'`,
    'fi',
    ''
  ].join('\n'), { mode: 0o700 });
  const untrackedResult = runPackager(untrackedOutput, {
    env: { PATH: `${fakeGitBin}${path.delimiter}${process.env.PATH || ''}` }
  });
  assert.notStrictEqual(untrackedResult.status, 0, 'packager must fail on an untracked releasable path');
  assert.match(untrackedResult.stderr, new RegExp(
    `Release manifest is inconsistent: untracked releasable path: ${untrackedSentinel}`
  ));
  assert(!fs.existsSync(untrackedOutput), 'untracked releasable paths must not create release output');

  /* The exclusion list is for untracked tool state (audit R8): a tracked file it would hide stops the release. */
  const hiddenOutput = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'nebulavisory-package-hidden-tracked-')), 'release');
  roots.push(path.dirname(hiddenOutput));
  const hidingGitBin = fs.mkdtempSync(path.join(os.tmpdir(), 'nebulavisory-package-hiding-git-'));
  roots.push(hidingGitBin);
  for (const hiddenMember of ['receipts/synthetic-tracked-product-file.json', 'apps/api/src/target/synthetic-tracked-product-file.ts']) {
    fs.writeFileSync(path.join(hidingGitBin, 'git'), [
      '#!/bin/sh',
      'if [ "$2" = "--cached" ]; then',
      `  printf 'package.json\\000${hiddenMember}\\000'`,
      'fi',
      ''
    ].join('\n'), { mode: 0o700 });
    const hiddenResult = runPackager(hiddenOutput, {
      env: { PATH: `${hidingGitBin}${path.delimiter}${process.env.PATH || ''}` }
    });
    assert.notStrictEqual(hiddenResult.status, 0, `packager must stop on a tracked path the exclusion list hides: ${hiddenMember}`);
    assert.match(hiddenResult.stderr, new RegExp(
      `Release manifest is inconsistent: tracked path is excluded from the release: ${hiddenMember.replaceAll('.', '\\.')}`
    ));
    assert(!fs.existsSync(hiddenOutput), 'a hidden tracked path must not create release output');
  }

  const ignoredOutput = fs.mkdtempSync(path.join(os.tmpdir(), 'nebulavisory-package-ignored-state-'));
  roots.push(ignoredOutput);
  withIgnoredSentinels(sentinels => {
    const result = runPackager(ignoredOutput);
    assert.strictEqual(result.status, 0, result.stderr || result.stdout);
    const zip = path.join(ignoredOutput, 'Nebulavisory-v5.3.0-alpha.17.0.zip');
    const members = zipMembers(zip);
    for (const sentinel of sentinels) {
      assert(
        !members.includes(`Nebulavisory-v5.3.0-alpha.17.0/${sentinel}`),
        `release ZIP contains ignored sentinel ${sentinel}`
      );
    }
    assert(
      !members.some(member => member.includes('/.superpowers/')),
      'release ZIP contains internal .superpowers state'
    );
    const digest = crypto.createHash('sha256').update(fs.readFileSync(zip)).digest('hex');
    assert.strictEqual(digest, digests[0], 'ignored working-tree state changed release ZIP bytes');
  });

  const missingOutput = fs.mkdtempSync(path.join(os.tmpdir(), 'nebulavisory-package-missing-foundation-'));
  roots.push(missingOutput);
  withArtifact('PUBLIC_ALPHA_PROVENANCE.json', null, () => {
    const result = runPackager(missingOutput);
    assert.notStrictEqual(result.status, 0, 'packager must fail when a required foundation artifact is missing');
    assert.match(result.stderr, /Missing PUBLIC_ALPHA_PROVENANCE\.json/);
  });

  const staleOutput = fs.mkdtempSync(path.join(os.tmpdir(), 'nebulavisory-package-stale-foundation-'));
  roots.push(staleOutput);
  const staleProvenance = JSON.parse(fs.readFileSync(path.join(root, 'PUBLIC_ALPHA_PROVENANCE.json'), 'utf8'));
  staleProvenance.successorVersion = '5.3.0-alpha.16.3';
  withArtifact('PUBLIC_ALPHA_PROVENANCE.json', JSON.stringify(staleProvenance, null, 2) + '\n', () => {
    const result = runPackager(staleOutput);
    assert.notStrictEqual(result.status, 0, 'packager must fail when a foundation artifact is stale');
    assert.match(result.stderr, /Foundation gate failed: test\/public-alpha-provenance\.test\.js/);
  });
} finally {
  for (const made of roots) fs.rmSync(made, { recursive: true, force: true });
}

assert.deepStrictEqual(standing(), asItStood, 'the checkout itself was written to, where another program may be reading it');

console.log('package release runtime test passed');
