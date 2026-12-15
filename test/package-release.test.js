'use strict';
const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const {
  GENERATED_DOCUMENTATION_TIMEOUT_MS,
  assertGeneratedDocumentationCurrent,
  createZipArchive,
  discoverReleaseManifest
} = require('../scripts/package-release');
const { checks: foundationChecks, prerequisites: foundationPrerequisites } = require('../scripts/foundation-gate');
const root = path.resolve(__dirname, '..');
const packageScript = path.join(root, 'scripts', 'package-release.js');
function ensureLocalManifestRepository() {
  const current = spawnSync('git', ['rev-parse', '--show-toplevel'], {
    cwd: root,
    encoding: 'utf8'
  });
  if (
    current.status === 0 &&
    fs.realpathSync(String(current.stdout).trim()) === fs.realpathSync(root)
  ) return false;
  const initialized = spawnSync('git', ['init', '--quiet'], { cwd: root, encoding: 'utf8' });
  assert.strictEqual(initialized.status, 0, initialized.stderr || initialized.stdout);
  const staged = spawnSync('git', ['add', '--all'], { cwd: root, encoding: 'utf8' });
  assert.strictEqual(staged.status, 0, staged.stderr || staged.stdout);
  return true;
}
const temporaryManifestRepository = ensureLocalManifestRepository();
const quarantineRoot = fs.mkdtempSync(path.join(path.dirname(root), 'nvx-package-test-quarantine-'));
function cleanupRuntimeState() {
  if (fs.existsSync(quarantineRoot)) fs.rmSync(quarantineRoot, { recursive: true, force: true });
  if (temporaryManifestRepository && fs.existsSync(path.join(root, '.git'))) {
    fs.rmSync(path.join(root, '.git'), { recursive: true, force: true });
  }
}
process.once('exit', cleanupRuntimeState);
let quarantineSequence = 0;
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

function quarantineTestPath(target, label) {
  if (!fs.existsSync(target)) return;
  quarantineSequence += 1;
  fs.renameSync(target, path.join(quarantineRoot, `${quarantineSequence}-${label}`));
}

function withArtifact(file, value, callback) {
  const target = path.join(root, file);
  const original = fs.readFileSync(target);
  try {
    if (value === null) fs.rmSync(target);
    else fs.writeFileSync(target, value);
    callback();
  } finally {
    fs.writeFileSync(target, original);
  }
}

function withIgnoredSentinels(callback) {
  const sentinelId = `release-containment-${crypto.randomUUID()}`;
  const sentinels = [
    [`node_modules/.${sentinelId}.txt`, 'synthetic ignored dependency-state sentinel\n'],
    /* The compiled server is derived from the release, never part of it. */
    [`dist/server/.${sentinelId}.js`, 'synthetic compiled-server sentinel\n'],
    /* What a developer's agent tools leave, untracked and unignored: neither packed nor a reason to refuse packing (NX-3 C4). */
    [`.serena/${sentinelId}.yml`, 'synthetic agent-tool state sentinel\n'],
    [`.graph-indexer/${sentinelId}.json`, 'synthetic agent-tool index sentinel\n'],
    [`receipts/${sentinelId}.json`, 'synthetic agent-tool receipt sentinel\n'],
    [`native/apps/nv-control-plane/review-receipts/${sentinelId}.json`, 'synthetic agent-tool receipt sentinel\n']
  ];
  const createdDirectories = [];
  try {
    for (const [file, value] of sentinels) {
      const target = path.join(root, file);
      assert(!fs.existsSync(target), `sentinel already exists: ${file}`);
      const created = fs.mkdirSync(path.dirname(target), { recursive: true });
      if (created) createdDirectories.push(created);
      fs.writeFileSync(target, value);
    }
    callback(sentinels.map(([file]) => file));
  } finally {
    for (const [file] of sentinels) {
      quarantineTestPath(path.join(root, file), file.replace(/[^a-z0-9]+/gi, '-'));
    }
    /* Directories made only to hold a sentinel go with it, so no empty build tree is left behind. */
    for (const directory of createdDirectories.reverse()) {
      if (fs.existsSync(directory) && !fs.readdirSync(directory, { recursive: true }).some(entry => fs.statSync(path.join(directory, entry)).isFile())) {
        fs.rmSync(directory, { recursive: true, force: true });
      }
    }
  }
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
  const generatedStateDigest = crypto.createHash('sha256').update(generatedState).digest('hex');
  withArtifact('docs/current/PROJECT_STATE.md', `${generatedState}\nsynthetic generated drift\n`, () => {
    const result = runPackager(driftOutput);
    assert.notStrictEqual(result.status, 0, 'packager must fail when generated continuity drifts');
    assert.match(result.stderr, /Generated continuity document is stale/);
    assert(!fs.existsSync(
      path.join(driftOutput, 'Nebulavisory-v5.3.0-alpha.17.0.zip')
    ), 'generated drift must fail before archive creation');
  });
  assert.strictEqual(
    crypto.createHash('sha256').update(fs.readFileSync(
      path.join(root, 'docs', 'current', 'PROJECT_STATE.md')
    )).digest('hex'),
    generatedStateDigest,
    'the generated-document drift test must restore the tracked bytes exactly'
  );

  const nestedOutput = fs.mkdtempSync(path.join(root, 'node_modules', 'release-output-sentinel-'));
  fs.writeFileSync(path.join(nestedOutput, 'existing-output.txt'), 'synthetic nested-output sentinel\n');
  const nestedResult = runPackager(nestedOutput);
  const nestedZipExists = fs.existsSync(
    path.join(nestedOutput, 'Nebulavisory-v5.3.0-alpha.17.0.zip')
  );
  quarantineTestPath(nestedOutput, 'nested-output');
  assert(!fs.existsSync(nestedOutput), 'nested-output sentinel must be quarantined before later manifest checks');
  assert.notStrictEqual(nestedResult.status, 0, 'packager must reject an output directory inside the source root');
  assert.match(nestedResult.stderr, /release output directory must be outside the source root/i);
  assert(!nestedZipExists);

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
  for (const root of roots) fs.rmSync(root, { recursive: true, force: true });
  cleanupRuntimeState();
}

console.log('package release runtime test passed');
