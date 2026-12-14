'use strict';

/*
 * scripts/sbom.js: the product's bill of materials is reproducible, complete
 * against the lock files, honest about what ships, and bound to what it
 * describes. The npm side reads this repository's real lock file. The Cargo
 * side reads a synthetic cargo view, so the unit gate needs no Rust
 * toolchain; the native job builds the real one.
 */
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { buildSbom, cargoComponents, parseArtifacts, npmPurl } = require('../scripts/sbom');

const ROOT = path.join(__dirname, '..');
const lock = JSON.parse(fs.readFileSync(path.join(ROOT, 'package-lock.json'), 'utf8'));
const props = component => Object.fromEntries(component.properties.map(item => [item.name, item.value]));

const cargo = {
  metadata: {
    workspace_members: ['ws'],
    packages: [
      { id: 'ws', name: 'nv-control-plane', version: '0.1.0', license: null, source: null, targets: [{ kind: ['bin'] }] },
      { id: 'a', name: 'alpha', version: '1.0.0', license: 'MIT OR Apache-2.0', source: 'registry+https://github.com/rust-lang/crates.io-index', targets: [{ kind: ['lib'] }] },
      { id: 'm', name: 'macro', version: '2.0.0', license: 'MIT', source: 'registry+https://github.com/rust-lang/crates.io-index', targets: [{ kind: ['proc-macro'] }] },
      { id: 't', name: 'testonly', version: '3.0.0', license: null, source: 'registry+https://github.com/rust-lang/crates.io-index', targets: [{ kind: ['lib'] }] }
    ]
  },
  tree: 'nv-control-plane v0.1.0 (/repo/native/apps/nv-control-plane)\nalpha v1.0.0\nmacro v2.0.0\nalpha v1.0.0 (*)\n',
  lock: ['alpha', 'macro', 'testonly'].map((name, at) =>
    `[[package]]\nname = "${name}"\nversion = "${at + 1}.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "${String(at + 1).repeat(64)}"\n`).join('\n')
};

const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-sbom-'));
try {
  const artifact = path.join(scratch, 'bin');
  fs.writeFileSync(artifact, 'synthetic artifact');
  const build = () => buildSbom({ root: ROOT, cargo, commit: 'a'.repeat(40), artifacts: [{ name: 'nv-control-plane', file: artifact }] });
  const sbom = build();

  /* Reproducible: the same inputs give the same bytes, with nothing that changes by itself. */
  assert.strictEqual(JSON.stringify(build()), JSON.stringify(sbom), 'two runs over the same tree must give the same document');
  assert.strictEqual(sbom.bomFormat, 'CycloneDX');
  assert.strictEqual(sbom.specVersion, '1.5');
  assert(!('serialNumber' in sbom) && !('timestamp' in sbom.metadata), 'nothing time- or run-dependent');
  const refs = sbom.components.map(component => component['bom-ref']);
  assert.deepStrictEqual(refs, [...refs].sort((left, right) => left.localeCompare(right)), 'components in a fixed order');

  /* Bound to what it describes. */
  const meta = Object.fromEntries(sbom.metadata.properties.map(item => [item.name, item.value]));
  assert.strictEqual(meta['nv:commit'], 'a'.repeat(40));
  assert.match(meta['nv:package-lock.json:sha256'], /^[0-9a-f]{64}$/);
  assert.match(meta['nv:Cargo.lock:sha256'], /^[0-9a-f]{64}$/);
  assert.strictEqual(meta['nv:artifact:nv-control-plane'],
    `sha256:${require('crypto').createHash('sha256').update('synthetic artifact').digest('hex')} bytes:18`);

  /* Complete against package-lock.json, and honest about what ships. */
  const npm = sbom.components.filter(component => props(component)['nv:ecosystem'] === 'npm');
  const entries = Object.entries(lock.packages).filter(([key]) => key);
  assert.strictEqual(npm.length, entries.length, 'one component per lock entry');
  for (const [lockPath, entry] of entries) {
    const component = npm.find(item => item['bom-ref'] === `npm:${lockPath}`);
    assert(component, `${lockPath} is described`);
    assert.strictEqual(props(component)['nv:scope'], entry.dev ? 'build-or-test' : 'shipped', `${lockPath}: shipped exactly when npm ci --omit=dev installs it`);
    assert.strictEqual(component.version, entry.version);
    assert.strictEqual(component.hashes[0].alg, 'SHA-512');
    assert.strictEqual(Buffer.from(component.hashes[0].content, 'hex').toString('base64'), entry.integrity.split('-')[1], `${lockPath}: the lock file's integrity`);
    assert.notStrictEqual(component.licenses[0].expression, 'NOASSERTION', `${lockPath}: every locked package states a licence; a new one that does not needs review`);
  }
  const express = npm.find(item => item['bom-ref'] === 'npm:node_modules/express');
  assert.strictEqual(props(express)['nv:scope'], 'shipped');
  assert.strictEqual(express.purl, `pkg:npm/express@${lock.packages['node_modules/express'].version}`);
  assert.strictEqual(props(npm.find(item => item['bom-ref'] === 'npm:node_modules/eslint'))['nv:scope'], 'build-or-test');
  assert.strictEqual(npmPurl('@scope/name', '1.2.3'), 'pkg:npm/%40scope/name@1.2.3');

  /* Cargo: linked crates ship, procedural macros and the rest only build or test, members are not components. */
  const crates = Object.fromEntries(sbom.components.filter(item => props(item)['nv:ecosystem'] === 'cargo').map(item => [item.name, item]));
  assert.deepStrictEqual(Object.keys(crates).sort(), ['alpha', 'macro', 'testonly']);
  assert.strictEqual(props(crates.alpha)['nv:scope'], 'shipped');
  assert.strictEqual(props(crates.macro)['nv:scope'], 'build-or-test', 'a procedural macro runs at build time and is not linked');
  assert.strictEqual(props(crates.testonly)['nv:scope'], 'build-or-test');
  assert.strictEqual(crates.alpha.hashes[0].content, '1'.repeat(64));
  assert.strictEqual(crates.testonly.licenses[0].expression, 'NOASSERTION', 'a crate without a licence field is said to be unknown, not guessed');
  assert.throws(() => cargoComponents({ ...cargo, tree: '' }), /named no crate/, 'an empty linked set is refused, not read as nothing shipped');
  assert.throws(() => cargoComponents({ ...cargo, lock: '' }), /no checksum/, 'a crate the lock file does not checksum is refused');

  /* The command line. */
  assert.deepStrictEqual(parseArtifacts(['--artifact', 'x=/tmp/y']), [{ name: 'x', file: path.resolve('/tmp/y') }]);
  for (const bad of [['--artifact'], ['--artifact', '=y'], ['--artifact', 'x='], ['--other']]) {
    assert.throws(() => parseArtifacts(bad), undefined, `refused: ${bad.join(' ')}`);
  }
} finally {
  fs.rmSync(scratch, { recursive: true, force: true });
}

console.log('sbom tests passed');
