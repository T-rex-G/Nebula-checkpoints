'use strict';

/*
 * scripts/sbom.js: the product's bill of materials is reproducible, complete
 * against the lock files, honest about what ships, and bound to what it
 * describes. The npm side reads this repository's real lock file. The Cargo
 * side reads a synthetic cargo view, so the unit gate needs no Rust
 * toolchain. Naming a built program in NV_SBOM_PROGRAM asks for the real one,
 * as the native job of CI does: what cargo itself says is read then.
 * That the document is valid is test/standards-documents.test.js's.
 */
const assert = require('assert');
const { execFileSync } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { buildSbom, npmEdges, cargoComponents, parseArtifacts, purl } = require('../scripts/sbom');
const { refusals } = require('./helpers/official-schemas');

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
    ],
    resolve: { nodes: [{ id: 'ws', dependencies: ['a', 't'] }, { id: 'a', dependencies: ['m'] }, { id: 'm', dependencies: [] }, { id: 't', dependencies: ['ws'] }] }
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
  assert.strictEqual(sbom.specVersion, '1.7');
  assert(!('serialNumber' in sbom) && !('timestamp' in sbom.metadata), 'nothing time- or run-dependent');
  const phaseOf = document => document.metadata.lifecycles.map(({ phase }) => phase);
  assert.deepStrictEqual([phaseOf(sbom), phaseOf(buildSbom({ root: ROOT, cargo, commit: 'a'.repeat(40) }))], [['build'], ['pre-build']], 'of the build whose artifact it names, and otherwise of the stage before one');
  /* The graph: each component has its place in it, and none stands there that the product does not need by way of others. */
  const asks = new Map(sbom.dependencies.map(({ ref, dependsOn }) => [ref, dependsOn]));
  assert.deepStrictEqual([...asks.keys()].sort(), ['nebulavisory', ...sbom.components.map(component => component['bom-ref'])].sort());
  const reached = new Set(['nebulavisory']);
  for (const ref of reached) for (const next of asks.get(ref)) reached.add(next);
  assert.strictEqual(reached.size, asks.size, 'nothing is locked that nobody asks for');
  assert.deepStrictEqual([asks.get('cargo:alpha@1.0.0'), asks.get('cargo:macro@2.0.0'), asks.get('cargo:testonly@3.0.0')], [['cargo:macro@2.0.0'], [], []], 'a crate that needs one of ours is told without it');
  assert.deepStrictEqual(sbom.compositions, [{ aggregate: 'incomplete', assemblies: ['nebulavisory'] }], 'Node and the base image are in no lock file');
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
    assert(component.licenses?.[0].expression, `${lockPath}: every locked package states a licence; a new one that does not needs review`);
  }
  const express = npm.find(item => item['bom-ref'] === 'npm:node_modules/express');
  assert.strictEqual(props(express)['nv:scope'], 'shipped');
  assert.strictEqual(express.purl, `pkg:npm/express@${lock.packages['node_modules/express'].version}`);
  assert.strictEqual(props(npm.find(item => item['bom-ref'] === 'npm:node_modules/eslint'))['nv:scope'], 'build-or-test');
  assert.deepStrictEqual([purl('npm', '@scope/name', '1.2.3'), purl('cargo', 'below', '0.11.1+preview1')], ['pkg:npm/%40scope/name@1.2.3', 'pkg:cargo/below@0.11.1%2Bpreview1']);
  const packages = {
    '': { dependencies: { a: '1' }, devDependencies: { c: '1' } },
    'node_modules/a': { dependencies: { b: '2' }, devDependencies: { nowhere: '1' } }, 'node_modules/a/node_modules/b': { dependencies: { c: '1' } }, 'node_modules/b': {},
    'node_modules/c': { peerDependencies: { b: '1', absent: '1' }, peerDependenciesMeta: { absent: { optional: true } }, optionalDependencies: { other: '1' } }
  };
  assert.deepStrictEqual(npmEdges({ packages }), [
    ['nebulavisory', ['npm:node_modules/a', 'npm:node_modules/c']], ['npm:node_modules/a', ['npm:node_modules/a/node_modules/b']], ['npm:node_modules/a/node_modules/b', ['npm:node_modules/c']],
    ['npm:node_modules/b', []], ['npm:node_modules/c', ['npm:node_modules/b']]
  ], 'the nearest one, as Node finds it, and without one that may be missing and is');
  assert.throws(() => npmEdges({ packages: { ...packages, 'node_modules/b': { dependencies: { gone: '1' } } } }), /node_modules\/b asks for gone, which the lock file does not hold/);

  /* Cargo: linked crates ship, procedural macros and the rest only build or test, members are not components. */
  const crates = Object.fromEntries(sbom.components.filter(item => props(item)['nv:ecosystem'] === 'cargo').map(item => [item.name, item]));
  assert.deepStrictEqual(Object.keys(crates).sort(), ['alpha', 'macro', 'testonly']);
  assert.strictEqual(props(crates.alpha)['nv:scope'], 'shipped');
  assert.strictEqual(props(crates.macro)['nv:scope'], 'build-or-test', 'a procedural macro runs at build time and is not linked');
  assert.strictEqual(props(crates.testonly)['nv:scope'], 'build-or-test');
  assert.strictEqual(crates.alpha.hashes[0].content, '1'.repeat(64));
  assert.deepStrictEqual(['licenses' in crates.testonly, props(crates.testonly)['nv:licence-source']], [false, 'none'], 'a crate without a licence field is said to be unknown, not guessed');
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

/* The real one: made by the command, of both lock files and the program that is named, and held to the publisher's schema. */
const program = process.env.NV_SBOM_PROGRAM;
if (program) {
  const said = execFileSync(process.execPath, [path.join(ROOT, 'scripts/sbom.js'), '--artifact', `nv-control-plane=${program}`], { cwd: ROOT, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  const real = JSON.parse(said);
  assert.deepStrictEqual(refusals('cyclonedx', real), [], 'the publisher\'s schema refuses nothing of it');
  const locked = [...fs.readFileSync(path.join(ROOT, 'Cargo.lock'), 'utf8').matchAll(/^name = "(.+)"\nversion = "(.+)"\nsource = /gm)].map(([, name, version]) => `cargo:${name}@${version}`);
  assert.deepStrictEqual(real.components.map(component => component['bom-ref']).filter(ref => ref.startsWith('cargo:')).sort(), locked.sort(), 'every crate that Cargo.lock names, and no other');
  assert(said.includes(crypto.createHash('sha256').update(fs.readFileSync(program)).digest('hex')), 'and it is of that very program');
}

console.log(`sbom tests passed${program ? ', and of the program that was named' : ''}`);
