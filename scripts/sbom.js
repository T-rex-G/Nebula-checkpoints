#!/usr/bin/env node
'use strict';

/*
 * The product's software bill of materials: CycloneDX 1.7 JSON, read from
 * what the repository locks. package-lock.json gives the npm graph and
 * Cargo.lock, through cargo, gives the native one, for every platform; the
 * crates of this repository are the product itself. It says of itself that it
 * is not all that a deployment runs: Node, the packages of the base image and
 * Rust's own library are in neither lock file.
 *
 * It is reproducible: no timestamp, no serial number, and the components are
 * in a fixed order, so the same tree and artifacts give the same bytes. It is
 * bound to what it describes: the commit, the two lock files' digests, and
 * the digest of each built artifact named with --artifact. Without one it is
 * of the stage before a build.
 *
 * Every component says whether it ships with the product (nv:scope=shipped)
 * or only builds or tests it (nv:scope=build-or-test), and where its licence
 * was read. On npm, shipped means installed by `npm ci --omit=dev`. On Cargo,
 * it means linked into the nv-control-plane binary on x86_64 Linux: a normal
 * dependency that is not a procedural macro. A licence the lock file omits is
 * read from the installed package. A licence found nowhere is left out, with
 * nv:licence-source=none, and never guessed. Nothing is fetched and nothing is
 * uploaded.
 *
 *   node scripts/sbom.js [--artifact name=path]... > nebulavisory.cdx.json
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..');
const SHIPPED_BINARY = 'nv-control-plane';
const TARGET = 'x86_64-unknown-linux-gnu';
const PRODUCT = 'nebulavisory';

const sha256 = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const property = (name, value) => ({ name, value: String(value) });
const licenses = licence => (licence ? { licenses: [{ expression: licence }] } : {});

/* A package URL, each part of it encoded: "@scope/name" is "%40scope/name", and the "+" of a version "%2B". */
const purl = (type, name, version) => `pkg:${type}/${name.split('/').map(encodeURIComponent).join('/')}@${encodeURIComponent(version)}`;

/* Every installed-or-locked npm package, one component per lock entry. */
function npmComponents(root, lock) {
  const components = [];
  for (const [lockPath, entry] of Object.entries(lock.packages || {})) {
    if (!lockPath) continue;
    if (entry.link) throw new Error(`linked package ${lockPath} has no locked artifact to describe`);
    const name = entry.name || lockPath.slice(lockPath.lastIndexOf('node_modules/') + 'node_modules/'.length);
    const manifestPath = path.join(root, lockPath, 'package.json');
    const installed = fs.existsSync(manifestPath);
    let licence = typeof entry.license === 'string' ? entry.license : null;
    let source = licence ? 'package-lock.json' : 'none';
    if (!licence && installed) {
      const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
      const declared = typeof manifest.license === 'string' ? manifest.license
        : manifest.license && typeof manifest.license.type === 'string' ? manifest.license.type : null;
      if (declared) { licence = declared; source = 'installed package.json'; }
    }
    const [alg, digest] = String(entry.integrity || '').split('-');
    if (alg !== 'sha512' || !digest) throw new Error(`${lockPath} has no sha512 integrity in the lock file`);
    const scoped = name.startsWith('@');
    components.push({
      type: 'library',
      'bom-ref': `npm:${lockPath}`,
      ...(scoped ? { group: name.split('/')[0] } : {}),
      name: scoped ? name.split('/')[1] : name,
      version: entry.version,
      purl: purl('npm', name, entry.version),
      hashes: [{ alg: 'SHA-512', content: Buffer.from(digest, 'base64').toString('hex') }],
      ...licenses(licence),
      properties: [
        property('nv:ecosystem', 'npm'),
        property('nv:scope', entry.dev ? 'build-or-test' : 'shipped'),
        property('nv:licence-source', source),
        property('nv:installed', installed),
        ...(entry.optional ? [property('nv:optional', true)] : []),
        property('nv:resolved', entry.resolved || '')
      ]
    });
  }
  return components;
}

/* Where the package at a lock path finds the one that it asks for: in its own node_modules, or else in that of each folder above. */
function placeOf(packages, from, name) {
  for (let at = from; ; at = at.slice(0, Math.max(0, at.lastIndexOf('/node_modules/')))) {
    const place = `${at}${at && '/'}node_modules/${name}`;
    if (packages[place]) return place;
    if (!at) return null;
  }
}

/* What each package asks for, as [its reference, theirs]. Only what may be missing is: an optional package, or a peer that is one. */
function npmEdges({ packages }) {
  return Object.entries(packages).map(([lockPath, entry]) => {
    const { dependencies, optionalDependencies = {}, peerDependencies, peerDependenciesMeta = {} } = entry;
    const asked = { ...dependencies, ...optionalDependencies, ...peerDependencies, ...(lockPath ? {} : entry.devDependencies) };
    const found = Object.keys(asked).flatMap(name => {
      const place = placeOf(packages, lockPath, name);
      if (!place && !(name in optionalDependencies) && !peerDependenciesMeta[name]?.optional) throw new Error(`${lockPath || 'the product'} asks for ${name}, which the lock file does not hold`);
      return place ? [`npm:${place}`] : [];
    });
    return [lockPath ? `npm:${lockPath}` : PRODUCT, found];
  });
}

function runCargo(args, root) {
  return execFileSync('cargo', args, { cwd: root, encoding: 'utf8', maxBuffer: 1 << 28, stdio: ['ignore', 'pipe', 'pipe'] });
}

/* Cargo's view: every locked crate, and the ones linked into the shipped binary. */
function readCargo(root) {
  const metadata = JSON.parse(runCargo(['metadata', '--locked', '--offline', '--format-version', '1'], root));
  const tree = runCargo(['tree', '--locked', '--offline', '-p', SHIPPED_BINARY, '-e', 'normal',
    '--target', TARGET, '--prefix', 'none', '--format', '{p}'], root);
  const lock = fs.readFileSync(path.join(root, 'Cargo.lock'), 'utf8');
  return { metadata, tree, lock };
}

function cargoChecksums(lock) {
  const sums = new Map();
  for (const block of lock.split('[[package]]').slice(1)) {
    const field = key => (new RegExp(`^${key} = "([^"]*)"$`, 'm').exec(block) || [])[1];
    if (field('checksum')) sums.set(`${field('name')}@${field('version')}`, field('checksum'));
  }
  return sums;
}

function cargoComponents({ metadata, tree, lock }) {
  const members = new Set(metadata.workspace_members);
  const linked = new Set(tree.split('\n').map(line => line.replace(/ \(\*\)$/, '').trim()).filter(Boolean)
    .map(line => { const [name, version] = line.split(' '); return `${name}@${version.replace(/^v/, '')}`; }));
  if (!linked.size) throw new Error('cargo tree named no crate in the shipped binary');
  const sums = cargoChecksums(lock);
  const components = [];
  for (const crate of metadata.packages) {
    if (members.has(crate.id)) continue;
    const key = `${crate.name}@${crate.version}`;
    const procMacro = crate.targets.some(target => target.kind.includes('proc-macro'));
    const shipped = linked.has(key) && !procMacro;
    const checksum = sums.get(key);
    if (!checksum) throw new Error(`${key} has no checksum in Cargo.lock`);
    components.push({
      type: 'library',
      'bom-ref': `cargo:${key}`,
      name: crate.name,
      version: crate.version,
      purl: purl('cargo', crate.name, crate.version),
      hashes: [{ alg: 'SHA-256', content: checksum }],
      /* "MIT/Apache-2.0" is how crates once wrote OR; it is no expression. */
      ...licenses(crate.license?.replaceAll('/', ' OR ')),
      properties: [
        property('nv:ecosystem', 'cargo'),
        property('nv:scope', shipped ? 'shipped' : 'build-or-test'),
        property('nv:licence-source', crate.license ? 'Cargo.toml' : 'none'),
        ...(procMacro ? [property('nv:proc-macro', true)] : []),
        property('nv:resolved', crate.source || '')
      ]
    });
  }
  return components;
}

/* What each crate asks for, on any platform. A member of the workspace is the product, so what one asks of another is no edge. */
function cargoEdges({ metadata }) {
  const members = new Set(metadata.workspace_members);
  const references = new Map(metadata.packages.map(({ id, name, version }) => [id, members.has(id) ? PRODUCT : `cargo:${name}@${version}`]));
  return metadata.resolve.nodes.map(({ id, dependencies }) => [references.get(id), dependencies.map(one => references.get(one)).filter(one => one !== PRODUCT)]);
}

/* The graph of both, in a fixed order: one that asks for nothing is told as that, since one that is left out is unknown. */
function graphOf(edges) {
  const graph = new Map();
  for (const [ref, found] of edges) graph.set(ref, new Set([...(graph.get(ref) ?? []), ...found]));
  const inOrder = (left, right) => left.localeCompare(right);
  return [...graph.keys()].sort(inOrder).map(ref => ({ ref, dependsOn: [...graph.get(ref)].sort(inOrder) }));
}

function gitCommit(root) {
  return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim();
}

/* The whole document. Inputs are injectable so the shape can be tested without a toolchain. */
function buildSbom({ root = ROOT, artifacts = [], cargo = readCargo(root), commit = gitCommit(root) } = {}) {
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  const lockText = fs.readFileSync(path.join(root, 'package-lock.json'));
  const lock = JSON.parse(lockText);
  const components = [...npmComponents(root, lock), ...cargoComponents(cargo)]
    .sort((left, right) => left['bom-ref'].localeCompare(right['bom-ref']));
  const seen = new Set();
  for (const component of components) {
    if (seen.has(component['bom-ref'])) throw new Error(`two components share ${component['bom-ref']}`);
    seen.add(component['bom-ref']);
  }
  const artifactProperties = artifacts.map(({ name, file }) => {
    const bytes = fs.readFileSync(file);
    return property(`nv:artifact:${name}`, `sha256:${sha256(bytes)} bytes:${bytes.length}`);
  }).sort((left, right) => left.name.localeCompare(right.name));
  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.7.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.7',
    version: 1,
    metadata: {
      lifecycles: [{ phase: artifacts.length ? 'build' : 'pre-build' }],
      tools: { components: [{ type: 'application', name: 'scripts/sbom.js', version: pkg.version }] },
      component: { type: 'application', 'bom-ref': PRODUCT, name: pkg.name, version: pkg.version },
      properties: [
        property('nv:commit', commit),
        property('nv:package-lock.json:sha256', sha256(lockText)),
        property('nv:Cargo.lock:sha256', sha256(cargo.lock)),
        ...artifactProperties
      ]
    },
    components,
    dependencies: graphOf([...npmEdges(lock), ...cargoEdges(cargo)]),
    compositions: [{ aggregate: 'incomplete', assemblies: [PRODUCT] }]
  };
}

function parseArtifacts(argv) {
  const artifacts = [];
  for (let at = 0; at < argv.length; at += 1) {
    if (argv[at] !== '--artifact') throw new Error(`unknown argument ${argv[at]}`);
    const spec = argv[at + 1] || '';
    const split = spec.indexOf('=');
    if (split < 1 || split === spec.length - 1) throw new Error('--artifact needs name=path');
    artifacts.push({ name: spec.slice(0, split), file: path.resolve(spec.slice(split + 1)) });
    at += 1;
  }
  return artifacts;
}

function main(argv) {
  try {
    process.stdout.write(`${JSON.stringify(buildSbom({ artifacts: parseArtifacts(argv) }), null, 2)}\n`);
  } catch (error) {
    process.stderr.write(`sbom: ${error.message}\n`);
    process.exitCode = 2;
  }
}

if (require.main === module) main(process.argv.slice(2));

module.exports = Object.freeze({ buildSbom, npmEdges, cargoComponents, parseArtifacts, purl });
