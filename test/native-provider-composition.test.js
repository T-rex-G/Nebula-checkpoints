'use strict';

/*
 * The provider contract's second adapter is a test fixture and never reaches a deployment (ADR-117): the synthetic
 * provider lives in an integration test of the control plane (native/apps/nv-control-plane/tests/
 * synthetic_provider.rs), and no source a release builds names it. Production composes exactly one provider, GitHub's,
 * and nothing can switch another in.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const NATIVE = path.join(__dirname, '..', 'native');

/* Every Rust file a release compiles: each package's src/, without its #[cfg(test)] modules (src/**\/tests.rs). */
function sources(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) return sources(full);
    return entry.name.endsWith('.rs') && entry.name !== 'tests.rs' ? [full] : [];
  });
}
const packages = ['apps', 'crates'].flatMap(group =>
  fs.readdirSync(path.join(NATIVE, group), { withFileTypes: true })
    .filter(entry => entry.isDirectory() && fs.existsSync(path.join(NATIVE, group, entry.name, 'src')))
    .map(entry => path.join(NATIVE, group, entry.name)));
assert(packages.some(dir => dir.endsWith(path.join('apps', 'nv-control-plane'))), 'the control plane is among the packages read');
const shipped = packages.flatMap(dir => sources(path.join(dir, 'src')));
assert(shipped.length > 20, `the release's sources are read (${shipped.length})`);
const text = new Map(shipped.map(file => [file, fs.readFileSync(file, 'utf8')]));

/* A tests.rs left out above is a test module indeed: every `mod tests;` is behind #[cfg(test)]. */
for (const [file, source] of text) {
  for (const match of source.matchAll(/^([^\n]*\n)?\s*mod tests;/gm)) {
    assert.match(match[1] ?? '', /#\[cfg\(test\)\]/, `${path.relative(NATIVE, file)}: mod tests is compiled only for tests`);
  }
}

/* No shipped source names the fixture. */
for (const [file, source] of text) {
  assert.doesNotMatch(source, /synthetic/i, `${path.relative(NATIVE, file)} names no synthetic provider`);
}

/* Exactly one provider is implemented for production, and it is GitHub's. */
const implementations = [...text].flatMap(([file, source]) =>
  [...source.matchAll(/impl\s+RepositoryProvider\s+for\s+([\w:]+)/g)].map(match => [path.relative(NATIVE, file), match[1]]));
assert.deepEqual(implementations, [[path.join('apps', 'nv-control-plane', 'src', 'provider.rs'), 'Github']]);

/* The plane's start composes GitHub's adapter with the asset routes. */
const main = text.get(path.join(NATIVE, 'apps', 'nv-control-plane', 'src', 'main.rs'));
assert(main, 'the plane has a main.rs');
assert.match(main, /Github::new\(/);
assert.match(main, /Assets::new\(/);

/* No feature could compile a test provider in, and the fixture is where only tests build it. */
const manifest = fs.readFileSync(path.join(NATIVE, 'apps', 'nv-control-plane', 'Cargo.toml'), 'utf8');
assert.doesNotMatch(manifest, /^\[features\]/m, 'the plane declares no features');
assert(fs.existsSync(path.join(NATIVE, 'apps', 'nv-control-plane', 'tests', 'synthetic_provider.rs')), 'the fixture is an integration test');

/* The adapter crate depends on no decision crate (ci/native-dependency-policy.js). */
const policy = fs.readFileSync(path.join(__dirname, '..', 'ci', 'native-dependency-policy.js'), 'utf8');
assert.match(policy, /'nv-github': \{ workspace: \[\],/);

console.log(`native provider composition tests passed (${shipped.length} shipped sources, one provider)`);
