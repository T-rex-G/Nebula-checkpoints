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

/*
 * The governed-agent slice is inert (docs/architecture/mission/GOVERNED_AGENTS.md): two fake agents, a mock tool and the
 * tables they use are one integration test of the authority's store. No file that a release builds, serves, migrates or
 * starts from names it, no feature could compile it in, no setting turns it on, and the agents' page, which the workspace
 * contract knows, is offered by no server. Each rule is shown to bite on a changed copy.
 */
const { trackedPaths } = require('./helpers/tracked-paths');
const repository = path.join(__dirname, '..');
const SLICE = 'native/crates/nv-authority-pg/tests/governed_agents.rs';
const STORE = 'native/crates/nv-authority-pg/Cargo.toml';
/* The two contracts know the page, and show it only where a server offers it. */
const PAGE = {
  'native/crates/nv-contracts/src/workspace.rs': 'entry("agents.center", Family::Agents, Some("agent-center"), false)',
  'packages/contracts/src/workspace-contract.ts': "entry('agents.center', 'agents', 'agent-center')"
};
/* Every tracked text but the tests, their programs and what is written about them: prose may speak of governed agents. */
const tree = new Map(trackedPaths(repository).paths
  .filter(file => file === SLICE || !/^(?:test|docs)\/|^native\/(?:differential|slice|(?:apps|crates)\/[^/]+\/tests)\/|\.md$|^WORK_CONTINUITY\.json$/.test(file))
  .filter(file => /\.(?:rs|[cm]?[jt]sx?|sql|toml|json|ya?ml|html|sh|example)$|Dockerfile$/.test(file))
  .map(file => [file, fs.readFileSync(path.join(repository, file), 'utf8')]));

function agentProblems(files) {
  const naming = pattern => [...files].filter(([file, source]) => file !== SLICE && (pattern.test(file) || pattern.test(source))).map(([file]) => file);
  const found = [
    ...naming(/governed[_-]?agents?/i).map(file => `${file} names the slice`),
    ...naming(/\bNV_[A-Z0-9_]*AGENT/).map(file => `${file} has a setting for agents`),
    ...naming(/agent-center/).filter(file => !(file in PAGE)).map(file => `${file} offers the agents' page`),
    /* What stands under tests/ is not among these files, and a source that takes code from there by its path need not name it. */
    ...[...files].filter(([file, source]) => file !== SLICE && file.endsWith('.rs') && /#!?\[[^\]]*\bpath\s*=|\binclude!/.test(source)).map(([file]) => `${file} takes code from another file by its path`),
    ...Object.entries(PAGE).filter(([file, entry]) => !files.get(file)?.includes(entry)).map(([file]) => `${file} shows the agents' page unasked`)
  ];
  if (!files.has(SLICE)) found.push('the slice is not where only tests build it');
  if (/^\[\[?(?:features|lib|bin|example)\b/m.test(files.get(STORE) ?? '[lib]')) found.push('the store crate builds more than its library');
  return found;
}
assert.deepEqual(agentProblems(tree), [], 'nothing reaches the governed-agent slice');

const withFile = (file, source) => new Map([...tree, [file, source]]);
const edited = (file, from, to) => {
  const source = tree.get(file).replace(from, to);
  assert.notEqual(source, tree.get(file), `the change applies: ${file}`);
  return withFile(file, source);
};
const weakened = {
  'a module of the store': withFile('native/crates/nv-authority-pg/src/governed_agents.rs', ''),
  'a migration that makes its tables': withFile('db/migrations/059_agents.sql', 'CREATE TABLE governed_agents_tasks (task_id uuid);'),
  'a route of the plane': edited('native/apps/nv-control-plane/src/main.rs', /$/, '\n// /internal/governed-agents/v1\n'),
  'a setting that turns it on': edited('.env.example', /$/, '\nNV_AGENTS=on\n'),
  'a feature that compiles it in': edited(STORE, /$/, '\n[features]\nagents = []\n'),
  'a module that a released source takes from tests/': edited('native/crates/nv-authority-pg/src/lib.rs', /$/, '\n#[path = "../tests/common/fakes.rs"]\nmod fakes;\n'),
  'a text that a released source takes from tests/': edited('native/crates/nv-authority-pg/src/lib.rs', /$/, '\ninclude!("../tests/common/fakes.rs");\n'),
  'the page offered by the server': edited('apps/api/src/composition/session-routes.ts', "'activity', 'neural'", "'activity', 'neural', 'agent-center'"),
  'the page shown to every workspace': edited('packages/contracts/src/workspace-contract.ts', "'agents', 'agent-center'", "'agents', null"),
  'the slice anywhere but under tests/': new Map([...tree].filter(([file]) => file !== SLICE))
};
for (const [name, files] of Object.entries(weakened)) assert(agentProblems(files).length > 0, `the rules miss: ${name}`);

console.log(`native provider composition tests passed (${shipped.length} shipped sources, one provider; the governed-agent slice named by none of ${tree.size - 1} files, ${Object.keys(weakened).length} weakenings caught)`);
