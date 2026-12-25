'use strict';

/*
 * The 3.1.0 candidate stays a candidate: its patch applies to this commit, makes exactly the engine its record names, and
 * changes nothing here. It reads the held-out lockfiles and the hand-made ones as it is recorded to, and what does not
 * hold is said. What it costs is measured by `compare` alone: a busy machine is no fault of a reader.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const pinned = require('../apps/api/src/modules/uranus/index.ts');
const { ENGINE } = require('../apps/api/src/modules/uranus/domain/audit-catalog.ts');
const tool = require('../scripts/uranus-lock-candidate');

const RELEASE = 'fe8424185bbd58c6ce6a2f390823911941eb9e15d88cf551da3c297d32de48c4';
const ROOT = path.join(__dirname, '..');
const readJson = file => JSON.parse(fs.readFileSync(file, 'utf8'));
const record = readJson(tool.RECORD);
const results = readJson(tool.RESULTS);
const none = Object.fromEntries(tool.FORMATS.map(format => [format, []]));

/* What it lists of a lockfile, by example. */
function examples({ readDependencies }) {
  const listed = (...files) => readDependencies(files.map(([at, text]) => ({ path: at, text }))).inventory;
  const row = ({ name, version, source, direct, dev, line }) => [name, version, source, direct, dev, line];
  const from = (name, version, source, needs = '') => `\n[[package]]\nname = "${name}"\nversion = "${version}"\nsource = { ${source} }\n${needs && `dependencies = [\n    { name = "${needs}" },\n]\n`}`;
  const index = 'registry = "https://pypi.org/simple"';
  const uv = `version = 1\n${from('demo', '0.1.0', 'virtual = "."', 'lib')}\n[package.dev-dependencies]\ndev = [\n    { name = "sniffio" },\n]\n${from('lib', '2.0.0', 'git = "https://example.test/lib.git#0"', 'idna')}${from('idna', '3.10', index)}${from('sniffio', '1.3.1', index, 'idna')}`;
  assert.deepEqual(listed(['uv.lock', uv]).map(row), [['sniffio', '1.3.1', 'lock', true, true, 29], ['idna', '3.10', 'lock', false, false, 24]],
    'what is from an index, on its line; what the project needs through a package from git is not development\'s, though that needs it too');
  /* A manifest names a package for development that the project needs through another. */
  const both = `${from('demo', '0.1.0', 'virtual = "."', 'anyio')}\n[package.dev-dependencies]\ndev = [\n    { name = "idna" },\n]\n${from('anyio', '4.0.0', index, 'idna')}${from('idna', '3.10', index)}`;
  const manifest = '[project]\nname = "demo"\nversion = "0.1.0"\ndependencies = ["anyio"]\n\n[dependency-groups]\ndev = ["idna"]\n';
  assert.deepEqual(listed(['pyproject.toml', manifest], ['uv.lock', `version = 1\n${both}`]).map(({ name, dev }) => [name, dev]), [['anyio', false], ['idna', false]]);
  const bun = '{\n  "lockfileVersion": 1,\n  "workspaces": { "": { "name": "demo", "dependencies": { "old-lodash": "npm:lodash@^3" } } },\n  "packages": {\n    "old-lodash": ["lodash@3.10.1", "", {}, ""],\n    "here": ["here@workspace:here"],\n  }\n}\n';
  assert.deepEqual(listed(['bun.lock', bun]).map(row), [['lodash', '3.10.1', 'lock', false, false, 5]], 'under an alias, the package that is there');
  assert.deepEqual(listed(['bun.lock', bun], ['package.json', '{"dependencies":{"old-lodash":"^3"}}']).map(row), [['lodash', '3.10.1', 'lock', true, false, 1]], 'and where a manifest names one that was overridden by another');
  const npm = JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/ms': { version: '2.1.3' } } });
  assert.deepEqual(listed(['bun.lock', '<<<<<<< HEAD\n'], ['package-lock.json', npm], ['package.json', '{"dependencies":{"ms":"^2.1.0"}}']).map(({ version }) => version), ['2.1.3'],
    'of two beside a manifest, the one that gave something');

  /* What is development's: a name says it, as a word of its own; an extra's packages go with the extra; nothing else is called so. */
  const development = (at, text, ...more) => listed([at, text], ...more).filter(({ dev }) => dev).map(({ name }) => name).sort();
  const packages = names => names.map(name => from(name, '1.0.0', index)).join('');
  const group = (name, ...needs) => `${name} = [${needs.map(one => `{ name = "${one}" }`).join(', ')}]\n`;
  const groups = `version = 1\n\n[manifest.dependency-groups]\n${group('lint', 'five')}${from('demo', '0.1.0', 'virtual = "."', 'one')}\n[package.optional-dependencies]\n${group('docs', 'two')}${group('docker', 'three')}\n`
    + `[package.dev-dependencies]\n${group('unit-tests', 'four')}${group('latest', 'six')}${packages(['one', 'two', 'three', 'four', 'five', 'six'])}`;
  assert.deepEqual(development('uv.lock', groups), ['five', 'four', 'two'], 'groups and extras by a word of their names: not "docker" or "latest"');
  const extra = `version = 1\n${from('demo', '0.1.0', 'virtual = "."')}dependencies = [{ name = "server" }]\n\n[package.dev-dependencies]\n${'dev = [{ name = "server", extra = ["fast"] }]\n'}`
    + `${from('server', '1.0.0', index)}\n[package.optional-dependencies]\n${group('fast', 'loop')}${packages(['loop'])}`;
  assert.deepEqual(development('uv.lock', extra), ['loop'], 'what an extra brings in goes with who asks for the extra');
  const pdm = (name, ...of) => `\n[[package]]\nname = "${name}"\nversion = "1.0.0"\ngroups = [${of.map(one => `"${one}"`).join(', ')}]\n`;
  const pdmLock = `[metadata]\n${pdm('one', 'default', 'dev')}${pdm('two', 'tests', 'lint')}${pdm('three', 'docker')}${pdm('four', 'dev')}${pdm('four', 'default')}`;
  assert.deepEqual(development('pdm.lock', pdmLock), ['two'], 'and one that stands there twice is development\'s only where both are');
  const manifestOf = (...of) => ['pyproject.toml', `[project]\nname = "demo"\nversion = "0.1.0"\ndependencies = []\n\n[dependency-groups]\n${of.map(([name, one]) => `${name} = ["${one}"]\n`).join('')}`];
  assert.deepEqual([development('pdm.lock', pdmLock, manifestOf(['dev', 'one'], ['tests', 'two'])), development('pylock.toml', `lock-version = "1.0"\n${pdm('one').replaceAll('package', 'packages')}`, manifestOf(['dev', 'one']))], [['two'], []],
    'a manifest\'s word is not taken against the lockfile\'s, nor for one that says nothing of it');
  const place = (key, version, told = {}) => `    "${key}": ["${key.split('/').at(-1)}@${version}", "", ${JSON.stringify(told)}, ""],\n`;
  const bunOf = (project, ...rows) => `{\n  "lockfileVersion": 1,\n  "workspaces": { "": ${JSON.stringify(project)} },\n  "packages": {\n${rows.join('')}  }\n}\n`;
  assert.deepEqual(development('bun.lock', bunOf({ peerDependencies: { koa: '2', vue: '3' }, optionalPeers: ['vue'], devDependencies: { vue: '3', koa: '2' } }, place('koa', '2.0.0', { dependencies: { co: '4' } }), place('co', '4.0.0'), place('vue', '3.0.0'))), ['vue'],
    'a project needs its peers, but for the optional ones');
  assert.deepEqual(development('bun.lock', bunOf({ dependencies: { a: '1' }, devDependencies: { b: '1' } }, place('a', '1.0.0', { dependencies: { ms: '2' } }), place('b', '1.0.0', { dependencies: { ms: '1' } }), place('ms', '1.0.0'), place('a/ms', '2.0.0'))), ['b'],
    'by name: where the project needs one version of a package, neither is called development\'s');

  assert.deepEqual(development('uv.lock', `version = 1\n\n[manifest.dependency-groups]\n${group('dev', 'loop')}server = [{ name = "server", extras = ["fast"] }]\n${from('server', '1.0.0', index)}\n[package.optional-dependencies]\n${group('fast', 'loop')}${packages(['loop'])}`), [],
    'an extra that a group of the manifest asks for, by the other of its names');
  const members = { '': { devDependencies: { ms: '2' } }, app: { name: 'app', dependencies: { debug: '4' } }, debug: { name: 'debug', version: '0.0.1' } };
  assert.deepEqual(development('bun.lock', `{\n  "lockfileVersion": 1,\n  "workspaces": ${JSON.stringify(members)},\n  "packages": {\n    "app": ["app@workspace:app"],\n    "debug": ["debug@workspace:debug"],\n${place('ms', '2.0.0')}${place('app/debug', '4.4.1', { dependencies: { ms: '2' } })}  }\n}\n`), [],
    'a package of the registry that is called like a member is asked for all the same');

  /* Several lockfiles, and a list of requirements that is not made from any. Of those that 3.0.0 reads, what it did. */
  const earlier = [['package.json', '{"dependencies":{"left-pad":"1.3.0"}}'], ['package-lock.json', npm], ['yarn.lock', '# yarn lockfile v1\n\nleft-pad@1.1.0:\n  version "1.1.0"\n']];
  assert.deepEqual(listed(...earlier).map(row), pinned.readDependencies(earlier.map(([at, text]) => ({ path: at, text }))).inventory.map(row), 'two lockfiles of the kinds that 3.0.0 reads');
  const both2 = [['pyproject.toml', '[project]\nname = "demo"\nversion = "0.1.0"\ndependencies = ["idna>=3", "one>=0"]\n'], ['pylock.toml', `lock-version = "1.0"\n${pdm('idna').replaceAll('package', 'packages')}${pdm('one').replaceAll('package', 'packages')}`], ['uv.lock', `version = 1\n${from('idna', '3.10', index)}`]];
  assert.deepEqual(listed(...both2).filter(({ direct }) => direct).map(({ name, version, lock }) => [name, version, lock]), [['idna', '3.10', 'uv.lock'], ['one', '1.0.0', 'pylock.toml']], 'each package from the first that has it, a pylock.toml last');
  assert.deepEqual(listed(['requirements.txt', 'idna==2.0\none\n'], ['uv.lock', `version = 1\n${from('idna', '3.10', index)}${packages(['one'])}`]).map(({ name, version, source, path: at }) => [name, version, source, at]).sort(),
    [['idna', '2.0', 'pin', 'requirements.txt'], ['idna', '3.10', 'lock', 'uv.lock'], ['one', '1.0.0', 'lock', 'requirements.txt']], 'a pin beside a lockfile that has another version stands');
}

async function main() {
  /* ---- The release is the pin, and the candidate is another engine --------------------------- */
  assert.deepEqual([ENGINE.version, ENGINE.ruleset], ['3.0.0', RELEASE], 'the release runs the pinned engine');
  assert.deepEqual([record.version, record.base.version, record.base.ruleset], ['3.1.0', '3.0.0', RELEASE]);
  assert.equal(record.patchSha256, crypto.createHash('sha256').update(fs.readFileSync(tool.PATCH)).digest('hex'));

  const { root, digest, dispose } = tool.candidateOf();
  try {
    assert.equal(digest, record.ruleset);
    const candidate = require(path.join(root, 'apps/api/src/modules/uranus/index.ts'));
    examples(candidate);
    /* Nothing changes for the kinds that 3.0.0 reads, and one that leaves a package out is seen to. */
    assert.deepEqual(tool.othersOf({ pinned, candidate }), results.others);
    const without = { readDependencies: files => { const { inventory, ...more } = pinned.readDependencies(files); return { ...more, inventory: inventory.filter(({ name }) => name !== 'ms') }; } };
    assert.ok(tool.othersOf({ pinned, candidate: without }, 100).differ > 0);

    /* ---- The lockfiles of projects whose authors knew nothing of the readers ----------------- */
    const { projects } = readJson(tool.HELD_OUT);
    const heldOut = await tool.judgeHeldOut({ pinned: ROOT, candidate: root }, projects);
    assert.deepEqual(heldOut, results.heldOut, 'as it is recorded');
    assert.deepEqual(heldOut.formats.filter(({ decides }) => decides).map(({ format, set, candidate }) => [format, set, tool.holds(candidate)]), [['uv.lock', 4, false], ['pylock.toml', 4, true], ['pdm.lock', 4, false], ['bun.lock', 4, true]], 'two hold, and two do not');
    assert.equal(heldOut.formats.find(({ format, set }) => format === 'bun.lock' && set === 1).candidate.found, 549, 'and the run that did not hold is not left out');
    /* The judge sees a package that is not found, one that is made up, one called development's, and an inventory that is not whole. */
    const one = projects.find(({ format, development }) => format === 'uv.lock' && development.length);
    const damaged = { ...one, truth: [...one.truth.slice(1), 'nobody-made-this@1.0.0'], development: [], files: [...one.files, { path: 'app/uv.lock', text: '<<<<<<< HEAD\n' }] };
    const [judged] = (await tool.judgeHeldOut({ candidate: root }, [damaged])).differs;
    assert.deepEqual([judged.missed, judged.wrong, judged.calledDevelopment.length > 0, judged.whole], [['nobody-made-this@1.0.0'], [one.truth[0]], true, false]);

    /* ---- Broken and whole files, as another parser reads them -------------------------------- */
    const { files } = readJson(tool.BROKEN);
    const broken = await tool.judgeBroken(root, files);
    assert.deepEqual(broken, results.broken);
    assert.deepEqual(broken.filter(({ ok }) => !ok), []);
    for (const format of tool.FORMATS) assert.deepEqual([true, false].map(refused => broken.some(row => row.format === format && row.refused === refused)), [true, true], format);
    const [whole, refused] = [files.find(({ truth }) => truth?.length), files.find(({ truth }) => truth === null)];
    const swapped = await tool.judgeBroken(root, [{ ...whole, truth: null }, { ...whole, lacks: true }, { ...refused, truth: [] }]);
    assert.deepEqual(swapped.map(({ ok }) => ok), [false, false, false], 'what is read where nothing should be, and what a scan does not say, or says without cause');
  } finally {
    dispose();
  }

  /* ---- The recorded comparison is of this candidate, and says what does not hold --------------- */
  assert.deepEqual(results.engines, { pinned: record.base, candidate: { version: record.version, ruleset: record.ruleset, patchSha256: record.patchSha256 } });
  assert.deepEqual(results.failures, tool.failuresOf(results), 'and that follows from the figures beside it');
  /* Every package of uv's and PDM's is found. What does not hold is what they call development's: in two projects the documentation is the product. */
  const [uv, pdm] = ['uv.lock', 'pdm.lock'].map(format => results.failures.ofFormat[format]);
  assert.deepEqual([uv, pdm].map(some => [some.length, /; 21 are called development's and are not; /.test(some[0])]), [[1, true], [1, true]]);
  assert.deepEqual(results.failures, { ofFormat: { ...none, 'uv.lock': uv, 'pdm.lock': pdm }, all: [] });
  const { heldOut, broken, cost, findings } = results;
  const lost = tool.failuresOf({
    heldOut: { formats: heldOut.formats.filter(({ format, set }) => format !== 'bun.lock' || set !== 4).map(row => (row.format === 'pdm.lock' ? { ...row, candidate: { ...row.candidate, saidWhole: row.candidate.files - 1, development: { ...row.candidate.development, files: row.candidate.files - 1 } } } : row)) },
    broken: broken.map(row => (row.format === 'pylock.toml' && row.what === 'whole' ? { ...row, ok: false } : row)), cost: cost.map((row, index) => (index ? row : { ...row, ok: false })),
    findings: { ...findings, internal: { ...findings.internal, differ: ['go/one'] }, trees: { tree: { differ: 1 } } }, others: { trees: 100, differ: 1 }
  });
  assert.deepEqual([...Object.values(lost.ofFormat), lost.all].map(some => some.length), [2, 1, 2, 1, 3], 'a cost of uv beside what is recorded, a file of pylock, a scan of PDM and one that was not asked what is development\'s, Bun not measured, two of the findings and a tree of other kinds');
  console.log('uranus lock candidate tests passed');
}

main().catch(error => { console.error(error); process.exitCode = 1; });
