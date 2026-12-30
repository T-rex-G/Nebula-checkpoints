'use strict';

/*
 * What is installed, at which version, and whether only development needs it, as manifests and lockfiles say it and not as
 * their names suggest. A package that production needs and that is called development's loses severity, so that is the worst
 * mistake here: where a file does not say, a package is the project's.
 */
const assert = require('node:assert/strict');
const { compareVersions, dependencyInventory, rangeCeiling, readDependencies, ecosystems } = require('../apps/api/src/modules/uranus/index.ts');
const { lockUnread, lockWatch } = require('../apps/api/src/modules/uranus/application/scan-inventory.ts');
const { lookAlike, namesWorkspace } = require('../apps/api/src/modules/uranus/domain/dependencies.ts');

const json = value => JSON.stringify(value, null, 2);
/* `a@1.0.0`, with `dev` where only development needs it, and `>=` where a range is all that is known. */
const said = files => dependencyInventory(Object.entries(files).map(([path, text]) => ({ path, text: typeof text === 'string' ? text : json(text) })))
  .map(({ name, version, dev, source }) => `${name}@${source === 'range' ? '>=' : ''}${version}${dev ? ' dev' : ''}`).sort();
const holds = (what, files, expected) => assert.deepEqual(said(files), [...expected].sort(), what);

/* ---- npm: what the lockfile marks, whatever the manifest lists it under ------------------------------------ */

const npmLock = (packages, root = {}) => ({ lockfileVersion: 3, packages: { '': root, ...Object.fromEntries(Object.entries(packages).map(([name, entry]) => [`node_modules/${name}`, entry])) } });
holds('a package that is listed for development and that production needs too', {
  'package.json': { dependencies: { web: '^1.0.0' }, devDependencies: { shared: '^2.0.0', lint: '^3.0.0' } },
  'package-lock.json': npmLock({ web: { version: '1.0.0', dependencies: { shared: '^2.0.0' } }, shared: { version: '2.1.0' }, lint: { version: '3.0.0', dev: true } })
}, ['web@1.0.0', 'shared@2.1.0', 'lint@3.0.0 dev']);
holds('an alias is the package that stands behind it', {
  'package.json': { dependencies: { 'old-ms': 'npm:ms@^1.0.0' } }, 'package-lock.json': npmLock({ 'old-ms': { name: 'ms', version: '1.0.0' } })
}, ['ms@1.0.0']);
holds('an alias in a lockfile of version 1', { 'package-lock.json': { lockfileVersion: 1, dependencies: { 'old-ms': { version: 'npm:ms@1.0.0' }, debug: { version: '2.0.0', dev: true, dependencies: { ms: { version: '0.7.1', dev: true } } } } } },
  ['ms@1.0.0', 'debug@2.0.0 dev', 'ms@0.7.1 dev']);
holds('an alias with no lockfile', { 'package.json': { dependencies: { 'old-ms': 'npm:ms@^1.0.0', pinned: 'npm:@a/real@2.0.0' } } }, ['ms@>=1.0.0', '@a/real@2.0.0']);

/* ---- Yarn ------------------------------------------------------------------------------------------------------ */

const yarn1 = entries => `# yarn lockfile v1\n\n${entries.map(([asked, version, needs = []]) => `${asked}:\n  version "${version}"\n  resolved "https://registry.example/x.tgz"\n${needs.length ? `  dependencies:\n${needs.map(one => `    ${one} "*"\n`).join('')}` : ''}`).join('\n')}`;
holds('Yarn says nothing of development: what production needs of a package listed for it', {
  'package.json': { dependencies: { web: '^1.0.0' }, devDependencies: { shared: '^2.0.0', lint: '^3.0.0' } },
  'yarn.lock': yarn1([['web@^1.0.0', '1.0.0', ['deep']], ['deep@*', '1.5.0', ['shared']], ['shared@*, shared@^2.0.0', '2.1.0'], ['lint@^3.0.0', '3.0.0']])
}, ['web@1.0.0', 'deep@1.5.0', 'shared@2.1.0', 'lint@3.0.0 dev']);
holds('of several versions, the one that the manifest asks for', {
  'package.json': { dependencies: { ms: '^2.0.0', old: '^1.0.0' } }, 'yarn.lock': yarn1([['ms@0.7.1', '0.7.1'], ['ms@^2.0.0', '2.1.3'], ['old@^1.0.0', '1.0.0', ['ms']]])
}, ['ms@2.1.3', 'ms@0.7.1', 'old@1.0.0']);
holds('an alias of Yarn 1 and of Yarn 4', { 'yarn.lock': yarn1([['"old-ms@npm:ms@^1.0.0"', '1.0.0']]), 'b/yarn.lock': '__metadata:\n  version: 8\n\n"old-ms@npm:ms@^2.0.0":\n  version: 2.1.3\n  resolution: "ms@npm:2.1.3"\n  languageName: node\n' }, ['ms@1.0.0', 'ms@2.1.3']);

/* ---- pnpm ------------------------------------------------------------------------------------------------------ */

holds('each way pnpm writes a package down', {
  'pnpm-lock.yaml': "lockfileVersion: '6.0'\n\npackages:\n\n  /ms/1.0.0:\n    resolution: {integrity: x}\n    dev: false\n\n  /@s/a@1.2.0:\n    resolution: {integrity: x}\n    dev: true\n\n  registry.example.com/hosted/3.0.0:\n    resolution: {integrity: x}\n    dev: false\n\n  /ui/2.0.0_react@18.2.0:\n    resolution: {integrity: x}\n    dev: false\n\n  /form@4.0.0(react@18.2.0)(ui@2.0.0):\n    resolution: {integrity: x}\n    dev: false\n"
}, ['ms@1.0.0', '@s/a@1.2.0 dev', 'hosted@3.0.0', 'ui@2.0.0', 'form@4.0.0']);
holds('from version 9 pnpm does not say it: what production needs is followed', {
  'package.json': { dependencies: { web: '^1.0.0' }, devDependencies: { shared: '^2.0.0', lint: '^3.0.0' } },
  'pnpm-lock.yaml': "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      web:\n        specifier: ^1.0.0\n        version: 1.0.0\n    devDependencies:\n      shared:\n        specifier: ^2.0.0\n        version: 2.1.0\n      lint:\n        specifier: ^3.0.0\n        version: 3.0.0\n\npackages:\n\n  web@1.0.0:\n    resolution: {integrity: x}\n\n  shared@2.1.0:\n    resolution: {integrity: x}\n\n  lint@3.0.0:\n    resolution: {integrity: x}\n\nsnapshots:\n\n  web@1.0.0:\n    dependencies:\n      shared: 2.1.0\n\n  shared@2.1.0: {}\n\n  lint@3.0.0: {}\n"
}, ['web@1.0.0', 'shared@2.1.0', 'lint@3.0.0 dev']);
/* With other peers a package is there again, and each time it is said whether only development needs it so: one of them that production needs is enough. */
const twice = (first, second) => ({ 'pnpm-lock.yaml': `lockfileVersion: '6.0'\n\npackages:\n\n  /web@1.0.0(a@1.0.0):\n    resolution: {integrity: x}\n${first}\n  /web@1.0.0(a@2.0.0):\n    resolution: {integrity: x}\n${second}` });
const [PRODUCTION, DEVELOPMENT] = ['    dev: false\n', '    dev: true\n'];
for (const [what, files, expected] of [
  ['production needs the first', twice(PRODUCTION, DEVELOPMENT), 'web@1.0.0'], ['production needs the second', twice(DEVELOPMENT, PRODUCTION), 'web@1.0.0'], ['one does not say', twice(DEVELOPMENT, ''), 'web@1.0.0'],
  ['development needs both', twice(DEVELOPMENT, DEVELOPMENT), 'web@1.0.0 dev'], ['production needs both', twice(PRODUCTION, PRODUCTION), 'web@1.0.0']
]) holds(`a package that pnpm writes down twice, for its peers: ${what}`, files, [expected]);

/* ---- Python: groups, extras and files ---------------------------------------------------------------------------- */

holds('an extra is a feature, whatever it is called, and of the groups only `dev` is known', {
  'pyproject.toml': '[project]\nname = "x"\ndependencies = ["a==1.0"]\n\n[project.optional-dependencies]\ndev = ["b==1.0"]\ntest = ["c==1.0"]\n\n[dependency-groups]\ndev = ["d==1.0"]\ntest = ["e==1.0"]\nprod = ["f==1.0"]\n\n[tool.uv]\ndev-dependencies = ["g==1.0"]\n\n[tool.pdm.dev-dependencies]\nany = ["h==1.0"]\n'
}, ['a@1.0', 'b@1.0', 'c@1.0', 'd@1.0 dev', 'e@1.0', 'f@1.0', 'g@1.0 dev', 'h@1.0 dev']);
holds('Poetry: every group of its own but `main`', {
  'pyproject.toml': '[tool.poetry.dependencies]\npython = "^3.9"\na = "^1.0"\n\n[tool.poetry.group.main.dependencies]\nb = { version = "==1.0", optional = true }\n\n[tool.poetry.group.docs.dependencies]\nc = "==1.0"\n\n[tool.poetry.dev-dependencies]\nd = "==1.0"\n'
}, ['a@>=1.0.0', 'b@1.0', 'c@1.0 dev', 'd@1.0 dev']);
const poetry = packages => `${packages.map(([name, version, more]) => `[[package]]\nname = "${name}"\nversion = "${version}"\n${more}\n`).join('\n')}\n[metadata]\nlock-version = "2.1"\n`;
holds('poetry.lock by its categories and by its groups', {
  'a/poetry.lock': poetry([['one', '1.0.0', 'category = "main"'], ['two', '1.0.0', 'category = "dev"']]),
  'b/poetry.lock': poetry([['three', '1.0.0', 'groups = ["main", "dev"]'], ['four', '1.0.0', 'groups = ["dev"]'], ['five', '1.0.0', 'groups = ["docs", "test"]']])
}, ['one@1.0.0', 'two@1.0.0 dev', 'three@1.0.0', 'four@1.0.0 dev', 'five@1.0.0 dev']);
holds('Pipenv: `develop` is for development, and a category of its own is not', {
  'Pipfile': '[packages]\na = "*"\n\n[dev-packages]\nb = "*"\n\n[prefect]\nc = "*"\n',
  'Pipfile.lock': { _meta: {}, default: { a: { version: '==1.0' } }, develop: { b: { version: '==1.0' }, a: { version: '==1.0' } }, prefect: { c: { version: '==1.0' } } }
}, ['a@1.0', 'b@1.0 dev', 'c@1.0']);
holds('no list of requirements is for development by its name', {
  'requirements.txt': 'a==1.0\nb[extra]==2.0 \\\n    --hash=sha256:00\n', 'requirements-dev.txt': 'c==1.0\n', 'requirements/test.txt': 'd==1.0 ; python_version > "3"\n', 'e/requirements_ci.txt': 'e (>=1.0,<2)\n'
}, ['a@1.0', 'b@2.0', 'c@1.0', 'd@1.0', 'e@>=1.0.0']);

/* ---- Cargo, Maven, Gradle, NuGet, Bundler ------------------------------------------------------------------------- */

holds('Cargo: a table of its own for one crate, a target, a renamed crate, the workspace', {
  'Cargo.toml': '[dependencies]\na = "1.2.3"\nold = { package = "real", version = "2.0.0" }\nlocal = { path = "../local" }\n\n[dependencies.b]\nversion = "1.0.0"\nfeatures = ["x"]\n\n[target.\'cfg(unix)\'.dependencies]\nc = "0.2.0"\n\n[workspace.dependencies]\nd = "3.0.0"\n\n[dev-dependencies]\ne = "4.0.0"\n'
}, ['a@>=1.2.3', 'real@>=2.0.0', 'b@>=1.0.0', 'c@>=0.2.0', 'd@>=3.0.0', 'e@>=4.0.0 dev']);
holds('Maven: properties, what is managed, a profile, and nothing of a build', {
  'pom.xml': '<project>\n<version>9.0</version>\n<properties><a.version>1.1</a.version><b.version>${a.version}</b.version></properties>\n<dependencyManagement><dependencies><dependency><groupId>g</groupId><artifactId>managed</artifactId><version>2.0</version></dependency></dependencies></dependencyManagement>\n<dependencies>\n<dependency><groupId>g</groupId><artifactId>a</artifactId><version>${b.version}</version></dependency>\n<dependency><groupId>g</groupId><artifactId>managed</artifactId></dependency>\n<dependency><groupId>g</groupId><artifactId>own</artifactId><version>${project.version}</version></dependency>\n<dependency><groupId>g</groupId><artifactId>t</artifactId><version>1.0</version><scope>test</scope></dependency>\n<dependency><groupId>g</groupId><artifactId>unknown</artifactId><version>${nowhere}</version></dependency>\n<!-- <dependency><groupId>g</groupId><artifactId>out</artifactId><version>1.0</version></dependency> -->\n</dependencies>\n<build><plugins><plugin><dependencies><dependency><groupId>g</groupId><artifactId>tool</artifactId><version>1.0</version></dependency></dependencies></plugin></plugins></build>\n<profiles><profile><dependencies><dependency><groupId>g</groupId><artifactId>p</artifactId><version>3.0</version></dependency></dependencies></profile></profiles>\n</project>\n'
}, ['g:a@1.1', 'g:managed@2.0', 'g:own@9.0', 'g:t@1.0 dev', 'g:p@3.0']);
holds('Maven and Gradle: an interval has a floor, and `1.+` one as well', {
  'pom.xml': '<project><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>[1.2,2.0)</version></dependency><dependency><groupId>g</groupId><artifactId>b</artifactId><version>(,2.0]</version></dependency></dependencies></project>',
  'build.gradle': "dependencies {\n  implementation 'g:c:1.+'\n  api(platform('g:d:2.0'))\n  testImplementation(\"g:e:3.0\")\n  implementation \"g:f:$version\"\n}\n"
}, ['g:a@>=1.2.0', 'g:c@>=1.0.0', 'g:d@2.0', 'g:e@3.0 dev']);
holds('NuGet: private assets are passed to nobody and may run here; a package nothing compiles against does not', {
  'a.csproj': '<Project>\n<ItemGroup>\n<PackageReference Include="Run" Version="1.0.0"><PrivateAssets>all</PrivateAssets></PackageReference>\n<PackageReference Include="Build" Version="1.0.0"><PrivateAssets>all</PrivateAssets><IncludeAssets>runtime; build; native; contentfiles; analyzers</IncludeAssets></PackageReference>\n<PackageReference Include="Float" Version="1.2.*" />\n<Reference Include="Old"><HintPath>..\\packages\\Old.4.5.11\\lib\\Old.dll</HintPath></Reference>\n</ItemGroup>\n</Project>\n'
}, ['Run@1.0.0', 'Build@1.0.0 dev', 'Float@>=1.2.0', 'Old@4.5.11']);
holds('Bundler: the groups that Rails leaves out, by a block or on the line', {
  'Gemfile': "gem 'a', '1.0'\ngroup :development, :test do\n  gem 'b', '1.0'\nend\ngroup :production, :test do\n  gem 'c', '1.0'\nend\ngem 'd', '1.0', group: :test\ngem 'e', '1.0', groups: [:development, :production]\n"
}, ['a@1.0', 'b@1.0 dev', 'c@1.0', 'd@1.0 dev', 'e@1.0']);
holds('Maven: the version of a plugin or of the parent is not the project\'s, whichever stands first', {
  'pom.xml': '<project>\n<build><plugins><plugin><version>9.9.9</version></plugin></plugins></build>\n<parent><groupId>a</groupId><artifactId>p</artifactId><version>3.0.0</version></parent>\n<version>2.0.0</version>\n<dependencies><dependency><groupId>a</groupId><artifactId>b</artifactId><version>${project.version}</version></dependency></dependencies>\n</project>'
}, ['a:b@2.0.0']);
holds('Maven: a version with a property that nobody gives is none', {
  'pom.xml': '<project><dependencies><dependency><groupId>a</groupId><artifactId>b</artifactId><version>1.0.${gone}</version></dependency></dependencies></project>'
}, []);
holds('Gradle: coordinates in more than one pair of parentheses are not read', { 'build.gradle.kts': "dependencies {\n  implementation(('a:b:1.0'))\n  implementation('a:c:1.0')\n}\n" }, ['a:c@1.0']);

/* ---- What is direct, and where it stands ------------------------------------------------------------------------------ */

const rows = files => dependencyInventory(Object.entries(files).map(([path, text]) => ({ path, text }))).map(({ name, line, direct }) => `${name}:${line}${direct ? ' direct' : ''}`);
assert.deepEqual(rows({ 'pnpm-lock.yaml': "lockfileVersion: '6.0'\n\ndependencies:\n  web:\n    specifier: ^1.0.0\n    version: 1.0.0\n\npackages:\n\n  /web@1.0.0:\n    resolution: {integrity: x}\n    dev: false\n\n  /version@3.0.0:\n    resolution: {integrity: x}\n    dev: false\n" }),
  ['web:10 direct', 'version:14'], 'a package called `version` is not direct because a direct one has a version');
assert.deepEqual(rows({ 'pnpm-lock.yaml': 'lockfileVersion: 5.4\n\nspecifiers:\n  web: ^1.0.0\n\ndependencies:\n  web: 1.0.0\n\npackages:\n\n  /web/1.0.0:\n    resolution: {integrity: x}\n    dev: false\n\n  /deep/2.0.0:\n    resolution: {integrity: x}\n    dev: false\n' }),
  ['web:11 direct', 'deep:15'], 'without a manifest, an older lockfile of pnpm says itself what is direct');
assert.deepEqual(rows({ 'yarn.lock': '# yarn lockfile v1\n\nms@^2.0.0:\n  version "2.1.3"\n' }), ['ms:3'], 'the line of an entry');
assert.deepEqual(rows({ 'Cargo.toml': '[package]\nname = "x"\n\n[dependencies]\nserde = "1.0"\nrand = "=0.8.5"\n' }), ['serde:5 direct', 'rand:6 direct'], 'the line of a crate, and not of its table');

/* ---- Names -------------------------------------------------------------------------------------------------------------------- */

assert.deepEqual(['aba', 'abba', 'abxba', 'ab'].map(dir => namesWorkspace(['ab*ba'], dir)), [false, true, true, false], 'what stands before a star and what stands after it do not share a sign');
assert.deepEqual(['expres', 'typescrpt', 'comander', 'express'].map(name => lookAlike('npm', name)), ['express', 'typescript', 'commander', null], 'a popular name with one sign less');
assert.deepEqual(['loadash', 'reactt'].map(name => lookAlike('npm', name)), ['lodash', 'react'], 'and with one more');

/* ---- What production brings in is named by its way --------------------------------------------------------------- */

const { graphs } = readDependencies([
  { path: 'package.json', text: json({ dependencies: { web: '^1.0.0' }, devDependencies: { shared: '^2.0.0', lint: '^3.0.0' } }) },
  { path: 'yarn.lock', text: yarn1([['web@^1.0.0', '1.0.0', ['shared']], ['shared@*, shared@^2.0.0', '2.1.0'], ['lint@^3.0.0', '3.0.0']]) }
]);
assert.deepEqual([...graphs.get('yarn.lock').roots.values()], [{ name: 'web', dev: false }, { name: 'shared', dev: false }, { name: 'lint', dev: true }], 'a root that production needs is no root of development');

/* ---- A manifest that is read whole or not at all -------------------------------------------------------------------- */

for (const [path, text, isUnread] of [['package.json', '{"dependencies":', true], ['package.json', '{}', false], ['composer.json', '{', true], ['Cargo.toml', '[dependencies]\na = ', true], ['Cargo.toml', '[dependencies]\na = "1"\n', false],
  ['pyproject.toml', '[project]\ndependencies = ["a"', true], ['Pipfile', '[packages]\na = "*"\n', false], ['requirements.txt', '\\\\\\', false], ['pom.xml', '<project>', false]]) {
  assert.equal(ecosystems.isUnreadable({ path, text }), isUnread, `${path}: ${text}`);
}
/* Lists in lists, and tables in tables, are followed to a depth and no further: one that goes deeper is not read. */
for (const [open, close] of [['[', ']'], ['{a=', '}']]) {
  const nested = depth => `[package.metadata]\nx = ${open.repeat(depth)}1${close.repeat(depth)}\n`;
  assert.deepEqual([4, 60, 20_000].map(depth => ecosystems.isUnreadable({ path: 'Cargo.toml', text: nested(depth) })), [false, true, true], `${open} in ${open}`);
}

/* ---- Where a range ends, and which of two versions is the later ------------------------------------------------------- */

for (const [spec, ecosystem, ends] of [['~=1.2.3', 'pypi', '1.3.0'], ['~=1.2', 'pypi', '2.0.0'], ['==1.2.*', 'pypi', '1.3.0'], ['[1.0,1.5)', 'maven', '1.5.0'], ['[1.0,1.5)', 'nuget', '1.5.0'], ['(,2.0]', 'maven', '2.0.0'], ['[1.0,)', 'maven', null]]) {
  assert.equal(rangeCeiling(spec, ecosystem), ends, `${ecosystem} ${spec}`);
}
assert.ok(compareVersions('1.0.0rc1', '1.0.0.1') < 0 && compareVersions('1.0.0.1', '1.0.0rc1') > 0, 'a release candidate comes before the release after it');

/* ---- A project in a folder, with its own lockfile and its own workspaces ------------------------------------------------ */

const site = {
  'web/package.json': { name: 'w', workspaces: ['apps/*'] }, 'web/apps/site/package.json': { name: 'site', dependencies: { left: '*' } },
  'web/package-lock.json': { lockfileVersion: 3, packages: { '': { name: 'w', workspaces: ['apps/*'] }, 'apps/site': { name: 'site', dependencies: { left: '*' } },
    'node_modules/left': { version: '1.0.0' }, 'node_modules/site': { resolved: 'apps/site', link: true }, 'apps/site/node_modules/left': { version: '2.0.0' } } }
};
holds('a workspace has the version that is installed under it, and its folder another', site, ['left@1.0.0', 'left@2.0.0']);
assert.deepEqual(dependencyInventory(Object.entries(site).map(([path, value]) => ({ path, text: json(value) }))).filter(one => one.path === 'web/apps/site/package.json').map(one => one.version), ['2.0.0'],
  'what a workspace asks for is told in the version that it gets');

/* ---- What a lockfile does not name is said ------------------------------------------------------------------------------- */

/* Whether a scan that reads this lockfile, and watches it as a scan does, says that it knows of every package. */
async function isWhole(path, text) {
  const { reader, lost } = lockWatch({
    resolveCommit: async () => ({ ref: 'main', commitSha: '0'.repeat(40) }), readTree: async () => ({ entries: [{ path, sha: '1', size: text.length }], skipped: [], truncated: false }), readBlob: async () => ({ text })
  });
  await reader.readTree({});
  await reader.readBlob({ sha: '1' });
  return !lockUnread([path], lost);
}
const pnpm = key => `lockfileVersion: '9.0'\n\npackages:\n\n  ms@1.0.0:\n    resolution: {integrity: x}\n\n  ${key}:\n    resolution: {integrity: y}\n`;
(async () => {
  assert.equal(await isWhole('pnpm-lock.yaml', pnpm('left@2.0.0')), true);
  assert.equal(await isWhole('pnpm-lock.yaml', pnpm('left')), false, 'an entry of pnpm that has a digest and no version is a package not checked');
  console.log('uranus inventory tests passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
