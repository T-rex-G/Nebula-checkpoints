'use strict';

/*
 * What a dependency lookup may name (ADR-114 §3) is what the control plane
 * itself read in a released manifest or lockfile (native/crates/nv-manifests),
 * so a version the engine finds and the plane does not is never asked about.
 *
 * This program writes down what the engine finds in a corpus: files of every
 * format, by hand, and seeded damage to them. The answers are kept in the
 * crate's golden file, which its own test (tests/golden.rs) holds the crate
 * to; here the file is held to the engine, so neither can move alone.
 *
 *   node test/native-manifests.test.js [--write] [--damaged N]
 *
 * --write replaces the golden file; --damaged writes more damaged files than
 * are kept, for one longer comparison by hand.
 */

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const audit = require('../apps/api/src/modules/uranus/index.ts');
const { packageJsonFindings, requirementsPackages } = require('../apps/api/src/modules/uranus/domain/dependencies.ts');
const { isRequirements } = require('../apps/api/src/modules/uranus/domain/audit-files.ts');

const GOLDEN = path.join(__dirname, '../native/crates/nv-manifests/tests/golden/manifests.jsonl');
const KEPT = 260;
const SEED = 20261222;
const json = value => JSON.stringify(value, null, 2);
const lines = (...all) => all.join('\n');

const FILES = [
  ['package.json', json({ name: 'app', version: '1.0.0', dependencies: { lodash: '4.17.20', Express: '^4.17', 'left-pad': '~1.3.0', any: '*', tag: 'latest', either: '1.0.0 || 2.0.0', wide: '>=1.2 <2', part: '1.x', eq: '=2.0.0', v: 'v3.1.4', pre: '1.0.0-beta.2' },
    devDependencies: { '@types/node': '20.1.2', fork: 'github:a/b', short: 'a/b', local: 'file:../x', alias: 'npm:real@1.0.0', url: 'https://example.com/x.tgz', ws: 'workspace:*' }, optionalDependencies: { fsevents: '2.3.2' }, peerDependencies: { react: '>=16' } })],
  ['package-lock.json', json({ lockfileVersion: 3, packages: {
    '': { name: 'app', version: '1.0.0', workspaces: ['packages/own'], dependencies: { lodash: '^4.0.0' } }, 'packages/own': { name: '@app/own', version: '2.0.0', dependencies: { ms: '^2.0.0' } },
    'node_modules/@app/own': { resolved: 'packages/own', link: true }, 'node_modules/lodash': { version: '4.17.20', license: 'MIT', dev: true },
    'node_modules/a/node_modules/@s/b': { version: '1.2.3', dependencies: { ms: '2' } }, 'node_modules/alias': { name: 'real', version: '3.0.0' }, 'packages/own/node_modules/ms': { version: '2.1.2' }
  } })],
  ['sub/npm-shrinkwrap.json', json({ lockfileVersion: 1, dependencies: { a: { version: '1.0.0', requires: { b: '^2' }, dependencies: { b: { version: '2.0.0' } } }, c: { version: 'git+ssh://git@example.com/c.git#abc' }, d: { version: 'https://example.com/d.tgz' }, e: { version: '5.0.0', bundled: true } } })],
  ['yarn.lock', lines('# yarn lockfile v1', '', '"@babel/core@^7.0.0", "@babel/core@^7.12.3":', '  version "7.24.0"', '  resolved "https://registry.yarnpkg.com/x"', '  dependencies:', '    ms "^2.0.0"', '', 'ms@2.1.2, ms@^2.0.0:', '  version "2.1.2"', '')],
  ['yarn.lock', lines('__metadata:', '  version: 8', '', '"lodash@npm:^4.17.20":', '  version: 4.17.21', '  resolution: "lodash@npm:4.17.21"', '  languageName: node', '', '"own@workspace:.":', '  version: 0.0.0-use.local', '  resolution: "own@workspace:."', '')],
  ['pnpm-lock.yaml', lines("lockfileVersion: '9.0'", '', 'importers:', '', '  .:', '    dependencies:', '      lodash:', '        specifier: ^4.0.0', '        version: 4.17.21', '', 'packages:', '', '  lodash@4.17.21:', '    resolution: {integrity: sha512-x}', '', "  '@scope/pkg@1.0.0(react@18.0.0)':", '    resolution: {integrity: sha512-y}', '', 'snapshots:', '', '  lodash@4.17.21: {}', '')],
  ['pnpm-lock.yaml', lines('lockfileVersion: 5.4', '', 'packages:', '', '  /lodash/4.17.20:', '    resolution: {integrity: sha512-x}', '    dev: false', '', '  /@scope/pkg/1.0.0_react@17.0.2:', '    dev: true', '', '  /ms@2.1.2:', '    dev: true', '')],
  ['requirements.txt', lines('# pinned', 'PyYAML==5.3  # a note', 'requests[socks]>=2.20,<3 ; python_version > "3"', '-r base.txt', '--index-url https://example.com/simple', 'git+https://example.com/x.git', 'local @ file:///x', 'bare', 'Zope.Interface~=5.0', 'django===3.2.0', './wheel.whl', 'spaced == 1.2.3', '')],
  ['deploy/Requirements-Dev.txt', lines('pytest>=7', 'black==22.1.0', '')],
  ['poetry.lock', lines('[[package]]', 'name = "django"', 'version = "3.2.0"', 'optional = false', '', '[package.dependencies]', 'asgiref = ">=3.3.2,<4"', '', '[[package]]', 'name = "Zope.Interface"', 'version = "5.4.0"', 'category = "dev"', '', '[metadata]', 'lock-version = "2.0"', '')],
  ['Pipfile.lock', json({ default: { requests: { version: '==2.19.0', hashes: [] }, own: { path: '.' } }, develop: { pytest: { version: '==7.0.0' }, wild: { version: '*' } } })],
  ['Pipfile', lines('[packages]', 'requests = "==2.19.0"', 'flask = "*"', 'pinned = {version = ">=1.2", extras = ["x"]}', '', '[dev-packages]', 'pytest = ">=6"', '', '[requires]', 'python_version = "3.9"', '')],
  ['pyproject.toml', lines('[project]', 'name = "app"', 'dependencies = [', '  "requests>=2.20", # why', "  'django==3.2.0 ; python_version >= \"3.8\"',", ']', '', '[project.optional-dependencies]', 'dev = ["pytest>=7"]', '', '[dependency-groups]', 'lint = ["ruff==0.4.1"]', '')],
  ['pyproject.toml', lines('[tool.poetry.dependencies]', 'python = "^3.9"', 'flask = "^1.0"', 'pyyaml = { version = "5.3", optional = true }', 'tilde = "~2.1"', '', '[tool.poetry.group.dev.dependencies]', 'black = "22.1.0"', '')],
  ['go.mod', lines('module example.com/app', '', 'go 1.21', '', 'require (', '\tgithub.com/gin-gonic/gin v1.6.0', '\tgolang.org/x/net v0.0.0-20210405180319-a5a99cb37ef4 // indirect', '\tgithub.com/old/thing v1.0.0', '\tgithub.com/local/fork v1.0.0', ')', '', 'require github.com/pkg/errors v0.9.1+incompatible', '', 'replace github.com/old/thing => github.com/new/thing v1.2.0', 'replace github.com/local/fork v1.0.0 => ../fork', '')],
  ['pom.xml', lines('<project>', '  <parent><groupId>g</groupId><version>9.9</version></parent>', '  <version>3.1.0</version>', '  <properties><log4j.version>2.14.1</log4j.version><nested>${log4j.version}</nested></properties>', '  <dependencyManagement><dependencies>', '    <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>2.9.8</version></dependency>', '  </dependencies></dependencyManagement>', '  <dependencies>', '    <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>${nested}</version></dependency>', '    <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId></dependency>', '    <dependency>', '      <groupId>junit</groupId>', '      <artifactId>junit</artifactId>', '      <version> 4.12 </version>', '      <scope>test</scope>', '    </dependency>', '    <dependency><groupId>g</groupId><artifactId>own</artifactId><version>${project.version}</version></dependency>', '    <dependency><groupId>g</groupId><artifactId>from-parent</artifactId></dependency>', '    <!-- <dependency><groupId>commented</groupId><artifactId>out</artifactId><version>1.0</version></dependency> -->', '  </dependencies>', '  <build><plugins><plugin><dependencies><dependency><groupId>plugin</groupId><artifactId>only</artifactId><version>1.0</version></dependency></dependencies></plugin></plugins></build>', '</project>')],
  ['build.gradle', lines('dependencies {', "  implementation 'org.springframework:spring-web:5.3.0'", '  testImplementation("junit:junit:4.12")', '  implementation platform("com.example:bom:2.0")', '  implementation("com.example:dynamic:$version")', '}', '')],
  ['app/build.gradle.kts', lines('dependencies {', '  implementation("org.springframework:spring-web:5.3.0")', '  kapt("com.google.dagger:dagger-compiler:2.40")', '}', '')],
  ['gradle.lockfile', lines('# comment', 'org.springframework:spring-web:5.3.0=compileClasspath,runtimeClasspath', 'junit:junit:4.12=testCompileClasspath', 'empty=annotationProcessor', '')],
  ['composer.json', json({ require: { php: '>=7.4', 'ext-json': '*', 'guzzlehttp/guzzle': '^6.3', 'a/pinned': '1.2.3', 'a/tilde': '~1.2' }, 'require-dev': { 'phpunit/phpunit': '^9' } })],
  ['composer.lock', json({ packages: [{ name: 'guzzlehttp/guzzle', version: '6.3.0', require: { 'guzzlehttp/psr7': '^1.4' } }, { name: 'guzzlehttp/psr7', version: 'v1.4.2' }, { name: 'a/branch', version: 'dev-main' }], 'packages-dev': [{ name: 'phpunit/phpunit', version: '9.5.0' }] })],
  ['Gemfile', lines("source 'https://rubygems.org'", "gem 'rails', '~> 6.1.0'", 'gem "nokogiri", "1.10.0"', 'group :development, :test do', "  gem 'rspec-rails'", 'end', "gem 'pry', '>= 0.1', group: :development", "# gem 'out', '1.0'", '')],
  ['Gemfile.lock', lines('GEM', '  remote: https://rubygems.org/', '  specs:', '    nokogiri (1.10.0-x86_64-linux)', '      racc (~> 1.4)', '    nokogiri (1.10.0-arm64-darwin)', '    racc (1.4.16)', '    rails (6.1.4)', '      nokogiri (>= 1.6)', '    pre (2.0.0.rc1)', '', 'PLATFORMS', '  x86_64-linux', '', 'DEPENDENCIES', '  nokogiri (= 1.10.0)', '  rails (~> 6.1.0)', '')],
  ['Cargo.toml', lines('[package]', 'name = "app"', 'version = "0.1.0"', '', '[dependencies]', 'serde = "1.0"', 'tokio = { version = "1.0.0", features = ["full"] }', 'local = { path = "../local" }', 'renamed = { package = "real-name", version = "2" }', 'exact = "=1.2.3"', '', "[target.'cfg(unix)'.dependencies]", 'libc = "0.2"', '', '[dev-dependencies]', 'criterion = "0.3"', '')],
  ['Cargo.lock', lines('version = 3', '', '[[package]]', 'name = "app"', 'version = "0.1.0"', 'dependencies = [', ' "tokio 1.0.0",', ']', '', '[[package]]', 'name = "tokio"', 'version = "1.0.0"', 'source = "registry+https://github.com/rust-lang/crates.io-index"', 'dependencies = ["mio"]', '', '[[package]]', 'name = "mio"', 'version = "0.7.0"', 'source = "registry+https://github.com/rust-lang/crates.io-index"', '')],
  ['src/App.csproj', lines('<Project Sdk="Microsoft.NET.Sdk">', '  <ItemGroup>', '    <PackageReference Include="Newtonsoft.Json" Version="12.0.1" />', '    <PackageReference Include="StyleCop.Analyzers" Version="[1.1.118]">', '      <PrivateAssets>all</PrivateAssets>', '    </PackageReference>', '    <PackageReference Include="Serilog">', '      <Version>2.10.0</Version>', '    </PackageReference>', '  </ItemGroup>', '</Project>')],
  ['Web.vbproj', lines('<Project>', '  <Reference Include="Newtonsoft.Json, Version=4.5.0.0, Culture=neutral">', '    <HintPath>..\\packages\\Newtonsoft.Json.4.5.11\\lib\\net40\\Newtonsoft.Json.dll</HintPath>', '  </Reference>', '  <Reference Include="System.Web" />', '</Project>')],
  ['Directory.Packages.props', '<Project><ItemGroup><PackageVersion Include="xunit" Version="2.4.1" /></ItemGroup></Project>'],
  ['packages.config', '<packages>\n  <package id="jQuery" version="1.8.0" targetFramework="net45" />\n</packages>\n'],
  ['packages.lock.json', json({ version: 1, dependencies: { 'net6.0': { 'Newtonsoft.Json': { type: 'Direct', requested: '[12.0.1, )', resolved: '12.0.1' }, 'System.Memory': { type: 'Transitive', resolved: '4.5.0' }, Lib: { type: 'Project' } } } })]
];

/* mulberry32, as in native/differential: seedable, and the same on every machine. */
function generator(seed) {
  let state = seed >>> 0;
  return below => {
    state = (state + 0x6D2B79F5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return Math.floor((((t ^ (t >>> 14)) >>> 0) / 0x100000000) * below);
  };
}

/* A file with one to three of its lines dropped, repeated, moved, cut, re-indented or given a stray character. */
function damaged(text, random) {
  const kept = text.split('\n');
  for (let count = 1 + random(3); count > 0; count -= 1) {
    const at = random(kept.length);
    const line = kept[at] || '';
    const cut = random(line.length + 1);
    const damage = [
      () => kept.splice(at, 1),
      () => kept.splice(at, 0, line),
      () => kept.splice(random(kept.length), 0, ...kept.splice(at, 1)),
      () => { kept[at] = line.slice(0, cut); },
      () => { kept[at] = line.slice(cut); },
      () => { kept[at] = `${' '.repeat(random(5))}${line.trim()}`; },
      () => { kept[at] = `${line}\r`; },
      () => { kept[at] = `${line.slice(0, cut)}${'"\'<>[]{}()=:@,#/ \t\u00a0\u00e9v1.'.charAt(random(28))}${line.slice(cut)}`; }
    ];
    damage[random(damage.length)]();
    if (!kept.length) kept.push('');
  }
  return kept.join('\n');
}

/* What the engine would ask about if this file were the whole repository: versions (OSV, deps.dev) and names (the registries). */
function asked(filePath, text) {
  const file = { path: filePath, text };
  const base = path.posix.basename(filePath);
  let named = [];
  if (base === 'package.json') named = packageJsonFindings(file).packages;
  if (isRequirements(base)) named = requirementsPackages({ ...file, base });
  const unique = list => [...new Set(list.map(item => JSON.stringify(item)))].sort().map(item => JSON.parse(item));
  return {
    path: filePath, text,
    versions: unique(audit.dependencyInventory([file]).map(entry => [entry.ecosystem, entry.name, entry.version])),
    names: unique(named.map(entry => [entry.ecosystem, entry.name]))
  };
}

const more = process.argv.indexOf('--damaged');
const count = more < 0 ? KEPT : Number(process.argv[more + 1]);
const random = generator(SEED);
const cases = FILES.map(([filePath, text]) => asked(filePath, text));
for (let index = 0; index < count; index += 1) {
  const [filePath, text] = FILES[index % FILES.length];
  cases.push(asked(filePath, damaged(text, random)));
}
for (const [index, [filePath]] of FILES.entries()) assert(cases[index].versions.length, `${filePath}: the engine finds a version in the file as written`);

const golden = `${cases.map(one => JSON.stringify(one)).join('\n')}\n`;
if (process.argv.includes('--write')) {
  fs.mkdirSync(path.dirname(GOLDEN), { recursive: true });
  fs.writeFileSync(GOLDEN, golden);
} else {
  assert(fs.readFileSync(GOLDEN, 'utf8') === golden, 'the golden file is not what the engine finds now: run `node test/native-manifests.test.js --write`, then `cargo test -p nv-manifests`');
}
console.log(`Native manifests: ${cases.length} files, ${cases.reduce((sum, one) => sum + one.versions.length, 0)} versions the engine would ask about`);
