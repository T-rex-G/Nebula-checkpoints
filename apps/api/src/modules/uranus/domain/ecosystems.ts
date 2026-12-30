import { fieldsOf, listOf, ownEntry, read } from '../../../platform/values/fields.ts';
import { afterBlanks, blanked, elementText, elementsOf, insideOf, lineCounter, linesOf, lowered, namedTexts, openTagsOf, outermostOf, quotedPlaces, spansOf, uncommented } from './manifest-text.ts';
import { isDevelopmentGroup } from './resolved-locks.ts';
import { isTable, listOf as itemsOf, tableOf, textOf, tomlOf, type Toml } from './toml.ts';
import { requirementOf } from './versions.ts';

/*
 * Manifests and lockfiles beyond npm and PyPI: Go, Maven and Gradle,
 * Composer, Bundler, Cargo and NuGet, and the Python manifests that are not
 * a requirements file (pyproject.toml, Pipfile).
 *
 * Each parser reads text the audit already holds and answers in the shapes
 * code-audit.js uses for npm and PyPI:
 *
 *   - a manifest parser: the packages a project declares,
 *     `{ ecosystem, name, path, line, spec, dev }`;
 *   - a lockfile parser: what was resolved, `{ entries, roots, flat }`, each
 *     entry `{ name, version, line, dev, top, requires }`, and `roots` the
 *     packages the project asked for, when the format records them.
 *
 * None of them evaluates anything. A version written as a variable the file
 * does not define, a local path or a git source is left out rather than
 * guessed: an advisory is only ever asked about a version that is written
 * down. Nothing from a file leaves this module but names, versions and line
 * numbers.
 *
 * What a file costs grows with its length and with nothing else: blanks that
 * go on, a tag that never closes and a property that names itself are read
 * once, like any other text (manifest-text.ts, toml.ts).
 *
 * `dev` says that only development needs a package, and only where the package
 * manager says so: a table or a scope of its own for it. What a group, an
 * extra or a file is called is no such word.
 */

/* A package a manifest declares: its ecosystem and name, where, the version it asks for, whether it is only for development, and the name of the project's own that it is installed under. */
export interface DeclaredPackage {
  ecosystem: string;
  name: string;
  alias?: string;
  path: string;
  line: number;
  spec: string;
  dev: boolean;
}

/* A package a lockfile resolved: its version, its line, whether only development needs it, whether the project asked for it, and what it requires. */
export interface LockEntry {
  name: string;
  version: string;
  line: number;
  dev: boolean;
  top: boolean;
  requires: string[];
  namespaces?: string[];
  license?: string[];
}
export interface LockRoot {
  name: string;
  dev: boolean;
}
export interface LockReading {
  entries: LockEntry[];
  roots: LockRoot[] | null;
  flat?: boolean;
  /* Whether the format says of every package if the project needs it: one that `dev` does not mark is then the project's. */
  tells?: boolean;
}

/* A file a manifest parser reads: its path and its text. */
export interface ManifestFile {
  readonly path: string;
  readonly text: string;
}
export type ManifestParser = (file: ManifestFile) => DeclaredPackage[];
export type LockParser = (text: string) => LockReading;

/* The keys of a value as Object.keys reads it, coercing a primitive; none for a missing one. */
function keysOf(value: unknown): string[] {
  return value ? Object.keys(Object(value)) : [];
}

/* ---- Go ---------------------------------------------------------------------- */

/*
 * go.mod is both manifest and lockfile: since Go 1.17 it lists every module
 * the build selects, the ones only something else needs marked `// indirect`.
 * A replacement by another module version is followed; one by a local path is
 * not a published version and is left out.
 */
export function goModEntries(text: string): LockReading {
  const entries: LockEntry[] = [];
  const replaced = new Map<string, { name: string; version: string } | null>();
  let block: string | null = null;
  /* What a line says before its comment, word by word: `golang.org/x/net v0.17.0`, `a.example/b v1.0.0 => ../b`. */
  const wordsOf = (line: string): string[] => uncommented(line, '//').replace('=>', ' => ').trim().split(/\s+/);
  const requireLine = (raw: string, index: number) => {
    const [name = '', version = ''] = wordsOf(raw);
    if (!name || /[()]/.test(name) || !version.startsWith('v')) return;
    /* What only something else needs is said behind the line: `// indirect`. */
    const isIndirect = raw.slice(uncommented(raw, '//').length + 2).trimStart().startsWith('indirect');
    entries.push({ name, version, line: index + 1, dev: false, top: !isIndirect, requires: [] });
  };
  const replaceLine = (raw: string) => {
    const words = wordsOf(raw);
    const [name = ''] = words;
    const [target, version] = words.slice(words.indexOf('=>') + 1);
    if (!name || !words.includes('=>') || target === undefined) return;
    replaced.set(name, version?.startsWith('v') ? { name: target, version } : null);
  };
  linesOf(text).forEach((raw, index) => {
    const trimmed = raw.trim();
    if (block) {
      if (trimmed.startsWith(')')) { block = null; return; }
      if (block === 'require') requireLine(raw, index);
      if (block === 'replace') replaceLine(raw);
      return;
    }
    const opener = /^(require|replace)\s*\($/.exec(uncommented(trimmed, '//').trim());
    if (opener) { block = opener[1] ?? null; return; }
    if (/^require\s/.test(trimmed)) requireLine(trimmed.slice('require'.length), index);
    if (/^replace\s/.test(trimmed)) replaceLine(trimmed.slice('replace'.length));
  });
  const out: LockEntry[] = [];
  for (const entry of entries) {
    if (!replaced.has(entry.name)) { out.push(entry); continue; }
    const target = replaced.get(entry.name);
    if (target) out.push({ ...entry, name: target.name, version: target.version });
  }
  return {
    entries: out.map(entry => ({ ...entry, version: entry.version.replace(/\+incompatible$/, '') })),
    roots: out.filter(entry => entry.top).map(entry => ({ name: entry.name, dev: false })),
    flat: true
  };
}

/* ---- Maven -------------------------------------------------------------------- */

/*
 * pom.xml: the dependencies a project declares, with versions resolved from
 * its own properties and dependency management. Build plugins and their
 * dependencies are tooling, not what ships, and are not read. A version the
 * file does not state (a parent's, a BOM's) is left out.
 */
export function pomPackages(file: ManifestFile): DeclaredPackage[] {
  const text = blanked(file.text, spansOf(file.text, '<!--', '-->'));
  const properties = namedTexts(insideOf(text, 'properties')[0] ?? '');
  const projectVersion = elementText(blanked(text, outermostOf(text, ['parent', 'dependencies', 'dependencyManagement', 'build', 'profiles', 'properties', 'modules', 'reporting'])), 'version');
  if (projectVersion) properties.set('project.version', projectVersion);
  const resolve = (value: string | null): string | null => withProperties(value ?? '', properties);
  const management = elementsOf(text, 'dependencyManagement');
  /* Versions a project manages centrally, for dependencies that name none. */
  const managed = new Map(management.flatMap(({ from, to }) => insideOf(text.slice(from, to), 'dependency')).flatMap((block): [string, string][] => {
    const [group, artifact, version] = [elementText(block, 'groupId'), elementText(block, 'artifactId'), resolve(elementText(block, 'version'))];
    return group && artifact && version ? [[`${group}:${artifact}`, version]] : [];
  }));
  /* What the project itself uses; and no build section, its own or a profile's, for plugins are tooling. */
  const used = blanked(text, management);
  const own = blanked(used, elementsOf(used, 'build'));
  const lineOf = lineCounter(own);
  return elementsOf(own, 'dependency').flatMap(({ start, from, to }) => {
    const block = own.slice(from, to);
    const [group, artifact] = [resolve(elementText(block, 'groupId')), resolve(elementText(block, 'artifactId'))];
    if (!group || !artifact) return [];
    const name = `${group}:${artifact}`;
    const version = resolve(elementText(block, 'version')) || managed.get(name) || '';
    return [{ ecosystem: 'maven', name, path: file.path, line: lineOf(start), spec: version, dev: elementText(block, 'scope') === 'test' }];
  });
}
/* No name and no version is longer once its properties are put into it, and none names one through more than four others. */
const LONGEST_VALUE = 512;
const MOST_STEPS = 4;
/* `${spring.version}` as the properties say it; null where one of them is not there, or it only grows. */
function withProperties(value: string, properties: ReadonlyMap<string, string>): string | null {
  let said = value;
  for (let step = 0; step < MOST_STEPS && said.length <= LONGEST_VALUE && said.includes('${'); step += 1) {
    said = spansOf(said, '${', '}').reduceRight((text, { start, from, to, end }) => {
      const found = text.length > LONGEST_VALUE ? undefined : properties.get(text.slice(from, to));
      return found === undefined || found.length > LONGEST_VALUE ? text : text.slice(0, start) + found + text.slice(end);
    }, said);
  }
  return said.includes('${') || said.length > LONGEST_VALUE ? null : said;
}

/* build.gradle and build.gradle.kts: string coordinates with a literal version, `implementation("a:b:1.0")` and `api platform('a:b:1.0')`. */
const GRADLE_CONFIGURATIONS: ReadonlySet<string> = new Set(['implementation', 'api', 'compile', 'runtimeOnly', 'runtime', 'compileOnly', 'testImplementation', 'testCompile',
  'testRuntimeOnly', 'testCompileOnly', 'androidTestImplementation', 'debugImplementation', 'releaseImplementation', 'annotationProcessor', 'kapt', 'ksp']);
/* `'org.example:core:1.2.3'` and `"org.example:core:1.2.3"`; not one whose version is a variable, `"org.example:core:$version"`. */
const GRADLE_COORDINATES = /^['"]([\w.-]+):([\w.-]+):([^'"$@\s]+)['"]/;
export function gradlePackages(file: ManifestFile): DeclaredPackage[] {
  return linesOf(file.text).flatMap((raw, index) => {
    const line = raw.trimStart();
    const configuration = /^[A-Za-z]+/.exec(line)?.[0] ?? '';
    if (!GRADLE_CONFIGURATIONS.has(configuration)) return [];
    /* Past the blanks, and past `(` and `platform(` where they stand. */
    const past = (at: number, sign: string): number => (line.startsWith(sign, at) ? afterBlanks(line, at + sign.length) : at);
    const opened = past(afterBlanks(line, configuration.length), '(');
    const named = past(opened, 'platform');
    const match = GRADLE_COORDINATES.exec(line.slice(named > opened && line.startsWith('(', named) ? past(named, '(') : opened));
    return match ? [{
      ecosystem: 'maven', name: `${match[1] ?? ''}:${match[2] ?? ''}`, path: file.path, line: index + 1, spec: match[3] ?? '',
      /* Test configurations and annotation processors never reach the running application. */
      dev: /^(test|androidTest|annotationProcessor|kapt|ksp|compileOnly)/.test(configuration)
    }] : [];
  });
}

/* gradle.lockfile: `group:artifact:version=configurations`, one per line. */
export function gradleLockEntries(text: string): LockReading {
  const entries: LockEntry[] = [];
  linesOf(text).forEach((line, index) => {
    const match = /^([\w.-]+):([\w.-]+):([^=\s]+)=(.*)$/.exec(line.trim());
    if (!match) return;
    const configurations = (match[4] ?? '').split(',').map(item => item.trim()).filter(Boolean);
    const dev = configurations.length > 0 && configurations.every(item => /^test|AndroidTest|UnitTest|annotationProcessor/i.test(item));
    entries.push({ name: `${match[1] ?? ''}:${match[2] ?? ''}`, version: match[3] ?? '', line: index + 1, dev, top: false, requires: [] });
  });
  return { entries, roots: null, flat: true, tells: true };
}

/* ---- Composer ----------------------------------------------------------------- */

const PLATFORM_PACKAGE = /^(php|hhvm|composer(-plugin|-runtime)?-api|ext-.+|lib-.+)$/i;

const COMPOSER_SECTIONS: readonly (readonly [string, boolean])[] = [['require', false], ['require-dev', true]];

export function composerJsonPackages(file: ManifestFile): DeclaredPackage[] {
  let manifest: unknown = null;
  try { manifest = JSON.parse(file.text); } catch { return []; }
  const asked = COMPOSER_SECTIONS.flatMap(([section, dev]) => Object.entries(Object(read(manifest, section) || {}))
    .filter(([name]) => !PLATFORM_PACKAGE.test(name) && name.includes('/')).map(([name, spec]) => ({ name, spec: String(spec || ''), dev })));
  const places = quotedPlaces(file.text, asked.map(({ name }) => name));
  const lineOf = lineCounter(file.text);
  return asked.map(({ name, spec, dev }) => ({ ecosystem: 'packagist', name, path: file.path, line: lineOf(places.get(name) ?? 0), spec, dev }));
}

/*
 * composer.lock records what each package requires and which namespaces it
 * autoloads -- the second is how PHP code names a package, and what the
 * reach scan looks for. What both the project and development need stands
 * with the project's.
 */
const COMPOSER_LOCK_SECTIONS: readonly (readonly [string, boolean])[] = [['packages', false], ['packages-dev', true]];

export function composerLockEntries(text: string): LockReading {
  let lock: unknown = null;
  try { lock = JSON.parse(text); } catch { return { entries: [], roots: null }; }
  const listed = COMPOSER_LOCK_SECTIONS.flatMap(([section, dev]) => listOf(read(lock, section)).flatMap(item => {
    const [name, version] = [read(item, 'name'), read(item, 'version')];
    return typeof name === 'string' && typeof version === 'string' ? [{ item, name, version, dev }] : [];
  }));
  const places = quotedPlaces(text, listed.map(({ name }) => name), '"name": ');
  const lineOf = lineCounter(text);
  const entries = listed.map(({ item, name, version, dev }): LockEntry => {
    const declared = read(item, 'autoload');
    const autoload = declared && typeof declared === 'object' ? fieldsOf(declared) : {};
    const license = read(item, 'license');
    return {
      name, version: version.replace(/^v(?=\d)/, ''), line: lineOf(places.get(name) ?? 0), dev, top: false,
      requires: keysOf(read(item, 'require') || {}).filter(required => !PLATFORM_PACKAGE.test(required)),
      namespaces: [...keysOf(autoload['psr-4'] || {}), ...keysOf(autoload['psr-0'] || {})].filter(Boolean),
      license: Array.isArray(license) ? license.filter((value): value is string => typeof value === 'string').slice(0, 4) : []
    };
  });
  return { entries, roots: null, tells: true };
}

/* ---- Bundler ------------------------------------------------------------------ */

/* Whether a line ends by opening a block: `foreach do |item|`, `group :test do`. */
function opensBlock(line: string): boolean {
  const text = line.trimEnd();
  const from = text.endsWith('|') ? text.lastIndexOf('|', text.length - 2) : -1;
  return /\bdo$/.test(from < 0 ? text : text.slice(0, from).trimEnd());
}
/* What stands between `group` and its `do`, `:development, :test`; null for any other line. A group in brackets, `group(:test) do`, is taken for any block. */
function groupsOf(line: string): string | null {
  const text = line.trimStart();
  if (!/^group\s/.test(text)) return null;
  const words = text.split(/\s+/).slice(1);
  const end = words.findIndex(word => /^do\b/.test(word));
  const names = words.slice(0, end).join(' ');
  return end < 0 || names.includes(')') ? null : names;
}
/* What a gem's own line gives it: `:test` of `group: :test`, `:development, :test` of `groups: [:development, :test]`. */
function inlineGroups(rest: string): string {
  const said = /groups?:/.exec(rest);
  const text = said ? rest.slice(said.index + said[0].length).trimStart() : '';
  return (text.startsWith('[') ? text.split(']')[0] : text.split(',')[0]) ?? '';
}
/* The groups that Rails and Bundler themselves leave out of production: `:development` and `:test`, and not where `:production` is one too. */
const isForDevelopment = (groups: string): boolean => /:(development|test)\b/.test(groups) && !/:production\b/.test(groups);

/* The groups a Gemfile puts gems in: development and test gems never run in production. */
export function gemfilePackages(file: ManifestFile): DeclaredPackage[] {
  const packages: DeclaredPackage[] = [];
  /* Every block a Gemfile opens, so an `end` closes the right one; only a group block marks gems. */
  const groups: boolean[] = [];
  linesOf(file.text).forEach((raw, index) => {
    const line = uncommented(raw, '#');
    const group = groupsOf(line);
    if (group !== null) { groups.push(isForDevelopment(group)); return; }
    const text = line.trimStart();
    if (/^end\b/.test(text) && groups.length) { groups.pop(); return; }
    if (opensBlock(line) || /^(if|unless|case|begin|while|until)\b/.test(text)) { groups.push(false); return; }
    const gem = /^gem\s+['"]([\w.-]+)['"](.*)$/.exec(text);
    if (!gem) return;
    const rest = gem[2] ?? '';
    const spec = /^\s*,\s*['"]([^'"]+)['"]/.exec(rest)?.[1] ?? '';
    packages.push({ ecosystem: 'rubygems', name: gem[1] ?? '', path: file.path, line: index + 1, spec, dev: groups.some(Boolean) || isForDevelopment(inlineGroups(rest)) });
  });
  return packages;
}

/*
 * Gemfile.lock: gems under `specs:` with what each requires, then the
 * project's own dependencies. A platform suffix is not part of the version,
 * and nothing as long as a line of text is one.
 */
const RUBY_PLATFORM = /-(x86|x64|i[3-6]86|arm|aarch64|universal|java|jruby|mingw|mswin|darwin|linux|musl|freebsd|solaris)[\w.-]*$/;
const LONGEST_VERSION = 128;
export function gemfileLockEntries(text: string): LockReading {
  const entries: LockEntry[] = [];
  const roots: LockRoot[] = [];
  let section: string | null = null;
  let current: LockEntry | null = null;
  linesOf(text).forEach((line, index) => {
    if (/^\S/.test(line)) { section = line.trim(); current = null; return; }
    if (section === 'GEM') {
      const spec = /^ {4}([\w.-]+) \(([^)]+)\)\s*$/.exec(line);
      if (spec) {
        const version = spec[2] ?? '';
        current = { name: spec[1] ?? '', version: version.length > LONGEST_VERSION ? version : version.replace(RUBY_PLATFORM, ''), line: index + 1, dev: false, top: false, requires: [] };
        entries.push(current);
        return;
      }
      const dep = /^ {6}([\w.-]+)/.exec(line);
      if (dep && current) current.requires.push(dep[1] ?? '');
      return;
    }
    if (section === 'DEPENDENCIES') {
      const dep = /^ {2}([\w.-]+)/.exec(line);
      if (dep) roots.push({ name: dep[1] ?? '', dev: false });
    }
  });
  /* Several platform builds of one version are one version. */
  const seen = new Set<string>();
  const unique = entries.filter(entry => { const key = `${entry.name}@${entry.version}`; if (seen.has(key)) return false; seen.add(key); return true; });
  return { entries: unique, roots: roots.length ? roots : null };
}

/* ---- Manifests of TOML ----------------------------------------------------------- */

/* One key of a table: what it says, and the line of the key, or of the heading where it has one of its own. */
interface Said { readonly key: string; readonly value: Toml; readonly line: number }
const saidIn = (table: Toml | undefined): Said[] => (isTable(table)
  ? [...table].map(([key, value]) => ({ key, value, line: table.places?.get(key) ?? (isTable(value) ? value.line : table.line) })) : []);
/* The version a dependency asks for: `"1.2"`, `{ version = "1.2" }`, or the first that a list of such tables names. Null for a path, a git source, or one the workspace gives. */
function versionIn(value: Toml): string | null {
  if (typeof value === 'string') return value.trim();
  const table = isTable(value) ? value : itemsOf(value).find(one => typeof tableOf(one).get('version') === 'string');
  const version = tableOf(table).get('version');
  return typeof version === 'string' ? version.trim() : null;
}
const inOrder = (packages: DeclaredPackage[]): DeclaredPackage[] => packages.sort((a, b) => a.line - b.line);

/* ---- Cargo -------------------------------------------------------------------- */

const CARGO_TABLES: readonly (readonly [string, boolean])[] = [['dependencies', false], ['dev-dependencies', true], ['build-dependencies', true]];
/* Cargo.toml: the package's own tables, those it has for one target, and the workspace's. */
export function cargoTomlPackages(file: ManifestFile): DeclaredPackage[] {
  const root = tomlOf(file.text, true);
  const holders = [root ?? undefined, root?.get('workspace'), ...tableOf(root?.get('target')).values()];
  return inOrder(holders.flatMap(holder => CARGO_TABLES.flatMap(([kind, dev]) => saidIn(tableOf(holder).get(kind)).flatMap(({ key, value, line }) => {
    const spec = versionIn(value);
    return spec === null ? [] : [{ ecosystem: 'cargo', name: textOf(tableOf(value).get('package')) || key, path: file.path, line, spec, dev }];
  }))));
}

/* Cargo.lock: every crate with what it depends on; the project's own crates have no source. */
interface CargoPackage {
  name: string | null;
  version: string | null;
  line: number;
  dev: boolean;
  top: boolean;
  requires: string[];
  local: boolean;
}

export function cargoLockEntries(text: string): LockReading {
  const entries: (LockEntry & { local: boolean })[] = [];
  const roots: LockRoot[] = [];
  const lines = linesOf(text);
  let current: CargoPackage | null = null;
  const flush = () => { if (current && current.name && current.version) entries.push({ ...current, name: current.name, version: current.version }); };
  /* The crates that a line of a list names: `"serde 1.0.0"`, `"libc"`. */
  const namesOn = (line: string): string[] => [...line.matchAll(/"([^"]*)"/g)].flatMap(([, said = '']) => /^[\w-]+/.exec(said)?.[0] ?? []);
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index] ?? '';
    if (/^\[\[package\]\]\s*$/.test(line)) { flush(); current = { name: null, version: null, line: index + 1, dev: false, top: false, requires: [], local: true }; continue; }
    if (/^\[/.test(line)) { flush(); current = null; continue; }
    if (!current) continue;
    const pair = /^(name|version|source)\s*=\s*"([^"]*)"/.exec(line);
    if (pair) {
      if (pair[1] === 'source') current.local = false;
      else if (pair[1] === 'name') current.name = pair[2] ?? '';
      else current.version = pair[2] ?? '';
      continue;
    }
    if (!/^dependencies\s*=\s*\[/.test(line)) continue;
    current.requires.push(...namesOn(line));
    while (!(lines[index] ?? '').trimEnd().endsWith(']') && index + 1 < lines.length) {
      index += 1;
      current.requires.push(...namesOn(lines[index] ?? ''));
    }
  }
  flush();
  const local = entries.filter(entry => entry.local);
  for (const member of local) for (const name of member.requires) roots.push({ name, dev: false });
  return { entries: entries.filter(entry => !entry.local).map(({ local, ...entry }) => entry), roots: roots.length ? roots : null };
}

/* ---- NuGet -------------------------------------------------------------------- */

/* What an attribute says: `1.2.3` of `Version="1.2.3"`. */
const attributeIn = (attributes: string, name: string): string => new RegExp(`\\b${name}\\s*=\\s*"([^"]+)"`).exec(attributes)?.[1] ?? '';
/*
 * Whether only the build of a project uses a package: none of it goes to other projects (`PrivateAssets="all"`), and the
 * project compiles against none of it, which is how NuGet refers to one that its author marked for development. That it
 * goes to no other project says by itself nothing of the running program.
 */
function isBuildOnly(said: (which: string) => string): boolean {
  const has = (which: string, ...kinds: string[]): boolean => said(which).split(';').some(kind => kinds.includes(kind.trim()));
  return has('privateassets', 'all') && ((said('includeassets') !== '' && !has('includeassets', 'all', 'compile')) || has('excludeassets', 'all', 'compile'));
}
/* A folder that NuGet restored a package into, `Name.1.2.3`: its name and its version. No folder has a longer name. */
const PACKAGE_FOLDER = /^(.+?)\.(\d+(?:\.\d+){1,3}(?:-[\w.]+)?)$/;
const LONGEST_FOLDER = 255;
/*
 * A project from before PackageReference points at the packages folder
 * NuGet restored into: `packages\Name.1.2.3\lib\...`. The folder is the
 * package and its version; an assembly version is not.
 */
function restoredFrom(hint: string): { readonly name: string; readonly version: string } | null {
  if (hint.includes('<')) return null;
  const folders = hint.split(/[\\/]/);
  /* The last one is a file. */
  const found = folders.slice(1, -1).flatMap((folder, at) => {
    const match = lowered(folders[at] ?? '').endsWith('packages') && folder.length <= LONGEST_FOLDER ? PACKAGE_FOLDER.exec(folder) : null;
    return match ? [{ name: match[1] ?? '', version: match[2] ?? '' }] : [];
  });
  return found[0] ?? null;
}

export function msbuildPackages(file: ManifestFile): DeclaredPackage[] {
  const text = blanked(file.text, spansOf(file.text, '<!--', '-->'));
  const lineOf = lineCounter(text);
  const packages: DeclaredPackage[] = [];
  const known = new Set<string>();
  const add = (name: string, start: number, spec: string, dev: boolean): void => {
    known.add(name.toLowerCase());
    packages.push({ ecosystem: 'nuget', name, path: file.path, line: lineOf(start), spec, dev });
  };
  const items = ['PackageReference', 'PackageVersion'].flatMap(kind => {
    const close = `</${kind}>`;
    let to = -1;
    return openTagsOf(text, kind).flatMap(tag => {
      if (tag.isClosed) return [{ ...tag, inner: '' }];
      if (to < tag.end) to = text.indexOf(close, tag.end);
      /* One that is never closed holds nothing, and neither does any after it. */
      if (to < 0) { to = text.length; return []; }
      return to === text.length ? [] : [{ ...tag, inner: text.slice(tag.end, to), end: to + close.length }];
    });
  }).sort((a, b) => a.start - b.start);
  let after = 0;
  items.forEach(({ start, end, attributes, inner }) => {
    if (start < after) return;
    after = end;
    const name = attributeIn(attributes, '(?:Include|Update)');
    if (!name) return;
    const [small, within] = [lowered(attributes), lowered(inner)];
    add(name, start, attributeIn(attributes, 'Version') || elementText(inner, 'Version') || '', isBuildOnly(which => attributeIn(small, which) || elementText(within, which) || ''));
  });
  elementsOf(lowered(text), 'hintpath').forEach(({ start, from, to }) => {
    const restored = restoredFrom(text.slice(from, to));
    if (restored && !known.has(restored.name.toLowerCase())) add(restored.name, start, restored.version, false);
  });
  return packages;
}

export function packagesConfigPackages(file: ManifestFile): DeclaredPackage[] {
  const lineOf = lineCounter(file.text);
  let after = 0;
  return openTagsOf(file.text, 'package').flatMap(({ start, end, attributes }) => {
    if (start < after) return [];
    after = end;
    const [name, version] = [attributeIn(attributes, 'id'), attributeIn(attributes, 'version')];
    return name && version ? [{ ecosystem: 'nuget', name, path: file.path, line: lineOf(start), spec: version, dev: /developmentDependency\s*=\s*"true"/i.test(attributes) }] : [];
  });
}

/* packages.lock.json: per target framework, what was resolved and what each package requires. */
export function nugetLockEntries(text: string): LockReading {
  let lock: unknown = null;
  try { lock = JSON.parse(text); } catch { return { entries: [], roots: null }; }
  const listed = Object.values(Object(read(lock, 'dependencies') || {})).flatMap(framework => Object.entries(Object(framework || {})));
  const places = quotedPlaces(text, listed.map(([name]) => name), '', ': {');
  const lineOf = lineCounter(text);
  const byKey = new Map<string, LockEntry>();
  const roots = new Map<string, LockRoot>();
  for (const [name, item] of listed) {
    const resolved = read(item, 'resolved');
    const type = read(item, 'type');
    if (!item || typeof resolved !== 'string' || type === 'Project') continue;
    const key = `${name.toLowerCase()}@${resolved}`;
    if (type === 'Direct') roots.set(name.toLowerCase(), { name, dev: false });
    const known = byKey.get(key);
    const requires = keysOf(read(item, 'dependencies') || {});
    if (known) { known.requires = [...new Set([...known.requires, ...requires])]; continue; }
    byKey.set(key, { name, version: resolved, line: lineOf(places.get(name) ?? 0), dev: false, top: type === 'Direct', requires });
  }
  return { entries: [...byKey.values()], roots: roots.size ? [...roots.values()] : null };
}

/* ---- Python manifests beyond requirements files ------------------------------- */

/*
 * pyproject.toml: the standard's own tables, uv's and PDM's older ones for
 * development, and Poetry's. An extra is a feature of the project, whatever it
 * is called. Of the standard's groups only `dev` is known to be for development
 * alone; Poetry says it of every group of its own but `main`.
 */
export function pyprojectPackages(file: ManifestFile): DeclaredPackage[] {
  const root = tomlOf(file.text, true);
  const [project, tool] = [tableOf(root?.get('project')), tableOf(root?.get('tool'))];
  const [uv, pdm, poetry] = [tool.get('uv'), tableOf(tool.get('pdm')), tableOf(tool.get('poetry'))];
  const lists: readonly (readonly [readonly Said[], (group: string) => boolean])[] = [
    [saidIn(root?.get('project')).filter(({ key }) => key === 'dependencies'), () => false],
    [saidIn(project.get('optional-dependencies')), () => false],
    [saidIn(root?.get('dependency-groups')), isDevelopmentGroup],
    [[...saidIn(uv).filter(({ key }) => key === 'dev-dependencies'), ...saidIn(pdm.get('dev-dependencies'))], () => true]
  ];
  const listed = lists.flatMap(([said, isDevelopment]) => said.flatMap(({ key, value, line }) => itemsOf(value).flatMap(item => {
    const asked = requirementOf(textOf(item));
    return asked ? [{ ecosystem: 'pypi', name: asked.name, path: file.path, line, spec: asked.spec, dev: isDevelopment(key) }] : [];
  })));
  const groups = [...tableOf(poetry.get('group'))].map(([group, table]) => [tableOf(table).get('dependencies'), group !== 'main'] as const);
  const named = ([[poetry.get('dependencies'), false], [poetry.get('dev-dependencies'), true], ...groups] as const).flatMap(([table, dev]) => saidIn(table).flatMap(({ key, value, line }) => {
    const spec = key.toLowerCase() === 'python' ? null : versionIn(value);
    return spec === null ? [] : [{ ecosystem: 'pypi', name: key, path: file.path, line, spec, dev }];
  }));
  return inOrder([...listed, ...named]);
}

/* What a Pipfile has beside its categories of packages: `[packages]`, `[dev-packages]`, and any other that the project names itself. */
const PIPFILE_OWN: ReadonlySet<string> = new Set(['source', 'requires', 'scripts', 'pipenv']);
export function pipfilePackages(file: ManifestFile): DeclaredPackage[] {
  const root = tomlOf(file.text, true);
  return inOrder([...root ?? []].filter(([category]) => !PIPFILE_OWN.has(category)).flatMap(([category, table]) => saidIn(table).flatMap(({ key, value, line }) => {
    const spec = versionIn(value);
    return spec === null ? [] : [{ ecosystem: 'pypi', name: key, path: file.path, line, spec: spec === '*' ? '' : spec, dev: category === 'dev-packages' }];
  })));
}

/* ---- Dispatch ------------------------------------------------------------------ */

const base = (filePath: unknown): string => String(filePath).slice(String(filePath).lastIndexOf('/') + 1);

/* Which manifest parser reads a file, by its name. */
export function manifestParserFor(filePath: unknown): ManifestParser | null {
  const name = base(filePath);
  if (name === 'pom.xml') return pomPackages;
  if (name === 'build.gradle' || name === 'build.gradle.kts') return gradlePackages;
  if (name === 'composer.json') return composerJsonPackages;
  if (name === 'Gemfile' || name === 'gems.rb') return gemfilePackages;
  if (name === 'Cargo.toml') return cargoTomlPackages;
  if (/\.(cs|fs|vb)proj$/.test(name) || name === 'Directory.Packages.props') return msbuildPackages;
  if (name === 'packages.config') return packagesConfigPackages;
  if (name === 'pyproject.toml') return pyprojectPackages;
  if (name === 'Pipfile') return pipfilePackages;
  return null;
}

/* Whether a manifest is of a form that is read whole or not at all, and is not of it: what it declares is then not known. */
export function isUnreadable({ path, text }: ManifestFile): boolean {
  const name = base(path);
  if (name === 'package.json' || name === 'composer.json') { try { JSON.parse(text); return false; } catch { return true; } }
  return ['Cargo.toml', 'pyproject.toml', 'Pipfile'].includes(name) && tomlOf(text) === null;
}

export const LOCKS: Readonly<Record<string, readonly [string, LockParser]>> = Object.freeze({
  'go.mod': ['go', goModEntries],
  'gradle.lockfile': ['maven', gradleLockEntries],
  'composer.lock': ['packagist', composerLockEntries],
  'Gemfile.lock': ['rubygems', gemfileLockEntries],
  'gems.locked': ['rubygems', gemfileLockEntries],
  'Cargo.lock': ['cargo', cargoLockEntries],
  'packages.lock.json': ['nuget', nugetLockEntries]
});

/* The manifests' own ecosystem names, as OSV spells them. */
export const OSV_NAMES: Readonly<Record<string, string>> = Object.freeze({
  npm: 'npm', pypi: 'PyPI', go: 'Go', maven: 'Maven', packagist: 'Packagist', rubygems: 'RubyGems', cargo: 'crates.io', nuget: 'NuGet'
});

/*
 * A package URL (purl) for each ecosystem, the identifier SBOMs and
 * vulnerability databases share. Names are encoded segment by segment.
 */
const PURL_TYPE: Readonly<Record<string, string>> = Object.freeze({ npm: 'npm', pypi: 'pypi', go: 'golang', maven: 'maven', packagist: 'composer', rubygems: 'gem', cargo: 'cargo', nuget: 'nuget' });
export function purl(ecosystem: string, name: string, version?: string | null): string | null {
  const type = ownEntry(PURL_TYPE, ecosystem);
  if (!type) return null;
  const encode = (value: string) => encodeURIComponent(value).replace(/%2F/gi, '/');
  let path;
  if (ecosystem === 'maven') {
    const [group = '', artifact] = String(name).split(':');
    path = `${encode(group)}/${encode(artifact || '')}`;
  } else if (ecosystem === 'npm' && name.startsWith('@')) {
    const [scope = '', rest] = name.split('/');
    path = `${encodeURIComponent(scope)}/${encodeURIComponent(rest || '')}`;
  } else if (ecosystem === 'pypi') {
    path = encodeURIComponent(String(name).toLowerCase().replace(/[-_.]+/g, '-'));
  } else {
    path = String(name).split('/').map(encodeURIComponent).join('/');
  }
  return `pkg:${type}/${path}${version ? `@${encodeURIComponent(version)}` : ''}`;
}
