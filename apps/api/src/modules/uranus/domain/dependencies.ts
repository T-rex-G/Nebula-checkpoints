import { fieldsOf, lookupTable, read } from '../../../platform/values/fields.ts';
import * as ecosystems from './ecosystems.ts';
import type { DeclaredPackage, LockRoot, ManifestFile } from './ecosystems.ts';
import * as POPULAR from './popular-packages.ts';
import { parseJson } from './audit-text.ts';
import { baseName, dirName, isFixturePath, isRequirements } from './audit-files.ts';
import { lineCounter, linesOf, quotedPlaces, uncommented } from './manifest-text.ts';
import { ALIAS, packageLockEntries, pipfileLockEntries, pnpmLockEntries, poetryLockEntries, yarnLockEntries } from './package-locks.ts';
import { RESOLVED_LOCKS } from './resolved-locks.ts';
import { compareVersions, exactVersion, rangeCeiling, rangeFloor, requirementOf } from './versions.ts';
import type { RuleHit } from './line-rules.ts';

/*
 * What a repository depends on: the packages its manifests declare, the
 * versions its lockfiles installed and what required what, and the names one
 * keystroke from a popular package.
 */
export { compareVersions, rangeCeiling, rangeFloor };

/* ---- Types ------------------------------------------------------------------------ */

/* What one lockfile says was installed, and what that requires by name. */
export interface Installed {
  name: string;
  version: string;
  line: number;
  dev: boolean;
  top: boolean;
  requires: string[];
  location?: string;
  license?: string | readonly string[] | null;
  namespaces?: string[];
}
export interface LockParse {
  readonly entries: Installed[];
  readonly roots: LockRoot[] | null;
  readonly workspaces?: string[];
  readonly flat?: boolean;
  /* Whether all that the file says is installed from a registry is in `entries`, where the reader can tell; a scan passes it on. */
  readonly whole?: boolean;
  /* Whether the file says of every package if the project needs it: one that `dev` does not mark is then the project's. */
  readonly tells?: boolean;
}
/* A reader of a lockfile's text; `manifest` is the pyproject.toml beside it, which alone says what PDM's groups are for. */
export type LockParser = (text: string, manifest?: string) => LockParse;
/* One package version worth asking about, and where a reader would change it. */
export interface InventoryEntry {
  readonly ecosystem: string;
  readonly name: string;
  readonly path: string;
  readonly line: number;
  readonly direct: boolean;
  readonly dev: boolean;
  readonly version: string;
  readonly source: 'lock' | 'pin' | 'range';
  readonly lock?: string;
  readonly license?: string | readonly string[] | null;
  readonly range?: string;
}
/* A lockfile's requirement graph: which package requires which, by name, and which the project asked for. */
export interface LockGraph {
  readonly ecosystem: string;
  readonly requires: Map<string, Set<string>>;
  readonly names: Map<string, string>;
  readonly roots: Map<string, LockRoot>;
  readonly namespaces: Map<string, string[]>;
  readonly linked: boolean;
  parents?: Map<string, string[]>;
}
export interface DependencyReading {
  readonly inventory: InventoryEntry[];
  readonly graphs: Map<string, LockGraph>;
  readonly setAside: string[];
  /* The directories each npm lock installs beside its own, by the lock's directory, for the locks that say. */
  readonly npmWorkspaces: ReadonlyMap<string, readonly string[]>;
}
interface ManifestRecord {
  readonly dir: string;
  readonly ecosystem: string;
  readonly packages: DeclaredPackage[];
}
interface LockRecord {
  readonly dir: string;
  readonly ecosystem: string;
  readonly path: string;
  readonly entries: Installed[];
  readonly roots: LockRoot[] | null;
  readonly workspaces: string[] | null;
  readonly flat: boolean;
  readonly tells: boolean;
  readonly declared: LockRoot[];
  /* Each lockfile by name and by place once, so a large one is not searched once per declared package. */
  readonly versions: ReadonlyMap<string, readonly Installed[]>;
  readonly locations: ReadonlyMap<string, Installed>;
}
export interface PackageJsonReading {
  readonly out: RuleHit[];
  readonly packages: DeclaredPackage[];
  readonly hasDependencies?: boolean;
  readonly workspaces?: readonly string[];
}

/* ---- Manifests --------------------------------------------------------------- */

const INSTALL_HOOKS = ['preinstall', 'install', 'postinstall', 'prepare', 'prepublish', 'preuninstall', 'postuninstall'];
const PACKAGE_SECTIONS = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'];
export function packageJsonFindings(file: ManifestFile): PackageJsonReading {
  const out: RuleHit[] = [];
  const manifest = parseJson(file.text);
  if (!manifest || typeof manifest !== 'object') return { out, packages: [] };
  const objectAt = (key: string): Record<string, unknown> => {
    const value = read(manifest, key);
    return value && typeof value === 'object' ? fieldsOf(value) : {};
  };
  const scripts = objectAt('scripts');
  const asked = PACKAGE_SECTIONS.flatMap(section => Object.entries(objectAt(section)).map(([name, version]) => ({ section, name, version: String(version || '').trim() })));
  const places = quotedPlaces(file.text, [...INSTALL_HOOKS, ...asked.map(({ name }) => name)]);
  const lineAt = lineCounter(file.text);
  const lineOf = (key: string): number => lineAt(places.get(key) ?? 0);
  for (const hook of INSTALL_HOOKS) {
    const script = String(scripts[hook] || '');
    if (/\b(curl|wget|Invoke-WebRequest|iwr|node\s+-e|node\s+--eval|eval|base64\s+(-d|--decode)|bash\s+-c|sh\s+-c|powershell|python\s+-c)\b/i.test(script)) {
      out.push({ rule: 'SUP-001', line: lineOf(hook) });
    }
  }
  const packages: DeclaredPackage[] = [];
  const open: string[] = [];
  for (const { section, name, version } of asked) {
    if (/^(git\+|git:|github:|gitlab:|bitbucket:|https?:)/.test(version) || /^[\w.-]+\/[\w.-]+(#.*)?$/.test(version)) {
      out.push({ rule: 'SUP-006', line: lineOf(name) });
      continue;
    }
    /* `"old-a": "npm:a@^1"`: the package that is there is `a`, under a name of the project's own. */
    const [, real = name, range = version] = ALIAS.exec(version) ?? [];
    if (/^(file:|link:|workspace:|portal:|npm:)/.test(range)) continue;
    if (section !== 'peerDependencies' && (range === '*' || range === '' || /^(latest|x|next)$/i.test(range) || /^>=?\s*[\d.]+$/.test(range))) {
      open.push(name);
    }
    if (/^(@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*$/i.test(real)) {
      packages.push({ ecosystem: 'npm', name: real, path: file.path, line: lineOf(name), spec: range, dev: section === 'devDependencies', ...(real !== name && { alias: name }) });
    }
  }
  const first = open[0];
  if (first !== undefined) out.push({ rule: 'HYG-005', line: lineOf(first) });
  const declaredWorkspaces = read(manifest, 'workspaces');
  const listed = Array.isArray(declaredWorkspaces) ? declaredWorkspaces : read(declaredWorkspaces, 'packages');
  const workspaces = Array.isArray(listed) ? listed.filter((pattern): pattern is string => typeof pattern === 'string') : [];
  return { out, packages, hasDependencies: packages.length > 0, workspaces };
}

/* Whether a package.json's workspaces name a directory below it: `*` stands for part of one name, `**` for any below,
 * and `!` takes one out again. */
export function namesWorkspace(patterns: readonly string[], dir: string): boolean {
  const names = dir.split('/');
  const matches = (pattern: string): boolean => {
    const parts = pattern.split('/').filter(part => part && part !== '.');
    const deep = parts.indexOf('**');
    if (deep < 0 && parts.length !== names.length) return false;
    return (deep < 0 ? parts : parts.slice(0, deep)).every((part, at) => {
      const name = names[at] ?? '', star = part.indexOf('*');
      return star < 0 ? name === part : name.length >= part.length - 1 && name.startsWith(part.slice(0, star)) && name.endsWith(part.slice(part.lastIndexOf('*') + 1));
    });
  };
  return patterns.some(pattern => !pattern.startsWith('!') && matches(pattern)) &&
    !patterns.some(pattern => pattern.startsWith('!') && matches(pattern.slice(1)));
}

/* A list of requirements. To pip it is one like any other whatever it is called, so none is known to be for development alone. */
export function requirementsPackages(file: ManifestFile): DeclaredPackage[] {
  return linesOf(file.text).flatMap((raw, index) => {
    const asked = requirementOf(uncommented(raw, '#'));
    return asked ? [{ ecosystem: 'pypi', name: asked.name, path: file.path, line: index + 1, spec: asked.spec, dev: false }] : [];
  });
}

/* ---- Installed versions --------------------------------------------------------- */

export const LOCK_PARSERS = lookupTable<Record<string, readonly [string, LockParser]>>({
  'package-lock.json': ['npm', packageLockEntries],
  'npm-shrinkwrap.json': ['npm', packageLockEntries],
  'yarn.lock': ['npm', yarnLockEntries],
  'pnpm-lock.yaml': ['npm', pnpmLockEntries],
  'poetry.lock': ['pypi', poetryLockEntries],
  'Pipfile.lock': ['pypi', pipfileLockEntries],
  ...RESOLVED_LOCKS,
  ...ecosystems.LOCKS
});

export function nameKey(ecosystem: string, name: unknown): string {
  return ecosystem === 'pypi' ? normalizePypi(name) : String(name).toLowerCase();
}

function lockRecord(path: string, ecosystem: string, parsed: LockParse): LockRecord {
  const versions = new Map<string, Installed[]>();
  for (const entry of parsed.entries) {
    const key = nameKey(ecosystem, entry.name);
    const known = versions.get(key);
    if (known) known.push(entry);
    else versions.set(key, [entry]);
  }
  return {
    dir: dirName(path), ecosystem, path, entries: parsed.entries, roots: parsed.roots, workspaces: Array.isArray(parsed.workspaces) ? parsed.workspaces : null,
    flat: Boolean(parsed.flat), tells: Boolean(parsed.tells), declared: [], versions,
    locations: new Map(parsed.entries.flatMap((entry): [string, Installed][] => (entry.location ? [[entry.location, entry]] : [])))
  };
}

/* No project's lockfile has a package in more versions than this. */
const MOST_VERSIONS = 100;
/* What a lockfile has for a line of a manifest: the one at the top, where it says which; of several, the highest that the line accepts; else the first. */
function installedFor(lock: LockRecord, key: string, spec: string): Installed | undefined {
  const all = lock.versions.get(key) ?? [];
  const top = all.find(entry => entry.top);
  if (top || all.length < 2) return top ?? all[0];
  const [pin, floor, ceiling] = [exactVersion(spec, lock.ecosystem), rangeFloor(spec, lock.ecosystem), rangeCeiling(spec, lock.ecosystem)];
  const accepts = ({ version }: Installed): boolean => (pin ? version === pin
    : floor !== null && compareVersions(version, floor) >= 0 && (ceiling === null || compareVersions(version, ceiling) < 0));
  return all.slice(0, MOST_VERSIONS).filter(accepts).sort((a, b) => compareVersions(b.version, a.version))[0] ?? all[0];
}

/*
 * What production needs of a lockfile, by name and by version. One that says it of every package is taken at its word,
 * whatever a manifest lists the package under. In one that does not say it, what is listed for production is needed, and
 * what that requires: what a package manager installs when it is told to leave development out. Such a file names no
 * version where it says what requires what, so there one that is needed is needed in all its versions.
 */
interface Needs {
  readonly hasName: (key: string) => boolean;
  readonly hasVersion: (name: string, version: string) => boolean;
}
function needsOf(lock: LockRecord): Needs {
  const keyOf = (name: string): string => nameKey(lock.ecosystem, name);
  if (lock.tells) {
    const kept = lock.entries.filter(entry => !entry.dev);
    const [names, versions] = [new Set(kept.map(entry => keyOf(entry.name))), new Set(kept.map(entry => `${keyOf(entry.name)}@${entry.version}`))];
    return { hasName: key => names.has(key), hasVersion: (name, version) => versions.has(`${keyOf(name)}@${version}`) };
  }
  const roots = lock.roots ?? [];
  const listed = new Set(lock.declared.map(({ name }) => keyOf(name)));
  /* A lockfile that marks no root as development's does not say which are: of its own roots, those that no manifest lists count too. */
  const isSaid = roots.some(({ dev }) => dev);
  const needed = new Set([...lock.declared, ...roots.filter(({ name }) => isSaid || !listed.has(keyOf(name)))].filter(({ dev }) => !dev).map(({ name }) => keyOf(name)));
  /* What is added to a set while it is walked is walked too. */
  for (const key of needed) for (const { requires } of lock.versions.get(key) ?? []) for (const name of requires) needed.add(keyOf(name));
  return { hasName: key => needed.has(key), hasVersion: name => needed.has(keyOf(name)) };
}

/*
 * Every package version worth asking about, most useful first: what the
 * manifests declare, at the version the lockfile beside them installed; then
 * what those bring in; then, for a manifest with no lockfile entry, an exact
 * pin or the lowest version its range accepts -- marked as a range, because
 * that is a statement about what could install, not what did.
 *
 * Beside the inventory, one requirement graph per lockfile: which package
 * requires which, by name, and which the project asked for itself. It is
 * what names the dependency a transitive vulnerability came in with.
 */
/* A file as the audit holds it: a path, and its text when it was read. */
export interface DependencyFile {
  readonly path: string;
  readonly text?: unknown;
}

export function readDependencies(files: readonly DependencyFile[]): DependencyReading {
  const manifests: ManifestRecord[] = [];
  const locks: LockRecord[] = [];
  const setAside: string[] = [];
  const projects = new Map(files.flatMap(({ path, text }): [string, string][] => (baseName(path) === 'pyproject.toml' && typeof text === 'string' ? [[dirName(path), text]] : [])));
  for (const source of files) {
    const text = source.text;
    if (typeof text !== 'string') continue;
    const file = { ...source, text };
    const base = baseName(file.path);
    const dir = dirName(file.path);
    const manifestParser = ecosystems.manifestParserFor(file.path);
    const lockParser = LOCK_PARSERS[base];
    if (isFixturePath(file.path)) {
      if (base === 'package.json' || isRequirements(file.path) || manifestParser || lockParser) setAside.push(file.path);
      continue;
    }
    if (base === 'package.json') {
      manifests.push({ dir, ecosystem: 'npm', packages: packageJsonFindings(file).packages });
    } else if (isRequirements(file.path)) {
      manifests.push({ dir, ecosystem: 'pypi', packages: requirementsPackages(file) });
    } else if (manifestParser) {
      /* One manifest can only speak for one ecosystem; an empty one declares nothing. */
      const packages = manifestParser(file);
      const first = packages[0];
      if (first) manifests.push({ dir, ecosystem: first.ecosystem, packages });
    } else if (lockParser) {
      const [ecosystem, parse] = lockParser;
      locks.push(lockRecord(file.path, ecosystem, parse(file.text, projects.get(dir))));
    }
  }
  const listed: InventoryEntry[] = [];
  for (const manifest of manifests) {
    const workspaceDir = (candidate: LockRecord): string => candidate.dir ? manifest.dir.slice(candidate.dir.length + 1) : manifest.dir;
    const above = (candidate: LockRecord): boolean => candidate.ecosystem === manifest.ecosystem && (!candidate.dir || manifest.dir.startsWith(`${candidate.dir}/`));
    /*
     * A lock that lists its workspaces (npm's packages map) answers only for those. One that does not
     * (yarn, pnpm, poetry and the rest) is the nearest lock above, as a monorepo installs from its root.
     * Of several beside the manifest, the first that has the package, a pylock.toml last: it is made from another one. Of
     * those that 3.0.0 read it is the first of all, as it was, whatever that has.
     */
    const inPlace = locks.filter(candidate => candidate.ecosystem === manifest.ecosystem && candidate.dir === manifest.dir);
    const earlier = inPlace.find(candidate => !RESOLVED_LOCKS[baseName(candidate.path)]);
    const beside = inPlace.filter(candidate => candidate === earlier || RESOLVED_LOCKS[baseName(candidate.path)])
      .sort((a, b) => Number(baseName(a.path) === 'pylock.toml') - Number(baseName(b.path) === 'pylock.toml'));
    const nearest = beside.find(candidate => candidate.entries.length) || beside[0] ||
      locks.find(candidate => above(candidate) && candidate.workspaces && candidate.workspaces.includes(workspaceDir(candidate))) ||
      locks.filter(candidate => above(candidate) && candidate.workspaces === null).sort((a, b) => b.dir.length - a.dir.length)[0];
    /* No workspace lies deeper, and each step up to the root is asked for each package. */
    const tooDeep = manifest.dir.split('/').length > 64;
    for (const declared of manifest.packages) {
      const key = nameKey(manifest.ecosystem, declared.name);
      const spec = String(declared.spec || '').trim();
      const lock = beside.find(candidate => candidate.versions.has(key)) ?? nearest;
      const place = `node_modules/${declared.alias ?? declared.name}`;
      /* What is made from pyproject.toml or a Pipfile says nothing of a list of requirements beside it. As 3.0.0 did, those of Poetry's and Pipenv's are followed from it all the same. */
      const ofAnother = Boolean(lock && lock.dir === manifest.dir && isRequirements(declared.path));
      if (lock && !(ofAnother && RESOLVED_LOCKS[baseName(lock.path)])) lock.declared.push({ name: declared.name, dev: Boolean(declared.dev) });
      let installed: Installed | null | undefined = lock ? lock.locations.get(place) ?? installedFor(lock, key, spec) : null;
      if (lock && (ofAnother || (lock.dir !== manifest.dir && !lock.workspaces))) {
        /* That lock cannot prove it installed this manifest, so an exact pin it did not install stands. */
        const pin = installed && exactVersion(spec, manifest.ecosystem);
        if (installed && pin && pin !== installed.version) installed = null;
      } else if (lock && lock.dir !== manifest.dir) {
        /* A linked npm workspace resolves its own nested install before walking up to the root. */
        let dir = workspaceDir(lock);
        installed = null;
        while (!tooDeep) {
          installed = lock.locations.get(`${dir ? `${dir}/` : ''}${place}`);
          if (installed || !dir) break;
          dir = dirName(dir);
        }
      }
      const base = { ecosystem: manifest.ecosystem, name: declared.name, path: declared.path, line: declared.line, direct: true, dev: Boolean(declared.dev) };
      if (installed && lock) {
        /* Under an alias or an override, the package that is there. */
        const name = nameKey(manifest.ecosystem, installed.name) !== key ? installed.name : declared.name;
        listed.push({ ...base, name, version: installed.version, source: 'lock', lock: lock.path, license: installed.license || null });
        continue;
      }
      const pinned = exactVersion(spec, manifest.ecosystem);
      if (pinned) { listed.push({ ...base, version: pinned, source: 'pin' }); continue; }
      const floor = rangeFloor(spec, manifest.ecosystem);
      if (floor) listed.push({ ...base, version: floor, source: 'range', range: spec });
    }
  }
  /* A package that is listed for development is only for that where production does not need it all the same. */
  const needs = new Map(locks.map(lock => [lock.path, needsOf(lock)]));
  const direct = listed.map((entry): InventoryEntry => (entry.dev && entry.lock !== undefined && needs.get(entry.lock)?.hasVersion(entry.name, entry.version) ? { ...entry, dev: false } : entry));
  const shown = new Map<string, { dev: boolean; readonly locks: Set<string> }>();
  for (const entry of direct) {
    if (entry.lock === undefined) continue;
    const key = advisoryKey(entry);
    const known = shown.get(key) ?? { dev: true, locks: new Set() };
    known.dev = known.dev && entry.dev;
    known.locks.add(entry.lock);
    shown.set(key, known);
  }
  const brought = locks.flatMap(lock => {
    /* A lockfile with no manifest beside it (go.mod is both) still says which packages were asked for. */
    const asked = !lock.declared.length && lock.roots ? new Set(lock.roots.map(root => nameKey(lock.ecosystem, root.name))) : null;
    return lock.entries.flatMap((entry): InventoryEntry[] => {
      const known = shown.get(advisoryKey({ ecosystem: lock.ecosystem, name: entry.name, version: entry.version }));
      /* A manifest's own line has it already, unless that is for development and this lockfile is another project's, which needs it. */
      if (known && (known.locks.has(lock.path) || !known.dev || entry.dev)) return [];
      return [{ ecosystem: lock.ecosystem, name: entry.name, version: entry.version, path: lock.path, line: entry.line, direct: Boolean(asked?.has(nameKey(lock.ecosystem, entry.name))),
        dev: entry.dev, source: 'lock', lock: lock.path, license: entry.license || null }];
    });
  });
  const rows = new Map<string, InventoryEntry>();
  for (const entry of [...direct, ...brought]) {
    const key = `${advisoryKey(entry)}\0${entry.path}`;
    const known = rows.get(key);
    /* A version starts with a digit; Go writes a v before it. */
    if (!known && /^v?\d/.test(entry.version)) rows.set(key, entry);
    /* What one file names twice is for development only where it says so both times. */
    else if (known?.dev && !entry.dev) rows.set(key, { ...known, dev: false });
  }
  const inventory = [...rows.values()].sort((a, b) => Number(b.direct) - Number(a.direct));

  const graphs = new Map<string, LockGraph>();
  for (const lock of locks) {
    const requires = new Map<string, Set<string>>();
    const names = new Map<string, string>();
    for (const entry of lock.entries) {
      const key = nameKey(lock.ecosystem, entry.name);
      names.set(key, entry.name);
      let required = requires.get(key);
      if (!required) { required = new Set(); requires.set(key, required); }
      for (const name of entry.requires || []) required.add(nameKey(lock.ecosystem, name));
    }
    /* What the project asked for: its manifests, else what the lockfile itself records. */
    const rootList = lock.declared.length ? lock.declared : lock.roots || [];
    const roots = new Map<string, LockRoot>();
    for (const root of rootList) {
      const key = nameKey(lock.ecosystem, root.name);
      const known = roots.get(key);
      roots.set(key, { name: root.name, dev: root.dev && (!known || known.dev) && !needs.get(lock.path)?.hasName(key) });
    }
    const namespaces = new Map<string, string[]>();
    for (const entry of lock.entries) if (Array.isArray(entry.namespaces) && entry.namespaces.length) namespaces.set(nameKey(lock.ecosystem, entry.name), entry.namespaces);
    graphs.set(lock.path, { ecosystem: lock.ecosystem, requires, names, roots, namespaces, linked: !lock.flat && [...requires.values()].some(set => set.size > 0) });
  }
  const npmWorkspaces = new Map(locks.flatMap((lock): [string, string[]][] => (lock.ecosystem === 'npm' && lock.workspaces ? [[lock.dir, lock.workspaces]] : [])));
  return { inventory, graphs, setAside, npmWorkspaces };
}

export function dependencyInventory(files: readonly DependencyFile[]): InventoryEntry[] {
  return readDependencies(files).inventory;
}

/*
 * The dependencies the project asked for that bring this package in, and
 * the shortest chain from one of them to it. Walked up from the package, so
 * the cost is the part of the graph above it, never the whole lockfile.
 */
/* The dependencies that bring a package in, and the shortest chain from one of them to it. */
export interface Introduced {
  readonly roots: LockRoot[];
  readonly chain: string[];
}
export function introducedThrough(graph: LockGraph | null | undefined, name: string): Introduced | null {
  if (!graph || !graph.linked || !graph.roots.size) return null;
  let parents = graph.parents;
  if (!parents) {
    parents = new Map();
    for (const [parent, children] of graph.requires) {
      for (const child of children) {
        let list = parents.get(child);
        if (!list) { list = []; parents.set(child, list); }
        list.push(parent);
      }
    }
    graph.parents = parents;
  }
  const start = nameKey(graph.ecosystem, name);
  const below = new Map<string, string | null>([[start, null]]);
  const queue = [start];
  const found: string[] = [];
  for (const node of queue) {
    if (node !== start && graph.roots.has(node)) { found.push(node); continue; }
    for (const parent of parents.get(node) || []) {
      if (below.has(parent)) continue;
      below.set(parent, node);
      queue.push(parent);
    }
  }
  if (!found.length) return { roots: [], chain: [] };
  const chain: string[] = [];
  for (let node: string | null | undefined = found[0]; node !== null && node !== undefined && chain.length < 8; node = below.get(node)) chain.push(graph.names.get(node) || node);
  return { roots: found.flatMap(key => { const root = graph.roots.get(key); return root ? [{ name: root.name, dev: root.dev }] : []; }), chain };
}

export function advisoryKey(entry: { readonly ecosystem: string; readonly name: unknown; readonly version: string }): string {
  return `${entry.ecosystem}:${nameKey(entry.ecosystem, entry.name)}@${entry.version}`;
}

/* ---- Look-alike names ---------------------------------------------------------- */

/* Optimal string alignment distance, stopping early past one edit. */
function withinOneEdit(a: string, b: string): boolean {
  if (Math.abs(a.length - b.length) > 1) return false;
  /* The distance table, row by row in one array: cell (i, j) is the distance between a's first i letters and b's first j. */
  const width = b.length + 1;
  const rows = new Array<number>((a.length + 1) * width).fill(0);
  const cell = (i: number, j: number): number => rows[i * width + j] ?? 0;
  for (let i = 0; i <= a.length; i += 1) rows[i * width] = i;
  for (let j = 1; j <= b.length; j += 1) rows[j] = j;
  for (let i = 1; i <= a.length; i += 1) {
    for (let j = 1; j <= b.length; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let distance = Math.min(cell(i - 1, j) + 1, cell(i, j - 1) + 1, cell(i - 1, j - 1) + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) distance = Math.min(distance, cell(i - 2, j - 2) + 1);
      rows[i * width + j] = distance;
    }
  }
  return cell(a.length, b.length) === 1;
}

const POPULAR_SETS: ReadonlyMap<string, readonly string[]> = new Map([
  ['npm', Object.freeze(POPULAR.NPM.map(name => name.toLowerCase()))],
  ['pypi', Object.freeze(POPULAR.PYPI.map(normalizePypi))]
]);

/* A declared name one keystroke from a popular one, or the same letters with the separators moved. */
export function lookAlike(ecosystem: string, name: string): string | null {
  if (ecosystem === 'npm' && name.startsWith('@')) return null;
  const candidate = nameKey(ecosystem, name);
  const popular = POPULAR_SETS.get(ecosystem);
  if (!popular || popular.includes(candidate) || candidate.length < 5) return null;
  const squash = (value: string): string => value.replace(/[-_.]/g, '');
  return popular.find(target => target.length >= 5 && (withinOneEdit(candidate, target) || (squash(candidate) === squash(target)))) || null;
}

/* PEP 503: the name PyPI answers to. */
export function normalizePypi(name: unknown): string {
  return String(name).toLowerCase().replace(/[-_.]+/g, '-');
}

export function packageKey(entry: { readonly ecosystem: string; readonly name: string }): string {
  return `${entry.ecosystem}:${entry.ecosystem === 'pypi' ? normalizePypi(entry.name) : entry.name.toLowerCase()}`;
}
export function dedupePackages<T extends { readonly ecosystem: string; readonly name: string }>(packages: readonly T[]): T[] {
  const out = new Map<string, T>();
  for (const entry of packages) if (!out.has(packageKey(entry))) out.set(packageKey(entry), entry);
  return [...out.values()];
}
