import { fieldsOf, isFields, lookupTable, read } from '../../../platform/values/fields.ts';
import { DEEPEST, TomlTables, isTable, listOf, tableOf, textOf, tomlOf, type Toml, type TomlTable } from './toml.ts';
import type { LockRoot } from './ecosystems.ts';
import type { Installed, LockParse, LockParser } from './dependencies.ts';

/*
 * Lockfiles that say what is resolved and had no reader: uv's and PDM's, Python's own (PEP 751, pylock.toml), and Bun's
 * text one. Three are TOML and one is JSON with comments and trailing commas.
 *
 * As in ecosystems.ts, a package from a local path, a git source or an address is left out: an advisory is asked about a
 * version of a registry's package alone. A file that is not well formed, one an unfinished merge was left in for instance,
 * is not read in part: it gives nothing. Each reader says whether it read the file whole, for the caller to pass on: a file
 * that gives nothing, or a registry's package that is in it without a version, is something the inventory lacks.
 * Everything here is one pass over the text, whatever the text is; nothing goes back, and nothing nests deeper than it may.
 */
const NOTHING: LockParse = Object.freeze({ entries: [], roots: null, whole: false });

/*
 * The packages of a lockfile: its list of the name `list`, which may be empty. Null for a file that is no lockfile of its
 * kind: not TOML, without the `mark` that each one has, or with a list of headings by another name and none by this.
 */
function lockOf(text: string, list: string, mark: string): { readonly root: TomlTable; readonly packages: readonly TomlTable[] } | null {
  const root = tomlOf(text);
  if (!root?.has(mark)) return null;
  const found = root.get(list) ?? [];
  if (!root.has(list) && [...root.values()].some(value => value instanceof TomlTables)) return null;
  return Array.isArray(found) && found.every(isTable) ? { root, packages: found } : null;
}

/* ---- What only development needs ------------------------------------------------------ */

/* No name of a package and no directory of a workspace is longer. Each is joined to others, so one that is costs as often as it is joined. */
const LONGEST_NAME = 256;
/* PyPI's names as one another: `Zope.Interface`, `zope_interface` and `zope-interface` are one. Groups and extras are written the same way. */
export const pypiKey = (name: string): string => name.slice(0, LONGEST_NAME).toLowerCase().replace(/[-_.]+/g, '-');
/*
 * The one group that uv and PDM keep for development themselves: what `uv add --dev` and `pdm add -d` add to, and what
 * `uv sync --no-dev` leaves out. What another group or an extra is for, no lockfile says, and its name does not prove it:
 * `docs` was what two published sites were made with. What only such a group brings in keeps its full weight.
 */
const DEVELOPMENT_GROUP = 'dev';
export const isDevelopmentGroup = (name: string): boolean => pypiKey(name) === DEVELOPMENT_GROUP;
/* The groups that a pyproject.toml says are for development: that one, where it is a group and not an extra, and all that stand in PDM's own table of them. */
export function developmentGroups(manifest: string | undefined): ReadonlySet<string> {
  const root = manifest === undefined ? null : tomlOf(manifest);
  const pdm = tableOf(tableOf(tableOf(root?.get('tool')).get('pdm')).get('dev-dependencies'));
  return new Set([...[...tableOf(root?.get('dependency-groups')).keys()].filter(isDevelopmentGroup), ...pdm.keys()].map(pypiKey));
}

/* A package as the graph has it, or an extra of one: what it needs, and its entry, which one from git or from a path has none of. */
interface Node { readonly key: string; readonly needs: readonly string[]; readonly entry: Installed | null }
/* What a project asks for, by the key of a node. */
interface Asked { readonly key: string; readonly dev: boolean }
const idOf = ({ name, version }: Installed): string => `${name}@${version}`;
/* One version may stand in a file several times, by several names or for several extras: it is development's where each one is. */
function agreed(entries: Installed[]): Installed[] {
  const needed = new Set(entries.filter(entry => !entry.dev).map(idOf));
  entries.forEach(entry => { entry.dev = !needed.has(idOf(entry)); });
  return entries;
}
/*
 * The packages of the nodes, each marked where only a development root brings it in, through whatever packages. By key:
 * where a name is there in two versions, and what the project itself needs reaches one of them, both count as the
 * project's, which says too much of one rather than too little.
 */
function entriesOf(nodes: readonly Node[], asked: readonly Asked[]): Installed[] {
  const needs = new Map<string, string[]>();
  nodes.forEach(node => {
    const known = needs.get(node.key) ?? [];
    node.needs.forEach(key => { known.push(key); });
    needs.set(node.key, known);
  });
  const reached = (dev: boolean): ReadonlySet<string> => {
    const seen = new Set(asked.filter(one => one.dev === dev).map(one => one.key));
    /* A set gives what is added while it is walked. */
    seen.forEach(key => needs.get(key)?.forEach(next => seen.add(next)));
    return seen;
  };
  const [own, development] = [reached(false), reached(true)];
  return agreed(nodes.flatMap(({ key, entry }) => (entry ? [{ ...entry, dev: development.has(key) && !own.has(key) }] : [])));
}

/* ---- uv -------------------------------------------------------------------------------- */

const namesIn = (value: Toml | undefined): string[] => listOf(value).flatMap(one => textOf(tableOf(one).get('name')) || []);
const allBelow = (value: Toml | undefined): Toml[] => [...tableOf(value).values()].flatMap(list => [...listOf(list)]);
/*
 * What a list asks for: each package, and each extra of it that it asks for, `uvicorn` and `standard` of it, as nodes of
 * their own. What a package needs has them as `extra`, and what the manifest's table asks for as `extras`.
 */
const needsIn = (value: Toml | undefined): string[] => listOf(value).flatMap(one => {
  const key = pypiKey(textOf(tableOf(one).get('name')));
  return [key, ...['extra', 'extras'].flatMap(field => listOf(tableOf(one).get(field))).map(extra => `${key}\0${pypiKey(textOf(extra))}`)];
});
/* The project's own code: the project itself or a member of its workspace. */
const OWN_CODE = ['virtual', 'editable', 'directory'];

/*
 * uv.lock: every package with its source, the project among them, which names what it asks for itself and by group. The
 * groups of a workspace that is no project itself stand in the manifest's table. Not whole where a package that another
 * needs is not in it, as after a merge that took one side of each: uv refuses such a file.
 */
function uvLockEntries(text: string): LockParse {
  const lock = lockOf(text, 'package', 'version');
  if (!lock) return NOTHING;
  const roots: LockRoot[] = [];
  const asked: Asked[] = [];
  const own = new Set<string>();
  const ask = (dev: boolean, value: Toml | undefined): void => {
    needsIn(value).forEach(key => { asked.push({ key, dev }); });
    namesIn(value).forEach(name => { roots.push({ name, dev }); });
  };
  const askGroups = (value: Toml | undefined): void => { tableOf(value).forEach((list, group) => { ask(isDevelopmentGroup(group), list); }); };
  const nodes = lock.packages.flatMap((table): Node[] => {
    const [name, version, source] = [textOf(table.get('name')), textOf(table.get('version')), tableOf(table.get('source'))];
    const [key, needed, extras] = [pypiKey(name), table.get('dependencies'), [...tableOf(table.get('optional-dependencies'))]];
    if (OWN_CODE.some(kind => source.has(kind))) {
      own.add(key);
      ask(false, needed);
      /* An extra is a feature that whoever installs the project may ask for, whatever its name is. */
      extras.forEach(([, list]) => { ask(false, list); });
      askGroups(table.get('dev-dependencies'));
    }
    const requires = [...namesIn(needed), ...extras.flatMap(([, list]) => namesIn(list))];
    const entry = source.has('registry') && name && version ? { name, version, line: table.line, dev: false, top: false, requires } : null;
    return [{ key, needs: needsIn(needed), entry }, ...extras.map(([extra, list]) => ({ key: `${key}\0${pypiKey(extra)}`, needs: needsIn(list), entry: null }))];
  });
  const manifest = tableOf(lock.root.get('manifest'));
  ask(false, manifest.get('requirements'));
  askGroups(manifest.get('dependency-groups'));
  const others = roots.filter(root => !own.has(pypiKey(root.name)));
  /* A package by its name, and by its version too: what needs one of several names which. */
  const known = new Set(lock.packages.flatMap(table => [pypiKey(textOf(table.get('name'))), `${pypiKey(textOf(table.get('name')))}@${textOf(table.get('version'))}`]));
  const isKnown = (one: Toml): boolean => {
    const [key, version] = [pypiKey(textOf(tableOf(one).get('name'))), textOf(tableOf(one).get('version'))];
    return known.has(version ? `${key}@${version}` : key);
  };
  const whole = lock.packages.every(table => {
    const source = tableOf(table.get('source'));
    return textOf(table.get('name')) && source.size && (!source.has('registry') || textOf(table.get('version')))
      && [...listOf(table.get('dependencies')), ...allBelow(table.get('optional-dependencies')), ...allBelow(table.get('dev-dependencies'))].every(isKnown);
    /* What the manifest's table asks for on a condition may be left out for good: no system may ever meet it. */
  }) && allBelow(manifest.get('dependency-groups')).every(one => tableOf(one).has('marker') || known.has(pypiKey(textOf(tableOf(one).get('name')))));
  return { entries: entriesOf(nodes, asked), roots: others.length ? others : null, whole, tells: true };
}

/* ---- PDM and PEP 751 --------------------------------------------------------------------- */

/* Every package of a file that names no source where it is an index; whole where each of those has a name and a version. */
function indexed(packages: readonly TomlTable[] | undefined, elsewhere: readonly string[], more: (table: TomlTable) => Pick<Installed, 'dev' | 'requires'>): LockParse {
  if (!packages) return NOTHING;
  const fromIndex = packages.filter(table => !elsewhere.some(key => table.has(key)));
  const entries = fromIndex.flatMap((table): Installed[] => {
    const [name, version] = [textOf(table.get('name')), textOf(table.get('version'))];
    return name && version ? [{ name, version, line: table.line, top: false, ...more(table) }] : [];
  });
  return { entries: agreed(entries), roots: null, whole: entries.length === fromIndex.length, tells: true };
}

/* The name a requirement begins with: `psycopg` of `psycopg[binary]>=3.1; os_name == "nt"`, and none of `-e ./here`. */
const REQUIREMENT_NAME = /^[A-Za-z0-9][\w.-]*/;
/*
 * pdm.lock: every package once for each set of extras, and the groups that bring it in, an extra being one of them too.
 * Which of them are for development the pyproject.toml beside it says; without one that is not known.
 */
const pdmLockEntries = (text: string, manifest?: string): LockParse => {
  const forDevelopment = developmentGroups(manifest);
  return indexed(lockOf(text, 'package', 'metadata')?.packages, ['git', 'hg', 'svn', 'bzr', 'url', 'path'], table => {
    const groups = listOf(table.get('groups'));
    return { dev: groups.length > 0 && groups.every(group => forDevelopment.has(pypiKey(textOf(group)))), requires: listOf(table.get('dependencies')).flatMap(one => REQUIREMENT_NAME.exec(textOf(one))?.[0] ?? []) };
  });
};
/* pylock.toml: every package. Which are for development it does not say. */
const pylockEntries = (text: string): LockParse => indexed(lockOf(text, 'packages', 'lock-version')?.packages, ['vcs', 'directory', 'archive'],
  table => ({ dev: false, requires: namesIn(table.get('dependencies')) }));

/* ---- Bun ------------------------------------------------------------------------------- */

/*
 * JSON without its comments and the commas before a closing bracket. Null where it goes deeper than a lockfile does, or
 * one object has a key twice, as a merge that kept both sides leaves it.
 */
function strictJson(text: string): string | null {
  const kept: string[] = [];
  let from = 0;
  let at = 0;
  /* Where in `kept` the last comma stands, while nothing but blanks and comments followed it. */
  let comma = -1;
  /* The keys of each object that is open, and null for a list; and the last string, which is a key where a colon follows. */
  const open: (Set<string> | null)[] = [];
  let string = '';
  const keep = (to: number): void => { if (to > from) kept.push(text.slice(from, to)); from = to; };
  const past = (end: string, start: number): number => { const found = text.indexOf(end, start); return found < 0 ? text.length : found + end.length; };
  while (at < text.length) {
    const char = text.charAt(at);
    const next = text.charAt(at + 1);
    if (char === '"') {
      const start = at;
      comma = -1;
      at += 1;
      while (at < text.length && text.charAt(at) !== '"') at += text.charAt(at) === '\\' ? 2 : 1;
      at += 1;
      string = text.slice(start, at);
    } else if (char === '/' && (next === '/' || next === '*')) {
      keep(at);
      at = next === '/' ? past('\n', at) : past('*/', at + 2);
      from = at;
    } else if (char === ',') {
      keep(at);
      at += 1;
      comma = kept.length;
      keep(at);
    } else {
      if (comma >= 0 && (char === ']' || char === '}')) kept[comma] = '';
      if (!/\s/.test(char)) comma = -1;
      if (char === '{' || char === '[') {
        if (open.length === DEEPEST) return null;
        open.push(char === '{' ? new Set() : null);
      }
      else if (char === '}' || char === ']') open.pop();
      else if (char === ':') {
        const keys = open.at(-1);
        if (keys?.has(string)) return null;
        keys?.add(string);
      }
      at += 1;
    }
  }
  keep(text.length);
  return kept.join('');
}
function bunLock(text: string): unknown {
  const strict = strictJson(text);
  try { return strict === null ? null : JSON.parse(strict); } catch { return null; }
}

/* The packages of a place in the tree, one below the other: `express/debug` is two, and so is `@dev/one/lodash`. */
function placeOf(key: string): string[] {
  const names: string[] = [];
  let scope = '';
  key.split('/').forEach(part => {
    if (!scope && part.startsWith('@')) { scope = part; return; }
    names.push(scope ? `${scope}/${part}` : part);
    scope = '';
  });
  return names;
}
const keysOf = (value: unknown, field: string): string[] => Object.keys(fieldsOf(read(value, field)));
/* The line a package stands on: `    "@types/node": ["@types/node@20.19.43", …`. Not a workspace's: `    "packages/one": {`. */
const PACKAGE_LINE = /^ {4}"([^"]+)": \[/;
/* What a project or a package has to have beside it: its peers but for those that it can do without. */
function peersOf(value: unknown): string[] {
  const optional = read(value, 'optionalPeers');
  const without = new Set<unknown>(Array.isArray(optional) ? optional : []);
  return keysOf(value, 'peerDependencies').filter(name => !without.has(name));
}
/* A registry's version: `1.2.3`, `4.0.0-rc.1`, `1.0.0+build.5`. Not an address or a path: `github:a/b#0`, `3rdparty/a-1.0.0.tgz`. */
const REGISTRY_VERSION = /^\d+\.\d+\.\d+(?:[-+][\w.+-]*)?$/;
/* What a package has instead that is from no registry: `workspace:packages/a`, `github:a/b#0`, `lib/a.tgz`, `root:`. Not `latest` or nothing. */
const ELSEWHERE = /[:/]|\.(?:tgz|tar\.gz)$/;
/* `@types/node@20.19.43`: the name and what comes after the second sign, the first being a scope's. */
const ROW = /^(@?[^@]+)@(.*)$/s;

/*
 * bun.lock: each package under its place in node_modules, and what each workspace asks for. Not whole where a package is
 * nowhere in it that a workspace or another package cannot do without: Bun refuses such a file.
 */
function bunLockEntries(text: string): LockParse {
  const lock = bunLock(text);
  const [workspaces, listed] = [read(lock, 'workspaces'), read(lock, 'packages') ?? {}];
  const rows = Object.entries(fieldsOf(listed)).map(([key, row]) => {
    const [resolved, ...more]: readonly unknown[] = Array.isArray(row) ? row : [];
    const [, name = '', version = ''] = ROW.exec(typeof resolved === 'string' ? resolved : '') ?? [];
    return { key, name, version, told: more.find(isFields) };
  });
  const isLock = typeof read(lock, 'lockfileVersion') === 'number' && isFields(listed) && !Array.isArray(listed);
  if (!isLock || rows.some(({ name, version }) => !name || !(REGISTRY_VERSION.test(version) || ELSEWHERE.test(version)))) return NOTHING;
  const lines = new Map<string, number>();
  text.split('\n').forEach((line, index) => {
    const key = PACKAGE_LINE.exec(line)?.[1];
    if (key !== undefined) lines.set(key, index + 1);
  });
  const projects = Object.entries(fieldsOf(workspaces));
  if (projects.some(([dir]) => dir.length > LONGEST_NAME)) return NOTHING;
  /* A member of the workspace, by its name: where it is. */
  const members = new Map(projects.flatMap(([dir, project]): [string, string][] => {
    const name = read(project, 'name');
    return dir && typeof name === 'string' ? [[name, dir]] : [];
  }));
  /* What is asked for by the name of a member may be a package of the registry too, at a version that the member is not. */
  const asked = projects.flatMap(([, project]) => [
    ...[...keysOf(project, 'dependencies'), ...keysOf(project, 'optionalDependencies'), ...peersOf(project)].map(name => ({ name, dev: false })),
    ...keysOf(project, 'devDependencies').map(name => ({ name, dev: true }))
  ]);
  const roots = asked.filter(root => !members.has(root.name));
  const nodes = rows.map(({ key, name, version, told }): Node => {
    const place = placeOf(key);
    const member = place.length > 1 ? members.get(place[0] ?? '') : undefined;
    const location = member === undefined ? `node_modules/${place.join('/node_modules/')}` : `${member}/node_modules/${place.slice(1).join('/node_modules/')}`;
    const requires = [...keysOf(told, 'dependencies'), ...keysOf(told, 'optionalDependencies')];
    const entry = REGISTRY_VERSION.test(version) ? { name, version, location, line: lines.get(key) ?? 1, dev: false, top: key === name, requires } : null;
    return { key: place.at(-1) ?? name, needs: [...requires, ...peersOf(told)], entry };
  });
  /* What one cannot do without is at the top, below it, or below one that it is below. */
  const placed = new Set(rows.map(({ key }) => key));
  const reaches = (place: readonly string[], names: readonly string[]): boolean => {
    if (place.length > DEEPEST) return false;
    const above = place.map((_, at) => place.slice(0, at + 1).join('/'));
    return names.every(name => placed.has(name) || above.some(key => placed.has(`${key}/${name}`)));
  };
  const isWhole = projects.every(([, project]) => {
    const name = read(project, 'name');
    return reaches(typeof name === 'string' ? [name] : [], [...keysOf(project, 'dependencies'), ...keysOf(project, 'devDependencies')]);
  }) && rows.every(({ key, told }) => reaches(placeOf(key), keysOf(told, 'dependencies')));
  if (!isWhole) return NOTHING;
  return {
    entries: entriesOf(nodes, asked.map(({ name, dev }) => ({ key: name, dev }))), roots: roots.length ? roots : null,
    workspaces: projects.flatMap(([dir]) => (dir ? [dir] : [])), whole: true, tells: true
  };
}

export const RESOLVED_LOCKS = lookupTable<Record<string, readonly [string, LockParser]>>({
  'uv.lock': ['pypi', uvLockEntries],
  'pdm.lock': ['pypi', pdmLockEntries],
  'pylock.toml': ['pypi', pylockEntries],
  'bun.lock': ['npm', bunLockEntries]
});
