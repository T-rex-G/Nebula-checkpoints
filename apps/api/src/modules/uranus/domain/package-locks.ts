import { fieldsOf, read } from '../../../platform/values/fields.ts';
import { parseJson } from './audit-text.ts';
import { lineCounter, linesOf, quotedPlaces } from './manifest-text.ts';
import type { LockRoot } from './ecosystems.ts';
import type { Installed, LockParse } from './dependencies.ts';

/*
 * What the lockfiles of npm, Yarn, pnpm, Poetry and Pipenv say is resolved: name, version, the line it is on, and whether
 * only development needs it where the format says so. Each reads the format's stable shape and skips what it does not
 * recognise; an entry that is not read is a package not checked, which coverage says (`whole`), never a guess.
 *
 * A package that is installed under another name, an alias, is the one that is there: its own name is what an advisory is
 * about. Where the format records them, each has what it requires by name, and the file what the project itself asked for:
 * they let a vulnerability be traced to the dependency that brought it in.
 */

/* `npm:@scope/real@1.2.3` and `npm:real@>=1 <3`: the package that stands behind an alias. Not `npm:^1.2.3`, which is Yarn's word for a registry's version. */
export const ALIAS = /^npm:(@?[^@\s]+)@([^@]+)$/;
/* The packages that a record lists by name, `{"a": "^1", "old-b": "npm:b@^1"}`: `a` and `b`. */
const requiredNames = (...maps: unknown[]): string[] => [...new Set(maps.flatMap(map => (map && typeof map === 'object'
  ? Object.entries(map).map(([name, range]) => ALIAS.exec(String(range))?.[1] ?? name) : [])))];

/* ---- npm --------------------------------------------------------------------------- */

const NODE_MODULES = 'node_modules/';
/*
 * npm marks what is there for development alone (`dev`), and leaves the mark away where the project needs it too, whatever
 * the manifest lists it under.
 */
export function packageLockEntries(text: string): LockParse {
  const lock = parseJson(text);
  if (!lock || typeof lock !== 'object') return { entries: [], roots: null };
  const packages = read(lock, 'packages');
  return packages && typeof packages === 'object' ? treeEntries(text, packages) : nestedEntries(text, read(lock, 'dependencies'));
}
/* Lockfile 2 and 3: every package by its place, the project itself at none. */
function treeEntries(text: string, packages: unknown): LockParse {
  const lines = new Map<string, number>();
  linesOf(text).forEach((line, index) => {
    const key = /^\s*"(node_modules\/[^"]+)"\s*:\s*\{/.exec(line)?.[1];
    if (key !== undefined && !lines.has(key)) lines.set(key, index + 1);
  });
  const listed = Object.entries(fieldsOf(packages));
  const workspaces = listed.flatMap(([, entry]) => {
    const resolved = read(entry, 'resolved');
    const dir = read(entry, 'link') === true && typeof resolved === 'string' ? resolved.replace(/^\.\//, '') : '';
    return dir && !dir.startsWith('/') && !dir.split('/').includes('..') ? [dir] : [];
  });
  const root = read(packages, '');
  const roots = root && typeof root === 'object'
    ? [...requiredNames(read(root, 'dependencies'), read(root, 'optionalDependencies')).map(name => ({ name, dev: false })), ...requiredNames(read(root, 'devDependencies')).map(name => ({ name, dev: true }))]
    : null;
  const entries = listed.flatMap(([key, entry]): Installed[] => {
    const version = read(entry, 'version');
    /* Workspace package records describe local projects, not resolved registry components. */
    if (!key.includes(NODE_MODULES) || read(entry, 'link') || typeof version !== 'string') return [];
    const declaredName = read(entry, 'name');
    const name = typeof declaredName === 'string' && declaredName ? declaredName : key.slice(key.lastIndexOf(NODE_MODULES) + NODE_MODULES.length);
    const license = read(entry, 'license');
    return [{ name, version, location: key, line: lines.get(key) || 1, dev: Boolean(read(entry, 'dev')), top: key === `${NODE_MODULES}${name}`,
      requires: requiredNames(read(entry, 'dependencies'), read(entry, 'optionalDependencies')), license: typeof license === 'string' ? license.slice(0, 120) : null }];
  });
  return { entries, roots, workspaces, tells: true };
}
/* Lockfile 1: each package with what lies in its own node_modules. */
function nestedEntries(text: string, dependencies: unknown): LockParse {
  const found: { readonly key: string; readonly entry: unknown; readonly version: string; readonly top: boolean }[] = [];
  const open = [{ level: dependencies, top: true }];
  for (const { level, top } of open) {
    for (const [key, entry] of Object.entries(fieldsOf(level))) {
      const version = read(entry, 'version');
      if (!entry || typeof version !== 'string' || /^(file|link|git|github|https?):/.test(version)) continue;
      found.push({ key, entry, version, top });
      const nested = read(entry, 'dependencies');
      if (nested) open.push({ level: nested, top: false });
    }
  }
  const places = quotedPlaces(text, found.map(({ key }) => key));
  const lineOf = lineCounter(text);
  const entries = found.map(({ key, entry, version, top }): Installed => {
    const [, name = key, real = version] = ALIAS.exec(version) ?? [];
    return { name, version: real, line: lineOf(places.get(key) ?? 0), dev: Boolean(read(entry, 'dev')), top, requires: requiredNames(read(entry, 'requires')) };
  });
  return { entries, roots: null, tells: true };
}

/* ---- Yarn ---------------------------------------------------------------------------- */

/* A package name as a YAML or yarn key writes it: quoted or not, with a range or a version after it. */
const LOCK_DEP_LINE = /^\s+['"]?((?:@[^@/\s'"]+\/)?[^@\s'":]+)['"]?:?\s+\S/;
/* The same name as a YAML map key, whatever follows it. */
const LOCK_KEY_LINE = /^\s+['"]?((?:@[^@/\s'"]+\/)?[^@\s'":]+)['"]?:/;
/* What a package is asked for by, `lodash@^4.17.21`, `"@babel/core@npm:^7.0.0, @babel/core@npm:^7.1.0"`: the name, and the rest. */
const YARN_HEADER = /^"?((?:@[^@/\s"]+\/)?[^@\s",]+)@(.*)$/;
/* `real@npm:1.2.3` and `"@scope/real@npm:1.2.3"`, as Yarn 2 and later write what a package resolved to. */
const YARN_RESOLUTION = /^\s{2}resolution:\s+"?(@?[^@"\s]+)@npm:/;

interface YarnEntry { readonly alias: string; readonly requires: string[]; name: string; version: string | null; readonly line: number }
/*
 * yarn.lock, of Yarn 1 and later. It does not say what only development needs. Whole where it is one, and each heading of
 * it gave a package, a member of the workspace, or one that comes from no registry.
 */
export function yarnLockEntries(text: string): LockParse {
  const found: YarnEntry[] = [];
  let current: YarnEntry | null = null;
  let listing = false;
  let isKnown = true;
  linesOf(text).forEach((line, index) => {
    if (/^\S/.test(line)) {
      /* A key past 1,024 signs goes before its colon, `? "a@npm:^1, …"`, and the colon has the next line to itself. */
      if (line.trimEnd() === ':') return;
      current = null;
      listing = false;
      const heading = line.replace(/^\? /, '').trimEnd().replace(/:$/, '');
      if (heading.startsWith('#') || heading === '__metadata') return;
      const [, alias, asked = ''] = YARN_HEADER.exec(heading) ?? [];
      if (alias === undefined) { isKnown = false; return; }
      /* Of several ways to ask, the first; Yarn 1 keeps the real name of an alias nowhere else. */
      const name = ALIAS.exec((asked.split(',')[0] ?? '').replace(/"$/, ''))?.[1] ?? alias;
      current = { alias, name, version: null, requires: [], line: index + 1 };
      found.push(current);
      return;
    }
    if (!current) return;
    const version = /^\s{2}version:?\s+"?([^"\s]+)"?\s*$/.exec(line);
    if (version) { current.version = version[1] ?? ''; listing = false; return; }
    if (/^\s{2}\S/.test(line)) {
      current.name = YARN_RESOLUTION.exec(line)?.[1] ?? current.name;
      listing = /^\s{2}(dependencies|optionalDependencies):\s*$/.test(line);
      return;
    }
    const dep = listing && /^\s{4}\S/.test(line) && LOCK_DEP_LINE.exec(line);
    if (dep) current.requires.push(dep[1] ?? '');
  });
  const real = new Map(found.map(({ alias, name }) => [alias, name]));
  const entries = found.flatMap(({ name, version, line, requires }): Installed[] => (version && version !== '0.0.0-use.local'
    ? [{ name, version, line, dev: false, top: false, requires: requires.map(one => real.get(one) ?? one) }] : []));
  /* The mark of its kind, which a tool may have taken away with the other comments. */
  const isLock = /^(?:# yarn lockfile v\d|__metadata:)/m.test(text) || entries.length > 0;
  return { entries, roots: null, whole: isLock && isKnown && found.every(({ version }) => version !== null) };
}

/* ---- pnpm ---------------------------------------------------------------------------- */

/* `a/1.0.0`, `@s/a@1.0.0`: a name and a version, whichever sign is between them. */
const PNPM_PACKAGE = /^((?:@[^@/]+\/)?[^@/]+)[@/](\d[^@/]*)$/;
/*
 * The key of a package: `/a/1.0.0`, `/@s/a@1.0.0`, `a@1.0.0`; behind a registry's host, `registry.example.com/a/1.0.0`; with
 * the peers it is installed beside, `/a/1.0.0_b@2.0.0` and `a@1.0.0(b@2.0.0)`. Null for one that is from no registry.
 */
function pnpmPackage(key: string): { readonly name: string; readonly version: string } | null {
  const [bare = ''] = key.split('(');
  const slash = bare.indexOf('/');
  const isHosted = slash > 0 && !/^@|@/.test(bare.slice(0, slash)) && bare.slice(0, slash).includes('.') && !/^\d/.test(bare.slice(slash + 1));
  const plain = isHosted || slash === 0 ? bare.slice(slash + 1) : bare;
  const peers = /[@/]\d[^@/_]*_/.exec(plain);
  const match = PNPM_PACKAGE.exec(peers ? plain.slice(0, peers.index + peers[0].length - 1) : plain);
  return match ? { name: match[1] ?? '', version: match[2] ?? '' } : null;
}
/*
 * pnpm keeps versions under `packages:` and, from lockfile 9, what each
 * resolved package requires under `snapshots:`; `importers:` names what each
 * workspace project asked for. Up to lockfile 8 it says of each package if it
 * is there for development alone. Whole where it is one, and each package of
 * it with a registry's checksum was read.
 */
export function pnpmLockEntries(text: string): LockParse {
  const out: Installed[] = [];
  const byKey = new Map<string, Installed>();
  /* A package is there once for each set of its peers. Only development needs it where each of them says so: here, how many do not. */
  const needed = new Map<string, number>();
  const edges = new Map<string, Set<string>>();
  const roots: LockRoot[] = [];
  let section: string | null = null;
  let current: string | null = null;
  let listing: boolean | null = false;
  let rootDev: boolean | null = null;
  let tells = false;
  let isWhole = true;
  linesOf(text).forEach((line, index) => {
    if (/^\S/.test(line)) {
      section = /^(packages|snapshots|importers|dependencies|devDependencies|optionalDependencies):\s*$/.exec(line)?.[1] || null;
      current = null;
      listing = section === 'importers' ? null : false;
      /* Lockfile 5 lists the project's own dependencies at the top level. */
      rootDev = section === 'devDependencies' ? true : section === 'dependencies' || section === 'optionalDependencies' ? false : null;
      return;
    }
    if (rootDev !== null) {
      const dep = /^ {2}\S/.test(line) && LOCK_KEY_LINE.exec(line);
      if (dep) roots.push({ name: dep[1] ?? '', dev: rootDev });
      return;
    }
    if (section === 'importers') {
      if (/^ {4}\S/.test(line)) { listing = /^ {4}(dependencies|devDependencies|optionalDependencies):\s*$/.test(line) ? /devDependencies/.test(line) : null; return; }
      const dep = listing !== null && /^ {6}\S/.test(line) && LOCK_KEY_LINE.exec(line);
      if (dep && listing !== null) roots.push({ name: dep[1] ?? '', dev: listing });
      return;
    }
    if (section !== 'packages' && section !== 'snapshots') return;
    if (/^ {2}\S/.test(line)) {
      const key = line.trim();
      const found = key.endsWith(':') ? pnpmPackage(key.slice(0, -1).replace(/^['"]|['"]$/g, '')) : null;
      current = found ? `${found.name}@${found.version}` : null;
      listing = false;
      if (current && section === 'packages') needed.set(current, (needed.get(current) ?? 0) + 1);
      if (found && current && section === 'packages' && !byKey.has(current)) {
        const item: Installed = { ...found, line: index + 1, dev: false, top: false, requires: [] };
        byKey.set(current, item);
        out.push(item);
      }
      return;
    }
    if (!current) {
      if (section === 'packages' && /^ {4}resolution:.*\bintegrity:/.test(line) && !/\btarball:/.test(line)) isWhole = false;
      return;
    }
    if (/^ {4}\S/.test(line)) {
      listing = /^ {4}(dependencies|optionalDependencies):\s*$/.test(line);
      const dev = section === 'packages' && /^ {4}dev:\s*(true|false)\s*$/.exec(line)?.[1];
      if (dev) tells = true;
      if (dev === 'true') needed.set(current, (needed.get(current) ?? 0) - 1);
      return;
    }
    const dep = listing && /^ {6}\S/.test(line) && LOCK_DEP_LINE.exec(line);
    if (dep) {
      let required = edges.get(current);
      if (!required) { required = new Set(); edges.set(current, required); }
      required.add(dep[1] ?? '');
    }
  });
  for (const [key, names] of edges) {
    const item = byKey.get(key);
    if (item) item.requires = [...new Set([...item.requires, ...names])];
  }
  for (const [key, item] of byKey) item.dev = needed.get(key) === 0;
  return { entries: out, roots: roots.length ? roots : null, whole: isWhole && /^lockfileVersion:/m.test(text), tells };
}

/* ---- Poetry and Pipenv ----------------------------------------------------------------- */

/*
 * poetry.lock: up to Poetry 1.4 a package has a category, `main` or `dev`, and from Poetry 2 the groups that bring it in,
 * `main` among them where the project itself needs it. In between it says neither.
 */
export function poetryLockEntries(text: string): LockParse {
  const out: Installed[] = [];
  const lines = linesOf(text);
  let tells = false;
  lines.forEach((line, index) => {
    if (!/^\[\[package\]\]\s*$/.test(line)) return;
    let name: string | null = null;
    let version: string | null = null;
    let dev = false;
    let table = 'package';
    const requires: string[] = [];
    /* A package runs to the next package or the next top-level table; its own tables are `[package.*]`. */
    for (let cursor = index + 1; cursor < lines.length && !/^\[\[/.test(lines[cursor] ?? ''); cursor += 1) {
      const said = lines[cursor] ?? '';
      const heading = /^\[([^\]]+)\]\s*$/.exec(said)?.[1];
      if (heading !== undefined) {
        if (!heading.startsWith('package.')) break;
        table = heading;
        continue;
      }
      if (table === 'package.dependencies') {
        const dep = /^([A-Za-z0-9][\w.-]*)\s*=/.exec(said);
        if (dep) requires.push(dep[1] ?? '');
        continue;
      }
      if (table !== 'package') continue;
      const groups = /^groups\s*=\s*\[(.*)$/.exec(said)?.[1];
      if (groups !== undefined) { tells = true; dev = !groups.includes('"main"'); continue; }
      const pair = /^(name|version|category)\s*=\s*"([^"]*)"/.exec(said);
      if (!pair) continue;
      if (pair[1] === 'name') name = pair[2] ?? '';
      if (pair[1] === 'version') version = pair[2] ?? '';
      if (pair[1] === 'category') { tells = true; dev = pair[2] === 'dev'; }
    }
    if (name && version) out.push({ name, version, line: index + 1, dev, top: false, requires });
  });
  return { entries: out, roots: null, tells };
}

/*
 * Pipfile.lock: `default`, `develop`, and any other category that the project named itself, which no one says is for
 * development. It records no requirements between packages. Whole where each package has a version, or is of a directory
 * or a repository (`path`, `file`, `git`), which has none.
 */
export function pipfileLockEntries(text: string): LockParse {
  const lock = parseJson(text);
  const listed = Object.entries(fieldsOf(lock)).filter(([category]) => category !== '_meta')
    .sort(([a], [b]) => Number(b === 'default') - Number(a === 'default') || Number(a === 'develop') - Number(b === 'develop'))
    .flatMap(([category, packages]) => Object.entries(fieldsOf(packages)).map(([name, entry]) => ({
      name, dev: category === 'develop', version: /^==\s*([^\s,;]+)$/.exec(String(read(entry, 'version') ?? ''))?.[1],
      isElsewhere: ['path', 'file', 'git', 'hg', 'svn'].some(kind => read(entry, kind) !== undefined)
    })));
  const places = quotedPlaces(text, listed.map(({ name }) => name));
  const lineOf = lineCounter(text);
  const entries = listed.flatMap(({ name, version, dev }): Installed[] => (version === undefined ? [] : [{ name, version, line: lineOf(places.get(name) ?? 0), dev, top: true, requires: [] }]));
  return { entries, roots: null, flat: true, tells: true, whole: read(lock, '_meta') !== undefined && listed.every(({ version, isElsewhere }) => version !== undefined || isElsewhere) };
}
