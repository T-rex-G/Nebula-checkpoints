import { EXCLUDED_DIR, LOCKFILES, baseName, isFixturePath, isRequirements } from '../domain/audit-files.ts';
import { LOCK_PARSERS } from '../domain/dependencies.ts';
import { isUnreadable } from '../domain/ecosystems.ts';
import type { AuditReader } from './audit-repository.ts';

/*
 * A scan's component inventory, as the worker publishes it to the broker (ADR-114 §1), and what it may lack. Its own file
 * so the worker's stays within its length; it reads the audit the engine returned, the paths of the tree, and the
 * lockfiles' texts on their way to the engine.
 */
const isObject = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);
const countOf = (value: unknown): number => (Number.isSafeInteger(value) && Number(value) >= 0 ? Number(value) : 0);
/* Any control character (Unicode Cc), as the plane refuses one in a path: matches "a\nb", "a\u0085b"; rejects "src/app.js". */
const HAS_CONTROL = /\p{Cc}/u;
const PATH_MAX_BYTES = 4096;

/*
 * The component inventory the engine listed (ADR-114 §1), as the broker keeps it: each package version with the manifest
 * or lockfile that named it, only those whose file the broker released to this run, in the engine's order, at most
 * MAX_COMPONENTS and under the publication's bound. `listed` is what the engine counted before any bound, so what is held
 * back shows. Nothing is looked up: the advisories stay unchecked.
 */
export const MAX_COMPONENTS = 5000;
export interface ComponentRow {
  readonly ecosystem: string;
  readonly name: string;
  readonly version: string;
  readonly purl: string | null;
  readonly source: string;
  readonly direct: boolean;
  readonly dev: boolean;
  readonly path: string;
}
const COMPONENT_ECOSYSTEMS: ReadonlySet<string> = new Set(['npm', 'pypi', 'go', 'maven', 'packagist', 'rubygems', 'cargo', 'nuget']);
const COMPONENT_SOURCES: ReadonlySet<string> = new Set(['lock', 'pin', 'range']);
const NAME_MAX = 256;
const VERSION_MAX = 128;
const PURL_REST_MAX = 600;
/* Printable ASCII, no space (044's names): matches "express", "@scope/pkg", "group:artifact"; rejects "two words", "naïve", "". */
const PRINTABLE = /^[!-~]+$/;
/* Printable ASCII, inner spaces only (044's versions, a range's): matches "4.17.1", ">=1.0, <2"; rejects " 1.0", "1.0 ", "1.0\t". */
const VERSION_TEXT = /^[!-~](?:[ -~]*[!-~])?$/;
function componentRow(value: unknown, released: ReadonlySet<string>): ComponentRow | null {
  if (!isObject(value)) return null;
  const { ecosystem, name, version, purl, source } = value;
  if (typeof ecosystem !== 'string' || !COMPONENT_ECOSYSTEMS.has(ecosystem) || typeof source !== 'string' || !COMPONENT_SOURCES.has(source)) return null;
  if (typeof name !== 'string' || name.length > NAME_MAX || !PRINTABLE.test(name)) return null;
  if (typeof version !== 'string' || version.length > VERSION_MAX || !VERSION_TEXT.test(version)) return null;
  const packageUrl = typeof purl === 'string' && purl.startsWith('pkg:') && purl.length - 4 <= PURL_REST_MAX && PRINTABLE.test(purl.slice(4)) ? purl : null;
  const path = typeof value.path === 'string' && !HAS_CONTROL.test(value.path) && Buffer.byteLength(value.path) <= PATH_MAX_BYTES ? value.path : null;
  if (!path || !released.has(path)) return null;
  return { ecosystem, name, version, purl: packageUrl, source, direct: value.direct === true, dev: value.dev === true, path };
}
export function componentInventory(audit: unknown, released: ReadonlySet<string>, limit: number): { listed: number; components: ComponentRow[] } {
  const engine = isObject(audit) && Array.isArray(audit.components) ? audit.components : [];
  const listed = Math.max(engine.length, countOf(isObject(audit) ? audit.componentsTruncated : 0));
  const components: ComponentRow[] = [];
  /* The body's own bytes, then each row's and its comma. */
  let bytes = Buffer.byteLength(JSON.stringify({ listed, components: [] }));
  for (const value of engine) {
    if (components.length >= MAX_COMPONENTS) break;
    const row = componentRow(value, released);
    if (!row) continue;
    bytes += Buffer.byteLength(JSON.stringify(row)) + 1;
    if (bytes > limit) break;
    components.push(row);
  }
  return { listed, components };
}

/*
 * Pins that the engine has no reader for: of the lockfiles it knows by name, uv's, PDM's, Deno's, Paket's and Python's
 * own (PEP 751) what it does not read, which an engine that reads more has less of; and pins under a name that is not
 * looked for.
 */
const UNREAD_LOCKS: ReadonlySet<string> = new Set([...LOCKFILES, 'uv.lock', 'pdm.lock', 'deno.lock', 'pylock.toml', 'paket.lock'].filter(name => !LOCK_PARSERS[name]));
/* "pylock.dev.toml", "requirements/base.txt", "dev-requirements.txt", "gradle/dependency-locks/compile.lockfile"; not "pylock.toml" or "docs/notes.txt". */
const OTHER_PINS = /(?:^|\/)(?:pylock\.[^./]+\.toml|requirements\/[^/]+\.txt|[^/]*[-_.]requirements\.txt|gradle\/dependency-locks\/[^/]+\.lockfile)$/i;
const isUnread = (path: string): boolean => UNREAD_LOCKS.has(baseName(path)) || (OTHER_PINS.test(path) && !isRequirements(path) && !isRequirements(baseName(path)));

const valuesOf = (value: unknown): unknown[] => (typeof value === 'object' && value !== null ? Object.values(value) : []);
/* What a lockfile of JSON has where `packagesOf` looks; null for one that is not whole. */
function jsonPackages(text: string, packagesOf: (lock: Record<string, unknown>) => unknown[]): unknown[] | null {
  try {
    const lock: unknown = JSON.parse(text);
    return isObject(lock) ? packagesOf(lock) : null;
  } catch { return null; }
}
/* Of a kind whose files have `mark` at the top, as an answer of a server ("{"message":"Not Found"}") has not. */
const namesNoneOf = (mark: string, packagesOf: (lock: Record<string, unknown>) => unknown[]) => (text: string): boolean => jsonPackages(text, lock => (mark in lock ? packagesOf(lock) : [lock]))?.length === 0;
/* npm's own code: a workspace's member is a link, and in version 1 a file. */
const isOwn = (one: unknown): boolean => isObject(one) && (one.link === true || /^(?:file|link):/.test(String(one.version)));
const npmNamesNone = namesNoneOf('lockfileVersion', lock => [
  ...Object.entries(isObject(lock.packages) ? lock.packages : {}).filter(([key]) => key.includes('node_modules/')).map(([, one]) => one), ...valuesOf(lock.dependencies)
].filter(one => !isOwn(one)));
/* The section of a Gemfile's lock that names packages of a registry: "GEM", then "    rack (3.1.8)". */
const gemsNameNone = (text: string): boolean => /^(?:GEM|PATH|GIT|PLATFORMS)\r?$/m.test(text) && !text.split(/^(?=[A-Z])/m).some(part => part.startsWith('GEM') && /^ {4}\S/m.test(part));
/* A line of a go.mod that asks for a module, or opens a list of them: "require (", "\trequire a.example/b v1.0.0". Of blank lines, each is looked at once. */
const GO_REQUIRES = /^[ \t]*require\b/m;
/* Whether a go.mod asks for a module, "a.example/b v1.0.0", that it does not take from a directory beside it: "replace a.example/b => ../b". */
function goAsksElsewhere(text: string): boolean {
  const beside = new Set([...text.matchAll(/^[ \t]*(?:replace[ \t]+)?(\S+)(?:[ \t]+v\S+)?[ \t]+=>[ \t]+\.{0,2}\//gm)].map(([, name]) => name));
  return [...text.matchAll(/^[ \t]*(?:require[ \t]+)?([^\s()/]\S*)[ \t]+v\d/gm)].some(([, name]) => !beside.has(name));
}
/*
 * Whether a lockfile that gave no package is whole and names none of a registry, by kind: it has the mark of its kind
 * ("# yarn lockfile v1", "lockfileVersion: '9.0'", "[metadata]"), and no sign of a package: for pnpm's, one with a
 * registry's checksum. An empty go.mod keeps a directory out of a module. "404: Not Found" is none of them.
 */
const NAMES_NONE: Readonly<Record<string, (text: string) => boolean>> = Object.freeze({
  'package-lock.json': npmNamesNone, 'npm-shrinkwrap.json': npmNamesNone, 'gems.locked': gemsNameNone, 'Gemfile.lock': gemsNameNone,
  'yarn.lock': text => /^(?:# yarn lockfile v\d|__metadata:)/m.test(text) && !/^ {2}version:? (?!0\.0\.0-use\.local|\d+\r?$)/m.test(text),
  'pnpm-lock.yaml': text => /^lockfileVersion:/m.test(text) && !/^ {4}resolution:(?: \{[^}\n]*integrity:|\r?$)/m.test(text),
  'poetry.lock': text => /^\[metadata\]/m.test(text) && !/^\[\[package\]\]/m.test(text),
  'Cargo.lock': text => /^(?:version = \d|\[\[package\]\])/m.test(text) && !/^source = "(?:registry|sparse)\+/m.test(text),
  'go.mod': text => !goAsksElsewhere(text) && (/^module\s/m.test(text) || text.split('\n').every(line => /^(?:\/\/|$)/.test(line.trim()))),
  'gradle.lockfile': text => /^empty=/m.test(text) && !/^[^#\s:]+:[^\s:]+:/m.test(text),
  'Pipfile.lock': namesNoneOf('_meta', lock => Object.entries(lock).flatMap(([key, one]) => (key === '_meta' ? [] : valuesOf(one)))),
  'composer.lock': namesNoneOf('packages', lock => [...valuesOf(lock.packages), ...valuesOf(lock['packages-dev'])]),
  'packages.lock.json': namesNoneOf('dependencies', lock => valuesOf(lock.dependencies).flatMap(valuesOf).filter(one => !(isObject(one) && one.type === 'Project')))
});
/*
 * Forms that the engine's readers are known to leave a package out of, or to name it wrongly, until a version reads them:
 * Yarn's aliases ("a-cjs@npm:a@^4.2.0", not a patch's "@npm:1.0.0#.yarn/patches/@a-b.patch") and its keys past 1,024
 * characters ("? "); pnpm's keys with a registry's host ("registry.example.com/a/1.0.0:" or "/a@1.0.0:", not a commit's
 * "github.com/a/b/1d7e288"), and those of before version 6 with peers ("/a/1.0.0_b@2.0.0:"); a category of Pipenv's by a
 * name of its own; and a go.mod of before Go 1.17, or without a line that says of which, which names only what is asked
 * for directly.
 */
const LEAVES_OUT: Readonly<Record<string, (text: string) => boolean>> = Object.freeze({
  'yarn.lock': text => /@npm:(?:@[\w.~-]+\/)?[\w.~-]+@/.test(text) || /^\? "/m.test(text),
  'pnpm-lock.yaml': text => /^ {2}[\w-]+(?:\.[\w-]+)+(?::\d+)?\/\S*[@/]\d+\.\d/m.test(text) || /^ {2}\/\S+\/\d[\da-zA-Z.+-]*_/m.test(text),
  'Pipfile.lock': text => Boolean(jsonPackages(text, lock => Object.entries(lock).flatMap(([key, one]) => (['_meta', 'default', 'develop'].includes(key) ? [] : valuesOf(one))))?.length),
  'go.mod': text => GO_REQUIRES.test(text) && (/^go 1\.(?:\d|1[0-6])(?:\.\d+)?[ \t\r]*$/m.test(text) || !/^[ \t]*go[ \t]/m.test(text))
});

/* The manifests of JSON and TOML: one with a mistake in it gives nothing of what it declares. */
const WHOLE_OR_NOT: ReadonlySet<string> = new Set(['package.json', 'composer.json', 'Cargo.toml', 'pyproject.toml', 'Pipfile']);
/* A line that a merge leaves until somebody ends it: "<<<<<<< HEAD", ">>>>>>> theirs"; not "=======", which is an underline elsewhere. */
const MERGE_LEFT = /^(?:<{7}|>{7})(?:\s|$)/m;
/*
 * Whether a lockfile's text does not give all that it says is installed. A reader that knows says so (`whole`, from
 * 3.1.0). For one that does not: a merge was left in it; it is of a form that something is left out of, an alias of npm 6
 * among them, whose version the engine drops; or it gives no package and nothing shows that it means to name none.
 */
function isLost(name: string, text: string): boolean {
  if (WHOLE_OR_NOT.has(name)) return isUnreadable({ path: name, text });
  const parse = LOCK_PARSERS[name]?.[1];
  if (!parse) return false;
  if (MERGE_LEFT.test(text)) return true;
  const { entries, whole }: ReturnType<typeof parse> & { readonly whole?: boolean } = parse(text);
  if (whole !== undefined) return !whole;
  if (LEAVES_OUT[name]?.(text) || entries.some(({ version }) => version.startsWith('npm:'))) return true;
  return !entries.length && !NAMES_NONE[name]?.(text);
}
const isAsked = (path: string): boolean => !EXCLUDED_DIR.test(path) && !isFixturePath(path);

/*
 * The scan's reader, watched: `lost` has each lockfile whose text the engine was given and does not get all out of,
 * which the engine does not say. By the file itself: another lockfile beside it, a manifest that names no version, or no
 * manifest at all changes nothing. A text that the tree has under many paths is read once.
 */
export function lockWatch(reader: AuditReader): { readonly reader: AuditReader; readonly lost: ReadonlySet<string> } {
  const pathsOf = new Map<string, string[]>();
  const lost = new Set<string>();
  return {
    lost,
    reader: {
      ...reader,
      async readTree(input) {
        const tree = await reader.readTree(input);
        tree.entries.filter(({ path }) => (LOCK_PARSERS[baseName(path)] || WHOLE_OR_NOT.has(baseName(path))) && isAsked(path)).forEach(({ path, sha }) => {
          const paths = pathsOf.get(String(sha)) ?? [];
          paths.push(path);
          pathsOf.set(String(sha), paths);
        });
        return tree;
      },
      async readBlob(input) {
        const blob = await reader.readBlob(input);
        const { text } = blob;
        const paths = pathsOf.get(String(input.sha)) ?? [];
        pathsOf.delete(String(input.sha));
        if (typeof text !== 'string') return blob;
        const names = new Set([...new Set(paths.map(baseName))].filter(name => isLost(name, text)));
        paths.filter(path => names.has(baseName(path))).forEach(path => { lost.add(path); });
        return blob;
      }
    }
  };
}

/*
 * Whether something of the tree says what is installed and the inventory does not have it (ADR-125). The engine counts a
 * lockfile as read when it held its text. So one is unread where the engine has no reader for its kind or its name, or
 * where the scan saw that its text does not give all (`lockWatch`).
 */
export const lockUnread = (paths: readonly string[], lost: ReadonlySet<string> = new Set()): boolean => paths.some(path => isAsked(path) && (isUnread(path) || lost.has(path)));
