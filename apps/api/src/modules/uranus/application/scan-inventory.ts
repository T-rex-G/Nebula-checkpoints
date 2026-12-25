import { EXCLUDED_DIR, LOCKFILES, baseName, isFixturePath } from '../domain/audit-files.ts';
import { LOCK_PARSERS } from '../domain/dependencies.ts';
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
 * Lockfiles the engine has no reader for: of those it knows by name, uv's, PDM's, Deno's and Python's own (PEP 751) what
 * it does not read, which an engine that reads more has less of. Of the last a project may have one for each purpose by a
 * name of its own, `pylock.dev.toml`, and no engine reads those.
 */
const UNREAD_LOCKS: ReadonlySet<string> = new Set([...LOCKFILES, 'uv.lock', 'pdm.lock', 'deno.lock', 'pylock.toml'].filter(name => !LOCK_PARSERS[name]));
/* One of several, named for what it is for: "pylock.dev.toml"; not "pylock.toml", "pylock.toml.orig" or "my-pylock.dev.toml". */
const NAMED_PYLOCK = /^pylock\.[^.]+\.toml$/;
const isUnread = (path: string): boolean => UNREAD_LOCKS.has(baseName(path)) || NAMED_PYLOCK.test(baseName(path));
/* The directory of a path, and each one above it: "a/b/c.json" gives "a/b", "a" and "". */
function directoriesOf(path: string): string[] {
  const parts = path.split('/').slice(0, -1);
  return Array.from({ length: parts.length + 1 }, (_, up) => parts.slice(0, parts.length - up).join('/'));
}

/* A line that a merge leaves until somebody ends it: "<<<<<<< HEAD", ">>>>>>> theirs"; not "=======", which is an underline elsewhere. */
const MERGE_LEFT = /^(?:<{7}|>{7})(?:\s|$)/m;
/*
 * What a lockfile that is no JSON has even where it names no package: "# yarn lockfile v1", "lockfileVersion: '9.0'",
 * "[metadata]", "module example.test/app", "empty=", "PLATFORMS", "version = 4". Not a text of another kind, "404: Not Found".
 */
const GEMS = /^(?:GEM|PATH|GIT|PLATFORMS)\r?$/m;
const MARKS: Readonly<Record<string, RegExp>> = Object.freeze({
  'yarn.lock': /^(?:# yarn lockfile v\d|__metadata:)/m, 'pnpm-lock.yaml': /^lockfileVersion:/m, 'poetry.lock': /^\[metadata\]/m,
  'go.mod': /^module\s/m, 'gradle.lockfile': /^empty=/m, 'Gemfile.lock': GEMS, 'gems.locked': GEMS, 'Cargo.lock': /^(?:version = \d|\[\[package\]\])/m
});
function isWholeJson(text: string): boolean {
  try { return isObject(JSON.parse(text)); } catch { return false; }
}
/*
 * Whether a lockfile's text does not give what it says is installed. A reader that knows says so (`whole`, from 3.1.0).
 * For one that does not: a merge was left in it, or it gives no package and nothing shows that it means to name none.
 */
function isLost(name: string, text: string): boolean {
  const parse = LOCK_PARSERS[name]?.[1];
  if (!parse) return false;
  if (MERGE_LEFT.test(text)) return true;
  const { entries, whole }: ReturnType<typeof parse> & { readonly whole?: boolean } = parse(text);
  if (whole !== undefined) return !whole;
  return !entries.length && !(MARKS[name]?.test(text) ?? isWholeJson(text));
}
const isAsked = (path: string): boolean => !EXCLUDED_DIR.test(path) && !isFixturePath(path);

/*
 * The scan's reader, watched: `lost` has each lockfile whose text the engine was given and gets nothing whole out of,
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
        tree.entries.filter(({ path }) => LOCK_PARSERS[baseName(path)] && isAsked(path)).forEach(({ path, sha }) => {
          pathsOf.set(String(sha), [...(pathsOf.get(String(sha)) ?? []), path]);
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
 * Whether a lockfile of the tree says what is installed and the inventory does not have it (ADR-125). The engine counts
 * a lockfile as read when it held its text. So one is unread where the engine has no reader for its kind; where the scan
 * saw that its text gives nothing whole (`lockWatch`); or where every package it should speak for, being the nearest
 * lockfile of its ecosystem to the manifest that names it, is known from the manifest alone.
 */
export function lockUnread(audit: unknown, paths: readonly string[], lost: ReadonlySet<string> = new Set()): boolean {
  const locks = paths.filter(path => (isUnread(path) || LOCK_PARSERS[baseName(path)]) && isAsked(path));
  if (locks.some(path => isUnread(path) || lost.has(path))) return true;
  /* A lockfile's place is its ecosystem and its directory. */
  const placesAbove = (ecosystem: unknown, path: string): string[] => directoriesOf(path).map(directory => `${String(ecosystem)}\0${directory}`);
  const places = new Set(locks.flatMap(path => placesAbove(LOCK_PARSERS[baseName(path)]?.[0], path).slice(0, 1)));
  if (!places.size) return false;
  const listed: readonly unknown[] = isObject(audit) && Array.isArray(audit.components) ? audit.components : [];
  const spoken = listed.flatMap(row => {
    if (!isObject(row) || typeof row.path !== 'string') return [];
    const place = placesAbove(row.ecosystem, row.path).find(one => places.has(one));
    return place === undefined ? [] : [{ place, installed: row.source === 'lock' }];
  });
  const answered = new Set(spoken.filter(one => one.installed).map(one => one.place));
  return spoken.some(one => !answered.has(one.place));
}
