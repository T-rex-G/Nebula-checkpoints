import { EXCLUDED_DIR, LOCKFILES, baseName, isFixturePath } from '../domain/audit-files.ts';
import { LOCK_PARSERS } from '../domain/dependencies.ts';

/*
 * A scan's component inventory, as the worker publishes it to the broker (ADR-114 §1), and what it may lack. Its own file
 * so the worker's stays within its length; it reads only the audit the engine returned and the paths of the tree.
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

/*
 * Whether a lockfile of the tree says what is installed and the inventory does not have it (ADR-125). The engine counts
 * a lockfile as read when it held its text. It has no reader for some, and gets nothing out of one that is broken, by an
 * unfinished merge for instance; both leave only the ranges that the manifests declare. So one is unread where it is of
 * the first kind, or where every package it should speak for, being the nearest lockfile of its ecosystem to the manifest
 * that names it, is known from the manifest alone. A package that a manifest names without a version is in no inventory
 * but by its lockfile: so one that speaks for nothing is unread too, where more is declared than the inventory has.
 */
export function lockUnread(audit: unknown, paths: readonly string[]): boolean {
  const locks = paths.filter(path => (isUnread(path) || LOCK_PARSERS[baseName(path)]) && !EXCLUDED_DIR.test(path) && !isFixturePath(path));
  if (locks.some(isUnread)) return true;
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
  if (spoken.some(one => !answered.has(one.place))) return true;
  const coverage = isObject(audit) && isObject(audit.coverage) ? audit.coverage : {};
  const declared = isObject(coverage.packages) ? countOf(coverage.packages.declared) : 0;
  const known = new Set(listed.flatMap(row => (isObject(row) && row.direct === true ? [`${String(row.ecosystem)}\0${String(row.name)}`] : [])));
  return declared > known.size && [...places].some(place => !answered.has(place));
}
