/*
 * A scan's component inventory, as the worker publishes it to the broker (ADR-114 §1). Its own file so the worker's
 * stays within its length; it reads only the audit the engine returned.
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
