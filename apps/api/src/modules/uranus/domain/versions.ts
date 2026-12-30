/*
 * What a version and a range of versions say, by ecosystem: which of two comes first, whether a range pins one, the
 * lowest that it accepts and the first that it refuses.
 */

/* ---- Order ----------------------------------------------------------------------- */

/*
 * Ordering versions well enough to say which advisory range a version sits in
 * and whether a fix is inside a declared range: numbers compare as numbers,
 * a pre-release sorts before its release, build metadata is ignored.
 */
function versionTokens(version: unknown): string[] {
  const [said = ''] = String(version).replace(/^v/i, '').split('+');
  return said.toLowerCase().match(/\d+|[a-z]+/g) || [];
}
export function compareVersions(a: unknown, b: unknown): number {
  const left = versionTokens(a).map(token => (/^\d+$/.test(token) ? Number(token) : token));
  const right = versionTokens(b).map(token => (/^\d+$/.test(token) ? Number(token) : token));
  for (let index = 0; index < Math.max(left.length, right.length); index += 1) {
    const x = left[index];
    const y = right[index];
    if (x === undefined) return typeof y === 'string' && y !== 'post' ? 1 : -1;
    if (y === undefined) return typeof x === 'string' && x !== 'post' ? -1 : 1;
    if (x === y) continue;
    if (typeof x === 'number' && typeof y === 'number') return x < y ? -1 : 1;
    if (typeof x === 'number') return 1;
    if (typeof y === 'number') return -1;
    return x < y ? -1 : 1;
  }
  return 0;
}

/* Three numbers at least, `1.2.0` for `1.2`. One with letters in it, `2.0rc1`, stays as it is. */
function padded(version: string): string {
  if (/[a-z]/i.test(version)) return version;
  const parts = String(version).split('.');
  while (parts.length < 3) parts.push('0');
  return parts.join('.');
}

/* ---- Requirements of Python's ------------------------------------------------------- */

/* `requests[socks]>=2,<3; python_version < "3.12"`: the name, and what is behind its extras. */
const REQUIREMENT = /^\s*([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?([^;]*)/;
/*
 * The name and the versions that a requirement asks for, one that Poetry puts in brackets, `pytest (>=8,<9)`, and one that
 * pip-compile pins with a checksum behind it, `rich==13.7.1 \`, among them. Null for an address (`a @ https://…`), a path,
 * an option, and what is none.
 */
export function requirementOf(text: string): { readonly name: string; readonly spec: string } | null {
  const [, name, rest = ''] = REQUIREMENT.exec(text) ?? [];
  const said = (rest.split(/\s--|\\/)[0] ?? '').trim();
  const spec = said.startsWith('(') && said.endsWith(')') ? said.slice(1, -1).trim() : said;
  return name !== undefined && (spec === '' || /^[<>=!~^*]/.test(spec)) ? { name, spec } : null;
}

/* ---- Ranges ---------------------------------------------------------------------- */

/*
 * The version a spec pins exactly, or null. What "exact" looks like differs:
 * a bare version is exact in npm, Maven, NuGet, Bundler and Composer, but a
 * caret range in Cargo; PyPI needs `==`; a Go requirement is always exact.
 * Gradle's `1.+` is whatever begins so.
 */
export function exactVersion(spec: unknown, ecosystem: string): string | null {
  const text = String(spec || '').trim();
  const pick = (match: RegExpExecArray | null): string | null => (match ? match[1] ?? null : null);
  switch (ecosystem) {
    case 'npm': return pick(/^=?v?(\d+\.\d+\.\d+(?:-[\w.-]+)?)$/.exec(text));
    case 'pypi': return pick(/^===?\s*([\w.!+-]+)$/.exec(text));
    case 'cargo': return pick(/^=\s*(\d[\w.+-]*)$/.exec(text));
    case 'rubygems': return pick(/^=?\s*(\d[\w.]*)$/.exec(text));
    case 'packagist': return pick(/^=?\s*v?(\d+(?:\.\d+)+(?:-[\w.]+)?)$/.exec(text));
    case 'maven': case 'nuget': return text.endsWith('+') ? null : pick(/^\[?\s*v?(\d[\w.+-]*?)\s*\]?$/.exec(text));
    case 'go': return pick(/^(v?\d[\w.+-]*)$/.exec(text));
    default: return null;
  }
}

const NPM_LIKE: ReadonlySet<string> = new Set(['npm', 'cargo', 'packagist']);
const isInterval = (ecosystem: string): boolean => ecosystem === 'maven' || ecosystem === 'nuget';
/* `[1.2,2)`: its lower end is in it, and that of `(1.2,2)` is not. */
const INTERVAL_FLOOR = /^\[\s*v?(\d[\w.-]*)\s*,/;
/* `[1.2,2)`, `(,2.0]`: the upper end of one interval. */
const INTERVAL_CEILING = /^[[(][^,[\]()]*,\s*v?(\d[\d.]*)[^,]*$/;
/* Gradle's `1.+` and NuGet's `1.2.*`: each version that begins so. */
const BEGINS_SO = /^v?(\d+(?:\.\d+)*)\.?[+*]$/;
/* `==1.4.*` of Python's. */
const PYPI_BEGINS_SO = /^==\s*(\d+(?:\.\d+)*)\.\*(?:,|$)/;
/* The version after each that begins with this one: `1.3.0` for `1.2`. */
function after(version: string): string {
  const parts = version.split('.');
  return padded([...parts.slice(0, -1), String(Number(parts.at(-1)) + 1)].join('.'));
}

/*
 * The lowest version a declared range accepts, or null when it has no floor.
 * npm, Cargo and Composer share caret ranges (a bare Cargo version is one);
 * Bundler's `~>` and Composer's `~` are pessimistic; Poetry writes carets in
 * a PyPI manifest. A pre-release that a range begins with is its floor.
 */
function floorOf(text: string, ecosystem: string): string | null {
  if (!text || /\|\||^[<*xX]|^latest$|^next$/.test(text)) return null;
  let match: RegExpExecArray | null = null;
  if (NPM_LIKE.has(ecosystem) || (ecosystem === 'pypi' && /^[\^~](?!=)/.test(text))) {
    match = /^(?:\^|~|>=|=)?\s*v?(\d+\.\d+\.\d+-[\w.-]+|\d+(?:\.(?:\d+|[xX*]))?(?:\.(?:\d+|[xX*]))?)/.exec(text);
  } else if (ecosystem === 'pypi') {
    match = /^(?:>=|~=|==)\s*(\d+(?:\.\d+)*(?:(?:a|b|rc)\d+|\.dev\d+)?)/.exec(text);
  } else if (ecosystem === 'rubygems') {
    match = /^(?:~>|>=|=)\s*(\d+(?:\.\w+)*)/.exec(text);
  }
  return match ? padded((match[1] ?? '').replace(/\.[xX*]/g, '.0')) : null;
}
export function rangeFloor(spec: unknown, ecosystem: string): string | null {
  const text = String(spec || '').trim();
  if (isInterval(ecosystem)) {
    const [, floor] = INTERVAL_FLOOR.exec(text) ?? BEGINS_SO.exec(text) ?? [];
    return floor === undefined ? null : padded(floor);
  }
  /* Of `<3, >=2`, the part that has one; of what may be one thing or another, the first alone. */
  const parts = text.split(',');
  return (text.includes('||') ? parts.slice(0, 1) : parts).reduce((floor: string | null, part) => floor ?? floorOf(part.trim(), ecosystem), null);
}

/* The first version a declared range refuses, or null when it has no ceiling. */
/*
 * In the arithmetic below a part the range leaves open is null, and counts
 * as nought, exactly as JavaScript adds it: `Number(part)` says so.
 */
export function rangeCeiling(spec: unknown, ecosystem: string): string | null {
  const text = String(spec || '').trim();
  const upper = /<[\s=]*v?([\d.]+)/.exec(text) ?? (isInterval(ecosystem) ? INTERVAL_CEILING.exec(text) : null);
  if (upper) return padded(upper[1] ?? '');
  const [, begins] = (isInterval(ecosystem) ? BEGINS_SO.exec(text) : ecosystem === 'pypi' ? PYPI_BEGINS_SO.exec(text) : null) ?? [];
  if (begins !== undefined) return after(begins);
  const numbers = (/(\d+)(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?/.exec(text) || []).slice(1).map(part => (part === undefined || /[xX*]/.test(part) ? null : Number(part)));
  const [major, minor, patch] = numbers;
  if (major === undefined || major === null) return null;
  /* Pessimistic: the last written part may rise, the one before it may not. */
  const pessimistic = (): string => (patch !== null && patch !== undefined ? `${major}.${Number(minor) + 1}.0` : `${major + 1}.0.0`);
  if (ecosystem === 'rubygems') return text.startsWith('~>') ? pessimistic() : null;
  if (ecosystem === 'packagist' && /^~(?!>)/.test(text)) return pessimistic();
  if (ecosystem === 'pypi' && !/^[\^~](?!=)/.test(text)) {
    if (!text.startsWith('~=')) return null;
    return patch !== null && patch !== undefined ? `${major}.${Number(minor) + 1}.0` : `${major + 1}.0.0`;
  }
  if (!NPM_LIKE.has(ecosystem) && ecosystem !== 'pypi') return null;
  /* A bare Cargo version is a caret range. */
  const caret = text.startsWith('^') || (ecosystem === 'cargo' && /^\d/.test(text));
  if (caret) {
    if (major > 0 || minor === null) return `${major + 1}.0.0`;
    if (Number(minor) > 0 || patch === null) return `0.${Number(minor) + 1}.0`;
    return `0.0.${Number(patch) + 1}`;
  }
  if (text.startsWith('~')) return minor === null ? `${major + 1}.0.0` : `${major}.${Number(minor) + 1}.0`;
  if (minor === null) return `${major + 1}.0.0`;
  if (patch === null) return `${major}.${Number(minor) + 1}.0`;
  return null;
}
