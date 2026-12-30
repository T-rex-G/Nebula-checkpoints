/*
 * Reading a manifest in one pass.
 *
 * Whoever may send a change to a repository may write its manifests, and one line of blanks was enough to hold a scan for
 * hours: an expression that may share a run of blanks between two of its parts tries every way to share it, and one that
 * looks for an end that never comes looks again from each beginning. Nothing here goes back. Each function passes over the
 * text once, whatever the text is, and gives what the expression it stands for gave.
 */

/* From `start` up to what follows its end, and what stands between its two marks. */
export interface Span {
  readonly start: number;
  readonly from: number;
  readonly to: number;
  readonly end: number;
}

/* The line of each place in a text, its line ends counted once for all of them. */
export function lineCounter(text: string): (index: number) => number {
  const starts = [0];
  for (let at = text.indexOf('\n'); at >= 0; at = text.indexOf('\n', at + 1)) starts.push(at + 1);
  return index => {
    let low = 0;
    let high = starts.length;
    while (high - low > 1) {
      const middle = Math.floor((low + high) / 2);
      if ((starts[middle] ?? 0) <= index) low = middle;
      else high = middle;
    }
    return low + 1;
  };
}
/* The lines of a file, whichever way it ends them. */
export const linesOf = (text: string): string[] => text.split(/\r?\n/);
/* A line without what follows the first `mark`. */
export function uncommented(line: string, mark: string): string {
  const at = line.indexOf(mark);
  return at < 0 ? line : line.slice(0, at);
}

/* Each `open` with the first `close` after it, one behind the other; an `open` inside is only text, and after one that is never closed there is none. */
export function spansOf(text: string, open: string, close: string): Span[] {
  const spans: Span[] = [];
  let start = text.indexOf(open);
  while (start >= 0) {
    const from = start + open.length;
    const to = text.indexOf(close, from);
    if (to < 0) break;
    const end = to + close.length;
    spans.push({ start, from, to, end });
    start = text.indexOf(open, end);
  }
  return spans;
}
export const elementsOf = (text: string, name: string): Span[] => spansOf(text, `<${name}>`, `</${name}>`);
export const insideOf = (text: string, name: string): string[] => elementsOf(text, name).map(({ from, to }) => text.slice(from, to));
/* The elements of any of these names that stand in none of the others, in their order. One may begin inside another and end after it, so each beginning that has an end is looked at. */
export function outermostOf(text: string, names: readonly string[]): Span[] {
  const all = names.flatMap(name => {
    const [open, close] = [`<${name}>`, `</${name}>`];
    const spans: Span[] = [];
    let to = text.indexOf(close);
    for (let start = text.indexOf(open); start >= 0 && to >= 0; start = text.indexOf(open, start + 1)) {
      const from = start + open.length;
      if (to < from) to = text.indexOf(close, from);
      if (to >= 0) spans.push({ start, from, to, end: to + close.length });
    }
    return spans;
  }).sort((a, b) => a.start - b.start);
  let after = 0;
  return all.filter(span => {
    if (span.start < after) return false;
    after = span.end;
    return true;
  });
}
/* The same text with blanks where the spans stand, so that every line keeps its number. */
export function blanked(text: string, spans: readonly Span[]): string {
  let at = 0;
  const kept = spans.flatMap(({ start, end }) => {
    const parts = [text.slice(at, start), text.slice(start, end).replace(/[^\n]/g, ' ')];
    at = end;
    return parts;
  });
  return [...kept, text.slice(at)].join('');
}

/* What the first `<name>` with nothing but text in it says, without the blanks around; null where there is none. */
export function elementText(block: string, name: string): string | null {
  const [open, close] = [`<${name}>`, `</${name}>`];
  let start = block.indexOf(open);
  while (start >= 0) {
    const from = start + open.length;
    const to = block.indexOf('<', from);
    if (to < 0) return null;
    if (block.startsWith(close, to)) return block.slice(from, to).trim();
    start = block.indexOf(open, to);
  }
  return null;
}
const NAME_SIGN = /[\w.-]/;
/* Every `<name>text</name>` of a block, by its name; the last of a name says it. */
export function namedTexts(block: string): Map<string, string> {
  const found = new Map<string, string>();
  let start = block.indexOf('<');
  while (start >= 0) {
    let end = start + 1;
    while (NAME_SIGN.test(block.charAt(end))) end += 1;
    const name = block.slice(start + 1, end);
    const next = block.indexOf('<', end);
    if (next < 0) break;
    const close = `</${name}>`;
    const isWhole = Boolean(name) && block.charAt(end) === '>' && block.startsWith(close, next);
    if (isWhole) found.set(name, block.slice(end + 1, next).trim());
    start = isWhole ? block.indexOf('<', next + close.length) : next;
  }
  return found;
}

/* `<name a="b">` and `<name a="b"/>`: what stands in each, and where it ends. */
export interface OpenTag {
  readonly start: number;
  readonly end: number;
  readonly attributes: string;
  readonly isClosed: boolean;
}
export function openTagsOf(text: string, name: string): OpenTag[] {
  const open = `<${name}`;
  const tags: OpenTag[] = [];
  let sign = -1;
  for (let start = text.indexOf(open); start >= 0; start = text.indexOf(open, start + 1)) {
    const from = start + open.length;
    if (sign < from) sign = text.indexOf('>', from);
    if (sign < 0) break;
    const isClosed = text.charAt(sign - 1) === '/';
    /* Only a blank ends the name: `<package id="a"/>`, and not `<packages>`. */
    if (/\s/.test(text.charAt(from))) tags.push({ start, end: sign + 1, attributes: text.slice(from, isClosed ? sign - 1 : sign), isClosed });
  }
  return tags;
}
/* Capitals as small letters, those of the alphabet alone, so that every place stays where it is. */
export const lowered = (text: string): string => text.replace(/[A-Z]+/g, letters => letters.toLowerCase());

/* Where the blanks that begin at `at` end. */
export function afterBlanks(text: string, at: number): number {
  let end = at;
  while (/\s/.test(text.charAt(end))) end += 1;
  return end;
}

/*
 * Where each of `names` first stands between quotes, `"a"`, with `before` in front of it and `after` behind: `"name": "a"`,
 * `"a": {`. What a list of thousands of packages asks for one by one is looked for once.
 */
export function quotedPlaces(text: string, names: Iterable<string>, before = '', after = ''): ReadonlyMap<string, number> {
  const wanted = new Set(names);
  const places = new Map<string, number>();
  let at = text.indexOf('"');
  while (at >= 0 && wanted.size) {
    /* The sign that ends one may begin the next: every two that follow each other hold a name. */
    const end = text.indexOf('"', at + 1);
    if (end < 0) break;
    const start = at - before.length;
    const name = text.slice(at + 1, end);
    if (wanted.has(name) && start >= 0 && text.startsWith(before, start) && text.startsWith(after, end + 1)) {
      places.set(name, start);
      wanted.delete(name);
    }
    at = end;
  }
  return places;
}
