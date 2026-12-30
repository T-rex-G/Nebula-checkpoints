/*
 * TOML, as far as a lockfile or a manifest needs it: its texts, lists and tables, and where they stand.
 *
 * One pass over the text, whatever the text is; nothing goes back, and nothing nests deeper than it may. A file that is not
 * well formed, one an unfinished merge was left in for instance, is not read in part: it gives nothing, and the caller says
 * so.
 */

/* A string, a list, a table, or null for a value of another kind (a number, a date, true), of which nothing here is asked. */
export type Toml = string | null | Toml[] | TomlTable;
/* What made a table: a heading of its own; a heading below it; a key with dots; or a value on a line, to which nothing is added. */
type Made = 'heading' | 'below' | 'dots' | 'value';
export class TomlTable extends Map<string, Toml> {
  line: number;
  made: Made;
  /* The line of each key, where the reader was asked for them. */
  readonly places: Map<string, number> | null;
  constructor(line: number, made: Made, placed: boolean) { super(); this.line = line; this.made = made; this.places = placed ? new Map() : null; }
}
/* A list that `[[headings]]` made, one table for each. */
export class TomlTables extends Array<Toml> {}

/* No heading, key or value of a lockfile or a manifest goes deeper. */
export const DEEPEST = 16;
/* A table costs more memory than text. A lockfile as large as the engine takes has about half as many. */
const MOST_TABLES = 40_000;
/* No number and no date is longer. */
const LONGEST_PLAIN = 64;
/* A character that TOML has nowhere: all below a blank but a tab and a line end, a line end being `\n` or `\r\n`. */
const CONTROL = /[\u0000-\u0008\u000b-\u001f\u007f]/;
const BARE_KEY = /[\w-]/;
const BLANK = /[ \t]/;
export const isTable = (value: Toml | undefined): value is TomlTable => value instanceof TomlTable;
export const textOf = (value: Toml | undefined): string => (typeof value === 'string' ? value : '');
export const tableOf = (value: Toml | undefined): ReadonlyMap<string, Toml> => (isTable(value) ? value : new Map());
export const listOf = (value: Toml | undefined): readonly Toml[] => (Array.isArray(value) ? value : []);

class NotToml extends Error {}

/* A cursor over the text that only moves forward, and counts the lines it passed. */
class Cursor {
  private readonly text: string;
  private readonly placed: boolean;
  private at = 0;
  private counted = 0;
  private lines = 1;
  private tables = 0;
  constructor(text: string, placed: boolean) { this.text = text; this.placed = placed; }

  get char(): string { return this.text.charAt(this.at); }
  get ended(): boolean { return this.at >= this.text.length; }
  get line(): number {
    for (; this.counted < this.at; this.counted += 1) if (this.text.charAt(this.counted) === '\n') this.lines += 1;
    return this.lines;
  }
  /* A new table of the file, on this line. */
  table(made: Made): TomlTable {
    this.tables += 1;
    if (this.tables > MOST_TABLES) throw new NotToml();
    return new TomlTable(this.line, made, this.placed);
  }
  starts(what: string): boolean { return this.text.startsWith(what, this.at); }
  move(count: number): void { this.at += count; }
  take(what: string): boolean {
    if (!this.starts(what)) return false;
    this.at += what.length;
    return true;
  }
  need(what: string): void { if (!this.take(what)) throw new NotToml(); }
  run(is: (char: string) => boolean): string {
    const from = this.at;
    while (this.at < this.text.length && is(this.char)) this.at += 1;
    return this.text.slice(from, this.at);
  }
  /* Up to `end`, which has to come, and past it. Where `escapes`, what a backslash stands before is no end. */
  until(end: string, escapes: boolean): string {
    const from = this.at;
    while (!this.ended && !this.starts(end)) this.at += escapes && this.char === '\\' ? 2 : 1;
    const found = this.text.slice(from, this.at);
    this.need(end);
    return found;
  }
  /* What stands for nothing: blanks and a comment, and line ends too where `lineEnds`. */
  rest(lineEnds: boolean): void {
    for (;;) {
      this.run(char => BLANK.test(char) || (lineEnds && char === '\n'));
      if (this.char !== '#') return;
      this.run(char => char !== '\n');
    }
  }
}

/* What a backslash may stand before: `\u00e9`, `\U0001f600`, a line end in a text of many lines, or one sign: `\n` and `\"`, not `\/`. */
const ESCAPE = /\\(?:u([\da-fA-F]{4})|U([\da-fA-F]{8})|[ \t]*\n[ \t\n]*|([^]))/g;
const SIGNS: ReadonlyMap<string, string> = new Map([['b', '\b'], ['t', '\t'], ['n', '\n'], ['f', '\f'], ['r', '\r'], ['"', '"'], ['\\', '\\']]);
const LAST_CODE = 0x10ffff, HALVES = [0xd800, 0xdfff] as const;
function unescaped(raw: string): string {
  return raw.replace(ESCAPE, (_whole, short?: string, long?: string, sign?: string) => {
    const code = short ?? long;
    if (code === undefined) {
      const said = sign === undefined ? '' : SIGNS.get(sign);
      if (said === undefined) throw new NotToml();
      return said;
    }
    const point = Number.parseInt(code, 16);
    if (point > LAST_CODE || (point >= HALVES[0] && point <= HALVES[1])) throw new NotToml();
    return String.fromCodePoint(point);
  });
}
/* A text of many lines does not have the line end that it opens with, and may end in one or two of the signs that close it, before those that do. */
function readLines(cursor: Cursor, sign: string): string {
  cursor.take('\n');
  const found = cursor.until(sign.repeat(3), sign === '"');
  const more = [0, 1].filter(() => cursor.take(sign)).length;
  return found + sign.repeat(more);
}
function readString(cursor: Cursor): string {
  const sign = cursor.char;
  cursor.move(1);
  const found = cursor.until(sign, sign === '"');
  if (found.includes('\n')) throw new NotToml();
  return sign === '"' ? unescaped(found) : found;
}
function readText(cursor: Cursor): string {
  if (cursor.take('"""')) return unescaped(readLines(cursor, '"'));
  return cursor.take('\'\'\'') ? readLines(cursor, '\'') : readString(cursor);
}
const quoted = (cursor: Cursor): boolean => cursor.char === '"' || cursor.char === '\'';

/* `a.b."c d"`, each part by itself. */
function readKey(cursor: Cursor): string[] {
  const parts: string[] = [];
  do {
    cursor.rest(false);
    /* Between quotes a key may be empty: `package-dir = {"" = "src"}`. */
    const isQuoted = quoted(cursor);
    const part = isQuoted ? readString(cursor) : cursor.run(char => BARE_KEY.test(char));
    if ((!part && !isQuoted) || parts.length === DEEPEST) throw new NotToml();
    parts.push(part);
    cursor.rest(false);
  } while (cursor.take('.'));
  return parts;
}

/*
 * The table that holds the last of `keys`, by TOML's rules: a heading goes through any table but a value's, and into the
 * last of a list of headings; a key with dots goes only through tables that such keys made. A lockfile that breaks them is
 * one whose merge kept both sides.
 */
function holderOf(cursor: Cursor, table: TomlTable, keys: readonly string[], heading: boolean): TomlTable {
  return keys.slice(0, -1).reduce((at, key) => {
    const known = at.get(key);
    if (known === undefined) {
      const next = cursor.table(heading ? 'below' : 'dots');
      at.set(key, next);
      return next;
    }
    const next = heading && known instanceof TomlTables ? known.at(-1) : known;
    if (!isTable(next) || next.made === 'value' || (!heading && next.made !== 'dots')) throw new NotToml();
    return next;
  }, table);
}
const lastOf = (keys: readonly string[]): string => keys.at(-1) ?? '';
/* The table that a heading opens: a new one, one more of a list, or one that so far only had tables below it. */
function opened(cursor: Cursor, root: TomlTable, keys: readonly string[], many: boolean): TomlTable {
  const holder = holderOf(cursor, root, keys, true);
  const known = holder.get(lastOf(keys));
  const table = cursor.table('heading');
  if (known === undefined) {
    holder.set(lastOf(keys), many ? TomlTables.of(table) : table);
    return table;
  }
  if (many && known instanceof TomlTables) { known.push(table); return table; }
  if (many || !isTable(known) || known.made !== 'below') throw new NotToml();
  known.made = 'heading';
  known.line = cursor.line;
  return known;
}
function readPair(cursor: Cursor, table: TomlTable, depth: number): void {
  const line = table.places ? cursor.line : 0;
  const keys = readKey(cursor);
  cursor.need('=');
  cursor.rest(false);
  const holder = holderOf(cursor, table, keys, false);
  if (holder.has(lastOf(keys))) throw new NotToml();
  holder.places?.set(lastOf(keys), line);
  holder.set(lastOf(keys), readValue(cursor, depth));
}
/* What stands between a bracket and its end, commas between. A list may go over lines and end with a comma; a table on a line may not. */
function readItems(cursor: Cursor, end: string, one: () => void): void {
  const list = end === ']';
  cursor.move(1);
  cursor.rest(list);
  if (cursor.take(end)) return;
  do {
    cursor.rest(list);
    if (list && cursor.take(end)) return;
    one();
    cursor.rest(list);
  } while (cursor.take(','));
  cursor.need(end);
}
const TIME = '(?:[01]\\d|2[0-3]):[0-5]\\d:[0-5]\\d(?:\\.\\d+)?';
/* A value that is neither text, list nor table: `true`, `310971`, `-1.5e3`, `0x1f`, `2026-11-01T11:20:07Z`. Not `yes`, `1.2.3-rc`, `2026-13-01` or nothing. */
const PLAIN_VALUE = new RegExp(`^(?:${[
  'true|false|[+-]?(?:inf|nan)',
  '0(?:x[\\da-fA-F]+|o[0-7]+|b[01]+)|[+-]?(?:0|[1-9](?:_?\\d)*)(?:\\.\\d+)?(?:[eE][+-]?\\d+)?',
  `\\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\\d|3[01])(?:[Tt ]${TIME}(?:[Zz]|[+-]\\d\\d:\\d\\d)?)?|${TIME}`
].join('|')})$`);
function readValue(cursor: Cursor, depth: number): Toml {
  if (depth > DEEPEST) throw new NotToml();
  if (quoted(cursor)) return readText(cursor);
  if (cursor.char === '[') {
    const list: Toml[] = [];
    readItems(cursor, ']', () => { list.push(readValue(cursor, depth + 1)); });
    return list;
  }
  if (cursor.char === '{') {
    /* It is a value's once it is read: until then its own keys with dots add to it. */
    const table = cursor.table('value');
    readItems(cursor, '}', () => readPair(cursor, table, depth + 1));
    return table;
  }
  const plain = cursor.run(char => !',]}#\n'.includes(char)).trim();
  if (!plain || plain.length > LONGEST_PLAIN || !PLAIN_VALUE.test(plain)) throw new NotToml();
  return null;
}
/* A file's own table, with the line of each key where `placed`; null for a file that is not TOML. */
export function tomlOf(source: string, placed = false): TomlTable | null {
  const text = source.replaceAll('\r\n', '\n');
  if (CONTROL.test(text)) return null;
  const cursor = new Cursor(text, placed);
  const root = new TomlTable(1, 'heading', placed);
  let table = root;
  try {
    for (cursor.rest(true); !cursor.ended; cursor.rest(true)) {
      if (cursor.char === '[') {
        const many = cursor.take('[[');
        if (!many) cursor.need('[');
        const keys = readKey(cursor);
        cursor.need(many ? ']]' : ']');
        table = opened(cursor, root, keys, many);
      } else {
        readPair(cursor, table, 0);
      }
      cursor.rest(false);
      if (!cursor.ended && !cursor.take('\n')) throw new NotToml();
    }
  } catch (error) {
    if (error instanceof NotToml) return null;
    throw error;
  }
  return root;
}
