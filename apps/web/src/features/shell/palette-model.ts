/*
 * What the workspace's command palette offers for what is typed (NX-6): the pages open in this workspace, the
 * person's own pages, and a few actions, ranked by how well the words name them. No DOM here.
 *
 * A page that is not open here is never offered: the palette is a way to act, and choosing what cannot open would
 * be a dead end. The name ranks before the group it is in.
 */
export interface PaletteEntry {
  readonly id: string;
  readonly label: string;
  /* Where it is, or what kind of thing it is: a group's name, "Your account", "Action". */
  readonly hint: string;
}

/* A match on the group alone ranks below any match on the name. */
const HINT_PENALTY = 300;
/* As many as fit a phone's screen above its keyboard and a desktop's without scrolling far. */
export const PALETTE_LIMIT = 12;

/* A name that is what was typed, one that begins with it, one that holds it, and one that holds only its letters in order. */
const WHOLE = 1000;
const START = 800;
const PART = 650;
const LETTERS = 200;
/* What each letter passed over between two of those costs, and how many of one gap count. */
const PASSED = 4;
const GAP_MOST = 8;
/* A short name before a long one: a point for so many letters, and no more than so many points. */
const LETTERS_A_POINT = 4;
const LENGTH_MOST = 60;

/* How well what is typed names a text; -1 when it does not. */
function nameScore(query: string, name: string): number {
  const [typed, text] = [query.toLowerCase(), name.toLowerCase()];
  const length = Math.min(LENGTH_MOST, text.length / LETTERS_A_POINT);
  if (text === typed) return WHOLE - length;
  if (text.startsWith(typed)) return START - length;
  if (text.includes(typed)) return PART - length;
  const places = [...typed].reduce<readonly number[] | null>((found, letter) => {
    const next = found ? text.indexOf(letter, (found.at(-1) ?? -1) + 1) : -1;
    return found && next !== -1 ? [...found, next] : null;
  }, []);
  if (!places) return -1;
  const passed = places.slice(1).reduce((sum, place, at) => sum + Math.min(GAP_MOST, place - (places[at] ?? place) - 1), 0);
  return LETTERS - passed * PASSED - length;
}

/*
 * How well a query names an entry: its name, letters in order included; or its group, only where the words typed stand
 * in it as they are, so a few scattered letters do not pull in a whole group. -1: no match.
 */
export function entryScore(query: string, entry: PaletteEntry): number {
  const own = nameScore(query, entry.label);
  const placed = `${entry.hint} ${entry.label}`.toLowerCase().includes(query.toLowerCase()) ? nameScore(query, `${entry.hint} ${entry.label}`) - HINT_PENALTY : -1;
  return Math.max(own, placed);
}

/* The entries for a query, best first and at most the limit; with nothing typed, all of them in the order given. */
export function rankEntries<T extends PaletteEntry>(query: string, entries: readonly T[], limit: number = PALETTE_LIMIT): readonly T[] {
  const typed = query.trim();
  if (!typed) return entries.slice(0, limit);
  return entries.map(entry => ({ entry, score: entryScore(typed, entry) })).filter(one => one.score > -1)
    .sort((a, b) => b.score - a.score || a.entry.label.localeCompare(b.entry.label)).slice(0, limit).map(one => one.entry);
}

/* The key that opens the palette: Ctrl+K, or Command+K on a Mac; never with Shift or Alt, which mean something else. */
export const opensPalette = (event: { readonly key: string; readonly ctrlKey: boolean; readonly metaKey: boolean; readonly shiftKey: boolean; readonly altKey: boolean }): boolean =>
  event.key.toLowerCase() === 'k' && (event.ctrlKey || event.metaKey) && !event.shiftKey && !event.altKey;
