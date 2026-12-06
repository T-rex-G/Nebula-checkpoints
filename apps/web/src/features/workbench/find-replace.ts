/*
 * Find and replace in the file open in the editor: every match marked, the
 * one in hand selected and counted, stepped through either way and round;
 * matched as typed or as a regular expression, by case or not; replaced one
 * at a time or all at once.
 *
 * Typed, a query is found as the editor's own search finds it: line by line,
 * the file's letters and the query's decomposed alike -- so an accented letter
 * is found by its plain one, and taken whole -- and by case or not, as the
 * reader asked.
 * The matches are the file's as it is now: an edit while the bar is open is
 * searched again, so a replacement never lands where a match used to be. A
 * regular expression is matched against the whole file, so what is around a
 * match -- a lookbehind, a line's start -- counts, and its replacement is
 * written from that match, $1 and $<name> and all. A pattern that is not a
 * regular expression says so. In a file the reader cannot change, the bar
 * finds and does not offer to replace. Escape closes the bar and gives the
 * editor its focus back.
 */

/* A place in the file. */
export interface FilePosition { readonly line: number; readonly ch: number }

/* The editor, as much of it as finding needs. */
export interface FindEditor {
  getValue(): string;
  posFromIndex(index: number): FilePosition;
  indexFromPos(position: FilePosition): number;
  markText(from: FilePosition, to: FilePosition, options: { className: string }): { clear(): void };
  setSelection(from: FilePosition, to: FilePosition): void;
  scrollIntoView(range: { from: FilePosition; to: FilePosition }, margin: number): void;
  replaceRange(text: string, from: FilePosition, to: FilePosition): void;
  operation(run: () => void): void;
  somethingSelected(): boolean;
  getSelection(): string;
  getOption(name: 'readOnly'): unknown;
  on(event: 'changes', handler: () => void): void;
  off(event: 'changes', handler: () => void): void;
  focus(): void;
}

interface Field { value: string; focus(): void; select(): void; setAttribute(name: string, value: string): void; removeAttribute(name: string): void }
interface Toggle { classList: { toggle(name: string, on?: boolean): boolean }; setAttribute(name: string, value: string): void }

export interface FindElements {
  readonly bar: { hidden: boolean; contains(node: unknown): boolean };
  readonly input: Field;
  readonly count: { textContent: string | null; classList: { toggle(name: string, on?: boolean): boolean } };
  readonly matchCase: Toggle;
  readonly regex: Toggle;
  readonly replaceRow: { hidden: boolean };
  readonly replacement: Field;
}

export interface FindReplaceDeps {
  readonly editor: () => FindEditor | null;
  readonly elements: () => FindElements;
  /* The bar placed under the editor's own bar, and the editor's section shown. */
  readonly place: () => void;
  readonly showEditor: () => void;
  readonly active: () => unknown;
  readonly toast: (message: string, kind: 'ok' | 'err') => void;
  readonly later: (run: () => void, ms: number) => unknown;
  readonly cancel: (timer: unknown) => void;
}

export interface FindReplace {
  open(prefill?: string | null): void;
  close(): void;
  /* The query typed: searched once the typing rests. */
  typed(): void;
  step(direction: 1 | -1): void;
  toggleCase(): void;
  toggleRegex(): void;
  replaceOne(): void;
  replaceAll(): void;
  /* A key pressed in the find field (`replacing` false) or the replace field: true when the page should stop its default. */
  key(event: { readonly key: string; readonly shiftKey: boolean }, replacing: boolean): boolean;
}

/* A match in the file's text: where it starts and ends, and, for a regular expression, what it matched. */
export interface Found { readonly index: number; readonly end: number; readonly match: RegExpExecArray | null }
interface Match { readonly from: FilePosition; readonly to: FilePosition; readonly found: Found }

/* How long typing rests before the file is searched; how long an edit rests before its matches are drawn again. */
export const TYPING_REST_MS = 180;
export const EDIT_REST_MS = 150;
/* The most matches searched for. */
export const MOST_MATCHES = 10000;
/* The most of a selection taken in as the query. */
const PREFILL_CHARS = 120;

/* A regular expression over the whole file, or why the query is not one. */
export function patternFor(query: string, matchCase: boolean): RegExp | 'invalid' | null {
  if (!query) return null;
  /* Lines start and end where the editor's do: ^ and $ are each line's. */
  try { return new RegExp(query, `g${matchCase ? '' : 'i'}m`); } catch { return 'invalid'; }
}

/* Where `pos` in a folded line falls in the line as written: folding can make a line longer. */
function unfolded(line: string, folded: string, pos: number, fold: (text: string) => string): number {
  if (line.length === folded.length) return pos;
  for (let min = 0, max = pos + Math.max(0, line.length - folded.length); ;) {
    if (min === max) return min;
    const mid = (min + max) >> 1;
    const length = fold(line.slice(0, mid)).length;
    if (length === pos) return mid;
    if (length > pos) max = mid;
    else min = mid + 1;
  }
}

/* Every place a typed query is found, line by line, as the editor finds it: letters decomposed and, unless the case must match, the case folded. */
export function literalMatches(text: string, query: string, matchCase: boolean): Found[] {
  if (!query) return [];
  const fold = matchCase ? (t: string): string => t.normalize('NFD') : (t: string): string => t.normalize('NFD').toLowerCase();
  const wanted = fold(query);
  const found: Found[] = [];
  let offset = 0;
  for (const line of text.split('\n')) {
    let ch = 0;
    while (found.length < MOST_MATCHES) {
      const rest = line.slice(ch);
      const folded = fold(rest);
      const at = folded.indexOf(wanted);
      if (at === -1) break;
      /* Held to the line, as the editor holds a place: a mapping can land past its end. */
      const from = Math.min(unfolded(rest, folded, at, fold) + ch, line.length);
      const to = Math.min(unfolded(rest, folded, at + wanted.length, fold) + ch, line.length);
      found.push({ index: offset + from, end: offset + to, match: null });
      ch = Math.max(to, from + 1);
    }
    offset += line.length + 1;
  }
  return found;
}

/* Every match of the query in `text`: typed, or as a regular expression -- or why it is not one. */
export function findIn(text: string, query: string, regex: boolean, matchCase: boolean): Found[] | 'invalid' {
  if (!regex) return literalMatches(text, query, matchCase);
  const pattern = patternFor(query, matchCase);
  if (pattern === 'invalid') return 'invalid';
  return pattern ? matchesIn(text, pattern).map(match => ({ index: match.index, end: match.index + match[0].length, match })) : [];
}

/* Every match of `pattern` in `text`, the empty ones too, up to MOST_MATCHES. */
export function matchesIn(text: string, pattern: RegExp): RegExpExecArray[] {
  const found: RegExpExecArray[] = [];
  pattern.lastIndex = 0;
  let match: RegExpExecArray | null;
  while (found.length < MOST_MATCHES && (match = pattern.exec(text)) !== null) {
    found.push(match);
    /* An empty match would be found again where it is: the search moves on a character. */
    if (match[0] === '') pattern.lastIndex += 1;
  }
  return found;
}

/* What a match is replaced with: `template` as written, or, for a regular expression, with $&, $1, $<name> and the rest filled from the match. */
export function replacementFor(template: string, match: RegExpExecArray | null, text: string, regex: boolean): string {
  if (!regex || !match) return template;
  let out = '';
  for (let i = 0; i < template.length; i += 1) {
    const ch = template[i];
    const next = template[i + 1];
    if (ch !== '$' || next === undefined) { out += ch; continue; }
    if (next === '$') { out += '$'; i += 1; continue; }
    if (next === '&') { out += match[0]; i += 1; continue; }
    if (next === '`') { out += text.slice(0, match.index); i += 1; continue; }
    if (next === "'") { out += text.slice(match.index + match[0].length); i += 1; continue; }
    if (next === '<' && match.groups) {
      const end = template.indexOf('>', i + 2);
      if (end !== -1) { out += match.groups[template.slice(i + 2, end)] ?? ''; i = end; continue; }
    }
    if (/[0-9]/.test(next)) {
      const two = template.slice(i + 1, i + 3);
      if (/^[0-9]{2}$/.test(two) && Number(two) >= 1 && Number(two) < match.length) { out += match[Number(two)] ?? ''; i += 2; continue; }
      if (Number(next) >= 1 && Number(next) < match.length) { out += match[Number(next)] ?? ''; i += 1; continue; }
    }
    out += ch;
  }
  return out;
}

export function createFindReplace(deps: FindReplaceDeps): FindReplace {
  let matchCase = false;
  let regex = false;
  let matches: Match[] = [];
  let at = -1;
  let marks: { clear(): void }[] = [];
  let text = '';
  let typing: unknown = null;
  let editing: unknown = null;
  let watched: FindEditor | null = null;
  let replacing = false;

  const el = (): FindElements => deps.elements();
  const editor = (): FindEditor | null => deps.editor();
  const readOnly = (cm: FindEditor): boolean => Boolean(cm.getOption('readOnly'));

  function paintCount(invalid = false): void {
    const { count, input } = el();
    count.textContent = invalid ? 'Invalid' : matches.length ? `${at + 1}/${matches.length}` : '0/0';
    count.classList.toggle('invalid', invalid);
    if (invalid) input.setAttribute('aria-invalid', 'true');
    else input.removeAttribute('aria-invalid');
  }

  function clearMarks(): void {
    marks.forEach(mark => mark.clear());
    marks = [];
  }

  function focusMatch(): void {
    const cm = editor();
    const match = matches[at];
    if (!cm || !match) return;
    cm.setSelection(match.from, match.to);
    cm.scrollIntoView({ from: match.from, to: match.to }, 90);
    paintCount();
  }

  /* The file searched as it is now; `near` keeps the match in hand at or after where it was, and `show` selects it. */
  function search(near: FilePosition | null, show: boolean): void {
    const cm = editor();
    if (!cm) return;
    clearMarks();
    matches = [];
    at = -1;
    text = cm.getValue();
    const found = findIn(text, el().input.value, regex, matchCase);
    if (found === 'invalid') { paintCount(true); return; }
    matches = found.map(one => ({ from: cm.posFromIndex(one.index), to: cm.posFromIndex(one.end), found: one }));
    marks = matches.map(match => cm.markText(match.from, match.to, { className: 'cm-find-match' }));
    if (matches.length) {
      at = 0;
      if (near) {
        const after = matches.findIndex(match => match.from.line > near.line || (match.from.line === near.line && match.from.ch >= near.ch));
        if (after >= 0) at = after;
      }
      if (show) { focusMatch(); return; }
    }
    paintCount();
  }

  /* Where the match in hand starts, if there is one. */
  const inHand = (): FilePosition | null => matches[at]?.from ?? null;

  /* Whatever search is waiting for typing or an edit to rest is run now, so a step or a replacement acts on the file as it is. */
  function settle(): void {
    if (typing !== null) { deps.cancel(typing); typing = null; search(null, true); }
    if (editing !== null) { deps.cancel(editing); editing = null; search(inHand(), false); }
  }

  /* An edit while the bar is open: its matches drawn again once it rests, the selection left where the reader has it. */
  function edited(): void {
    if (replacing) return;
    if (editing !== null) deps.cancel(editing);
    const near = inHand();
    editing = deps.later(() => { editing = null; search(near, false); }, EDIT_REST_MS);
  }

  function watch(cm: FindEditor | null): void {
    if (watched === cm) return;
    if (watched) watched.off('changes', edited);
    watched = cm;
    if (watched) watched.on('changes', edited);
  }

  function open(prefill?: string | null): void {
    deps.place();
    deps.showEditor();
    const { bar, input, replaceRow } = el();
    bar.hidden = false;
    const cm = editor();
    if (prefill != null) input.value = prefill;
    else if (cm && cm.somethingSelected()) input.value = cm.getSelection().slice(0, PREFILL_CHARS);
    /* A file the reader cannot change is searched, not offered to be rewritten. */
    replaceRow.hidden = Boolean(cm && readOnly(cm));
    watch(cm);
    input.focus();
    input.select();
    if (typing !== null) { deps.cancel(typing); typing = null; }
    search(null, true);
  }

  function close(): void {
    const { bar } = el();
    /* Focus inside the bar goes back to the editor, not to a field no longer shown. */
    const within = bar.contains(deps.active());
    bar.hidden = true;
    clearMarks();
    matches = [];
    at = -1;
    for (const timer of [typing, editing]) if (timer !== null) deps.cancel(timer);
    typing = null;
    editing = null;
    watch(null);
    const cm = editor();
    if (within && cm) cm.focus();
  }

  function typed(): void {
    if (typing !== null) deps.cancel(typing);
    typing = deps.later(() => { typing = null; search(null, true); }, TYPING_REST_MS);
  }

  function step(direction: 1 | -1): void {
    settle();
    if (!matches.length) return;
    at = (at + direction + matches.length) % matches.length;
    focusMatch();
  }

  function toggleCase(): void {
    matchCase = !matchCase;
    paintToggle(el().matchCase, matchCase);
    settleTyping();
    search(null, true);
  }

  function toggleRegex(): void {
    regex = !regex;
    paintToggle(el().regex, regex);
    settleTyping();
    search(null, true);
  }

  function settleTyping(): void {
    if (typing !== null) { deps.cancel(typing); typing = null; }
  }

  function paintToggle(toggle: Toggle, on: boolean): void {
    toggle.classList.toggle('on', on);
    toggle.setAttribute('aria-pressed', String(on));
  }

  function writable(): FindEditor | null {
    const cm = editor();
    return cm && !readOnly(cm) && !el().replaceRow.hidden ? cm : null;
  }

  function replaceOne(): void {
    settle();
    const cm = writable();
    const match = matches[at];
    if (!cm || !match) return;
    replacing = true;
    try {
      cm.replaceRange(replacementFor(el().replacement.value, match.found.match, text, regex), match.from, match.to);
    } finally { replacing = false; }
    search(match.from, true);
  }

  function replaceAll(): void {
    settle();
    const cm = writable();
    if (!cm || !matches.length) return;
    const all = matches;
    const template = el().replacement.value;
    replacing = true;
    try {
      cm.operation(() => {
        for (let i = all.length - 1; i >= 0; i -= 1) {
          const match = all[i] as Match;
          cm.replaceRange(replacementFor(template, match.found.match, text, regex), match.from, match.to);
        }
      });
    } finally { replacing = false; }
    search(null, true);
    deps.toast(`Replaced ${all.length} occurrence${all.length > 1 ? 's' : ''} \u2014 remember to commit or stage`, 'ok');
  }

  function key(event: { readonly key: string; readonly shiftKey: boolean }, replacingField: boolean): boolean {
    if (event.key === 'Enter') {
      if (replacingField) replaceOne();
      else step(event.shiftKey ? -1 : 1);
      return true;
    }
    if (event.key === 'Escape') { close(); return false; }
    return false;
  }

  return { open, close, typed, step, toggleCase, toggleRegex, replaceOne, replaceAll, key };
}
