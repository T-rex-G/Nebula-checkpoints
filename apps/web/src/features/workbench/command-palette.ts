/*
 * The command palette: a box to type in over a listbox of what can be done
 * and opened -- the workbench's commands, the repository's files ranked by
 * how well the words typed name them, and the files opened lately -- moved
 * through with the arrow keys, chosen with Enter or a press, and closed
 * giving focus back to what held it when it first opened.
 *
 * Escape is the page's: it closes the top layer, which is the palette while
 * it is open, and nothing beneath it. Tab stays in the box.
 */
import { escapeHtml } from '../../platform/html.ts';

export interface PaletteItem {
  readonly label: string;
  readonly kind: string;
  readonly feature?: string;
  run(): unknown;
}

/* Whether the letters of `query` appear in `text` in order. */
export function inOrder(query: string, text: string): boolean {
  const q = query.toLowerCase();
  const s = text.toLowerCase();
  let i = 0;
  for (const ch of s) {
    if (ch === q[i]) i += 1;
    if (i === q.length) return true;
  }
  return q.length === 0;
}

/*
 * How well a query names a path: the file's own name before its folders, a
 * run of the query before scattered letters, the start of a word before its
 * middle, and a short path before a long one. -1 when it does not match.
 */
export function pathScore(query: unknown, path: unknown): number {
  const q = String(query || '').toLowerCase();
  const text = String(path || '').toLowerCase();
  if (!q) return 0;
  const base = text.slice(text.lastIndexOf('/') + 1);
  let score: number;
  if (base === q) score = 1000;
  else if (base.startsWith(q)) score = 800;
  else if (base.includes(q)) score = 650;
  else if (text.startsWith(q) || text.includes(`/${q}`)) score = 520;
  else if (text.includes(q)) score = 420;
  else {
    /* Letters in order: fewer, shorter gaps score higher. */
    let at = -1;
    let gaps = 0;
    for (const ch of q) {
      const next = text.indexOf(ch, at + 1);
      if (next === -1) return -1;
      if (at !== -1 && next > at + 1) gaps += Math.min(8, next - at - 1);
      at = next;
    }
    score = 200 - gaps * 4;
  }
  return score - Math.min(60, text.length / 4);
}

/*
 * What the palette offers for `query`: with words typed, the best-named files
 * and then the commands that match; with none, the files opened lately, every
 * command, and a few files. A command for something that is not Supported is
 * not offered, so the selection never lands on what is not drawn.
 */
export function paletteItems(query: string, source: {
  readonly commands: readonly PaletteItem[];
  readonly withheld: (feature: string) => boolean;
  readonly files: readonly string[] | null;
  readonly recents: readonly string[];
  readonly open: (path: string) => unknown;
}): PaletteItem[] {
  const commands = source.commands.filter(command => inOrder(query, command.label) && !(command.feature && source.withheld(command.feature)));
  const files: PaletteItem[] = (source.files || [])
    .map((path): [string, number] => [path, pathScore(query, path)]).filter(([, score]) => score > -1)
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, query ? 30 : 14)
    .map(([path]) => ({ label: path, kind: 'file', run: () => source.open(path) }));
  const recents: PaletteItem[] = source.recents.filter(path => !source.files || source.files.includes(path))
    .map(path => ({ label: path, kind: 'recent', run: () => source.open(path) }));
  return query ? [...files, ...commands.slice(0, 6)] : [...recents.slice(0, 5), ...commands, ...files.slice(0, 6)];
}

interface Row {
  className: string;
  id: string;
  innerHTML: string;
  textContent: string | null;
  readonly dataset: { feature?: string };
  setAttribute(name: string, value: string): void;
  querySelector(selector: string): { textContent: string | null } | null;
  addEventListener(type: string, run: () => void): void;
}
interface Attributes {
  setAttribute(name: string, value: string): void;
  removeAttribute(name: string): void;
}
interface Focusable { focus(options?: { preventScroll?: boolean }): void }
/* What held focus before the palette opened, to be given it back. */
export interface ReturnTarget extends Focusable { readonly isConnected: boolean }

export interface CommandPaletteDeps {
  readonly commands: () => readonly PaletteItem[];
  readonly withheld: (feature: string) => boolean;
  /* The repository's files, once read; read when the palette first needs them. */
  readonly files: () => readonly string[] | null;
  readonly loadFiles: () => Promise<unknown>;
  readonly recents: () => readonly string[];
  readonly openFile: (path: string) => unknown;
  readonly runCapability: (feature: string | undefined, run: () => void) => unknown;
  /* Whether the workbench is the screen in view: the palette is its own. */
  readonly onWorkbench: () => boolean;
  readonly later: (run: () => void, ms: number) => void;
  readonly ui: {
    isOpen(): boolean;
    open(): void;
    close(): void;
    anchor(from: unknown): void;
    input(): Attributes & Focusable & { value: string };
    list(): { innerHTML: string; appendChild(row: unknown): void };
    row(): Row;
    selected(): readonly { classList: { toggle(name: string, on: boolean): void }; setAttribute(name: string, value: string): void; scrollIntoView?(options: unknown): void; id: string }[];
    applyCapabilities(host: unknown): void;
    active(): unknown;
    /* Whether focus is lost: on nothing, the page's body, or inside the palette. */
    strayed(active: unknown): boolean;
    returnable(element: unknown): element is ReturnTarget;
  };
}

export interface CommandPalette {
  open(): Promise<void>;
  close(): void;
  render(query: string): void;
  /* A key pressed in the box: true when the palette took it. */
  key(key: string): boolean;
  run(item: PaletteItem): unknown;
}

export function createCommandPalette(deps: CommandPaletteDeps): CommandPalette {
  let items: PaletteItem[] = [];
  let selected = 0;
  /*
   * Where focus goes when the palette closes. The palette takes focus into a
   * layer it then hides, so every exit -- Escape, a press on the backdrop, or
   * a row chosen -- would leave it on the page's body: a command that opens a
   * dialog ran with nothing focused, and closing that dialog stranded a
   * keyboard reader at the top of the page.
   */
  let returnFocus: unknown = null;

  function paint(): void {
    for (const [i, row] of deps.ui.selected().entries()) {
      row.classList.toggle('sel', i === selected);
      row.setAttribute('aria-selected', i === selected ? 'true' : 'false');
    }
    const row = deps.ui.selected()[selected];
    if (row && typeof row.scrollIntoView === 'function') row.scrollIntoView({ block: 'nearest' });
    /* The input keeps focus, so the moved selection is announced through it. */
    if (row && row.id) deps.ui.input().setAttribute('aria-activedescendant', row.id);
  }

  function render(query: string): void {
    const host = deps.ui.list();
    const input = deps.ui.input();
    items = paletteItems(query, { commands: deps.commands(), withheld: deps.withheld, files: deps.files(), recents: deps.recents(), open: deps.openFile });
    selected = 0;
    host.innerHTML = '';
    /*
     * The results are a listbox and each row an option, so the selection a
     * reader sees highlighted is the one a screen reader announces.
     */
    if (!items.length) {
      const empty = deps.ui.row();
      empty.className = 'pal-item';
      empty.setAttribute('role', 'option');
      empty.setAttribute('aria-selected', 'false');
      empty.setAttribute('aria-disabled', 'true');
      empty.textContent = 'No matches';
      host.appendChild(empty);
      input.setAttribute('aria-expanded', 'true');
      input.removeAttribute('aria-activedescendant');
      return;
    }
    items.forEach((item, i) => {
      const row = deps.ui.row();
      row.className = `pal-item${i === selected ? ' sel' : ''}`;
      row.id = `pal-option-${i}`;
      row.setAttribute('role', 'option');
      row.setAttribute('aria-selected', i === selected ? 'true' : 'false');
      row.innerHTML = `<span class="${item.kind === 'file' ? 'mono' : ''}"></span><span class="pal-kind">${escapeHtml(item.kind)}</span>`;
      const name = row.querySelector('span');
      if (name) name.textContent = item.label;
      if (item.feature) row.dataset.feature = item.feature;
      row.addEventListener('click', () => { void run(item); });
      host.appendChild(row);
    });
    input.setAttribute('aria-expanded', 'true');
    input.setAttribute('aria-activedescendant', `pal-option-${selected}`);
    deps.ui.applyCapabilities(host);
  }

  async function open(): Promise<void> {
    if (!deps.onWorkbench()) return;
    /* Opened again while open, it keeps the place it came from: its own box is not one. */
    if (!deps.ui.isOpen()) returnFocus = deps.ui.active();
    deps.ui.open();
    const input = deps.ui.input();
    input.value = '';
    render('');
    /*
     * Where it grows from is measured once its rows are drawn: measured
     * against the box before them, the point lay far above the control that
     * opened it, and the palette grew from there.
     */
    deps.ui.anchor(returnFocus);
    deps.later(() => input.focus({ preventScroll: true }), 50);
    if (!deps.files() && (await deps.loadFiles()) && deps.ui.isOpen()) render(deps.ui.input().value);
  }

  function close(): void {
    /*
     * Pressing a row blurs the input before its handler runs -- the rows are
     * options, not focusable elements -- so focus is on the body by then.
     * Both that and focus still inside the layer mean the reader has nowhere
     * to return to; anything else is a deliberate target and is left alone.
     */
    const strayed = deps.ui.strayed(deps.ui.active());
    deps.ui.close();
    /*
     * The input keeps combobox state, and hiding the layer does not clear it:
     * a reader who closed the palette was still told it was expanded, and
     * pointed at a row no longer shown.
     */
    const input = deps.ui.input();
    input.setAttribute('aria-expanded', 'false');
    input.removeAttribute('aria-activedescendant');
    const restore = returnFocus;
    returnFocus = null;
    if (strayed && deps.ui.returnable(restore) && restore.isConnected) restore.focus();
  }

  function run(item: PaletteItem): unknown {
    return deps.runCapability(item.feature, () => {
      close();
      item.run();
    });
  }

  function key(name: string): boolean {
    if (name === 'ArrowDown' || name === 'ArrowUp') {
      if (!items.length) return true;
      selected = name === 'ArrowDown' ? Math.min(selected + 1, items.length - 1) : Math.max(selected - 1, 0);
      paint();
      return true;
    }
    if (name === 'Tab') {
      /*
       * The palette is a modal layer whose rows are moved through with the
       * arrows, so its box is its one stop: Tab took focus to the controls
       * behind the backdrop, out of sight and still under the palette.
       */
      return true;
    }
    if (name === 'Enter') {
      /*
       * Choosing a command gives focus back to the opener. Enter is consumed
       * before that, so its own activation cannot open the palette again
       * behind the command's dialog.
       */
      const item = items[selected];
      if (item) void run(item);
      return true;
    }
    return false;
  }

  return { open, close, render, key, run };
}
