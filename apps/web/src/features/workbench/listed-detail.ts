/*
 * A list whose rows open a detail under them: the workbench's pull requests
 * and its issues.
 *
 * The list is read for the place asked -- the repository open and the state
 * chosen -- and drawn only if nothing has asked again since and the place is
 * still the one open, so a list for a state, a repository or an owner left
 * behind is drawn nowhere, nor its failure said. Each row's head is a button,
 * one tab stop, saying whether the detail is open and naming it, opened by
 * pointer, Enter or Space. The detail is read for the row last opened, in its
 * place, drawn under that row and brought into view; Close gives focus back
 * to the row it was open under. Before the list is read again or emptied, the
 * detail is put back after it, hidden, so emptying the list never takes the
 * detail with it. The document is handed in through the rows, so the same
 * code runs on the page and under a test.
 */

import { escapeHtml } from '../../platform/html.ts';
import { field, items } from '../../platform/values.ts';

/* Where a list is read: the repository open and the state chosen. */
export interface ListPlace {
  readonly owner: string;
  readonly repo: string;
  readonly state: string;
}

export interface ListedDetailDeps<P extends ListPlace> {
  readonly host: () => HTMLElement | null;
  readonly box: () => HTMLElement | null;
  /* The place open, or none when no repository is. */
  readonly place: () => P | null;
  readonly list: (place: P) => Promise<unknown>;
  readonly one: (place: P, number: number) => Promise<unknown>;
  /* A row for an item; its `.li-head` is the button that opens the item's detail. */
  readonly row: (item: unknown, index: number) => HTMLElement;
  /* The number a row opens. */
  readonly number: (item: unknown) => number;
  /* What the list says when it has nothing in the place asked. */
  readonly empty: (place: P) => string;
  readonly draw: (box: HTMLElement, item: unknown, number: number) => void;
  readonly reveal: (box: HTMLElement) => void;
  readonly toast: (message: unknown, kind: 'err') => void;
  /* Once a list is drawn: what else is done with its rows, such as opening one a card asked for. */
  readonly drawn?: (place: P, list: readonly unknown[], rows: readonly HTMLElement[], open: (number: number, row: HTMLElement | null) => void) => void;
}

export interface ListedDetail {
  load(): Promise<void>;
  open(number: number, row: HTMLElement | null): Promise<void>;
  /* The detail open for `number` read again where it is, if it is still the one open. */
  again(number: number): Promise<void>;
  /* The detail closed, and focus given back to the row it was open under. */
  close(): void;
  /* The list emptied and whatever was on its way for it let go, the detail kept on the page. */
  clear(): void;
}

export const samePlace = (a: ListPlace | null, b: ListPlace | null): boolean =>
  !!a && !!b && a.owner === b.owner && a.repo === b.repo && a.state === b.state;

export function createListedDetail<P extends ListPlace>(deps: ListedDetailDeps<P>): ListedDetail {
  let generation = 0;
  let asking = 0;
  let openRow: HTMLElement | null = null;
  /* The detail open, by the number it was opened for, or none: a number the provider left out is still a detail open. */
  let opened: { readonly number: number } | null = null;

  const headOf = (row: HTMLElement | null): HTMLElement | null => (row ? row.querySelector<HTMLElement>('.li-head') : null);

  /* The detail put back after the list, hidden, and no row left saying it is open. */
  function park(): void {
    const box = deps.box();
    const host = deps.host();
    const head = headOf(openRow);
    if (head) head.setAttribute('aria-expanded', 'false');
    openRow = null;
    opened = null;
    if (!box) return;
    box.hidden = true;
    if (host && host.contains(box)) host.after(box);
  }

  async function open(number: number, row: HTMLElement | null): Promise<void> {
    const box = deps.box();
    const place = deps.place();
    if (!box || !place) return;
    asking += 1;
    const asked = asking;
    const before = headOf(openRow);
    if (before) before.setAttribute('aria-expanded', 'false');
    openRow = row;
    opened = { number };
    const head = headOf(row);
    if (head) head.setAttribute('aria-expanded', 'true');
    if (row && row.isConnected) row.after(box);
    box.hidden = false;
    box.innerHTML = '<div class="skeleton" style="height:120px"></div>';
    deps.reveal(box);
    try {
      const item = await deps.one(place, number);
      if (asked !== asking || !samePlace(place, deps.place())) return;
      deps.draw(box, item, number);
      deps.reveal(box);
    } catch (error) {
      if (asked !== asking || !samePlace(place, deps.place())) return;
      box.innerHTML = `<p class="hint">\u26a0 ${escapeHtml(field(error, 'message'))}</p>`;
    }
  }

  function row(item: unknown, index: number): HTMLElement {
    const el = deps.row(item, index);
    const opened = deps.number(item);
    el.addEventListener('click', () => { void open(opened, el); });
    const head = headOf(el);
    if (head) {
      head.addEventListener('keydown', event => {
        if (event.key !== 'Enter' && event.key !== ' ') return;
        event.preventDefault();
        void open(opened, el);
      });
    }
    return el;
  }

  async function load(): Promise<void> {
    const host = deps.host();
    const place = deps.place();
    if (!host || !place) return;
    generation += 1;
    asking += 1;
    const asked = generation;
    park();
    host.innerHTML = '<div class="skeleton" style="height:66px"></div>'.repeat(3);
    try {
      const list = items(await deps.list(place));
      if (asked !== generation || !samePlace(place, deps.place())) return;
      host.innerHTML = '';
      if (!list.length) {
        host.innerHTML = deps.empty(place);
        return;
      }
      const rows = list.map((item, index) => host.appendChild(row(item, index)));
      if (deps.drawn) deps.drawn(place, list, rows, (number, at) => { void open(number, at); });
    } catch (error) {
      if (asked !== generation || !samePlace(place, deps.place())) return;
      host.innerHTML = '';
      deps.toast(field(error, 'message'), 'err');
    }
  }

  return {
    load,
    open,
    async again(number) {
      /* Closed, put away with the list, or replaced by another: not the one open, and not read again. */
      if (!opened || opened.number !== number) return;
      await open(number, openRow);
    },
    close() {
      const box = deps.box();
      const head = headOf(openRow);
      if (box) box.hidden = true;
      openRow = null;
      opened = null;
      if (head) {
        head.setAttribute('aria-expanded', 'false');
        if (head.isConnected) head.focus();
      }
    },
    clear() {
      generation += 1;
      asking += 1;
      park();
      const host = deps.host();
      if (host) host.innerHTML = '';
    }
  };
}
