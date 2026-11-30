/*
 * The pull requests of the repository open, in the state chosen -- open,
 * closed or all -- each row's head a button that opens its detail directly
 * under it, and the detail closed again with focus given back to the row.
 *
 * A list belongs to the repository and state it was read for, and a detail
 * to the pull request last asked for: an answer that arrives after the
 * reader chose another state, opened another pull request or another
 * repository is drawn nowhere. The detail's element lives under a row while
 * it is open, so it is put back after the list before the list is emptied,
 * by whatever empties it: emptied with the list as another repository
 * opened, it was gone from the page, and that repository's pull requests
 * could not be listed until the page was loaded again.
 *
 * What a detail shows is drawn by the page (`draw`). The document is
 * handed in, so the same code runs on the page and under a test.
 */

import { escapeHtml } from '../../platform/html.ts';
import { field, items } from '../../platform/values.ts';

/* Where a list was read: the repository, and the state chosen. */
export interface PullPlace {
  readonly owner: string;
  readonly repo: string;
  readonly state: string;
}

export interface PullListDeps {
  readonly document: { createElement(tag: string): HTMLElement };
  readonly host: () => HTMLElement | null;
  readonly box: () => HTMLElement | null;
  readonly place: () => PullPlace | null;
  readonly pulls: (place: PullPlace) => Promise<unknown>;
  readonly pull: (place: PullPlace, number: number) => Promise<unknown>;
  /* The detail's content, for the pull request read. */
  readonly draw: (box: HTMLElement, pull: unknown, number: number) => void;
  /* Brings the detail into view. */
  readonly reveal: (box: HTMLElement) => void;
  /* A pull request a card elsewhere asked to see, if any, and letting go of it. */
  readonly pending: () => { readonly key: string; readonly number: number } | null;
  readonly forget: () => void;
  readonly emptyIcon: string;
  readonly ago: (date: unknown) => string;
  readonly toast: (message: unknown, kind: 'err') => void;
}

export interface PullList {
  load(): Promise<void>;
  open(number: number, row: HTMLElement | null): Promise<void>;
  /* The detail closed, and focus given back to the row it was open under. */
  close(): void;
  /* The list emptied and whatever was on its way for it let go, the detail kept on the page. */
  clear(): void;
}

/* A pull request's state as its pill says it, and the pill's class. */
export function pullState(pull: unknown): readonly [string, string] {
  if (field(pull, 'merged')) return ['merged', 'state-merged'];
  if (field(pull, 'draft')) return ['draft', 'state-draft'];
  return field(pull, 'state') === 'open' ? ['open', 'state-open'] : ['closed', 'state-closed'];
}

const samePlace = (a: PullPlace | null, b: PullPlace | null): boolean =>
  !!a && !!b && a.owner === b.owner && a.repo === b.repo && a.state === b.state;

export function createPullList(deps: PullListDeps): PullList {
  let generation = 0;
  let asking = 0;
  let openRow: HTMLElement | null = null;

  const headOf = (row: HTMLElement | null): HTMLElement | null => (row ? row.querySelector<HTMLElement>('.li-head') : null);

  /* The detail put back after the list, hidden, and no row left saying it is open. */
  function park(): void {
    const box = deps.box();
    const host = deps.host();
    const head = headOf(openRow);
    if (head) head.setAttribute('aria-expanded', 'false');
    openRow = null;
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
    const head = headOf(row);
    if (head) head.setAttribute('aria-expanded', 'true');
    if (row && row.isConnected) row.after(box);
    box.hidden = false;
    box.innerHTML = '<div class="skeleton" style="height:120px"></div>';
    deps.reveal(box);
    try {
      const pull = await deps.pull(place, number);
      if (asked !== asking || !samePlace(place, deps.place())) return;
      deps.draw(box, pull, number);
      deps.reveal(box);
    } catch (error) {
      if (asked !== asking || !samePlace(place, deps.place())) return;
      box.innerHTML = `<p class="hint">\u26a0 ${escapeHtml(field(error, 'message'))}</p>`;
    }
  }

  function row(pull: unknown, index: number): HTMLElement {
    const [word, tone] = pullState(pull);
    const number = Number(field(pull, 'number')) || 0;
    const el = deps.document.createElement('div');
    el.className = 'card list-item pressable';
    el.style.animationDelay = Math.min(index * 40, 360) + 'ms';
    el.innerHTML = `
        <div class="li-head" role="button" tabindex="0" aria-expanded="false" aria-controls="prDetail"><span class="state-pill ${tone}">${word}</span><span class="li-title"></span></div>
        <div class="li-meta"><span>#${number}</span><span></span><span class="mono">${escapeHtml(field(pull, 'head'))} \u2192 ${escapeHtml(field(pull, 'base'))}</span><span>${deps.ago(field(pull, 'updated_at'))}</span></div>`;
    const title = el.querySelector('.li-title');
    const titleText = field(pull, 'title');
    if (title) title.textContent = titleText == null ? '' : String(titleText);
    const user = el.querySelectorAll('.li-meta span')[1];
    if (user) user.textContent = String(field(pull, 'user') || '');
    const opened = field(pull, 'number') as number;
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
      const pulls = items(await deps.pulls(place));
      if (asked !== generation || !samePlace(place, deps.place())) return;
      host.innerHTML = '';
      if (!pulls.length) {
        host.innerHTML = `<div class="card editor-empty"><div class="empty-icon">${deps.emptyIcon}</div><p>No ${place.state === 'all' ? '' : place.state + ' '}pull requests.</p></div>`;
        return;
      }
      const rows = pulls.map((pull, index) => host.appendChild(row(pull, index)));
      /* A card elsewhere asked for this pull request: open it under its row. */
      const pending = deps.pending();
      if (pending && pending.key === `${place.owner}/${place.repo}`.toLowerCase()) {
        deps.forget();
        const index = pulls.findIndex(pull => Number(field(pull, 'number')) === pending.number);
        if (index >= 0) void open(pending.number, rows[index] ?? null);
        else deps.toast(`Pull request #${pending.number} is no longer in this list`, 'err');
      }
    } catch (error) {
      if (asked !== generation || !samePlace(place, deps.place())) return;
      host.innerHTML = '';
      deps.toast(field(error, 'message'), 'err');
    }
  }

  return {
    load,
    open,
    close() {
      const box = deps.box();
      const head = headOf(openRow);
      if (box) box.hidden = true;
      openRow = null;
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
