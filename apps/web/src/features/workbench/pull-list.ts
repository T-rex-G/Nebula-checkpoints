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
 * could not be listed until the page was loaded again. How a list and its
 * detail keep to their place is the workbench's lists' own
 * (`listed-detail.ts`); what is here is a pull request's row, and the pull
 * request a card asked to see.
 *
 * What a detail shows is drawn by the page (`draw`). The document is
 * handed in, so the same code runs on the page and under a test.
 */

import { escapeHtml } from '../../platform/html.ts';
import { field } from '../../platform/values.ts';
import { createListedDetail, type ListPlace, type ListedDetail } from './listed-detail.ts';

/* A pull request asked for from elsewhere, to be opened once its repository's list is drawn: the repository's key, and its number. */
export interface PendingPull { readonly key: string; readonly number: number }
export function isPendingPull(value: unknown): value is PendingPull {
  return typeof field(value, 'key') === 'string' && typeof field(value, 'number') === 'number';
}

/* Where a list was read: the repository, and the state chosen. */
export type PullPlace = ListPlace;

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
  readonly pending: () => PendingPull | null;
  readonly forget: () => void;
  readonly emptyIcon: string;
  readonly ago: (date: unknown) => string;
  readonly toast: (message: unknown, kind: 'err') => void;
}

export type PullList = ListedDetail;

/* A pull request's state as its pill says it, and the pill's class. */
export function pullState(pull: unknown): readonly [string, string] {
  if (field(pull, 'merged')) return ['merged', 'state-merged'];
  if (field(pull, 'draft')) return ['draft', 'state-draft'];
  return field(pull, 'state') === 'open' ? ['open', 'state-open'] : ['closed', 'state-closed'];
}

export function createPullList(deps: PullListDeps): PullList {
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
    return el;
  }

  return createListedDetail<PullPlace>({
    host: deps.host,
    box: deps.box,
    place: deps.place,
    list: deps.pulls,
    one: deps.pull,
    row,
    number: pull => field(pull, 'number') as number,
    empty: place => `<div class="card editor-empty"><div class="empty-icon">${deps.emptyIcon}</div><p>No ${place.state === 'all' ? '' : place.state + ' '}pull requests.</p></div>`,
    draw: deps.draw,
    reveal: deps.reveal,
    toast: deps.toast,
    /* A card elsewhere asked for this pull request: open it under its row. */
    drawn(place, pulls, rows, open) {
      const pending = deps.pending();
      if (!pending || pending.key !== `${place.owner}/${place.repo}`.toLowerCase()) return;
      deps.forget();
      const index = pulls.findIndex(pull => Number(field(pull, 'number')) === pending.number);
      if (index >= 0) open(pending.number, rows[index] ?? null);
      else deps.toast(`Pull request #${pending.number} is no longer in this list`, 'err');
    }
  });
}
