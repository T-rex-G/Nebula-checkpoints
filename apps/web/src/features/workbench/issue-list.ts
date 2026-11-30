/*
 * The issues of the repository open, in the state chosen -- open or closed
 * -- each row's head a button that opens its detail directly under it, and
 * the detail closed again with focus given back to the row.
 *
 * A list belongs to the repository and state it was read for, and a detail
 * to the issue last asked for: an answer that arrives after the reader chose
 * another state, opened another issue or another repository is drawn
 * nowhere. The detail's element lives under a row while it is open, so it is
 * put back after the list before the list is emptied: emptied with the list
 * as another repository opened, it was gone from the page, and the workbench
 * failed as it emptied itself for that repository, whose issues then could
 * not be listed. How a list and its detail keep to their place is the
 * workbench's lists' own (`listed-detail.ts`); what is here is an issue's
 * row: its state, title, number, author, labels in their own colours,
 * comments and when it last moved, all of it as text.
 *
 * What a detail shows is drawn by the page (`draw`). The document is handed
 * in, so the same code runs on the page and under a test.
 */

import { escapeHtml } from '../../platform/html.ts';
import { field, items } from '../../platform/values.ts';
import { createListedDetail, type ListPlace, type ListedDetail } from './listed-detail.ts';

export type IssuePlace = ListPlace;

export interface IssueListDeps {
  readonly document: { createElement(tag: string): HTMLElement };
  readonly host: () => HTMLElement | null;
  readonly box: () => HTMLElement | null;
  readonly place: () => IssuePlace | null;
  readonly issues: (place: IssuePlace) => Promise<unknown>;
  readonly issue: (place: IssuePlace, number: number) => Promise<unknown>;
  /* The detail's content, for the issue read. */
  readonly draw: (box: HTMLElement, issue: unknown, number: number) => void;
  /* Brings the detail into view. */
  readonly reveal: (box: HTMLElement) => void;
  readonly emptyIcon: string;
  readonly commentsIcon: string;
  readonly ago: (date: unknown) => string;
  readonly toast: (message: unknown, kind: 'err') => void;
}

export type IssueList = ListedDetail;

/* A label's colour as six hex digits, or a quiet grey for anything else the provider sends. */
export function labelColor(value: unknown, fallback = '8a8fa8'): string {
  const color = String(value || '').replace(/^#/, '');
  return /^[0-9a-f]{6}$/i.test(color) ? color : fallback;
}

/* An issue's state as its pill says it, and the pill's class. */
export function issueState(issue: unknown): readonly [string, string] {
  const state = field(issue, 'state');
  return [escapeHtml(state), state === 'open' ? 'state-open' : 'state-closed'];
}

export function createIssueList(deps: IssueListDeps): IssueList {
  function row(issue: unknown, index: number): HTMLElement {
    const [word, tone] = issueState(issue);
    const el = deps.document.createElement('div');
    el.className = 'card list-item pressable';
    el.style.animationDelay = Math.min(index * 40, 360) + 'ms';
    const labels = items(field(issue, 'labels')).map(label => {
      const color = labelColor(field(label, 'color'));
      return `<span class="label-pill" style="border-color:#${color}88;color:#${color}">${escapeHtml(field(label, 'name'))}</span>`;
    }).join('');
    el.innerHTML = `
        <div class="li-head" role="button" tabindex="0" aria-expanded="false" aria-controls="issueDetail">
          <span class="state-pill ${tone}">${word}</span>
          <span class="li-title"></span>
        </div>
        <div class="li-meta">
          <span>#${Number(field(issue, 'number')) || 0}</span><span></span>
          ${labels}
          <span>${deps.commentsIcon} ${Number(field(issue, 'comments')) || 0}</span><span>${escapeHtml(deps.ago(field(issue, 'updated_at')))}</span>
        </div>`;
    const title = el.querySelector('.li-title');
    const titleText = field(issue, 'title');
    if (title) title.textContent = titleText == null ? '' : String(titleText);
    const user = el.querySelectorAll('.li-meta span')[1];
    if (user) user.textContent = String(field(issue, 'user') || '');
    return el;
  }

  return createListedDetail<IssuePlace>({
    host: deps.host,
    box: deps.box,
    place: deps.place,
    list: deps.issues,
    one: deps.issue,
    row,
    number: issue => field(issue, 'number') as number,
    empty: place => `<div class="card editor-empty"><div class="empty-icon">${deps.emptyIcon}</div><p>No ${escapeHtml(place.state)} issues. Peace in the galaxy.</p></div>`,
    draw: deps.draw,
    reveal: deps.reveal,
    toast: deps.toast
  });
}
