/*
 * An issue's detail, as the list opens it under its row: its state, title,
 * number, author, when it was opened, its description and its comments; a
 * comment added to it; and the issue closed or reopened. An issue opened
 * from the list's own button is here too.
 *
 * A comment and a close are each sent once: their buttons wait, disabled,
 * while they are on their way. A comment sent reads the issue again into its
 * detail only if that detail is still the one open, so a reader who opened
 * another issue meanwhile keeps it, and their draft there; one that fails is
 * said, and kept in its box. What the provider sends is set as text, or as
 * Markdown the page makes safe. The document is handed in, so the same code
 * runs on the page and under a test.
 */

import { escapeHtml } from '../../platform/html.ts';
import { field } from '../../platform/values.ts';
import { drawComments } from '../../components/comments.ts';
import { issueState } from './issue-list.ts';

interface Sent { readonly method: string; readonly body: unknown }

/* A field of a dialog the page has shown: its text. */
export interface DialogField { readonly value: string }

export interface IssueDetailDeps {
  readonly document: { createElement(tag: string): HTMLElement };
  /* The repository open, as owner/name. */
  readonly where: () => string;
  readonly api: (path: string, options?: Sent) => Promise<unknown>;
  readonly confirm: (options: { readonly title: string; readonly bodyHTML: string; readonly okText: string }) => Promise<unknown>;
  /* A field of the dialog just closed, by its id. */
  readonly field: (id: string) => DialogField | null;
  readonly toast: (message: unknown, kind: 'ok' | 'err') => void;
  /* Markdown drawn into an element, made safe by the page. */
  readonly markdown: (el: HTMLElement, text: unknown) => void;
  readonly ago: (date: unknown) => string;
  readonly close: () => void;
  /* The issue read again into its detail, if that detail is still the one open. */
  readonly again: (number: number) => void;
  /* The list read again, after an issue closed, reopened or opened. */
  readonly reload: () => void;
  readonly closeIcon: string;
  /* The page's capabilities applied to the detail drawn: its write controls offered only where issues can be written. */
  readonly applyCapabilities: (root: HTMLElement) => void;
}

export interface IssueDetail {
  /* The detail of issue `number`, drawn into `box` from the server's answer. */
  draw(box: HTMLElement, issue: unknown, number: number): void;
  /* An issue opened from the list's button, once the reader has said what it is. */
  create(): Promise<void>;
}

const message = (error: unknown): unknown => field(error, 'message');

export function createIssueDetail(deps: IssueDetailDeps): IssueDetail {
  function draw(box: HTMLElement, issue: unknown, number: number): void {
    const [word, tone] = issueState(issue);
    const open = field(issue, 'state') === 'open';
    box.innerHTML = `
      <div class="detail-head">
        <span class="state-pill ${tone}">${word}</span>
        <span class="detail-title"></span>
        <button class="btn btn-ghost small" id="issCloseDetail" aria-label="Close">${deps.closeIcon}</button>
      </div>
      <div class="detail-meta"><span>#${Number(field(issue, 'number')) || 0} by ${escapeHtml(field(issue, 'user') || '')}</span><span>${escapeHtml(deps.ago(field(issue, 'created_at')))}</span></div>
      <div class="detail-body" id="issBody" hidden></div>
      <div id="issComments"></div>
      <div class="detail-compose" data-feature="issues.write">
        <label class="field-label" for="issNewComment">Add a comment</label>
        <textarea id="issNewComment" placeholder="Write a comment\u2026"></textarea>
        <div class="detail-actions">
          <button class="btn btn-primary small" id="issCommentBtn">Comment \u2726</button>
          <button class="btn btn-ghost small" id="issToggleBtn">${open ? 'Close issue' : 'Reopen issue'}</button>
        </div>
      </div>`;
    const part = <T extends HTMLElement = HTMLElement>(selector: string): T => box.querySelector(selector) as T;
    const where = deps.where();
    part('.detail-title').textContent = field(issue, 'title') as string;
    const body = field(issue, 'body');
    if (body) {
      const host = part('#issBody');
      host.hidden = false;
      deps.markdown(host, body);
    }
    drawComments(deps.document, part('#issComments'), field(issue, 'comments'), { markdown: deps.markdown, ago: deps.ago });
    part('#issCloseDetail').addEventListener('click', () => deps.close());
    const send = part<HTMLButtonElement>('#issCommentBtn');
    const writing = part<HTMLTextAreaElement>('#issNewComment');
    send.addEventListener('click', async () => {
      const text = writing.value.trim();
      if (!text) return;
      send.disabled = true;
      try {
        await deps.api(`/api/repo/${where}/issues/${number}/comments`, { method: 'POST', body: { body: text } });
        deps.toast('Comment posted \u2726', 'ok');
        deps.again(number);
      } catch (error) {
        deps.toast(message(error), 'err');
      } finally {
        send.disabled = false;
      }
    });
    const toggle = part<HTMLButtonElement>('#issToggleBtn');
    toggle.addEventListener('click', async () => {
      toggle.disabled = true;
      try {
        await deps.api(`/api/repo/${where}/issues/${number}`, { method: 'PATCH', body: { state: open ? 'closed' : 'open' } });
        deps.toast(open ? 'Issue closed' : 'Issue reopened', 'ok');
        deps.reload();
      } catch (error) {
        deps.toast(message(error), 'err');
        toggle.disabled = false;
      }
    });
    deps.applyCapabilities(box);
  }

  async function create(): Promise<void> {
    const ok = await deps.confirm({
      title: 'New issue',
      bodyHTML: `<label class="field-label" for="niTitle">Title</label><input id="niTitle" type="text" spellcheck="false">
      <label class="field-label" for="niBody">Description</label><textarea id="niBody" placeholder="Optional"></textarea>`,
      okText: 'Open issue \u2726'
    });
    if (!ok) return;
    const value = (id: string): string => { const el = deps.field(id); return el ? el.value : ''; };
    const title = value('niTitle').trim();
    if (!title) {
      deps.toast('Title required', 'err');
      return;
    }
    try {
      const opened = await deps.api(`/api/repo/${deps.where()}/issues`, { method: 'POST', body: { title, body: value('niBody') } });
      deps.toast(`Issue #${String(field(opened, 'number'))} opened \u2726`, 'ok');
      deps.reload();
    } catch (error) {
      deps.toast(message(error), 'err');
    }
  }

  return { draw, create };
}
