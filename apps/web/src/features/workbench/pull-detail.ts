/*
 * A pull request's detail, as the list opens it under its row: its state,
 * title, author, branches, size and description; the place its audit gate is
 * drawn in; what can be done with it while it is open -- merged by one of
 * three methods once the reader confirms and steps up, approved, or sent
 * back with changes asked for -- its files; its comments; and a comment added
 * to it. A pull request opened from the list's own button is here too.
 *
 * Whatever an action reads back belongs to the detail it was pressed in: the
 * comments read again after a review or a comment are drawn only while that
 * detail is the one on the page, and a comment sent empties the box it was
 * written in, never the box of a pull request opened since. An action is
 * sent once: its buttons wait, disabled, while it is. Comments that cannot be
 * read say so, rather than looking like none. What a provider sends is set
 * as text, or as Markdown the page makes safe. The document is handed in, so
 * the same code runs on the page and under a test.
 */

import { escapeHtml } from '../../platform/html.ts';
import { drawComments } from '../../components/comments.ts';
import { field, hasFields, items } from '../../platform/values.ts';
import type { GatePull } from './pull-gate.ts';
import { pullState } from './pull-list.ts';

/* How a pull request can be merged: the provider's name for each, and the page's. */
export const MERGE_METHODS = Object.freeze([['merge', 'Merge'], ['squash', 'Squash & merge'], ['rebase', 'Rebase & merge']] as const);

/* What a review can say: the provider's event, and the page's word for it. */
export const REVIEW_EVENTS = Object.freeze([['APPROVE', '\u2713 Approve'], ['REQUEST_CHANGES', 'Request changes']] as const);

interface Sent { readonly method: string; readonly body: unknown }

/* A field of a dialog the page has shown: its text, and whether it is checked. */
export interface DialogField { readonly value: string; readonly checked?: boolean }

export interface PullDetailDeps {
  readonly document: { createElement(tag: string): HTMLElement };
  /* The repository open, as owner/name, and as the scope a step-up names. */
  readonly where: () => string;
  readonly scope: () => { readonly owner: unknown; readonly repo: unknown };
  /* The branch open, whose head a merge into it moves. */
  readonly branch: () => unknown;
  /* The branches a pull request can be opened between, and the two offered first. */
  readonly branches: () => { readonly names: readonly unknown[]; readonly head: unknown; readonly base: unknown };
  readonly api: (path: string, options?: Sent) => Promise<unknown>;
  readonly stepUp: (action: string, scope: unknown, path: string, options: Sent, label: string) => Promise<unknown>;
  readonly confirm: (options: { readonly title: string; readonly bodyHTML: string; readonly okText: string }) => Promise<unknown>;
  /* A field of the dialog just closed, by its id. */
  readonly field: (id: string) => DialogField | null;
  readonly toast: (message: unknown, kind: 'ok' | 'err') => void;
  /* Markdown drawn into an element, made safe by the page. */
  readonly markdown: (el: HTMLElement, text: unknown) => void;
  readonly files: (host: HTMLElement, files: readonly unknown[]) => void;
  /* The audit gate painted into the detail of an open pull request. */
  readonly gate: (pull: GatePull, box: HTMLElement) => void;
  readonly close: () => void;
  /* The list read again, after a merge or a pull request opened. */
  readonly reload: () => void;
  /* The head a merge into the branch open gave it, remembered as that branch's. */
  readonly merged: (sha: unknown, branch: unknown) => void;
  readonly refresh: () => Promise<unknown>;
  readonly ago: (date: unknown) => string;
  readonly closeIcon: string;
  /* The page's capabilities applied to the detail drawn: its write controls offered only where pull requests can be written. */
  readonly applyCapabilities: (root: HTMLElement) => void;
}

export interface PullDetail {
  /* The detail of pull request `number`, drawn into `box` from the server's answer. */
  draw(box: HTMLElement, pull: unknown, number: number): void;
  /*
   * A pull request opened from the list's button, or from a comparison with
   * the two branches it compared already chosen, once the reader has said
   * what it is.
   */
  create(chosen?: { readonly head?: string; readonly base?: string }): Promise<void>;
}

/* The detail drawn last: its pull request, its repository, its comments' place, and the read last asked for there. */
interface View {
  readonly box: HTMLElement;
  readonly number: number;
  readonly where: string;
  readonly comments: HTMLElement;
  asking: number;
}

const message = (error: unknown): unknown => field(error, 'message');

export function createPullDetail(deps: PullDetailDeps): PullDetail {
  const doc = deps.document;
  let shown: View | null = null;

  /* Whether `view` is still the detail on the page, in the repository it was drawn for. */
  const current = (view: View): boolean => shown === view && view.comments.isConnected && view.where === deps.where();

  async function readComments(view: View): Promise<void> {
    view.asking += 1;
    const asked = view.asking;
    try {
      const issue = await deps.api(`/api/repo/${view.where}/issues/${view.number}`);
      if (asked !== view.asking || !current(view)) return;
      view.comments.innerHTML = '';
      drawComments(doc, view.comments, field(issue, 'comments'), { markdown: deps.markdown, ago: deps.ago });
    } catch (error) {
      if (asked !== view.asking || !current(view)) return;
      view.comments.innerHTML = `<p class="hint">\u26a0 The comments could not be read: ${escapeHtml(message(error))}</p>`;
    }
  }

  /* Buttons that wait together, disabled, while one of them is sent: a disabled button cannot be pressed again. */
  function group(buttons: HTMLButtonElement[]): (busy: boolean) => void {
    return busy => { for (const button of buttons) button.disabled = busy; };
  }

  function mergeActions(view: View, pull: unknown, act: HTMLElement): void {
    const head = field(pull, 'head');
    const base = field(pull, 'base');
    const headSha = field(pull, 'headSha');
    const buttons: HTMLButtonElement[] = [];
    const wait = group(buttons);
    for (const [method, label] of MERGE_METHODS) {
      const button = doc.createElement('button') as HTMLButtonElement;
      button.className = method === 'merge' ? 'btn btn-primary small' : 'btn btn-ghost small';
      button.textContent = label;
      button.setAttribute('data-feature', 'pulls.write');
      button.addEventListener('click', async () => {
        wait(true);
        let done = false;
        try {
          const sure = await deps.confirm({ title: label,
            bodyHTML: `<p style="font-size:.9rem;line-height:1.5">${label} PR #${view.number} <b class="mono">${escapeHtml(head)}</b> into <b class="mono">${escapeHtml(base)}</b>?</p>`,
            okText: label });
          if (!sure) return;
          const scope = deps.scope();
          const answer = await deps.stepUp('pull.merge', { owner: scope.owner, repo: scope.repo, pullNumber: view.number, method },
            `/api/repo/${view.where}/pulls/${view.number}/merge`, {
              method: 'PUT',
              /* The head on screen is the head that merges; the server refuses the merge if the branch has moved since. */
              body: headSha ? { method, expectedHeadSha: headSha } : { method }
            }, `${label} PR #${view.number}`);
          if (!answer) return;
          done = true;
          if (base === deps.branch()) deps.merged(field(answer, 'sha'), base);
          await deps.refresh().catch(() => {});
          deps.toast(`PR #${view.number} merged \u2726`, 'ok');
          deps.reload();
        } catch (error) {
          deps.toast(message(error), 'err');
        } finally {
          /* A merged pull request has nothing more to merge; anything else may be pressed again. */
          if (!done) wait(false);
        }
      });
      buttons.push(button);
      act.appendChild(button);
    }
    if (field(pull, 'mergeable') === false) act.insertAdjacentHTML('beforeend',
      '<span class="hint" style="margin:0;align-self:center">\u26a0 Conflicts with base \u2014 resolve before merging.</span>');
  }

  function reviewActions(view: View, act: HTMLElement): void {
    const buttons: HTMLButtonElement[] = [];
    const wait = group(buttons);
    for (const [event, label] of REVIEW_EVENTS) {
      const button = doc.createElement('button') as HTMLButtonElement;
      button.className = 'btn btn-ghost small';
      button.textContent = label;
      button.setAttribute('data-feature', 'pulls.write');
      button.addEventListener('click', async () => {
        wait(true);
        try {
          const ok = await deps.confirm({
            title: label,
            bodyHTML: `<label class="field-label" for="rvBody">Review comment ${event === 'REQUEST_CHANGES' ? '(required)' : '(optional)'}</label>
              <textarea id="rvBody" placeholder="Feedback for the author\u2026"></textarea>`,
            okText: label
          });
          if (!ok) return;
          const text = deps.field('rvBody');
          const body = (text ? text.value : '').trim();
          if (event === 'REQUEST_CHANGES' && !body) {
            deps.toast('A comment is required to request changes', 'err');
            return;
          }
          await deps.api(`/api/repo/${view.where}/pulls/${view.number}/reviews`, { method: 'POST', body: { event, body } });
          deps.toast('Review submitted \u2726', 'ok');
          void readComments(view);
        } catch (error) {
          deps.toast(message(error), 'err');
        } finally {
          wait(false);
        }
      });
      buttons.push(button);
      act.appendChild(button);
    }
  }

  function draw(box: HTMLElement, pull: unknown, number: number): void {
    const [word, tone] = pullState(pull);
    box.innerHTML = `
      <div class="detail-head">
        <span class="state-pill ${tone}">${word}</span>
        <span class="detail-title"></span>
        <button class="btn btn-ghost small" id="prCloseDetail" aria-label="Close">${deps.closeIcon}</button>
      </div>
      <div class="detail-meta">
        <span>#${Number(field(pull, 'number')) || 0} by ${escapeHtml(field(pull, 'user') || '')}</span>
        <span class="mono">${escapeHtml(field(pull, 'head'))} \u2192 ${escapeHtml(field(pull, 'base'))}</span>
        <span class="diff-adds">+${Number(field(pull, 'additions')) || 0}</span><span class="diff-dels">\u2212${Number(field(pull, 'deletions')) || 0}</span>
        <span>${Number(field(pull, 'changed_files')) || 0} files</span>
      </div>
      <div class="detail-body" id="prBody" hidden></div>
      <div class="pr-gate" id="prGate" hidden></div>
      <div class="detail-actions" id="prActions"></div>
      <div id="prFiles" style="margin-top:14px"></div>
      <div id="prComments" style="margin-top:14px"></div>
      <div class="detail-compose" data-feature="pulls.write">
        <label class="field-label" for="prNewComment">Add a comment</label>
        <textarea id="prNewComment" placeholder="Write a comment\u2026"></textarea>
        <div class="detail-actions"><button class="btn btn-primary small" id="prCommentBtn">Comment \u2726</button></div>
      </div>`;
    const part = <T extends HTMLElement = HTMLElement>(selector: string): T => box.querySelector(selector) as T;
    const view: View = { box, number, where: deps.where(), comments: part('#prComments'), asking: 0 };
    shown = view;
    part('.detail-title').textContent = field(pull, 'title') as string;
    const body = field(pull, 'body');
    if (body) {
      const host = part('#prBody');
      host.hidden = false;
      deps.markdown(host, body);
    }
    part('#prCloseDetail').addEventListener('click', () => deps.close());
    const open = field(pull, 'state') === 'open';
    if (open && hasFields(pull)) deps.gate(pull, box);
    const act = part('#prActions');
    if (open && !field(pull, 'draft')) mergeActions(view, pull, act);
    if (open) reviewActions(view, act);
    deps.files(part('#prFiles'), items(field(pull, 'files')));
    void readComments(view);
    const send = part<HTMLButtonElement>('#prCommentBtn');
    const writing = part<HTMLTextAreaElement>('#prNewComment');
    send.addEventListener('click', async () => {
      const text = writing.value.trim();
      if (!text) return;
      send.disabled = true;
      try {
        await deps.api(`/api/repo/${view.where}/issues/${view.number}/comments`, { method: 'POST', body: { body: text } });
        /* The box it was written in, wherever the reader has gone since. */
        writing.value = '';
        deps.toast('Comment posted \u2726', 'ok');
        void readComments(view);
      } catch (error) {
        deps.toast(message(error), 'err');
      } finally {
        send.disabled = false;
      }
    });
    deps.applyCapabilities(box);
  }

  async function create(chosen: { readonly head?: string; readonly base?: string } = {}): Promise<void> {
    const offered = deps.branches();
    const names = offered.names.map(name => String(name));
    const head = chosen.head ?? offered.head;
    const base = chosen.base ?? offered.base;
    const ok = await deps.confirm({
      title: 'New pull request',
      bodyHTML: `
      <label class="field-label" for="prTitle">Title</label><input id="prTitle" type="text" spellcheck="false">
      <label class="field-label" for="prHead">Head (your changes)</label>
      <select id="prHead">${names.map(name => `<option ${name === head ? 'selected' : ''}>${escapeHtml(name)}</option>`).join('')}</select>
      <label class="field-label" for="prBase">Base (merge into)</label>
      <select id="prBase">${names.map(name => `<option ${name === base ? 'selected' : ''}>${escapeHtml(name)}</option>`).join('')}</select>
      <label class="field-label" for="prDesc">Description</label><textarea id="prDesc" placeholder="Optional"></textarea>
      <label class="check"><input type="checkbox" id="prDraft"> Draft</label>`,
      okText: 'Open PR \u2726'
    });
    if (!ok) return;
    const value = (id: string): string => { const el = deps.field(id); return el ? el.value : ''; };
    const title = value('prTitle').trim();
    if (!title) {
      deps.toast('Title required', 'err');
      return;
    }
    const draft = deps.field('prDraft');
    try {
      const opened = await deps.api(`/api/repo/${deps.where()}/pulls`, {
        method: 'POST',
        body: { title, head: value('prHead'), base: value('prBase'), body: value('prDesc'), draft: !!(draft && draft.checked) }
      });
      deps.toast(`PR #${String(field(opened, 'number'))} opened \u2726`, 'ok');
      deps.reload();
    } catch (error) {
      deps.toast(message(error), 'err');
    }
  }

  return { draw, create };
}
