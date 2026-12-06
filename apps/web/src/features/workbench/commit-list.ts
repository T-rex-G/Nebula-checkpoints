/*
 * The commits of the branch open, newest first, a page at a time, and each
 * one's diff opened under it with the time machine's actions on it.
 *
 * A list belongs to the repository and branch it was asked for. Its answer
 * is drawn only while the page is still there and nothing has emptied the
 * list or asked for it afresh since: the answer for a branch or repository
 * left behind used to land in the list of the one the reader moved to, and
 * a list emptied as another repository opened kept the last one's commits,
 * shown as the new one's. A page that fails is asked for again by the next
 * press of More, not skipped; More pressed while a page is on its way does
 * nothing more; and a list emptied or read afresh offers no next page until
 * its first page says there is one -- it used to offer the last list's, and
 * a press then asked for the second page of a branch whose first had not
 * arrived.
 *
 * Each commit's head is a button, by keyboard as by pointer, saying whether
 * its diff is open; the diff and its actions sit beside it, not inside it.
 * The document is handed in, so the same code runs on the page and under a
 * test.
 */

import { renderDiffFiles, type DiffDocument } from '../../components/diff-view.ts';
import { escapeAttribute, escapeHtml } from '../../platform/html.ts';
import { field, items } from '../../platform/values.ts';

/* Commits asked for at a time; a page shorter than this is the last. */
export const COMMIT_PAGE = 25;

/* Where a list was asked for. */
export interface CommitPlace {
  readonly owner: string;
  readonly repo: string;
  readonly branch: string;
}

export interface CommitListDeps {
  readonly document: DiffDocument;
  readonly host: () => HTMLElement | null;
  readonly more: () => { hidden: boolean } | null;
  readonly place: () => CommitPlace | null;
  readonly commits: (place: CommitPlace, page: number) => Promise<unknown>;
  readonly commit: (place: CommitPlace, sha: string) => Promise<unknown>;
  readonly ago: (date: unknown) => string;
  /* The text the reader has selected on the page. */
  readonly selected: () => string;
  readonly toast: (message: unknown, kind: 'err') => void;
  readonly travel: {
    /* Whether the time machine is offered here. */
    readonly offered: () => boolean;
    /* Whether the branch open refuses a hard reset. */
    readonly guarded: () => boolean;
    readonly run: (action: string, sha: string, message: unknown) => void;
  };
}

export interface CommitList {
  /* The list read from its first page, or the next page added to it. */
  load(fresh: boolean): Promise<void>;
  /* The next page, unless one is on its way. */
  more(): Promise<void>;
  /* The list emptied, and whatever was on its way for it let go. */
  clear(): void;
}

const SKELETON = '<div class="skeleton" style="height:70px"></div>';
const TRAVEL = `
      <button class="btn btn-ghost small" data-tm="revert"><svg class="ico" width="15" height="15" viewBox="0 0 24 24"><path d="M9.5 14.5L4 9l5.5-5.5M4 9h10a6.5 6.5 0 0 1 0 13h-3.5"/></svg>Revert this commit</button>
      <button class="btn btn-ghost small" data-tm="restore">Restore repo to here</button>
      <button class="btn btn-ghost small" data-tm="paths">Restore a file/folder from here\u2026</button>`;

const samePlace = (a: CommitPlace | null, b: CommitPlace | null): boolean =>
  !!a && !!b && a.owner === b.owner && a.repo === b.repo && a.branch === b.branch;

/* A commit's message as its list shows it: the first line. */
export function headline(message: unknown): string {
  return String(message == null ? '' : message).split('\n')[0] ?? '';
}

let diffs = 0;

export function createCommitList(deps: CommitListDeps): CommitList {
  let page = 1;
  /* Moved on by everything that makes an answer on its way stale. */
  let generation = 0;
  let loading: Promise<void> | null = null;

  /* No next page is offered for a list emptied or read afresh until its first page says there is one. */
  function hideMore(): void {
    const more = deps.more();
    if (more) more.hidden = true;
  }

  async function openDiff(row: HTMLElement, head: HTMLElement, place: CommitPlace, sha: string): Promise<void> {
    const box = row.querySelector<HTMLElement>('.commit-diff');
    if (!box) return;
    if (row.classList.contains('open')) {
      row.classList.remove('open');
      head.setAttribute('aria-expanded', 'false');
      return;
    }
    row.classList.add('open');
    head.setAttribute('aria-expanded', 'true');
    if (box.dataset.loaded) return;
    box.innerHTML = '<div class="skeleton" style="height:60px"></div>';
    try {
      const detail = await deps.commit(place, sha);
      const files = field(detail, 'files');
      box.innerHTML = '';
      box.dataset.loaded = '1';
      const actions = deps.document.createElement('div');
      actions.className = 'detail-actions';
      actions.style.marginTop = '4px';
      actions.innerHTML = `${TRAVEL}
      <button class="btn btn-ghost small danger" data-tm="reset" ${deps.travel.guarded() ? 'disabled title="Branch is protected \u2014 hard reset blocked"' : ''}>Hard reset\u2026</button>`;
      actions.addEventListener('click', event => {
        const target = event.target as Element | null;
        const button = target && typeof target.closest === 'function' ? target.closest<HTMLElement>('[data-tm]') : null;
        if (!button) return;
        event.stopPropagation();
        deps.travel.run(String(button.dataset.tm), sha, field(detail, 'message'));
      });
      if (deps.travel.offered()) box.appendChild(actions);
      renderDiffFiles(deps.document, box, files);
      if (!items(files).length) box.insertAdjacentHTML('beforeend', '<p class="hint">No file changes reported.</p>');
    } catch (error) {
      box.innerHTML = `<p class="hint">\u26a0 ${escapeHtml(field(error, 'message'))}</p>`;
    }
  }

  function row(commit: unknown, index: number, place: CommitPlace): HTMLElement {
    const sha = String(field(commit, 'sha') || '');
    const avatar = field(commit, 'avatar');
    const author = field(commit, 'author');
    const el = deps.document.createElement('div');
    el.className = 'card commit-item pressable';
    el.style.animationDelay = Math.min(index * 40, 400) + 'ms';
    diffs += 1;
    el.innerHTML = `
        <div class="commit-head" role="button" tabindex="0" aria-expanded="false" aria-controls="commitDiff${diffs}">
          ${avatar ? `<img class="commit-avatar" src="${escapeAttribute(avatar)}" alt="">` : ''}
          <span class="commit-msg"></span>
        </div>
        <div class="commit-meta"><span></span><span class="mono commit-sha">${escapeHtml(sha.slice(0, 7))}</span><span>${deps.ago(field(commit, 'date'))}</span></div>
        <div class="commit-diff" id="commitDiff${diffs}"></div>`;
    const message = el.querySelector('.commit-msg');
    if (message) message.textContent = headline(field(commit, 'message'));
    const by = el.querySelector('.commit-meta span');
    if (by) by.textContent = author == null ? '' : String(author);
    const head = el.querySelector<HTMLElement>('.commit-head');
    if (!head) return el;
    /* The row opens and closes the diff; a tap, a selection or a sideways scroll inside the diff is reading it. */
    el.addEventListener('click', event => {
      const target = event.target as Element | null;
      if (target && typeof target.closest === 'function' && target.closest('.commit-diff')) return;
      if (deps.selected().length) return;
      void openDiff(el, head, place, sha);
    });
    head.addEventListener('keydown', event => {
      if (event.key !== 'Enter' && event.key !== ' ') return;
      event.preventDefault();
      void openDiff(el, head, place, sha);
    });
    return el;
  }

  async function read(fresh: boolean): Promise<void> {
    const host = deps.host();
    const place = deps.place();
    if (!host || !place) return;
    if (fresh) {
      generation += 1;
      page = 1;
      host.innerHTML = SKELETON.repeat(4);
      hideMore();
    }
    const asked = generation;
    const wanted = page;
    try {
      const commits = items(await deps.commits(place, wanted));
      if (asked !== generation || !samePlace(place, deps.place())) return;
      if (fresh) host.innerHTML = '';
      commits.forEach((commit, index) => host.appendChild(row(commit, index, place)));
      page = wanted;
      const more = deps.more();
      if (more) more.hidden = commits.length < COMMIT_PAGE;
    } catch (error) {
      if (asked !== generation || !samePlace(place, deps.place())) return;
      deps.toast(field(error, 'message'), 'err');
      if (fresh) host.innerHTML = '';
      else page = wanted - 1;
    }
  }

  function load(fresh: boolean): Promise<void> {
    const run = read(fresh).finally(() => { if (loading === run) loading = null; });
    loading = run;
    return run;
  }

  return {
    load,
    more() {
      if (loading) return loading;
      page += 1;
      return load(false);
    },
    clear() {
      generation += 1;
      page = 1;
      loading = null;
      const host = deps.host();
      if (host) host.innerHTML = '';
      hideMore();
    }
  };
}
