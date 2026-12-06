/*
 * Unsaved drafts, and the files a repository had open lately, kept in this
 * browser under the repository (and, for a draft, the branch and file) they
 * belong to.
 *
 * A draft is written a moment after the last edit, under the repository,
 * branch and file it was typed in, fixed at the edit. One still waiting when
 * another file takes that one's place, when the page is hidden or when it is
 * left, is written then: a page hidden can be ended without being told it is
 * left, and the edit would be lost; written later, a draft took the next
 * file's "Loading..." as that file's and lost the edit, and a branch or
 * repository changed meanwhile would have filed it under the wrong one. One
 * for a file whose draft is cleared -- staged, committed or renamed away --
 * goes with it, and one still waiting when the reader signs out is never
 * written: the sign-out has just swept the reader's drafts from this browser.
 *
 * A file that opens with a draft different from it offers the draft, said
 * to a screen reader as it appears; a draft that is not one -- written by
 * hand, or half -- is let go of, and never stops its file from opening.
 */

export interface DraftPlace { readonly owner: string; readonly repo: string; readonly branch: string }
export interface DraftStorage { getItem(key: string): string | null; setItem(key: string, value: string): void; removeItem(key: string): void }
export interface Draft { readonly content: string; readonly t: number }

export interface DraftsDeps {
  readonly storage: () => DraftStorage | null;
  readonly place: () => DraftPlace | null;
  /* The page's life since sign-in: a draft from another is never written. */
  readonly epoch: () => unknown;
  readonly file: () => { readonly path: string; readonly original?: unknown } | null;
  /* The editor's text now. */
  readonly text: () => string;
  readonly now: () => number;
  readonly later: (run: () => void, ms: number) => unknown;
  readonly cancel: (timer: unknown) => void;
  readonly document: { createElement(tag: string): HTMLElement };
  /* Where the draft bar goes: after the editor's own bar. */
  readonly anchor: () => HTMLElement | null;
  readonly ago: (iso: string) => string;
  /* The draft's text put in the editor, as an edit of the reader's. */
  readonly restored: (content: string) => void;
}

export interface Drafts {
  save(): void;
  flush(): void;
  drop(path: string): void;
  clear(path: string): void;
  keep(path: string, text: string): void;
  offer(path: string, loaded: string): void;
  removeBar(): void;
}

export const DRAFT_REST_MS = 600;
const RECENT_FILES = 8;

/* Where a file's draft is kept. */
export function draftKey(place: DraftPlace, path: string): string {
  return `nv_draft:${place.owner}/${place.repo}@${place.branch}:${path}`;
}

/* A kept draft, or null when what is kept is not one. */
export function readDraft(raw: string | null): Draft | null {
  if (raw === null) return null;
  let value: unknown;
  try { value = JSON.parse(raw); } catch { return null; }
  if (!value || typeof value !== 'object') return null;
  const { content, t } = value as { content?: unknown; t?: unknown };
  if (typeof content !== 'string' || typeof t !== 'number' || !Number.isFinite(t) || !Number.isFinite(new Date(t).getTime())) return null;
  return { content, t };
}

export function createDrafts(deps: DraftsDeps): Drafts {
  let timer: unknown = null;
  let waiting: { file: { readonly original?: unknown }; key: string; epoch: unknown } | null = null;
  /* The draft bar shown, if one is: only this offers one. */
  let shown: HTMLElement | null = null;

  /* Storage refused -- full, or blocked -- keeps nothing and reads nothing. */
  const store = (change: (storage: DraftStorage) => void): void => {
    try { const storage = deps.storage(); if (storage) change(storage); } catch { /* nothing kept */ }
  };
  const read = (key: string): string | null => {
    try { const storage = deps.storage(); return storage ? storage.getItem(key) : null; } catch { return null; }
  };

  function write(): void {
    if (!waiting) return;
    const { file, key, epoch } = waiting;
    if (timer !== null) deps.cancel(timer);
    timer = null;
    waiting = null;
    if (deps.epoch() !== epoch) return;
    const content = deps.text();
    store(storage => {
      if (content === file.original) storage.removeItem(key);
      else storage.setItem(key, JSON.stringify({ content, t: deps.now() }));
    });
  }

  function save(): void {
    const file = deps.file();
    const place = deps.place();
    if (!file || !place) return;
    if (timer !== null) deps.cancel(timer);
    waiting = { file, key: draftKey(place, file.path), epoch: deps.epoch() };
    timer = deps.later(write, DRAFT_REST_MS);
  }

  function clear(path: string): void {
    const place = deps.place();
    if (place) store(storage => storage.removeItem(draftKey(place, path)));
  }

  /* A draft can be waiting only for the file open, the one whose draft is cleared. */
  function drop(path: string): void {
    if (timer !== null) deps.cancel(timer);
    timer = null;
    waiting = null;
    clear(path);
  }

  function keep(path: string, text: string): void {
    const place = deps.place();
    if (place) store(storage => storage.setItem(draftKey(place, path), JSON.stringify({ content: text, t: deps.now() })));
  }

  function removeBar(): void {
    if (shown) shown.remove();
    shown = null;
  }

  function offer(path: string, loaded: string): void {
    const place = deps.place();
    if (!place) return;
    const raw = read(draftKey(place, path));
    const draft = readDraft(raw);
    /* Nothing kept, the same as the file, or not a draft at all: nothing offered, and what was kept let go of. */
    if (!draft || draft.content === loaded) { if (raw !== null) clear(path); return; }
    removeBar();
    const bar = deps.document.createElement('div');
    bar.className = 'draft-bar';
    bar.setAttribute('id', 'draftBar');
    bar.setAttribute('role', 'status');
    bar.innerHTML = `<span></span>
    <button class="btn btn-ghost" id="draftRestore" type="button">Restore</button>
    <button class="btn btn-ghost" id="draftDiscard" type="button">Discard</button>`;
    (bar.querySelector('span') as HTMLElement).textContent = `Unsaved draft from ${deps.ago(new Date(draft.t).toISOString())}`;
    const anchor = deps.anchor();
    if (!anchor) return;
    anchor.after(bar);
    shown = bar;
    bar.querySelector('#draftRestore')?.addEventListener('click', () => {
      deps.restored(draft.content);
      removeBar();
    });
    bar.querySelector('#draftDiscard')?.addEventListener('click', () => { clear(path); removeBar(); });
  }

  return { save, flush: write, drop, clear, keep, offer, removeBar };
}

/* The files a repository had open lately, newest first; what is kept that is not a list of names is none. */
export function recentFiles(storage: DraftStorage | null, place: { readonly owner: string; readonly repo: string } | null): string[] {
  if (!storage || !place) return [];
  try {
    const kept: unknown = JSON.parse(storage.getItem(`nv_recent:${place.owner}/${place.repo}`) || '[]');
    return Array.isArray(kept) ? kept.filter((path): path is string => typeof path === 'string') : [];
  } catch { return []; }
}

/* A file opened, put first among the repository's recent ones, at most eight. */
export function rememberRecent(storage: DraftStorage | null, place: { readonly owner: string; readonly repo: string } | null, path: string): void {
  if (!storage || !place) return;
  try {
    const list = recentFiles(storage, place).filter(other => other !== path);
    list.unshift(path);
    storage.setItem(`nv_recent:${place.owner}/${place.repo}`, JSON.stringify(list.slice(0, RECENT_FILES)));
  } catch { /* storage refused: the list is not kept */ }
}
