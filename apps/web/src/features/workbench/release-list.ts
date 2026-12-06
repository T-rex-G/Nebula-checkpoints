/*
 * The releases of the repository open, newest first, each as a card: what
 * kind of release it is -- published, a pre-release or a draft, the last two
 * in the quieter tone -- its title (its tag when it has none), its tag, when
 * it was made, how many files it carries, and the start of its notes as
 * Markdown the page makes safe. A release is published from the list's own
 * button, from the branch open.
 *
 * A list belongs to the repository it was read for: one still being read
 * when another repository opens, or when the list is read again, is drawn
 * nowhere, nor its failure said. What the provider sends is set as text, or
 * as Markdown the page makes safe. The document is handed in, so the same
 * code runs on the page and under a test.
 */

import { escapeHtml } from '../../platform/html.ts';
import { field, items } from '../../platform/values.ts';

/* Where a list was read: the repository open. */
export interface ReleasePlace {
  readonly owner: string;
  readonly repo: string;
}

interface Sent { readonly method: string; readonly body: unknown }

/* A field of a dialog the page has shown: its text, and whether it is checked. */
export interface DialogField { readonly value: string; readonly checked?: boolean }

export interface ReleaseListDeps {
  readonly document: { createElement(tag: string): HTMLElement };
  readonly host: () => HTMLElement | null;
  /* The repository open, or none. */
  readonly place: () => ReleasePlace | null;
  readonly releases: (place: ReleasePlace) => Promise<unknown>;
  /* The branch open, which a release's tag is made from when it does not exist yet. */
  readonly branch: () => unknown;
  readonly api: (path: string, options: Sent) => Promise<unknown>;
  readonly confirm: (options: { readonly title: string; readonly bodyHTML: string; readonly okText: string }) => Promise<unknown>;
  /* A field of the dialog just closed, by its id. */
  readonly field: (id: string) => DialogField | null;
  readonly markdown: (el: HTMLElement, text: unknown) => void;
  readonly ago: (date: unknown) => string;
  readonly emptyIcon: string;
  readonly toast: (message: unknown, kind: 'ok' | 'err') => void;
}

export interface ReleaseList {
  load(): Promise<void>;
  /* The list emptied and whatever was on its way for it let go. */
  clear(): void;
  /* A release published from what the reader wrote. */
  create(): Promise<void>;
}

/* How much of a release's notes its card shows. */
export const NOTES_SHOWN = 1200;

/* What kind of release it is, as its pill says it, and the pill's tone: only one published is in the bright one. */
export function releaseKind(release: unknown): readonly [string, string] {
  if (field(release, 'draft')) return ['draft', 'state-draft'];
  if (field(release, 'prerelease')) return ['pre', 'state-draft'];
  return ['release', 'state-open'];
}

const samePlace = (a: ReleasePlace | null, b: ReleasePlace | null): boolean => !!a && !!b && a.owner === b.owner && a.repo === b.repo;
const message = (error: unknown): unknown => field(error, 'message');

export function createReleaseList(deps: ReleaseListDeps): ReleaseList {
  let generation = 0;

  function card(release: unknown, index: number): HTMLElement {
    const [word, tone] = releaseKind(release);
    const assets = items(field(release, 'assets')).length;
    const notes = field(release, 'body');
    const el = deps.document.createElement('div');
    el.className = 'card list-item';
    el.style.animationDelay = Math.min(index * 40, 360) + 'ms';
    el.innerHTML = `
        <div class="li-head">
          <span class="state-pill ${tone}">${word}</span>
          <span class="li-title"></span>
          <span class="mono" style="color:var(--teal);font-size:.76rem">${escapeHtml(field(release, 'tag'))}</span>
        </div>
        <div class="li-meta"><span>${escapeHtml(deps.ago(field(release, 'created_at')))}</span>
          ${assets ? `<span>${assets} asset${assets > 1 ? 's' : ''}</span>` : ''}</div>
        ${notes ? '<div class="detail-body rel-body"></div>' : ''}`;
    const title = el.querySelector('.li-title');
    if (title) title.textContent = String(field(release, 'name') || field(release, 'tag') || '');
    if (notes) {
      const text = String(notes);
      deps.markdown(el.querySelector('.rel-body') as HTMLElement, text.length > NOTES_SHOWN ? `${text.slice(0, NOTES_SHOWN)}\u2026` : text);
    }
    return el;
  }

  async function load(): Promise<void> {
    const host = deps.host();
    const place = deps.place();
    if (!host || !place) return;
    generation += 1;
    const asked = generation;
    host.innerHTML = '<div class="skeleton" style="height:80px"></div>'.repeat(2);
    try {
      const releases = items(await deps.releases(place));
      if (asked !== generation || !samePlace(place, deps.place())) return;
      host.innerHTML = '';
      if (!releases.length) {
        host.innerHTML = `<div class="card editor-empty"><div class="empty-icon">${deps.emptyIcon}</div><p>No releases yet.<br>Tag your first launch with \u201cNew release\u201d.</p></div>`;
        return;
      }
      releases.forEach((release, index) => host.appendChild(card(release, index)));
    } catch (error) {
      if (asked !== generation || !samePlace(place, deps.place())) return;
      host.innerHTML = '';
      deps.toast(message(error), 'err');
    }
  }

  async function create(): Promise<void> {
    const place = deps.place();
    if (!place) return;
    const branch = deps.branch();
    const ok = await deps.confirm({
      title: 'New release',
      bodyHTML: `
      <label class="field-label" for="relTag">Tag</label><input id="relTag" type="text" placeholder="v1.0.0" autocapitalize="off" autocorrect="off" spellcheck="false">
      <label class="field-label" for="relName">Title</label><input id="relName" type="text" placeholder="Defaults to tag" spellcheck="false">
      <label class="field-label" for="relBody">Notes</label><textarea id="relBody" placeholder="What changed?"></textarea>
      <label class="check"><input type="checkbox" id="relPre"> Pre-release</label>
      <p class="hint">Tag will be created from <b>${escapeHtml(branch)}</b> if it doesn't exist.</p>`,
      okText: 'Publish \u2726'
    });
    if (!ok) return;
    const value = (id: string): string => { const el = deps.field(id); return el ? el.value : ''; };
    const tag = value('relTag').trim();
    if (!tag) {
      deps.toast('Tag required', 'err');
      return;
    }
    const pre = deps.field('relPre');
    try {
      await deps.api(`/api/repo/${place.owner}/${place.repo}/releases`, {
        method: 'POST',
        body: { tag, name: value('relName').trim(), body: value('relBody'), target: branch, prerelease: !!(pre && pre.checked) }
      });
      deps.toast(`Release ${tag} published \u2726`, 'ok');
      await load();
    } catch (error) {
      deps.toast(message(error), 'err');
    }
  }

  return {
    load,
    clear() {
      generation += 1;
      const host = deps.host();
      if (host) host.innerHTML = '';
    },
    create
  };
}
