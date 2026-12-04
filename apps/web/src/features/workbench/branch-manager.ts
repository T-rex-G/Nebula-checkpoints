/*
 * The branch manager: the repository's branches read afresh into a dialog,
 * each named with what it is -- the default, the one open, protected -- and
 * any other deletable by its own button.
 *
 * A branch is deleted by a second press of its button, which the first
 * press turns into the question; it is deleted in the repository whose
 * branches the dialog shows, and only while that repository is still the
 * one open: a dialog left showing one repository's branches after the
 * address moved to another deletes nothing there. A deleted branch leaves
 * the page's own list too, so nothing offers it afterwards.
 */

import { escapeHtml } from '../../platform/html.ts';

export interface BranchManagerDeps {
  readonly document: { createElement(tag: string): HTMLElement };
  /* The repository open, by name, and its branch; null where none is. */
  readonly place: () => { readonly owner: string; readonly repo: string; readonly branch: string } | null;
  /* The repository open itself, compared by identity: opened again, it is another. */
  readonly opened: () => unknown;
  readonly open: (request: { readonly title: string; readonly okText: string; readonly bodyHTML: string }) => void;
  /* Whether the dialog just opened is still the one shown. */
  readonly owns: () => () => boolean;
  readonly body: () => HTMLElement | null;
  readonly api: (path: string, options?: { readonly method: string }) => Promise<unknown>;
  /* The branches read, kept as the repository's. */
  readonly listed: (branches: readonly unknown[]) => void;
  /* A branch deleted, taken out of every list the page offers. */
  readonly removed: (name: string) => void;
  readonly toast: (message: unknown, kind: 'ok' | 'err') => void;
}

export interface BranchManager {
  open(): Promise<void>;
}

const field = (value: unknown, key: string): unknown => (value && typeof value === 'object' ? (value as Record<string, unknown>)[key] : undefined);
const items = (value: unknown): readonly unknown[] => (Array.isArray(value) ? value : []);

export function createBranchManager(deps: BranchManagerDeps): BranchManager {
  /* A branch's row: its name, what it is, and its Delete where it may be deleted. */
  function row(branch: unknown, info: unknown, current: string, at: { owner: string; repo: string }, owns: () => boolean, work: unknown): HTMLElement {
    const name = String(field(branch, 'name'));
    const isDefault = name === field(info, 'default_branch');
    const isCurrent = name === current;
    const guarded = Boolean(field(branch, 'protected'));
    const line = deps.document.createElement('div');
    line.className = 'br-row';
    line.innerHTML = `<span class="mono"></span>
        ${isDefault ? '<span class="br-tag">default</span>' : ''}
        ${isCurrent ? '<span class="br-tag">current</span>' : ''}
        ${guarded ? '<span class="br-tag">protected</span>' : ''}
        ${!isDefault && !isCurrent && !guarded ? '<button class="btn btn-ghost small danger">Delete</button>' : ''}`;
    (line.querySelector('.mono') as HTMLElement).textContent = name;
    const del = line.querySelector('button');
    if (!del) return line;
    del.setAttribute('aria-label', `Delete branch ${name}`);
    let asked = false;
    del.addEventListener('click', async () => {
      if (del.disabled || !owns()) return;
      /* The first press asks; the second deletes. */
      if (!asked) {
        asked = true;
        del.textContent = 'Delete?';
        del.setAttribute('aria-label', `Press again to delete branch ${name}`);
        return;
      }
      if (deps.opened() !== work) {
        deps.toast(`Nothing was deleted: these are ${at.owner}/${at.repo}'s branches, which is no longer open`, 'err');
        return;
      }
      del.disabled = true;
      try {
        await deps.api(`/api/repo/${at.owner}/${at.repo}/branches/${encodeURIComponent(name)}`, { method: 'DELETE' });
        line.remove();
        if (deps.opened() === work) deps.removed(name);
        deps.toast(`Branch ${name} deleted`, 'ok');
      } catch (error) {
        del.disabled = false;
        deps.toast(field(error, 'message'), 'err');
      }
    });
    return line;
  }

  async function open(): Promise<void> {
    deps.open({ title: 'Branches', okText: 'Done', bodyHTML: '<div class="skeleton" style="height:80px"></div>' });
    const owns = deps.owns();
    const work = deps.opened();
    const place = deps.place();
    if (!place) return;
    const at = { owner: place.owner, repo: place.repo };
    try {
      const info = await deps.api(`/api/repo/${at.owner}/${at.repo}`);
      if (!owns() || deps.opened() !== work) return;
      deps.listed(items(field(info, 'branches')));
      const host = deps.body();
      if (!host) return;
      host.innerHTML = '';
      const current = deps.place()?.branch ?? '';
      for (const branch of items(field(info, 'branches'))) host.appendChild(row(branch, info, current, at, owns, work));
    } catch (error) {
      const host = deps.body();
      if (owns() && host) host.innerHTML = `<p class="hint">\u26a0 ${escapeHtml(field(error, 'message'))}</p>`;
    }
  }

  return { open };
}
