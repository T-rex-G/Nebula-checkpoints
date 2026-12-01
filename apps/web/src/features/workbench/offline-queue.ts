/*
 * Commits made while offline, kept until they can be sent: a commit refused
 * for want of a connection is queued, said, and counted on the bar at the
 * foot of the page; when the connection is back, or the reader asks, the
 * queue is sent in order, each commit to the repository and branch it was
 * made for, against the head it was made on.
 *
 * One sync at a time, however it is asked for. A commit discarded while the
 * queue is being sent is not sent: each is looked up again just before it
 * goes. A commit the provider refuses stays, marked failed, for the reader
 * to read and discard; the sync stops at the first sign of being offline or
 * signed out, and goes no further. Safeguards that freeze syncing hold back
 * every sync but the one the reader asks for.
 */

import { field, items as listOf } from '../../platform/values.ts';
import type { QueuedCommit, QueueStore } from './commit-queue-store.ts';

interface Sent { readonly method: string; readonly body: unknown }

export interface OfflineQueueDeps {
  readonly document: { createElement(tag: string): HTMLElement };
  readonly store: QueueStore;
  readonly online: () => boolean;
  /* Whether the safeguards freeze syncing. */
  readonly frozen: () => boolean;
  readonly now: () => number;
  readonly api: (path: string, options: Sent) => Promise<unknown>;
  /* A queued commit landed: the head it made, for the repository and branch it was made for. */
  readonly committed: (commit: QueuedCommit, answer: unknown) => void;
  /* Commits have landed since the sync began. */
  readonly synced: () => void;
  readonly toast: (message: unknown, kind: 'ok' | 'err') => void;
  /* The bar at the page's foot: itself, its words, the button that opens the queue, and its count. */
  readonly bar: () => { readonly root: HTMLElement; readonly text: HTMLElement; readonly open: HTMLElement; readonly count: HTMLElement } | null;
  readonly modal: (options: { readonly title: string; readonly okText: string; readonly bodyHTML: string }) => Promise<unknown>;
  readonly modalBody: () => HTMLElement | null;
  readonly closeModal: () => void;
}

export interface OfflineQueue {
  /* Queues `commit` if `error` says the connection is gone; answers whether it did. */
  queue(commit: QueuedCommit, error: unknown): Promise<boolean>;
  sync(manual?: boolean): Promise<void>;
  /* The bar drawn for the queue as it stands; `sync` while it is being sent. */
  paint(mode?: 'sync'): Promise<void>;
  /* The queue shown in a dialog, each commit discardable. */
  show(): Promise<void>;
}

/* Whether an error means the connection is gone. */
export function offlineError(error: unknown, online: boolean): boolean {
  return !online || /failed to fetch|networkerror|load failed|offline/i.test(String(field(error, 'message') || ''));
}

/* What a queued commit says it is, as its row in the queue says it. */
export function describe(commit: QueuedCommit): string {
  if (commit.kind === 'batch') return `${listOf(commit.ops).length} files \u2192 ${String(commit.owner)}/${String(commit.repo)}@${String(commit.branch)}`;
  return `${String(commit.path)} \u2192 ${String(commit.branch)}`;
}

const message = (error: unknown): string => String(field(error, 'message') || '');

export function createOfflineQueue(deps: OfflineQueueDeps): OfflineQueue {
  let syncing = false;
  let painted = 0;

  async function paint(mode?: 'sync'): Promise<void> {
    painted += 1;
    const asked = painted;
    const queued = await deps.store.all().catch(() => [] as QueuedCommit[]);
    const bar = deps.bar();
    /* Only the latest look at the queue is drawn. */
    if (asked !== painted || !bar) return;
    const n = queued.length;
    const offline = !deps.online();
    bar.root.hidden = !offline && n === 0;
    bar.root.classList.toggle('sync', mode === 'sync');
    bar.text.textContent = mode === 'sync' ? 'Back online \u2014 syncing queue\u2026'
      : offline ? 'Offline \u2014 commits will be queued \u2726'
        : `${n} queued commit${n > 1 ? 's' : ''} pending`;
    bar.open.hidden = n === 0;
    bar.count.textContent = String(n);
  }

  async function queue(commit: QueuedCommit, error: unknown): Promise<boolean> {
    if (!offlineError(error, deps.online())) return false;
    await deps.store.add({ ...commit, ts: deps.now() });
    void paint();
    deps.toast('No connection \u2014 commit saved to the offline queue \u2726', 'ok');
    return true;
  }

  /* Sends one queued commit; answers what the provider said. */
  function send(commit: QueuedCommit): Promise<unknown> {
    const where = `/api/repo/${String(commit.owner)}/${String(commit.repo)}`;
    if (commit.kind === 'put') {
      return deps.api(`${where}/file`, {
        method: 'PUT',
        body: { path: commit.path, content: commit.content, message: commit.message, branch: commit.branch, sha: commit.sha, expectedHeadSha: commit.expectedHeadSha || '' }
      });
    }
    if (commit.kind === 'batch') {
      return deps.api(`${where}/batch`, {
        method: 'POST',
        body: { branch: commit.branch, message: commit.message, ops: commit.ops, expectedHeadSha: commit.expectedHeadSha || '' }
      });
    }
    return Promise.reject(new Error('Not a commit this page can send'));
  }

  async function sync(manual = false): Promise<void> {
    if (!manual && deps.frozen()) return;
    /* Taken before anything is read, so a second sync asked for meanwhile finds this one running. */
    if (syncing || !deps.online()) return;
    syncing = true;
    let done = 0;
    try {
      const waiting = (await deps.store.all().catch(() => [] as QueuedCommit[])).filter(commit => !commit.err);
      if (!waiting.length) {
        void paint();
        return;
      }
      void paint('sync');
      for (const listed of waiting) {
        /* Looked up again: one discarded since the sync began is not sent. */
        const commit = listed.id == null ? undefined : await deps.store.get(listed.id).catch(() => undefined);
        if (!commit || commit.err) continue;
        try {
          const answer = await send(commit);
          deps.committed(commit, answer);
          await deps.store.remove(listed.id as number);
          done += 1;
          /* The count follows the commits as they land; the bar still says the queue is being sent. */
          void paint('sync');
        } catch (error) {
          if (offlineError(error, deps.online())) break;
          if (/not signed in|401|403/i.test(message(error))) break;
          await deps.store.put({ ...commit, err: message(error) || 'failed' }).catch(() => {});
        }
      }
    } finally {
      syncing = false;
    }
    void paint();
    if (done) {
      deps.toast(`\u2726 Synced ${done} queued commit${done > 1 ? 's' : ''}`, 'ok');
      deps.synced();
    }
  }

  async function discard(commit: QueuedCommit, row: HTMLElement): Promise<void> {
    try {
      await deps.store.remove(commit.id as number);
      row.remove();
      void paint();
    } catch (error) {
      deps.toast(message(error) || 'The queued commit could not be discarded', 'err');
    }
  }

  async function show(): Promise<void> {
    const queued = await deps.store.all().catch(() => [] as QueuedCommit[]);
    void deps.modal({ title: 'Offline commit queue', okText: 'Close', bodyHTML: queued.length ? '' : '<p class="hint">Queue is empty.</p>' });
    const body = deps.modalBody();
    if (!body) return;
    for (const commit of queued) {
      const row = deps.document.createElement('div');
      row.className = 'br-row';
      row.innerHTML = `<span class="mono" style="flex:1"></span>
      ${commit.err ? '<span class="br-tag" style="color:var(--red)">failed</span>' : '<span class="br-tag">pending</span>'}
      <button class="btn btn-ghost small danger">Discard</button>`;
      (row.querySelector('.mono') as HTMLElement).textContent = describe(commit);
      if (commit.err) row.title = commit.err;
      (row.querySelector('button') as HTMLElement).addEventListener('click', () => { void discard(commit, row); });
      body.appendChild(row);
    }
    if (queued.some(commit => !commit.err)) {
      const now = deps.document.createElement('button');
      now.className = 'btn btn-primary small';
      now.style.marginTop = '12px';
      now.textContent = 'Sync now';
      now.addEventListener('click', () => { deps.closeModal(); void sync(true); });
      body.appendChild(now);
    }
  }

  return { queue, sync, paint, show };
}
