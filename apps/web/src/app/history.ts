/*
 * The open repository's history and its running work, composed: commits
 * made while offline, kept in this browser until they can be sent; the Time
 * Machine over the branch's last commits; a commit reverted, restored or
 * reset to; the repository's workflow runs; and its branches, each deletable.
 * Each is asked for the repository and branch it was asked on.
 */

import { escapeHtml } from '../platform/html.ts';
import { capabilityWithdrawn, pageStore, state } from '../platform/page-state.ts';
import { onRouteChange } from '../platform/router.ts';
import { timeAgo } from '../platform/text.ts';
import { createQueueStore, openQueueDatabase } from '../features/workbench/commit-queue-store.ts';
import { createOfflineQueue, offlineError } from '../features/workbench/offline-queue.ts';
import type { OfflineQueue } from '../features/workbench/offline-queue.ts';
import { createLayer, focusWithin, visibleStop } from '../features/workbench/workbench-layers.ts';
import type { Layer } from '../features/workbench/workbench-layers.ts';
import { createTimeMachine } from '../features/workbench/time-machine.ts';
import type { TimeMachine } from '../features/workbench/time-machine.ts';
import { createHistoryActions } from '../features/workbench/history-actions.ts';
import type { HistoryActions } from '../features/workbench/history-actions.ts';
import { createActionRuns } from '../features/workbench/action-runs.ts';
import type { ActionRuns } from '../features/workbench/action-runs.ts';
import { createBranchManager } from '../features/workbench/branch-manager.ts';
import type { BranchManager } from '../features/workbench/branch-manager.ts';
import CapabilityUI from '../features/capabilities/capability-ui.ts';
import type { Shell } from './shell.ts';
import type { Repository } from './repository.ts';
import type { Collaboration } from './collaboration.ts';
import { find, findAll, need, record } from './dom.ts';
import { guardedWrite, rememberHead, workPath } from './work.ts';

export interface History {
  readonly offlineQueue: OfflineQueue;
  readonly timeMachineLayer: Layer;
  readonly timeMachine: TimeMachine;
  readonly actions: HistoryActions;
  readonly runs: ActionRuns;
  readonly branches: BranchManager;
  /* Whether an error means the connection is gone, as the browser tells it. */
  readonly isOfflineError: (error: unknown) => boolean;
}

const text = (value: unknown): string => (typeof value === 'string' ? value : '');
/* A record the page keeps, to change inside the store's own change of it. */
const isEntry = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null;

/* The repository and branch open, as each tool asks for them; null with none open. */
function place(): { readonly owner: string; readonly repo: string; readonly branch: string } | null {
  const work = record(state.work);
  return work && work.repo ? { owner: text(work.owner), repo: text(work.repo), branch: text(work.branch) } : null;
}

export function composeHistory(shell: Shell, repository: Repository, collaboration: Collaboration): History {
  const { api, apiCached } = shell.transport;
  const toast = (message: unknown, kind?: string): void => { shell.toast(message, kind === 'ok' || kind === 'err' ? kind : ''); };
  const reread = (): void => { state.fileIndex = null; void repository.loadTree('', need('#tree'), true); };
  const isOfflineError = (error: unknown): boolean => offlineError(error, navigator.onLine);

  /*
   * Commits made while offline, kept in this browser until they can be sent
   * (features/workbench/offline-queue.ts; the store, which the account
   * boundary also clears, in features/workbench/commit-queue-store.ts).
   */
  const offlineQueue = createOfflineQueue({
    document,
    store: createQueueStore(() => openQueueDatabase(indexedDB)),
    online: () => navigator.onLine,
    frozen: () => Boolean(record(state.safety)?.freezeSync),
    now: () => Date.now(),
    api: (path, options) => api(path, options),
    committed: (commit, answer) => {
      const work = record(state.work);
      if (work && work.owner === commit.owner && work.repo === commit.repo) rememberHead(record(answer)?.commit, commit.branch);
    },
    synced: () => { if (record(state.work)?.repo) reread(); },
    toast: (message, kind) => toast(message, kind),
    bar: () => ({ root: need('#netBar'), text: need('#netBarText'), open: need('#queueOpenBtn'), count: need('#queueCount') }),
    modal: options => shell.modal(options),
    modalBody: () => find('#modalBody'),
    closeModal: () => shell.dialog.close(false)
  });
  window.addEventListener('online', () => { void offlineQueue.paint(); void offlineQueue.sync(); });
  window.addEventListener('offline', () => { void offlineQueue.paint(); });
  need('#queueOpenBtn').addEventListener('click', () => { void offlineQueue.show(); });

  /*
   * The Time Machine (features/workbench/time-machine.ts): the branch's last
   * commits on a timeline, each compared with the repository now, a file
   * brought back by its own button; a layer that takes focus, keeps Tab and
   * answers Escape, and closes when the reader leaves the repository.
   */
  const timeMachineLayer = createLayer({
    applies: () => true,
    ui: {
      isOpen: () => !need('#tmOverlay').hidden,
      open: () => { need('#tmOverlay').hidden = false; },
      close: () => { need('#tmOverlay').hidden = true; },
      first: () => find('#tmClose'),
      stops: () => findAll('#tmOverlay button, #tmOverlay input').filter(visibleStop),
      ...focusWithin(() => need('#tmOverlay'))
    }
  });
  const timeMachine = createTimeMachine({
    document,
    elements: () => ({
      sub: need('#tmSub'), message: need('#tmMsg'), meta: need('#tmMeta'), range: need<HTMLInputElement>('#tmRange'),
      prev: need<HTMLButtonElement>('#tmPrev'), next: need<HTMLButtonElement>('#tmNext'), play: need<HTMLButtonElement>('#tmPlay'),
      stats: need('#tmStats'), files: need('#tmFiles'), revert: need<HTMLButtonElement>('#tmRevertBtn'), restore: need<HTMLButtonElement>('#tmRestoreBtn'),
      close: need<HTMLButtonElement>('#tmClose')
    }),
    place: () => place(),
    supported: () => { const caps = record(state.caps); return !(caps && !caps.tm); },
    writable: () => !capabilityWithdrawn('restore'),
    api: (path, options) => api(path, options),
    guarded: (body, branch) => guardedWrite(body, branch),
    committed: (commit, branch) => rememberHead(commit, branch),
    reread: () => reread(),
    history: (kind, sha, message) => { void actions.run(kind, sha, message); },
    toast: (message, kind) => toast(message, kind),
    timeAgo: date => timeAgo(typeof date === 'string' ? date : null),
    layer: timeMachineLayer,
    later: (run, ms) => setTimeout(run, ms),
    cancel: timer => clearTimeout(typeof timer === 'number' ? timer : undefined)
  });
  need('#tmOpenBtn').addEventListener('click', () => { void timeMachine.open(); });
  /* Back, Forward or an address typed: the reader has gone somewhere, and the timeline was for where they were. */
  onRouteChange(() => timeMachine.close());

  /*
   * A commit reverted, the repository restored to it, a file or folder
   * restored from it, or the branch hard-reset to it
   * (features/workbench/history-actions.ts), asked from the commit list and
   * the Time Machine; each for the repository and branch it was asked on.
   */
  const actions = createHistoryActions({
    place: () => place(),
    confirm: options => shell.modal(options),
    value: id => find<HTMLInputElement>(`#${id}`)?.value ?? null,
    api: (path, options) => api(path, options),
    stepUp: (action, scope, path, options, label) => shell.stepUp.send(action, scope, path, options, label),
    guarded: (body, branch) => guardedWrite(body, branch),
    committed: (commit, branch) => rememberHead(commit, branch),
    reread: () => { reread(); void collaboration.commits.load(true); void repository.refreshRate(); },
    toast: (message, kind) => toast(message, kind),
    escape: value => escapeHtml(value)
  });

  /*
   * The repository's workflow runs (features/workbench/action-runs.ts): each
   * a card whose header opens its jobs, read once; a re-run asked once at a
   * time; a list drawn only for the repository it was read for, while open.
   */
  const runs = createActionRuns({
    document,
    host: () => need('#actionsList'),
    place: () => workPath(),
    opened: () => state.work,
    cached: path => apiCached(path, 30000),
    api: (path, init) => api(path, init),
    ago: iso => timeAgo(typeof iso === 'string' ? iso : null),
    escape: value => escapeHtml(value),
    capabilities: root => { CapabilityUI.apply(root); },
    reveal: box => collaboration.reveal(box),
    toast: (message, kind) => toast(message, kind),
    open: url => { window.open(url, '_blank', 'noopener'); }
  });
  need('#actionsRefreshBtn').addEventListener('click', () => { shell.transport.cache.clear(); void runs.load(); });

  /*
   * The repository's branches in a dialog, each deletable by a second press
   * (features/workbench/branch-manager.ts); a deleted branch leaves every
   * list the page offers.
   */
  const branches = createBranchManager({
    document,
    place: () => place(),
    opened: () => state.work,
    open: request => { void shell.modal(request); },
    owns: () => shell.dialog.owner(),
    body: () => find('#modalBody'),
    api: (path, options) => api(path, options),
    listed: listed => pageStore.mutate('work', work => { if (isEntry(work)) work.branches = listed; }),
    removed: name => {
      for (const selector of ['#branchSelect', '#cmpBase', '#cmpHead']) {
        const option = Array.from(need<HTMLSelectElement>(selector).options).find(each => each.value === name);
        if (option) option.remove();
      }
      pageStore.mutate('work', work => {
        if (!isEntry(work)) return;
        work.branches = (Array.isArray(work.branches) ? work.branches : []).filter(branch => record(branch)?.name !== name);
      });
    },
    toast: (message, kind) => toast(message, kind)
  });

  return Object.freeze({ offlineQueue, timeMachineLayer, timeMachine, actions, runs, branches, isOfflineError });
}
